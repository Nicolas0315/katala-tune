//! Manual HTTPS timing. No resolver, socket, or TLS verifier is created by passive reads.
use http_body_util::{BodyExt, Empty};
use hyper::{Request, Uri, body::Bytes, client::conn::http1};
use hyper_util::{
    client::{
        legacy::connect::{HttpConnector, dns::Name, proxy::Tunnel},
        proxy::matcher::{Intercept, Matcher},
    },
    rt::TokioIo,
};
use rustls_platform_verifier::BuilderVerifierExt;
use serde_json::{Value, json};
use std::{
    io,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::lookup_host,
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{self, ClientConfig, pki_types::ServerName},
};
use tokio_socks::{
    TargetAddr,
    tcp::{Socks4Stream, Socks5Stream},
};
use tokio_util::io::InspectReader;
use tower::{ServiceExt, service_fn};

type Outcome<T> = Result<T, &'static str>;
trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}
type Socket = Box<dyn Stream>;

fn setting(names: &[&str]) -> Option<String> {
    names.iter().filter_map(|name| std::env::var(name).ok()).find(|v| !v.is_empty())
}

fn proxy_for(dst: &Uri, proxy: Option<String>, bypass: Option<String>) -> Outcome<Option<Intercept>> {
    let Some(proxy) = proxy else { return Ok(None) };
    // Evaluate NO_PROXY independently. A malformed proxy must fail closed unless the destination is bypassed.
    if let Some(bypass) = bypass
        && Matcher::builder().https("http://unused.invalid").no(bypass).build().intercept(dst).is_none()
    {
        return Ok(None);
    }
    let proxy = if proxy.contains("://") { proxy } else { format!("http://{proxy}") };
    Matcher::builder().https(proxy).build().intercept(dst).map(Some).ok_or("unavailable")
}

fn tls_error(e: io::Error) -> &'static str {
    match e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()) {
        Some(rustls::Error::InvalidCertificate(_)) => "tls_certificate_failed",
        _ => "tls_failed",
    }
}

async fn authenticated(socket: Socket, host: &str, tls: &TlsConnector) -> Outcome<Socket> {
    let name = ServerName::try_from(host.trim_matches(['[', ']']).to_owned()).map_err(|_| "unavailable")?;
    Ok(Box::new(tls.connect(name, socket).await.map_err(tls_error)?))
}

async fn through_proxy(socket: Socket, dst: &Uri, proxy: &Intercept, tls: &TlsConnector) -> Outcome<Socket> {
    let uri = proxy.uri();
    let socket = if uri.scheme_str() == Some("https") { authenticated(socket, uri.host().ok_or("unavailable")?, tls).await? } else { socket };
    let scheme = uri.scheme_str().ok_or("unavailable")?;
    if matches!(scheme, "http" | "https") {
        let mut socket = Some(TokioIo::new(socket));
        let connector = service_fn(move |_: Uri| std::future::ready(socket.take().ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))));
        let mut tunnel = Tunnel::new(uri.clone(), connector);
        if let Some(auth) = proxy.basic_auth() {
            tunnel = tunnel.with_auth(auth.clone());
        }
        return Ok(tunnel.oneshot(dst.clone()).await.map_err(|_| "unavailable")?.into_inner());
    }
    let host = dst.host().ok_or("unavailable")?;
    let port = dst.port_u16().unwrap_or(443);
    let target = if let Ok(ip) = host.parse() {
        TargetAddr::Ip(std::net::SocketAddr::new(ip, port))
    } else if matches!(scheme, "socks4" | "socks5") {
        let ip = lookup_host((host, port)).await.map_err(|_| "unavailable")?.find(|addr| scheme != "socks4" || addr.is_ipv4()).ok_or("unavailable")?;
        TargetAddr::Ip(ip)
    } else {
        TargetAddr::Domain(host.into(), port)
    };
    if matches!(scheme, "socks4" | "socks4a") {
        let stream = match proxy.raw_auth() {
            Some((user, _)) if !user.is_empty() => Socks4Stream::connect_with_userid_and_socket(socket, target, user).await,
            _ => Socks4Stream::connect_with_socket(socket, target).await,
        };
        Ok(stream.map_err(|_| "unavailable")?.into_inner())
    } else {
        let stream = match proxy.raw_auth() {
            Some((user, pass)) => Socks5Stream::connect_with_password_and_socket(socket, target, user, pass).await,
            None => Socks5Stream::connect_with_socket(socket, target).await,
        };
        Ok(stream.map_err(|_| "unavailable")?.into_inner())
    }
}

async fn exchange(dst: &Uri, proxy: Option<&Intercept>, tls: TlsConnector) -> Outcome<Value> {
    timeout(Duration::from_secs(4), transfer(dst, proxy, tls)).await.map_err(|_| "timed_out")?
}

async fn transfer(dst: &Uri, proxy: Option<&Intercept>, tls: TlsConnector) -> Outcome<Value> {
    let start = Instant::now();
    let elapsed = || start.elapsed().as_micros() as f64 / 1000.;
    let host = dst.host().ok_or("unavailable")?;
    let (socket, dns, connect) = timeout(Duration::from_secs(2), async {
        let peer = proxy.map_or(dst, Intercept::uri);
        let port = peer.port_u16().unwrap_or(if proxy.is_none() || peer.scheme_str() == Some("https") { 443 } else { 1080 });
        let addresses: Vec<_> = lookup_host((peer.host().ok_or("unavailable")?.trim_matches(['[', ']']), port))
            .await
            .map_err(|_| if proxy.is_some() { "unavailable" } else { "dns_failed" })?
            .collect();
        let dns = elapsed();
        let resolver = service_fn(move |_: Name| std::future::ready(Ok::<_, io::Error>(addresses.clone().into_iter())));
        let mut connector = HttpConnector::new_with_resolver(resolver);
        connector.set_happy_eyeballs_timeout(Some(Duration::from_millis(200)));
        let tcp_uri = Uri::builder()
            .scheme("http")
            .authority(format!("{}:{port}", peer.host().ok_or("unavailable")?))
            .path_and_query("/")
            .build()
            .map_err(|_| "unavailable")?;
        let tcp = connector.oneshot(tcp_uri).await.map_err(|_| "connect_failed")?.into_inner();
        let connect = elapsed();
        let mut socket: Socket = Box::new(tcp);
        if let Some(proxy) = proxy {
            socket = through_proxy(socket, dst, proxy, &tls).await?;
        }
        Ok::<_, &'static str>((authenticated(socket, host, &tls).await?, dns, connect))
    })
    .await
    .map_err(|_| "timed_out")??;
    let tls_ms = elapsed();
    let first = Arc::new(OnceLock::new());
    let clock = first.clone();
    let socket = InspectReader::new(socket, move |data: &[u8]| {
        if !data.is_empty() {
            clock.get_or_init(|| start.elapsed().as_micros() as f64 / 1000.);
        }
    });
    let (mut sender, connection) = http1::handshake(TokioIo::new(socket)).await.map_err(|_| "unavailable")?;
    let request = Request::get(dst.path_and_query().ok_or("unavailable")?.as_str())
        .header("host", dst.authority().ok_or("unavailable")?.as_str())
        .body(Empty::<Bytes>::new())
        .map_err(|_| "unavailable")?;
    let read = async {
        let response = sender.send_request(request).await.map_err(|_| "unavailable")?;
        let status = response.status().as_u16();
        let mut body = response.into_body();
        while let Some(frame) = body.frame().await {
            frame.map_err(|_| "unavailable")?;
        }
        if !(100..=599).contains(&status) {
            return Err("unavailable");
        }
        Ok(json!({"state":"reachable","http_status":status,"timings":{
            "dns_ms":dns,"connect_ms":connect,"tls_ms":tls_ms,"first_byte_ms":first.get().ok_or("unavailable")?,"total_ms":elapsed()
        }}))
    };
    // Drive the connection in this future so cancellation and timeout close its socket.
    tokio::pin!(read);
    tokio::select! {
        biased;
        result = &mut read => result,
        _ = connection => read.await,
    }
}

fn system_tls() -> Outcome<TlsConnector> {
    let config = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| "unavailable")?
        .with_platform_verifier()
        .map_err(|_| "unavailable")?
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

pub(super) async fn probe(url: &'static str) -> Value {
    let result = async {
        let dst: Uri = url.parse().map_err(|_| "unavailable")?;
        let proxy = proxy_for(&dst, setting(&["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"]), setting(&["no_proxy", "NO_PROXY"]))?;
        exchange(&dst, proxy.as_ref(), system_tls()?).await
    };
    result.await.unwrap_or_else(|state| json!({"state":state}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::{
        TlsAcceptor,
        rustls::{RootCertStore, ServerConfig, pki_types::PrivatePkcs8KeyDer},
    };

    fn endpoints() -> (TlsAcceptor, TlsConnector) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut trust = RootCertStore::empty();
        trust.add(cert.cert.der().clone()).unwrap();
        let server = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into())
            .unwrap();
        let client =
            ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().unwrap().with_root_certificates(trust).with_no_client_auth();
        (TlsAcceptor::from(Arc::new(server)), TlsConnector::from(Arc::new(client)))
    }

    #[tokio::test]
    async fn tls_response_times_the_first_byte_and_consumes_the_body() {
        let (server, client) = endpoints();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut tls = server.accept(socket).await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(tls.read_u8().await.unwrap());
            }
            tls.write_all(b"H").await.unwrap();
            tokio::time::sleep(Duration::from_millis(40)).await;
            tls.write_all(b"TTP/1.1 503 Unavailable\r\nContent-Length: 12\r\n\r\nprivate body").await.unwrap();
        });
        let dst = format!("https://{addr}/").parse().unwrap();
        let report = exchange(&dst, None, client).await.unwrap();
        handle.await.unwrap();
        assert_eq!(report["state"], "reachable");
        assert_eq!(report["http_status"], 503);
        let t = &report["timings"];
        let times = ["dns_ms", "connect_ms", "tls_ms", "first_byte_ms", "total_ms"].map(|k| t[k].as_f64().unwrap());
        assert!(times.windows(2).all(|w| w[0] <= w[1]));
        assert!(times[4] - times[3] >= 30.);
        assert_eq!(report.as_object().unwrap().len(), 3);
        assert_eq!(t.as_object().unwrap().len(), 5);
    }

    #[tokio::test]
    async fn invalid_certificate_closed_port_and_stalled_tls_have_distinct_states() {
        let (server, _) = endpoints();
        let (_, client) = endpoints();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dst = format!("https://{addr}/").parse().unwrap();
        let peer = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let _ = server.accept(socket).await;
            let (_stall, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });
        assert_eq!(exchange(&dst, None, system_tls().unwrap()).await.unwrap_err(), "tls_certificate_failed");
        assert_eq!(exchange(&dst, None, client.clone()).await.unwrap_err(), "timed_out");
        peer.abort();
        let _ = peer.await;
        // A closed loopback port may take longer than the TCP budget on Windows.
        // Require refusal on other platforms and keep the stalled-TLS check above exact.
        let closed = exchange(&dst, None, client).await.unwrap_err();
        #[cfg(windows)]
        assert!(matches!(closed, "connect_failed" | "timed_out"), "{closed}");
        #[cfg(not(windows))]
        assert_eq!(closed, "connect_failed");
    }

    #[tokio::test]
    async fn http_proxy_receives_only_connect_and_bypass_honors_domains_and_cidr() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = format!("http://{}", listener.local_addr().unwrap());
        let peer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut req = Vec::new();
            while !req.ends_with(b"\r\n\r\n") {
                req.push(socket.read_u8().await.unwrap());
            }
            assert!(req.starts_with(b"CONNECT reserved.invalid:443 HTTP/1.1\r\n"));
            socket.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").await.unwrap();
        });
        let dst = "https://reserved.invalid/private".parse().unwrap();
        let via = proxy_for(&dst, Some(proxy.clone()), None).unwrap();
        let (_, client) = endpoints();
        assert_eq!(exchange(&dst, via.as_ref(), client).await.unwrap_err(), "unavailable");
        peer.await.unwrap();
        for (url, bypass) in [("https://a.example.invalid/", ".example.invalid"), ("https://127.0.0.4/", "127.0.0.0/8")] {
            assert!(proxy_for(&url.parse().unwrap(), Some(proxy.clone()), Some(bypass.into())).unwrap().is_none());
        }
    }
    #[tokio::test]
    async fn body_deadline_closes_the_connection_after_a_successful_proxy_tunnel() {
        let (server, client) = endpoints();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = format!("http://{}", listener.local_addr().unwrap());
        let peer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                header.push(socket.read_u8().await.unwrap());
            }
            assert!(header.starts_with(b"CONNECT localhost:443 HTTP/1.1"));
            socket.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
            let mut secure = server.accept(socket).await.unwrap();
            header.clear();
            while !header.ends_with(b"\r\n\r\n") {
                header.push(secure.read_u8().await.unwrap());
            }
            secure.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\none").await.unwrap();
            let mut buf = [0; 1];
            let read = secure.read(&mut buf).await;
            assert!(matches!(read, Ok(0) | Err(_)));
        });
        let dst = "https://localhost/".parse().unwrap();
        let via = proxy_for(&dst, Some(proxy), None).unwrap();
        assert_eq!(exchange(&dst, via.as_ref(), client).await.unwrap_err(), "timed_out");
        timeout(Duration::from_secs(1), peer).await.unwrap().unwrap();
    }
    #[tokio::test]
    async fn socks4a_preserves_user_and_remote_dns() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = format!("socks4a://operator@{}", listener.local_addr().unwrap());
        let peer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut req = [0; 34];
            socket.read_exact(&mut req).await.unwrap();
            assert_eq!(&req[..8], &[4, 1, 1, 187, 0, 0, 0, 1]);
            assert_eq!(&req[8..], b"operator\0reserved.invalid\0");
            socket.write_all(&[0, 91, 0, 0, 0, 0, 0, 0]).await.unwrap();
        });
        let dst = "https://reserved.invalid/".parse().unwrap();
        let via = proxy_for(&dst, Some(proxy), None).unwrap();
        let (_, client) = endpoints();
        assert_eq!(exchange(&dst, via.as_ref(), client).await.unwrap_err(), "unavailable");
        peer.await.unwrap();
    }
}
