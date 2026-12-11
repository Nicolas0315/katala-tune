//! Passive macOS network observations.
#[cfg(test)]
use crate::network_probe::https_result;
use crate::network_probe::{Output, run};
use serde_json::{Value, json};
use std::net::IpAddr;

fn usable_address(raw: &str) -> bool {
    let raw = match raw.split_once('%') {
        Some((ip, scope)) if ip.contains(':') && !scope.is_empty() && !scope.contains('%') => ip,
        _ => raw,
    };
    let Ok(ip) = raw.parse::<IpAddr>() else { return false };
    match ip.to_canonical() {
        IpAddr::V4(v) => !(v.is_loopback() || v.is_unspecified() || v.is_link_local() || v.is_multicast()),
        IpAddr::V6(v) => !(v.is_loopback() || v.is_unspecified() || v.is_unicast_link_local() || v.is_multicast()),
    }
}

fn interface(route: &Output) -> Option<&str> {
    if route.status != Some(0) {
        return None;
    }
    route.text.lines().find_map(|line| {
        let name = line.trim().strip_prefix("interface:")?.split_whitespace().next()?;
        name.bytes().all(|b| b.is_ascii_alphanumeric()).then_some(name)
    })
}

fn link_state(output: &Output) -> (Option<bool>, Option<bool>, Option<bool>) {
    if output.status != Some(0) {
        return (None, None, None);
    }
    let Some(header) = output
        .text
        .lines()
        .find(|line| line.split_once(": flags=").is_some_and(|(name, _)| !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')))
    else {
        return (None, None, None);
    };
    let up = header.split_once('<').and_then(|(_, flags)| flags.split_once('>')).is_some_and(|(flags, _)| flags.split(',').any(|f| f == "UP"));
    let status = output.text.lines().find_map(|line| match line.trim().strip_prefix("status:")?.trim() {
        "active" => Some(true),
        "inactive" => Some(false),
        _ => None,
    });
    let address = output.text.lines().any(|line| {
        let mut fields = line.split_whitespace();
        matches!(fields.next(), Some("inet" | "inet6")) && fields.next().is_some_and(usable_address)
    });
    (Some(up), status, Some(address))
}

fn dns_state(output: &Output) -> Option<bool> {
    if output.status != Some(0) {
        return None;
    }
    if output.text.lines().any(|line| {
        line.trim_start()
            .strip_prefix("nameserver[")
            .and_then(|s| s.split_once(']'))
            .is_some_and(|(n, _)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    }) {
        Some(true)
    } else if output.text.trim() == "No DNS configuration available" {
        Some(false)
    } else {
        None
    }
}

pub(super) async fn inspect() -> Value {
    let v4 = run("/sbin/route", &["-n", "get", "default"]).await;
    let v6 = if v4.status != Some(0) { run("/sbin/route", &["-n", "get", "-inet6", "default"]).await } else { Output::default() };
    let nic = interface(&v4).or_else(|| interface(&v6));
    let route = if nic.is_some() {
        Some(true)
    } else if v4.status == Some(1) && v6.status == Some(1) {
        Some(false)
    } else {
        None
    };
    let link = match nic {
        Some(name) => run("/sbin/ifconfig", &[name]).await,
        None => Output::default(),
    };
    let (up, active_link, address) = link_state(&link);
    let dns = dns_state(&run("/usr/sbin/scutil", &["--dns"]).await);
    json!({"schema":"katala_network_check.v1","platform":"darwin","default_route_present":route,"ip_address_present":address,"dns_configured":dns,"interface_up":up,"link_active":active_link})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn addresses_exclude_local_and_mapped_ranges() {
        for a in [
            "fe80::1",
            "fe90::1",
            "febf:ffff::1",
            "fe80::1%en0",
            "::",
            "::1",
            "0.0.0.0",
            "127.0.0.2",
            "169.254.1.2",
            "::ffff:127.0.0.1",
            "::ffff:169.254.1.2",
            "ff02::1",
            "invalid",
        ] {
            assert!(!usable_address(a), "{a}");
        }
        for a in ["2001:db8::1", "fec0::1", "192.0.2.8"] {
            assert!(usable_address(a), "{a}");
        }
    }
    #[test]
    fn format_failure_is_unknown_and_private_output_is_discarded() {
        fn ok(s: &str) -> Output {
            Output { status: Some(0), text: s.into() }
        }
        assert_eq!(link_state(&ok("unknown")), (None, None, None));
        assert_eq!(link_state(&ok("en0: flags=1<UP>\n inet 192.0.2.2\n status: active")), (Some(true), Some(true), Some(true)));
        assert_eq!(dns_state(&ok("unknown")), None);
        assert_eq!(dns_state(&ok("No DNS configuration available")), Some(false));
        assert_eq!(dns_state(&ok("  nameserver[0] : 192.0.2.2")), Some(true));
        assert_eq!(
            https_result(ok("403 0.001 0.002 0.003 0.004 0.005")),
            json!({"state":"reachable","http_status":403,"timings":{"dns_ms":1.0,"connect_ms":2.0,"tls_ms":3.0,"first_byte_ms":4.0,"total_ms":5.0}})
        );
        assert_eq!(https_result(Output { status: Some(60), text: "private error".into() }), json!({"state":"tls_certificate_failed"}));
    }
}
