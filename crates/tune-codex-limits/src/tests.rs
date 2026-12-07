use super::*;

#[tokio::test]
async fn skips_notifications_and_sanitizes_errors_under_a_finite_budget() {
    let mut budget = 1024;
    let mut reader =
        BufReader::new(&b"{\"method\":\"notice\",\"id\":1,\"params\":\"private fixture\"}\n{\"id\":1,\"error\":{\"message\":\"private fixture\"}}\n"[..]);
    assert_eq!(reply(&mut reader, 1, &mut budget).await.unwrap_err(), "app-server rejected the request");
    let data = vec![b'x'; MAX_LINE + 1];
    let mut reader = BufReader::new(data.as_slice());
    let mut enough = MAX_TOTAL;
    assert_eq!(reply(&mut reader, 1, &mut enough).await.unwrap_err(), "app-server response limit exceeded");
    let mut reader = BufReader::new(&b"{}\n{}\n{}\n"[..]);
    let mut tiny = 5;
    assert_eq!(reply(&mut reader, 1, &mut tiny).await.unwrap_err(), "app-server response limit exceeded");
}

#[test]
fn only_exposes_the_two_window_types_and_three_numeric_fields() {
    assert_eq!(project(&json!({})).unwrap(), vec![]);
    let response = json!({"rateLimits":{"primary":{"usedPercent":42.5,"windowDurationMins":300,"resetsAt":null,"private":"not emitted"},
        "secondary":{"usedPercent":"bad"},"credits":{"balance":3},"planType":"fixture"}});
    assert_eq!(project(&response).unwrap(), vec![json!({"used_pct":42.5,"mins":300,"resets_at":null})]);
}
