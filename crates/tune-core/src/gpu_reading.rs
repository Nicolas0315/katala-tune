//! One bounded NVIDIA driver reading. This does not launch a Live stream or save a Probe.
use crate::{collect, db::now_ms, nodes::Node};
use serde_json::{Value, json};
use std::time::Duration;

const COMMAND: &str = "nvidia-smi.exe dmon -s pu -c 1";

fn parse(output: &str) -> Result<Vec<Value>, String> {
    let mut lines = output.lines().map(str::trim).filter(|line| !line.is_empty());
    let header: Vec<_> = lines.next().and_then(|s| s.strip_prefix('#')).unwrap_or_default().split_whitespace().collect();
    let units: Vec<_> = lines.next().and_then(|s| s.strip_prefix('#')).unwrap_or_default().split_whitespace().collect();
    if header.len() != units.len() || header.first() != Some(&"gpu") || units.first() != Some(&"Idx") {
        return Err("GPU 計測の列名・単位が不明です".into());
    }
    let column = |name, unit| header.iter().zip(&units).position(|(&n, &u)| n == name && u == unit);
    let mut cards = Vec::new();
    for line in lines {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() != header.len() {
            return Err("GPU 計測の列が不足しています".into());
        }
        let id = fields[0].parse::<u32>().map_err(|_| "GPU 番号が不明です")?;
        let metric = |name, unit| column(name, unit).and_then(|i| fields[i].parse::<u32>().ok());
        cards.push(json!({"index":id,"util_pct":metric("sm", "%").filter(|n| *n <= 100),"temp_c":metric("gtemp", "C"),"power_w":metric("pwr", "W")}));
    }
    if cards.is_empty() || !cards.iter().any(|c| ["util_pct", "temp_c", "power_w"].iter().any(|k| c[k].is_number())) {
        return Err("GPU 計測値を取得できませんでした".into());
    }
    Ok(cards)
}

pub async fn read(node: &Node) -> Result<Value, String> {
    if let Some(error) = node.refusal() {
        return Err(error);
    }
    if !node.is_windows() {
        return Err("Windows NVIDIA 機を選択してください".into());
    }
    let result = if node.local {
        collect::run_bounded("nvidia-smi.exe", &["dmon", "-s", "pu", "-c", "1"].map(String::from), &[], Duration::from_secs(8), 8192, 2048).await
    } else {
        if node.alias.is_empty() || node.alias.starts_with('-') || !node.alias.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
            return Err("無効な SSH alias".into());
        }
        if let Some(reason) = collect::remote_command_refusal(node, COMMAND) {
            return Err(reason.token().into());
        }
        let args = collect::strict_node_ssh_args(node, COMMAND);
        collect::run_bounded("ssh", &args, &[], Duration::from_secs(15), 8192, 2048).await
    };
    if result.timed_out {
        return Err("GPU 計測がタイムアウトしました".into());
    }
    if result.code != Some(0) || result.output_limited {
        return Err("GPU 計測に失敗しました。接続と nvidia-smi dmon の対応を確認してください".into());
    }
    let cards = parse(std::str::from_utf8(&result.stdout).map_err(|_| "GPU 計測の文字コードが不明です")?)?;
    Ok(json!({"node_id":node.id, "at":now_ms(), "ok":true, "source":"nvidia-smi dmon", "gpus":cards}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fixed_gpu_query_is_neutral_and_excluded_nodes_are_refused() {
        let mut node = Node::from_value(&json!({"id":"fixture","alias":"fixture.invalid","os":"windows","ssh_shell":"cmd"}), "local");
        assert!(collect::remote_command_refusal(&node, COMMAND).is_none());
        node.raw["status"] = json!("paused");
        assert_eq!(read(&node).await.unwrap_err(), node.refusal().unwrap());
    }

    #[test]
    fn optional_counters_are_unknown_and_column_units_are_checked() {
        let cards = parse("# gpu sm gtemp pwr\n# Idx % C W\n0 0 - 80\n1 31 60 -").unwrap();
        assert_eq!(cards, vec![json!({"index":0,"util_pct":0,"temp_c":null,"power_w":80}), json!({"index":1,"util_pct":31,"temp_c":60,"power_w":null})]);
        assert!(parse("# gpu sm\n# Idx MHz\n0 50").is_err());
        assert!(parse("# gpu sm\n# Idx %\n0 -").is_err());
    }
}
