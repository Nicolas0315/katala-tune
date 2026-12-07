//! Operator-facing projection of the same read-only plan returned by the CLI.
use crate::panels::{Panel, Row, Tone, time};
use serde_json::Value;

fn label(key: &str) -> &str {
    match key {
        "firmware_update" => "ファームウェア更新",
        "bios_setting" => "BIOS設定",
        "secure_boot" => "Secure Boot",
        "tpm" => "TPM",
        "bitlocker" => "BitLocker",
        "boot_order" => "起動順序",
        "reboot" => "再起動",
        "observed" => "取得済み",
        "partial" => "一部取得",
        "unavailable" => "取得不可",
        "unknown" => "対応未確認",
        "unsupported" => "対象外",
        "permission_denied" => "権限不足",
        "not_collected" => "未収集",
        "enabled" => "有効",
        "disabled" => "無効",
        "timeout" => "読取の制限時間を超えました",
        "output_limit" => "読取結果がサイズ上限を超えました",
        "spawn_failed" => "読取プロセスを起動できませんでした",
        "invalid_envelope" => "リモート読取の終了情報を検証できませんでした",
        "invalid_report" => "読取結果の形式を検証できませんでした",
        "remote_worker_failed" => "リモートの読取処理が失敗しました",
        "remote_timeout" => "リモートの読取が時間切れになりました（終了確認済み）",
        "remote_cleanup_unconfirmed" => "リモートの読取処理または入出力の終了を確認できませんでした",
        "native_helper_update_required" | "native_capabilities_update_required" => "対象機体の読取ツールの更新が必要です",
        "error" => "機器情報の取得に失敗しました",
        "transport_failed" => "接続失敗",
        "tool_missing" => "必要なツールが見つかりません",
        "not_evaluated_requires_recoveryos_policy_inspection" => "RecoveryOSでのポリシー確認が必要",
        "platform_not_applicable" => "このOSには適用されません",
        "exact_oem_operation_support_unverified" => "この機種でのメーカー対応は未確認",
        "manufacturer" => "メーカー",
        "model" => "モデル",
        "baseboard_manufacturer" => "基板メーカー",
        "baseboard_product" => "基板製品名",
        "bios_version" => "ファームウェア版",
        "bios_date" => "ファームウェア日付",
        "write_implementation_unavailable" => "変更機能は未実装",
        "fresh_evidence_required" => "最新状態の読取",
        "exact_model_firmware_support_unverified" => "機種・ファームウェアの適合確認",
        "oem_recovery_procedure_unverified" => "メーカーの復旧手順",
        "physical_access_unconfirmed" => "実機へのアクセス",
        "stable_power_unconfirmed" | "stable_power" => "安定した電源",
        "backup_restore_unverified" => "バックアップの復元確認",
        "encryption_recovery_key_possession_unconfirmed_no_key_collection" => "暗号化回復キーの保有確認（キー収集なし）",
        "maintenance_window_unconfirmed" | "maintenance_window" => "保守時間の確保",
        "execution_time_ledger_reread_required" => "実行時の台帳再読込",
        "application_confirmation_required" => "アプリでの実行確認",
        "oem_recovery_media" => "メーカーの復旧メディア",
        "signed_image_exact_model" => "対象機種用の署名済みイメージ",
        "rollback_availability_unverified" => "旧版へ戻せるかの確認",
        "export_current_values" => "現在値の保存",
        "oem_setting_recovery_method" => "メーカー指定の設定復元方法",
        "physical_console" => "実機のコンソール",
        "trusted_boot_chain" => "信頼済みブートチェーン",
        "recoveryos_or_oem_recovery" => "RecoveryOSまたはメーカー復旧環境",
        "encryption_recovery_key_possession" | "recovery_key_possession" | "recovery_key_custody" => "回復キーの保管確認",
        "encrypted_data_recovery" | "encrypted_volume_recovery" => "暗号化データの復旧方法",
        "no_automatic_reset" => "自動リセットの禁止",
        "no_key_collection" => "キーを収集しないこと",
        "known_boot_entry" => "正常な起動エントリ",
        "boot_recovery_media" | "boot_recovery" => "起動復旧手段",
        "active_work_and_sessions_hold" => "作業中のプロセス・セッションの確認",
        other => other,
    }
}
fn list(value: &Value) -> String {
    value.as_array().into_iter().flatten().filter_map(Value::as_str).map(label).collect::<Vec<_>>().join("、")
}
pub fn panel(plan: &Value) -> Panel {
    let evidence = &plan["evidence"]["nodes"][0];
    let data = &evidence["data"];
    let mut facts = vec![("読取日時".into(), time(&evidence["at"]))];
    if let Some(support) = data["capabilities"]["firmware_read"]["support"].as_str() {
        facts.push(("機器情報".into(), label(support).into()));
    }
    for key in ["manufacturer", "model", "baseboard_manufacturer", "baseboard_product", "bios_version", "bios_date"] {
        if let Some(value) = data[key].as_str() {
            facts.push((label(key).into(), value.into()));
        }
    }
    for (name, value) in [
        ("Secure Boot", &data["secure_boot"]["state"]),
        ("Secure Bootの判定理由", &data["secure_boot"]["reason"]),
        ("取得失敗", &evidence["error"]),
        ("機器情報の欠測理由", &data["inventory_reason"]),
    ] {
        if let Some(s) = value.as_str() {
            facts.push((name.into(), label(s).into()));
        }
    }
    let missing = list(&data["missing_fields"]);
    if !missing.is_empty() {
        facts.push(("未取得項目".into(), missing));
    }
    let mut rows = Vec::new();
    let mut common = Vec::new();
    for action in plan["actions"].as_array().into_iter().flatten() {
        let target = &action["nodes"][0];
        let support = label(target["support"].as_str().unwrap_or("unknown"));
        let reason = label(target["reason"].as_str().unwrap_or("unknown"));
        let executable = if target["executable"] == true { "実行可" } else { "実行不可" };
        for req in action["missing_requirements"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            if !common.contains(&req) {
                common.push(req);
            }
        }
        rows.push(Row {
            title: label(action["action"].as_str().unwrap_or("unknown")).into(),
            badge: format!("{support} · {executable}"),
            detail: format!("{reason}。復旧条件は{}。", list(&action["recovery_conditions"])),
            tone: Tone::Muted,
            agent: None,
            undo: None,
        });
    }
    let note = format!("共通の前提条件　{}", common.into_iter().map(label).collect::<Vec<_>>().join("、"));
    Panel { facts, rows, note }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn unconfirmed_remote_cleanup_explains_the_outstanding_operation() {
        let plan = tune_core::capabilities::maintenance_plan(&json!({"nodes":[{"node_id":"fixture","ok":false,"error":"remote_cleanup_unconfirmed"}]}));
        assert!(panel(&plan).facts.iter().any(|(k, v)| k == "取得失敗" && v.contains("終了を確認できません")));
    }
    #[test]
    fn observed_firmware_fields_and_missing_fields_remain_distinct_in_the_detail() {
        let data = json!({"platform":"win32", "manufacturer":"Example", "model":"unknown", "baseboard_manufacturer":"Board Co",
            "baseboard_product":null, "bios_version":"1.0", "bios_date":"2026-12-06","missing_fields":["baseboard_product"]});
        let plan = tune_core::capabilities::maintenance_plan(&json!({"nodes":[{"node_id":"fixture","ok":true,"data":data}]}));
        let facts = panel(&plan).facts;
        for (key, value) in [
            ("メーカー", "Example"),
            ("モデル", "unknown"),
            ("基板メーカー", "Board Co"),
            ("ファームウェア版", "1.0"),
            ("ファームウェア日付", "2026-12-06"),
            ("未取得項目", "基板製品名"),
        ] {
            assert!(facts.iter().any(|(k, v)| k == key && v == value));
        }
        assert!(!facts.iter().any(|(k, _)| k == "基板製品名"));
    }
    #[test]
    fn core_plan_preserves_failures_partial_fields_and_platform_applicability() {
        for (data, error, support) in [
            (json!({"platform":"darwin","missing_fields":["bios_date"],"secure_boot":{"state":"not_collected"}}), Value::Null, "対象外"),
            (Value::Null, json!("transport_failed"), "対応未確認"),
        ] {
            let report = panel(&tune_core::capabilities::maintenance_plan(&json!({"nodes":[{"node_id":"fixture","data":data,"error":error}]})));
            assert_eq!(report.rows.len(), 7);
            assert_eq!(report.rows[1].badge, format!("{support} · 実行不可"));
            assert!(report.note.contains("安定した電源"));
            assert!(report.rows[6].detail.contains("セッション"));
            assert!(report.facts.iter().any(|(_, value)| value == if error.is_null() { "ファームウェア日付" } else { "接続失敗" }));
        }
    }
}
