# VM ノード（Linux コンテナ）のテレメトリ

Muse VM のようなクラウド上の開発 VM を、Katala Tune の監視対象へ「既存ノード仕様の拡張」として足すための定義。新規の監視システムは作らず、台帳（nodes.json）・保存・表示の既存の枠に乗せる。

## なぜ専用プロファイルが要るか

VM ノードは既存の機体（SSH で入れる macOS / Windows）と前提が違う。

- SSH サーバーが無く、ハブ側から probe を送り込む従来の経路が使えない。観測は VM 側から能動的に集める形になる。
- systemd-nspawn（KVM 上）のコンテナであり、**ゲスト表示とランタイム割当が一致しない**。実測（2026-12-02）では、メモリはゲスト表示で総量約 7.7 GiB・available 約 0.5 GiB と出る一方、コンテナ内プロセスの RSS 合計は約 0.42 GB に過ぎず、割当は 6 GiB。可視 vCPU は 4、共有割当は 1.5 CPU。表示だけを見ると誤判定する。
- cgroup の制限値・現在値はゲスト内から読めない。読めたことにせず、未取得として表す必要がある。
- ストレージは永続ホーム（150 GB、btrfs の圧縮で du と df の数字がずれる）と、揮発の /tmp（tmpfs 512 MB）のように性質の違うマウントが混ざる。

## 台帳への書き方

台帳（`~/.config/katala-tune/nodes.json`。リポジトリには置かない）に、`os: "linux"` と `environment` を宣言する。既存フィールドの意味は変えない。

```json
{
  "id": "muse-vm",
  "alias": "muse-vm",
  "os": "linux",
  "environment": "vm-container",
  "role": "Muse VM（統合開発基盤）",
  "status": "no-ssh"
}
```

- `status` は `no-ssh` にする。`online` にするとログ取り込み（`logs::sync_all()`）の対象になり、SSH サーバーの無い VM へ Windows 向けの経路で接続しに行って失敗する。VM 側からの能動的な取り込みが実装されるまではこの値のままにする。

- `Node::is_linux()` と `Node::environment()`（tune-core）がこの宣言を読む。`environment` が無い既存台帳の挙動は変わらない。

## 観測スキーマ（katala_tune.vm_observation.v1）

実装は `crates/tune-core/src/vm_telemetry.rs`。観測 1 件は次の形を持つ。

| 要素 | 内容 |
|---|---|
| `observed_at_ms` | 観測時刻（epoch ms）。必須。無い観測は `validate()` で弾く |
| `source` | 観測元（収集した実装・経路の識別子） |
| `identity` | node_id・environment・os |
| `cpu` | usage_percent（2 点差分が必要。単発では未取得）・load1/5/15・visible_cpus・allocated_cpus |
| `memory` | guest_visible_total_kb・guest_available_kb・allocated_kb・process_rss_sum_kb・swap_total/used_kb・cgroup_limit_kb |
| `storage` | マウントごとの total/available バイトと note（圧縮等の事情） |
| `auth` | gh_auth_ok（`gh auth status` の終了コードからのみ作る）・oauth_expires_at_ms。**秘密の値は型に含めない** |
| `connectivity` | tailscale_reachable・github_reachable |
| `agent` | runtime_alive・active_subagents・cron_last_runs（ジョブ名・最終実行・状態のみ） |
| `tasks` | 状態別の件数だけ。中身は含めない |

### 未取得（UNKNOWN）の意味

各項目は `Field` 型で、JSON では次のどちらかになる。

```json
{"state": "value", "value": 123}
{"state": "unknown", "reason": "unavailable_in_container"}
```

- 取得できない項目を **0 や正常値に丸めない**。画面・集計側も、未取得を値として扱わないこと。
- `reason` には `UnknownReason` で定義されたコードだけを指定する。たとえば、コンテナ内から cgroup の制限値を読めない場合は `unavailable_in_container`、2 点計測が必要な場合は `needs_two_samples` を使う。未観測と読み取り失敗は `not_observed` と `read_failed` で区別する。

### 可視値と割当値の分離

メモリの guest_visible_total_kb（ゲスト表示）と allocated_kb（ランタイム割当・申告値）、CPU の visible_cpus と allocated_cpus は、別の項目として持ち、片方から他方を推測しない。割当は台帳・運用側の宣言から呼び出し側が設定するもので、/proc の読み取りでは埋めない。

## 実装の範囲（この変更で入るもの・入らないもの）

入るもの:

- スキーマ型と検証（`VmObservation`・`Field`・`validate`）
- /proc の解析（meminfo・loadavg・stat・VmRSS）と Linux での実読み取り（`read_proc_snapshot`、読み取り専用）
- 容量のバイト換算（statvfs の生値から。実読み取りは tune-cli の rustix 等、呼び出し側の役目）
- 認証の終了コード → 項目への変換（`gh_auth_field`）
- 台帳述語（`Node::is_linux`・`Node::environment`）

入らないもの（後続の別作業）:

- 常時監視ループへの組み込みと、ハブ DB への取り込み・ビューア表示
- VM への配備（フリート配備は別途の承認ゲート。本書の実装はリポジトリ内のみ）
- 接続性・Agent・タスクの各グループの実観測（スキーマと未取得の扱いだけが入り、実値は供給側ができてから）

## 検証

`cargo test -p tune-core --lib vm_telemetry --locked` と `cargo test -p tune-core --lib nodes --locked`。fixture は丸めた値を使い、実機の値はテストに入れない。
