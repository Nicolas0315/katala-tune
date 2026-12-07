# Katala Tune

Tauri版に[Mac / Windowsのスペック比較](docs/machine-specs.md)を追加。Rustで部品・バージョン・構成・設定を収集し、公式仕様の出典・照合状況とともに機体間の差分を表示します。`tune specs-local` は単体収集、`tune specs` は台帳の機体を集約します。

手元の Mac / Windows 機を SSH で並列に調べ、所見と最適化の提案を出し、ログを集めるデスクトップアプリ（Rust ＋ Tauri 2、macOS / Windows）。
変更を加える操作は許可リストにあるものだけで、毎回確認ダイアログで承認し、実行の直前に状態を確かめ直してから実行する。

- 配布版: [GitHub Releases](https://github.com/katalalab/katala-tune/releases)（macOS universal / Windows x64）
- 開発: `npm run doctor` → `npm start`（Tauri）。[開発手順](docs/development.md)
- 配布物の作成: `npm run package`。版・署名・更新の手順は [リリース手順](docs/release.md)（main で版を上げれば自動で公開され、動いているアプリが自動で更新する）
- 端末から: `cargo run -p tune-cli -- --help`。従来の JS 検証用 CLI は `npm run probe` / `npm run logs`

ジョブごとの出力ボリュームの空き・途中の最大消費と終了時の純増を測るには、[容量計測CLI](docs/job-storage.md)を使います。

## 初めて使うとき

1. [Releases](https://github.com/katalalab/katala-tune/releases) から、Mac は `universal.dmg`、Windows x64 は `x64-setup.exe` を取得する
2. 旧版を使っている場合は終了し、台帳とデータを退避する。[バックアップと切り戻し](docs/release.md#導入前のデータ保護) を参照。同じ DB に旧版と新版を同時接続させない
3. Mac は DMG 内のアプリをコピー、Windows はインストーラーで導入する。起動して「台帳を開く」から機体を設定する。この機体だけ調べる場合は `local_hostname` にこの機体の hostname を指定する。他の機体は既存の SSH 接続を使う。設定例は下の「機体台帳」を参照
4. 「状態」で自動スキャンの設定を確認し、手動の分析から動作を確認する。変更操作は内容を確認して承認したときだけ実行する

初期配布の `Pre-release` は手動で導入するプレビュー版で、通常の自動更新の対象にしない。検証済み環境と未検証の環境は各リリースノートに記載する。Apple の公証と Windows のコード署名は未対応で、更新ファイルの暗号署名とは別。OS や組織の管理ポリシーで起動できない場合は、保護を解除せず管理者の導入手順に従う。

アプリのウィンドウを閉じても常駐は続く。完全に止めるときはメニューバー／通知領域の「終了」を使う。

## 画面

- **ダッシュボード**（Tauri 版）: 全機体の今（ライブで 1 秒ごと）と推移（常時監視の 1 分ごとの集計、14 日）、対応が要るもの（続く高負荷・メモリ・温度・数字が届かない・重大な所見）、MDM の表（OS・稼働時間・所見・ディスク・防御・電源・停止の回数・サンプラー）。常時監視と「数字の出どころ」（この機体で集める／ハブの操作卓を写す）をここで切り替える
- **概要**: 機体ごとのスコア・CPU・メモリ・ディスク、優先して見るもの。分析の新鮮／古い・時刻不明／取得失敗／未分析／対象外を区別し、機体名・役割・OS・要対応で絞り込む。平均と所見件数は分析間隔の3倍以内の対象結果だけで集計する
- **状態**: アプリ自身の機能（台帳・DB・自動スキャン・連携）と、機体ごとの機能（分析・ログ取り込み・定期処理・期待するサービス／ジョブ／プロセス・ディスク・メモリ・安定性・Defender・エラーの繰り返し）を 正常／注意／異常／不明 で表示する。各項目は根拠と「いつからその状態か」を持ち、変わったときだけ履歴に残る。異常になったとき・異常から戻ったときに通知する
- **リソース**: 全機体の CPU・メモリ・swap/コミット・ディスク・GPU・稼働日数・計測を1表で。Tauri 版は「ライブ」で 1 秒ごとの値を流せる（見ているあいだだけ。docs/architecture.md の「ライブ表示」）
- **ジョブ容量**: 計測レポート（job-storage v1 JSON）を最大4件選び、観測した最大消費量、終了時の純増、分類別の論理サイズ、欠測と開始時の予約量を比較する。表示をクリアするか、別の画面へ移ると読み込んだ内容を破棄する。
- **プロセス**: 全機体の CPU・メモリ上位を横断して検索・並べ替え・終了（確認と直前の同一性チェックつき）
- **スケジュール**: launchd（ユーザーの LaunchAgents）とタスクスケジューラ（Windows 標準以外）を横断して、予定・状態・前回の結果・次回を表示。無効化／有効化／今すぐ実行（元に戻せるものは戻せる）
- **機体**: 所見と提案、プロセス、定期処理、ログ、履歴（計測とスコアの推移）、機体情報。Tauri 版は所見ごとに Claude Code・Codex の CLI へ渡すボタンと、プロンプトのコピーがある（docs/safety.md の「AI エージェントへ渡す」）
- **ログ**: 全文検索、同種ログ（数字・ID・パスを伏せて同じ形のものを集計し、何台で出ているかを表示）、取り込みの状態（最終成功・捨てた件数・エラー）
- **道具**: 全機体の CLI・パッケージ・アプリと版を機体×道具の表で（版の違いを強調）、追加・削除の履歴、Do-gu との照合とデッキの下書き・登録（確認ダイアログつき）
- **AI**（Tauri 版）: Claude Code・Codex のセッションの要約。機体×日の使用量（トークン・セッション数）、モデル別、失敗の多いツール、長いセッション、PR、機体ごとの版、セッションの一覧。会話の本文は取り出さない
- **セキュリティ**（Tauri 版）: 機体×項目（待ち受け・防御・常駐の増減・ログイン・初めての接続先）の表と、外から届く待ち受け、防御の状態、自動起動の増減の記録、ログインの送り元、初めての接続先。接続のメタデータと OS の記録だけで、パケットの中身は取らない。Electron 版では、防御と待ち受けの判定が「状態」と各機体の所見にだけ出る
- **ネットワーク**（Tauri 版）: 経路・IP/DNS設定の有無と、明示実行時だけHTTPSの到達性・所要時間を診断する。宛先・SSID・通信本文を保存せず、OSの設定も変更しない。[手動の接続診断](docs/network-connectivity.md)
- **電力・Clock**: CPU・GPU・SoCの電力とClockを取得元別に表示し、校正値・時間・単価から入力側電力、kWh、費用を計算する。ライブ計測は欠測と観測範囲を示す。対応する電源設定は確認と読戻しを通して変更する。Clockは読み取り専用で、変更には未対応。[電力・Clock](docs/power-clock.md)
- **レビュー**: 操作者が選んだ `task-completion.v1` JSONをメモリ内で表示する。申告を検証・受入・完了とは扱わず、原本のSHA-256、対象範囲、5段階の証跡と確認事項を示す。読み込み内容は画面を離れると破棄し、ネットワーク、保存、承認操作は行わない。[入力例](config/review.example.json)
- **実行記録**: このアプリから実行した操作と、元に戻す操作

## 自動スキャン

**常時監視**（Tauri 版、ダッシュボードで入れる）: アプリが開いているあいだ（ウィンドウを閉じて常駐しているあいだも）全機体のサンプラーを流し続け、1 分ごとの集計を残す。Windows のサンプラーは `~/.katala-tune/bin/tune-agent.exe`（Rust）があればそれを、無ければ PowerShell 版を使う。**ハブ**を選ぶと、その操作卓が集めた数字と分析結果を 1 分ごとに写す（ハブ側に `~/.katala-tune/bin/tune(.exe)` を置く）。どの操作卓からでも同じ数字を見られ、集めるのは 1 台だけになる。ハブが止まっていれば（数字が 5 分より古ければ）自分で集める。

アプリを開くとメニューバー（Windows は通知領域）に常駐し、ウィンドウを閉じても動き続ける。既定は分析 60 分・詳細なログ 60 分ごと（「状態」画面かメニューで変更・停止）、道具の棚卸しは 24 時間ごと（「道具」画面で変更）、AI エージェントのセッションの取り込みは 30 分ごと（Tauri 版。「AI」画面で変更。初回など 25 秒で区切って続きがあるときは 2 分後に続きを読む）。「ログイン時に起動」をオンにすると、ログイン後にウィンドウを開かずに常駐する（この設定は画面で操作したときだけ変わる）。

外部のサービスや中身を確かめられない道具は使わない。各機体で動くのはこのリポジトリの `probes/` にある読めるスクリプトだけで、調査先には Python 標準ライブラリと OS 標準の PowerShell を使う。Tauri 版は OS の WebView を使い、Chromium を同梱しない。

macOS ではサイドバーが半透明（vibrancy）、Windows 11 では Mica。ライト／ダークとアクセントカラーは OS の設定に従う。

## 何をするか

| | 内容 |
|---|---|
| 分析 | 各機体で読み取り専用の調査を並列に実行。時間は台数・接続状態・計測の設定による。macOS は `probes/mac_probe.py` を python3 の標準入力へ、Windows は `probes/win_probe.ps1` を `~/.katala-tune/` に置いて PowerShell 5.1 で実行。アプリを動かしている機体はローカルで実行 |
| 判定 | `lib/rules.js`（CPU の飽和と暴走、メモリ圧迫・swap・コミット、メモリの大口、実効の空きによるディスク判定、熱、電源プラン、BSOD、WSL の上限、Defender、colima/Docker の割り当て、キャッシュ）と、ログ由来の所見（`lib/logs.js`: WHEA、GPU ドライバのリセット、メモリ枯渇、ディスクエラー、クラッシュ、カーネルパニック、jetsam、NeonMonitor の自動保護） |
| ログ | Windows のイベントログ（System / Application）と NeonMonitor の `guard.log`、macOS の DiagnosticReports とカーネルのエラーを、前回の続きから取り込む。冪等・秘密の伏せ字・件数上限つき。開いている間は15分ごとに自動で取り込む |
| 接続診断 | 「ネットワーク」画面またはnative CLIの `tune network [--probe] [機体ID ...]` で経路・IP/DNS設定の有無とHTTPS疎通を読み取り専用で確認。自動スキャンには追加しない。開発用の `npm run network` も利用できる。接続先の標本分析は「セキュリティ」画面で確認 |
| 電力・Clock | 各操作卓から機体を分析し、取得元付きの電力・Clockを表示。計算条件は操作卓ごとの私有DBへ保存し、自動同期しない。未校正・欠測・古い値を全機合計へ含めず、SoCとCPU/GPUの重複加算を避ける。CLIの `tune power` は保存済みの結果を読むだけ |
| WSL の中 | Windows の分析に足す（`probes/win_probe.ps1` の `wsl.distros`）。台帳で `"wsl": true` を指定した機体だけで実行し、省略時・`false` は distro の一覧も内側も呼び出さない。opt-in 時は `wsl.exe -l` で distro の一覧と動いているものを読み、**動いていると直前に確認した distro**だけに固定の読み取りコマンド（`/proc/meminfo`・メモリ圧迫 PSI・負荷・メモリ上位のプロセス名・ディスク）を1回流す。停止中の distro は `-d` で開かず `stopped_unobserved`（観測していない。「正常」でも「空」でもない）。一覧を読めなければ `unknown` で何も実行しない。確認直後に自然停止すると `wsl -d` が起動しうる競合が残るため、自動起動を避ける必要がある機体では opt-in しない。Docker Desktop の内部 distro は触らない。所見は、内側のメモリ逼迫（`wsl-inside-memory`）、Windows 側 `vmmem` が内側の実使用より多く持ったまま（`wsl-reclaim`）、観測していない distro（`wsl-unobserved`）。機体の詳細に「WSL の中」を出す |
| 計測 | 台帳に `"benchmark": false` を指定した機体では負荷計測を実行せず、状態だけを読み取る。省略時は従来どおり1スレッドの固定計算を5回（python）。前回との差で「最適化が効いたか」を見る（±15% 未満は誤差扱い） |
| 実行 | プロセス終了（同一性・負荷を直前に再確認、終了を確認できなければ「終了未確認」）、Windows の電源プラン切り替え、Mac の電源モード、対応するGPUの電力上限、タスクの無効化／有効化／今すぐ実行、launchd ジョブの停止／読み込み／今すぐ実行。電源設定は対象側ロック・読戻し・現在値を確かめた条件付き復元を通す。Clock変更は未対応 |
| 道具 | 各機体のインストール先を読むだけ（MacはRustの `inventory-local`・Windowsは `probes/win_inventory.ps1`）。パッケージマネージャもネットワークも使わない。読めなかった取り方は削除と見なさない。遠隔Macの旧CLIは `native_cli_update_required` を返し、既存の棚卸しを保持する |
| ネットワークとセキュリティ | 60 分ごとの分析に足す（読み取り専用。docs/observability.md の 6）。待ち受けているポートとプロセス（全部の口・特定のアドレス・この機体の中を分け、前回の分析と比べて新しく外から届くもの）、防御の状態（macOS: アプリケーションファイアウォール・Gatekeeper・XProtect、Windows: Defender・登録されたウイルス対策・ファイアウォールのプロファイル・直近 30 日の検出）、自動起動の増減（LaunchAgents・LaunchDaemons／タスク・サービス・Run キー・スタートアップ。初回は記録だけ）、外向きの接続の標本（機体・プロセスごとに覚え、最初の 7 日は覚えるだけ。宛先は手元の DB にだけ置き 30 日で消す）。ログインは取り込みに足す（macOS の sshd の失敗、Windows のセキュリティログ 4625・4624 のネットワーク／リモート。読めなければ「権限が無い」）。保護が止まっている機体は「状態」で異常。台帳の機体に `"network": false` で全部止める。共用機は接続先とログインを既定で集めない |
| リポジトリの衛生 | opt-in（アプリの分析・自動スキャンには入らない）。`npm run hygiene [-- 機体ID ...]` か `tune hygiene` で、各機体の Rust コレクター（macOS は `tune hygiene-local`、Windows は `tune-agent repo-hygiene`）へ観測範囲と予算を渡す。ghq root（と `--root`・台帳 `repo_roots` の置き場）の下の git リポジトリごとに、dirty（変更・未追跡の件数と古さ）・upstream との ahead/behind・どの remote にも無いコミット・stash・origin（認証部を除く）を読み、ghq の期待パス `<host>/<owner>/<repo>`（大文字小文字を区別しない。リンク worktree は除く）と origin の食い違いを所見にする。git の読み取りだけ（fetch しない・内容や差分は読まない）で、保存せず、直さない。件数・時間に上限があり、読めない・上限で見ていない分は「未観測」として数を残す（きれいとは数えない）。台帳の `"repo_hygiene": false` の機体と共用機は対象外 |
| AI エージェント | `probes/ai_sessions.py` を各機体の python で流し（Windows は python3 → python → py。無ければ「python が無い」）、続きの位置は DB が覚えて渡す。数・時刻・モデル・トークン・PR の URL だけを取り出す。台帳の機体に `"ai_sessions": false` で取り込まない |
| 保存 | Tauri 版は Rust の SQLite、互換確認用の JS 版は Node 内蔵の `node:sqlite`。`<userData>/data/katala-tune.db` |

安全のための決めごとは [docs/safety.md](docs/safety.md)。NeonMonitor のレビューで見つかった自動終了ツールの失敗の型を、どう避けているかもここにある。

## 機体台帳

`~/.config/katala-tune/nodes.json`（初回起動で `config/nodes.example.json` が置かれる）。

```json
{
  "protect": ["python.exe", "Code"],
  "nodes": [
    { "id": "my-mac", "alias": "my-mac", "os": "macos", "local_hostname": "My-MacBook-Pro" },
    { "id": "gpu-pc", "alias": "gpu-pc", "os": "windows", "note": "メモ" },
    { "id": "family-pc", "alias": "family-pc", "os": "windows", "shared": true, "network": false }
  ]
}
```

- `alias` は `~/.ssh/config` の Host 名。非対話（BatchMode）で入れる鍵が要る。Windows 側は OpenSSH サーバーと Git for Windows（`C:\Program Files\Git\bin\bash.exe`）が要る。送るコマンドは Git Bash の構文で書いている
- `ssh_shell`（任意、Windows のみ）: その機体の OpenSSH の既定シェル。`powershell` の場合は必要に応じてコマンドを base64 にして Git Bash へ渡す（標準入出力は `Start-Process -NoNewWindow` でバイト列のまま継承させる）。`bash` または省略時は Git Bash とみなし、そのまま送る
  - `cmd` の場合、どのシェルでも同じ意味になるコマンド（`powershell.exe -EncodedCommand ...` など）はそのまま実行する。それ以外は `cmd.exe` がコマンドをそのまま渡せないため、実行前に理由コード `cmd-non-neutral-command` で拒否する
  - Electron 互換版の収集でも、`cmd` として扱う SSH 宛先にはシェルに依存する分析・棚卸し・リポジトリ調査のコマンドを送らない。Windows のイベントログ取り込みは同じ形式で続行する。Windows 台帳の `cmd` 宣言は同じ空でない `alias` を持つすべての行に適用する（大文字小文字を区別しない）
- `local_hostname` がこの機体の hostname と一致すると、SSH を使わずローカルで実行する
- `status`（任意）: 運用状態。`online`（省略時）・`retired`（退役）・`no-ssh`（SSH 対象外）・`paused`（一時停止）・`out-of-scope`（対象外）。`online` 以外の機体には SSH も probe も実行せず（分析・ログ取り込み・棚卸し・AI・接続診断・ライブ・変更操作のすべて）、設定も変えない。過去の履歴は閲覧できる。値が読めないとき（綴り違い）は安全側に倒して対象外にし、「状態」で注意にする。`status_reason`（理由）と `status_date`（判断日）を併記できる。**運用状態は操作者がこの台帳を編集してだけ変わる**。`online` の機体が到達できないときは「到達不能（運用対象）」として異常のまま扱い、`status` を自動で変えない
- `shared: true` は提案のみ。`protect` は終了を提案しても実行しないアプリ名
- `network`（任意）: `false` でネットワークとセキュリティ（待ち受け・防御・常駐の増減・外向きの接続・ログイン）を集めない
- `connectivity`（任意）: `false` で手動の接続診断を止める。既存の詳細収集を制御する `network` とは別の設定
- `network_peers`（任意）: 外向きの接続先（宛先）を残すか。書いていなければ、共用機（`shared: true`）は残さない（他の人の通信の宛先を集めないため）。`true` で明示すれば共用機でも残す。`false` でどの機体でも残さない
- `network_logins`（任意）: ログインのアカウント名と送り元を残すか。書いていなければ、共用機（`shared: true`）は集めない。`true` で明示すれば共用機でも集める。`false` でどの機体でも集めない
- `expect`（任意）: その機体で動いているはずのもの。`{ "services": ["Tailscale"], "jobs": ["\\MyTask", "com.example.job"], "processes": ["ollama"] }`。「状態」で見張る
  - `expect.ignore_jobs`（任意）: 意図どおり 0 以外で終わる定期処理のラベル・タスク名。「状態」の「定期処理」の失敗に数えない（根拠に「既知 N 件を除く」と出る）。例 `{ "ignore_jobs": ["com.example.check-and-exit-1", "MyProbeTask"] }`
- `schedule`（任意）: `{ "enabled": true, "probe_minutes": 60, "logs_minutes": 15 }`
- `fleet`（任意）: 作者のフリートで使っている常時監視（katala-fleet、非公開）の概況を `op-agent` 経由で表示する連携。設定しなければ使わない

対象台帳（対象・除外・未観測とその理由）は、画面の「状態」の「対象台帳」と `tune ledger`（`--json` で JSON）で見られる。対象は `online` で最後の分析が成功した機体、未観測は `online` なのに観測できていない機体（到達不能・まだ分析していない。理由つき）、除外は `online` 以外の機体（理由と判断日つき）。読み取りだけで、機体へ接続せず台帳も書き換えない。

## CPU を同じ処理で比べる

「状態」の CPU 使用率に加え、同じ機体で同じ処理を行ったときの基準との差を確認できます。Node.js 24 で、リポジトリの `scripts/cpu-reference.js` を使います。別の機体にはこの1ファイルだけをコピーできます。リリース版は、機能を含むタグの Releases にある Source code (.zip) から同じファイルを取り出せます。追加パッケージは不要です。

同じ入力の処理を別ターミナルで繰り返し、実行中の区間で次の計測を行います。最初の行は基準日の実行、2行目は調査したい実行で使います。引数は処理名、電源条件、1秒ごとの窓数（1～300）。処理名と電源条件は操作者が確認して付けるラベルです。

```sh
node scripts/cpu-reference.js sample fixed-job ac-balanced 10 > baseline.json
node scripts/cpu-reference.js sample fixed-job ac-balanced 10 > current.json
node scripts/cpu-reference.js compare baseline.json current.json
```

単体ファイルの利用時はパスを `cpu-reference.js` に変えます。リポジトリでは `npm run --silent cpu-reference --` に続けて同じ引数を渡せます。JSON にホスト名が含まれるため測定ファイルは機体内に保存してください。

比較結果の `baseline.cpu_pct`、`observation.cpu_pct` は全論理CPUの累積時間から求めた各区間の使用率、`delta_percentage_points` はその差です。基準と対象で機体・OS・CPU・Node版・ラベルが異なる場合、時刻の順に重複がある場合、欠測がある場合は理由を示して終了コード1を返します。ホスト名の再利用やラベルに含めなかった条件までは識別できません。

同時に、1回あたりの処理時間をワークロード側で記録してください。たとえば固定入力のビルドなら、別ターミナルで同じビルドを実行し、macOSでは `time`、PowerShellでは `Measure-Command` の経過時間を比較します。1コアに競合が集中すると、全機CPUの平均がほぼ同じでも処理は遅くなります。このコマンドは全機CPUの差を提示し、設定変更や異常判定は行いません。

## 開発

```sh
npm ci --ignore-scripts   # Electron 本体を取得せず、検証用の開発依存だけを入れる
npm run doctor           # 必要なツールの読取確認
npm run check            # 版・JS・公開情報・Rust の検証
npm start                # Rust + Tauri で起動
```

互換比較が必要なときだけ `npm rebuild electron` 後に `npm run electron:start` で旧 Electron 版を起動する。旧版の配布コマンドには `electron:` を付ける。同じデータを使う両版を同時に動かさない。

`npm run oss-check` は台帳（`~/.config/katala-tune/nodes.json`）の id・alias・hostname と、この機体のユーザー名・ホスト名、Tailscale のアドレス、`op://` 参照、実在のホームパス、メールアドレスがリポジトリに無いかを調べる。探す語は台帳から実行時に読むので、リポジトリには書かない。既定は HEAD のファイルだけで、`npm run oss-check -- --history` は HEAD から辿れる全コミットのファイルとコミットメッセージ、`-- --all-refs` は全部の枝・タグ（Dependabot などのマージしていない枝も）を見る。GitHub のボットのアドレス（`noreply@github.com`・Dependabot の `support@github.com`・`*[bot]@users.noreply.github.com`）はメールとして数えない。CI（`.github/workflows/ci.yml`）は PR と main への反映で動く。

ログは、中央の DB へ後でそのまま送れる表の形で保存している。

Tauri 版のリリース（タグ `v*` で macOS / Windows をビルドして GitHub Releases の下書きに置く）と自動更新（確認して承認したときだけ、署名を確かめてから入れる）は [docs/release.md](docs/release.md)。版は `npm run version:set -- <版>` でそろえて上げる。

## ライセンス

MIT（[LICENSE](LICENSE)）

Windows の 0.7 系候補では、通常収集にも承認済み helper の v2 record が必要です。初回導入・更新は [helper の承認とロールバック](docs/windows-helper-approval.md)、検証済みの範囲と公開前の条件は [Windows release readiness](docs/acceptance/windows-release-readiness.md) を参照してください。

保存済み数値のbaseline読み取りAPIは、JS/Rustで同一の合成データを検証する開発中の基盤です。画面・自動所見への接続や操作効果の検証は含みません。対象指標・不足時の保留・検証範囲は [受入記録](docs/acceptance/saved-baseline.md) を参照してください。
