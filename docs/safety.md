# 変更操作の安全設計

Katala Tune が機体に変更を加えるのは `lib/actions.js` の許可リストにある操作だけ。調査（probe）とログ収集は読み取り専用。

Windows の owned Job guard は、元の実行期限と既存3秒cleanup上限の中で、root終了から最大1秒だけ全Jobの自然終了を実観測する。この間は未知の子も実行・副作用を起こし得るため、全Job終了は読み取り専用の証明ではない。承認済み操作の範囲、固定metadataコマンド・実行ファイルのpin・source許可/内容検証は独立して維持する。完了には実Job empty、全保持handleの終了、実EOF/writer終了と元期限内の所有証拠が必要で、名前除外や終了コードからの推測はしない（[詳細](windows-reader-guard.md)）。

## NeonMonitor 1.1.x のレビューから取り入れたこと

NeonMonitor（Windows のメモリ監視・自動強制終了ツール）の静的解析レビューで、「自動でプロセスを終了する道具」が踏みやすい失敗が具体的に見つかった。同じ型の失敗をしないよう、プロセス終了を次のように作っている。

| NeonMonitor で見つかった型 | Katala Tune での対策 | 根拠（テスト） |
|---|---|---|
| モードを変えても、進行中のカウントダウンが古い判断のまま終了に進む | 判断（分析）と実行の間で状態が変わりうる前提で、実行の直前に機体側で条件を確かめ直す。確認ダイアログの後にもう一度台帳を読み直す | `test/actions.test.js` |
| 対象を決めてから終了するまでに、別のプロセスに入れ替わっていても気付かない | PID・プロセス名・起動時刻（macOS は `lstart`、Windows は `StartTime` を UTC で）の3つが一致しなければ中止（exit 3） | 同上。実機でも、名前違いを渡して中止することを3系統で確認 |
| 負荷が回復していても終了する | 直前に負荷を測り直し、1コアの `min_cpu`%（既定50）を下回っていれば中止（exit 4） | 同上 |
| 保護リストを読めないとき、内蔵の除外だけで対象を選んでしまう | 台帳（保護リストを含む）を実行の直前に読み直し、読めなければ実行しない。`plan()` は保護リストが渡されなければ拒否する | 同上「保護リストを読めないとき」 |
| 遅れた結果で「終了した」と断定する | 終了を指示した後、5秒以内に消えたことを確かめた場合だけ成功（exit 0）。確かめられなければ「終了未確認」（exit 5） | 同上 |
| 書き込み失敗を握りつぶす | 実行記録は SQLite のトランザクションで書く。失敗は画面に出し、成功扱いにしない | `test/logs.test.js` |

このほか:

- 台帳の `status` が `online` 以外（`retired`・`no-ssh`・`paused`・`out-of-scope`、読めない値）の機体には、SSH も probe も実行せず設定も変えない。入口（probe・ログ取り込み・棚卸し・AI・接続診断・ライブ・`execOn`/`exec_on`・`plan()`）でそれぞれ断るので、呼び出し側の絞り込みが漏れても接続しない。到達できないことから `status` を自動で変えない（台帳は操作者の明示編集でのみ変わる）。`test/ledger.test.js`・`crates/tune-core/tests/ledger.rs`（JS と Rust の一致は `parity_ledger.rs`）
- WSL distro の一覧・内部観測（`probes/win_probe.ps1` の `wsl.distros`）は台帳の Windows 機で `"wsl": true` を明示したときだけ行う。省略時・`false` は WSL コマンドを呼ばない。opt-in 時は `wsl.exe -l` で動いている distro を確認し、直前に running と確認したものだけに `wsl.exe -d <名前> --exec /bin/sh -s` で固定の読み取りスクリプト（`/proc`・`ps`・`df`）を標準入力から1回流す。停止中と一覧を読めない場合は distro に入らない。確認直後に自然停止すると `wsl -d` が distro を起動しうる競合はOS側に残るため、自動起動を避ける必要がある機体では `wsl: true` を設定しない。変更系の `wsl.exe` の操作（`--shutdown`・`--terminate`・`--unregister` など）は行わない。起動の口は `Invoke-KtWsl` の1か所で、`test/win-wsl-regression.ps1`（Windows PowerShell 5.1。偽の `Invoke-KtWsl` が呼び出しを記録）と `test/wsl.test.js`（区間の構造）が守る。
- OS の中核・セキュリティ・AI エージェント・python/node などの実行環境は、終了を提案しない（`NO_KILL`）。台帳の `protect` で足せる。
- NVIDIA GPU では `--query-compute-apps` の PID と使用メモリを上限付きで読む。メモリが `N/A` でも PID があれば計算中とし、PID・開始時刻を確認できる親子には停止候補を作らない。GPU 使用率が 5% 以上、または GPU 状態・compute 一覧を取得できない場合も機体全体の停止を保留する。Windows の終了と GPU 電力上限変更は実行直前に再照会し、活動中・取得不能なら exit 9 で中止して実行記録に残す。台帳の任意属性 `protect_gpu: true` は学習専用機として同じ操作を入口で拒否する。詳細は [Issue #31](acceptance/issue-31.md)。
- `shared: true` の機体（家族との共用機など）は提案だけで、実行ボタンを出さない。`plan()` も拒否する。
- 引数はすべて検証してからコマンドに埋める（PID は整数、名前は英数と一部記号、GUID・起動時刻は形式を固定）。PowerShell 本体にはシングルクォートを含めない（ssh 越しの Git Bash で包むため）。
- Windows の ssh 既定シェルが Git Bash の場合、`/setactive` のような引数がパスに書き換えられる。`powercfg -setactive` の形で渡す（実機で発見）。

## プロセス所見と停止候補

CPU 使用率・実行ファイル名・同名プロセス数だけでは、不要なプロセスや重複実行とは判断しない。高 CPU の所見には、観測の鮮度、原因の確度、プロセス分類、PID・名前・起動時刻・所有者を取得できたか、二点の CPU 時間差分、サービス・スケジューラ・作業負荷との照合、保護台帳の可読性、機体の hold を記録する。所有者の文字列、argv、環境変数、パスは所見に保存・表示しない。

停止候補を作るには、上の全条件が明示的に確認済みであり、保護対象・共用機・collector 自身でなく、hold と shared が明示的に解除されている必要がある。CPU 時間差分は同一 PID・起動時刻の二点とも 1 コア換算 50% 以上で、定義済みの同じ観測窓だけを使う。二点が短時間に並んだ事実から 120 秒以上の継続を主張しない。停止候補は常に承認必須で、自動修復にはならない。根拠が不足・部分的・古い場合は停止操作を作らず、再観測、別機へのビルド移動、手動調査、承認後に検討する再起動候補を示す。既存の手動停止は、確認ダイアログ、実行直前の台帳再読、PID・名前・起動時刻・CPU の再確認を引き続き通す。

## 実行記録（承認 → 実行 → 結果）

- 承認が無ければ実行器を呼ばない。承認の後にもう一度台帳を読み直し、接続先（alias・OS・この機体か）が変わっている・共用機や保護対象になっている・台帳を読めないときは実行せず、理由（「中止（実行していない）: …」）を実行記録に残す。
- 実行の直前に「未完了」の記録を書く（書けなければ実行しない）。実行が終わったら同じ記録に結果と戻し操作を書く。結果を書く前にアプリが止まった操作は、再起動後も「未完了」のままで、成功にも失敗にも数えない。戻す操作も出さない（状態が分からないものを戻さない）。
- probe の失敗は `reason`（timeout・unreachable・auth・error）と画面用の `reason_text` に分ける。元のエラー文は残す。
- 固定Windows probeの失敗は、完全に読み終えた上限内のSSH stderrを内部で分類してから破棄し、閉じた失敗種別だけを返す。SSH exit 255の認証/接続失敗とcontrollerの期限超過を区別し、helperの非0終了・不完全なpipe・上限超過は成功snapshotとして扱わない。この経路ではraw stderrを画面や記録へ渡さない。
- 流れは `lib/runner.js`（Electron）と `Engine::confirm_and_run`（Rust）。どちらも子プロセスの実行口を差し替えられ、受入試験は偽の ssh と一時ディレクトリの偽の対象で行う（`test/acceptance-issue19.test.js`・`crates/tune-core/tests/acceptance_issue19.rs`、記録は `docs/acceptance/issue-19.md`）。
- 戻し操作は、元操作のローカル監査記録に保存した route（SSH alias・OS・local・承認helperのartifact record）と現在の台帳が一致する場合だけ確認へ進む。記録のない旧履歴は自動で戻さない。この照合は台帳上のroute bindingであり、同じaliasのSSH設定変更や同一helperを持つ別機体を識別するhost identity証明ではない。台帳にはその証明に使えるpin済みhost key/machine identityの契約がないため、SSHの接続先変更は操作者の管理が必要。
- Windowsタスクの有効/無効変更は、対象側で実行前の`Settings.Enabled`を読み、cmdletの非終端エラーも失敗にし、実行後の同じ値を読み戻す。閉じた前後状態の結果が一致して初めて成功とし、状態が変わった場合だけ元値への戻し操作を作る。既に要求状態なら変更もundo生成もしない。戻す直前の状態が元操作の適用後状態と違う場合は書き込まない。タスクの実行操作はStart要求の成功までを記録し、ジョブ本体の完了は保証しない。

## macOS のキャッシュ候補と保存領域

- `caches` という収集項目名だけで削除可能と判断しない。JS/Rustのrulesは既知の再生成候補（npm、Library/Caches、Homebrew cache、.cache、Xcode DerivedData）に完全一致し、容量が有限の非負数値のものだけを候補にする。未知path・欠測・非数値・負値は候補化しない。
- 親ディレクトリを計測できた場合は、その子（Library/Caches/Homebrew）を合算しない。親が欠測なら計測できた子を採用する。同一pathも重複加算しない。macOSの `gb` はdu由来のGiBであり、候補の項目しきい値は2 GiB、合計しきい値は10 GiB。
- CoreSimulator/Devices、Colima、Docker Dataはユーザーデータを含む保存領域。キャッシュ合計から除き、計測合計10 GiB以上なら「VM・シミュレータの保存領域（削除候補ではない）」として内訳と根拠のみを示す。commands/actionは付けず、保存領域やコンテナの存在だけでDocker pruneやCoreSimulator削除を提案しない。
- 候補の容量は削除できる容量の保証ではない。低空きでも内容・利用状況・再生成可否の確認を先に案内する。既存snapshotにも同じrulesを使い、収集・DB・実行許可リストは変えない。回帰例は `test/fixtures/cache-accounting.json` をJS/Rustテストとparityで共有する。

## AI エージェントへ渡す（Tauri 版）

- 所見の「Claude Code で調べる」「Codex で調べる」は、操作卓（このアプリを動かしている機体）の新しいターミナルで CLI を対話として開くだけで、アプリ自身は機体に何も変更しない。止まらずに自動で直す実行（`claude -p`・`codex exec` など）はしない。
- プロンプトは画面の文字列を使わず、台帳と DB の最新の分析結果を Rust 側で読み直して作る。最新の分析に無い所見（直った・分析に失敗した）は渡さない。
- プロンプトは外部の AI サービス（Anthropic・OpenAI）に届くので、全文を高さを制限したスクロール可能な確認画面で見せる。「確認へ進む」はまだ承認ではない。その後のネイティブダイアログで送信先・権限・全文の SHA-256 を確認し、承認のボタン（「AI に渡す」）を押したときだけ開く。両方の確認で Enter の既定は取消。Rust は確認中の本文を保持し、画面から本文を受け取らない。共用機（`shared: true`）と運用対象でない機体（`status` が online 以外）は、開くことも、コピーすることも断る。
- CLI は読み取り寄りの権限で開く（Claude Code は `--permission-mode plan`、Codex は `--sandbox read-only --ask-for-approval on-request`）。引数は固定の値だけで、所見の文字列は `<データ>/handoff/<時刻>-<機体>-<CLI>/PROMPT.md` に書き、CLI にはそれを読むよう固定の一文で伝える（引用符・改行・文字コードの崩れを避ける）。プロンプトには、変更は承認を得てから行うことと、台帳の保護対象を書く。
- 準備時と承認後に台帳を直接読み、読めなければキャッシュ済みの許可状態を使わず拒否する。接続先（alias・OS・この機体か）や保護対象の一覧が変わっていれば開かず、新しい全文の確認を求める。全文確認後やネイティブ承認中に画面を閉じる・再読込すると、その依頼は取り消す。
- 起動前に未完了の実行記録（種類 `ai-handoff`。CLI・所見 ID・プロンプトの SHA-256・フォルダ）を書き、書けなければファイルも作らず起動しない。起動要求後に同じ行へ結果を書く。成功はターミナルの起動要求を受け付けたことを示し、CLI の起動はターミナルで確認する。結果の記録に失敗した場合は未完了として表示し、起動を再試行しない。アプリが要求の途中で止まっても未完了の行が残る。取消や台帳変更による中止も記録し、記録できなければ画面へ返す。戻す操作は無い。
- 検証は `crates/tune-core/src/handoff.rs` のテスト（所見の探し方・断る条件・プロンプト・起動の引数）と `test/ai-handoff.test.js`（画面からの呼び方・権限の宣言）。

## 効果の確かめ方

変える前に計測し、変えた後に同じ計測をして、差が誤差の範囲なら元に戻す。電源プランを「高パフォーマンス」にする操作は、2台で 1スレッドの計測が -1.6%（誤差の範囲）だったので戻した（2026-10-03）。この結果は提案文にも書いてある。

## 電力・Clockの計算と変更

- 表示・計算条件の保存と、機体の電源設定変更を分ける。計算条件は各操作卓の私有DBに保存し、自動で他の操作卓へ同期しない。センサーの範囲・取得元、未校正・欠測・古い値を表示し、SoCとCPU/GPUの重複を合計しない。詳細は [電力・Clock](power-clock.md)。
- 電源設定変更はJS/Rustの許可リスト・引数検証・確認ダイアログ・直前の台帳と現在値の再確認を通す。共用機は拒否し、GPUはUUIDと対応範囲が必要。この版のClockは読み取り専用で、固定範囲の取得・復元と変更に未対応。
- 対象側ロックの競合では変更せず終了する。変更コマンドの終了コードだけで成功とせず、必ず読戻す。失敗時は要求値を確認できた場合だけ旧値へ復元を試み、第三の値や読取不能は上書きしない。不確実な結果と条件付き復元を操作記録へ残す。
- 検証は `test/power-target*.test.js`、`test/power-runner.test.js`、`test/actions.test.js` とRustの対応テスト。物理変更をしない状態遷移試験と、センサー・計算条件・ライブ積分の実機確認を区別する。

## ライブ表示のサンプラー

- `probes/live_*` も読み取り専用。集めるのは数値と、上位プロセスの PID・実行ファイル名（macOS は .app の名前も）だけで、引数・環境変数・パスは出さない。
- 機体に常駐させない。画面が見ているあいだだけ動かし、合図が 2 分途切れたら止める。止めた後に機体に残らないよう、標準入力が閉じたら終わる・sshd のプロセスを見張る・15 分で自分から終わる、の 3 つを重ねている（docs/architecture.md。最初の 2 つは、ssh を止めても Windows 機にサンプラーが残った実機の失敗から足した）。

## プロセスの増殖・木の集計

- `probes/mac_probe.py`・`win_probe.ps1` の `processes.groups`（同じ種類の本数・合計・孤児・親・所有者）と `processes.trees`（根ごとの合計・子の数）は読み取り専用で、何も止めない・変えない。所見（`proc-multi-*`・`proc-orphan-*`・`mem-tree-*`）は提案だけで、操作（action）を付けない。`git config --global core.fsmonitor false` なども文面の提案で、実行は承認制の別経路。
- 「同じ種類」の鍵は実行ファイル名で作る。node・python・git などのインタープリタだけは、種類（MCP サーバなど）を分けるために引数を**その場で一時的に読み**、安全な文字の短いスクリプト名（パス・ユーザー名の部分・引数・値は除く）だけを鍵に使う。コマンドラインはインタープリタの PID（Windows はインタープリタの実行ファイル名で絞った問い合わせ）に限って読む。スクリプト名が汎用（index.js など）なら node_modules 直下のパッケージ名だけを使い、任意の親ディレクトリ名（プロジェクト名など）は使わない。値を取るかもしれないオプションの後ろは読まない。引数・環境変数・パスは出力にも保存にも載せない（`test/process-multiplication.test.js`）。
- 値なしオプションとランチャーの語（npmの `exec` など）は実行環境ごとに区別する（Python の `-I` と Ruby の `-I` は別）。ランチャーの接頭辞は一度だけ読み、`uv tool run` はその並びだけを認める。`--` の後ろをオプションとして読み直さない。macOS の `ps command=` は引数の区切りを保持しないため、スクリプト候補に後続トークンがある場合や、値付きオプションを越えるときは実行ファイル名へ戻す。通常のスクリプト引数付きMCPもこの場合は分類が粗くなる。Python の明示的な `-m` のモジュール名と、git の既知の `fsmonitor--daemon` は限定して識別する。インタープリタの大文字小文字は鍵だけで正規化し、表示名は保持する。
- 少数群は原則3本から保存するが、MCPの孤児が2本以上なら群を保持して既存の孤児判定へ渡す。通常の2本群や単独MCPはこの例外に含めず、所見の本数・合計メモリ閾値は変更しない。
- 孤児は親が居ない（PPID 1・親の PID が無い・親が子より後に起動した＝PID の再利用）プロセス。デーモン化した常駐（git fsmonitor など）は設計上 PPID 1 になるので、孤児数は所見の参考で、閾値は本数と合計メモリで決める。所有者は macOS が uid 500 未満、Windows がセッション 0（サービスと SSH ログオン）を system とする。
- 木の根は、OS の起動役（launchd・explorer・services など）の直下まで辿って決める。単一プロセスの RSS だけで止める判断はしない。

## ログの取り扱い

- 収集元は許可したものだけ: Windows の System（エラー以上と、ハードウェア・ドライバ・ディスク・メモリ枯渇の警告）、Application（エラー以上）、NeonMonitor の `guard.log`。macOS の DiagnosticReports（ファイル名と見出しだけ。スタック等の中身は読まない）と、カーネルのエラー。
- 1件は最大1,000文字。トークン・API キー・JWT・`password=` などは伏せてから保存する（`lib/logs.js` の `REDACT`）。
- 1回の取り込みは1か所あたり最大300行。macOS のカーネルと Windows の System・Application は、同じ形（数字・16進・パス・引用符の中身を伏せた鍵が同じ）の繰り返しを、**取り込む前（probe）に代表1行と実際の件数（`count`）へまとめてから**300行の上限を掛ける。繰り返しで枠が埋まって、ほかの異常が捨てられるのを防ぐため。代表行の本文は最初の1件のものだけで、繰り返しの本文は持ち出さない（伏せ字は代表行にそのまま掛かる）。まとめきれず上限を超えた分は、その行が持っていた件数で捨てた件数として記録し、画面の「取り込みの状態」に出す（溢れていることを隠さない）。詳細は docs/observability.md の 7。
- (機体, 取り込み元, uid) で一意なので、同じ範囲を読み直しても重複しない（代表行の uid は繰り返しの最初の1件のもの）。失敗したら次回やり直す。
- 保持は30日。同種ログの件数（指紋ごと）は残す。

## 道具の棚卸し

- 調査はインストール先を読むだけ（パッケージマネージャもネットワークも使わない）。macOS 付属のアプリ（実体が `/System` 配下）と OS 付属の CLI は数えない。
- 読めなかった取り方（権限・壊れたマニフェストなど）は `failed_sources` として返し、保存のときはその種類の前回の一覧を残す。失敗を「空」と見なして削除に記録しない。Windows の調査はエラーを止める設定（`$ErrorActionPreference = 'Stop'`）で書く。
- 機体の初回の棚卸しは増減を記録しない（`inventory_nodes` に初回を済ませた印を残す）。

## リポジトリの衛生監査

- 調査（`probes/repo_hygiene.py`）は opt-in で、`git status --porcelain=v2`・`config --get`・`rev-list --count`・`stash list`・`log -1` の読み取りだけを走らせる。fetch・checkout・gc・設定の変更はしない。`GIT_OPTIONAL_LOCKS=0` でインデックスを書き直さない。`test/hygiene.test.js` で、実行の前後にリポジトリのファイルと `.git` が変わらないことを確かめている。
- ファイルの内容・差分・git の標準エラーは読まない・出さない。出すのはパス（ホームは `~`）・ブランチ名・件数・経過秒・origin（`user:pass@`・クエリ・フラグメントを除いたもの。解釈できない形は `(unparsed)`）・失敗の理由の種類（timeout・git_failed・over_limit）だけ。JS・Rust の取り込み側でも認証部をもう一度落とす。
- 上限は、リポジトリ数（既定 1000）・全体の時間（既定 60 秒）・1 コマンドの時間（既定 12 秒）。超えた分・git を読めなかった分は `skipped` と `state: unobserved` で残し、所見に「確認できていない」と出す。きれい（0 件）とは区別する。git が無い機体は `error: git_missing`。
- 共用機（`shared: true`）は既定で対象外。台帳の `"repo_hygiene": true` で入れ、`false` で外す。保存はしない（DB に入れない）。このアプリは dirty を戻さず、パスも移さない（所見に手順を書くだけ）。

## AI エージェントのセッション

- 調査（`probes/ai_sessions.py`）は `~/.claude/projects` と `~/.codex/sessions` の JSONL を読むだけ。機体には何も書かない（続きの位置は DB が覚えて、毎回スクリプトに埋め込んで渡す）。
- 取り出すのはセッション単位と時間ごとの数・名前・時刻・モデル・版・トークン・PR の URL と、重複集計を防ぐ応答・ツールの ID。会話の本文・ツールの入出力・コマンドライン引数は取り出さない・保存しない（`test/ai-sessions.test.js` で出力に含まれないことを確かめている）。
- cwd・ファイルの鍵・エラーの文のホームは `~` に置き換える（Claude Code のプロジェクト名に入っているホームも）。
- 1回は 25 秒で区切る。形の違う行は飛ばし、1行のせいでファイル全体を読めなくしない。読めなかったファイルは位置を進めず、次回に読み直す。
- Claude の応答は機体・ファイル・応答 ID ごとに各トークン項目の最大値を保存し、増えた分だけ集計する。ツール ID と名前を DB に保持するため、次の取り込みで届いた失敗も元の名前に結び付く。過去の ID 全量を毎回機体へ送らない。現在の取り込みのメタデータは全ファイル通算 4,096 件・512 KiB で区切り、未処理行の直前から次回再開する。単独で上限を超える行は欠測を明示して進む。
- 旧版のバイト位置だけの Claude データは、ID 台帳の構築と集計訂正のため一度だけ最初から読み直す（25 秒・メタデータ予算で区切る）。集計・時間別の量・ID 台帳・移行印・続きの位置を同じトランザクションで保存し、失敗時は全て戻す。
- 保存は tune-core の集計・時間別・続き位置と、Claude の応答（量・モデル・1 時間のキャッシュ書き）・ツールの ID の表（`ai_claude_messages` ほか）。台帳の機体に `"ai_sessions": false` と書くと、その機体からは取り込まず、残った続き位置を理由に短い間隔の空取り込みも続けない。**共用機（`shared: true`）は既定で取り込まない**（他の人のセッションの cwd や PR を集めないため）。取り込むときは `"ai_sessions": true` と明示する
- ファイルをまたぐ重複を除くため、応答（ID ごと）の量は元のファイルが消えても残す（履歴の量と重複除去が変わらないように）。ID は上と同じ不透明な文字列で、本文ではない
- 出どころの台帳（`ingest_run`・`source_span`）に残すのは、区間のバイト位置・区間の SHA-256・行数・調査スクリプトの版と SHA-256 だけ。本文は残さない。元ファイルとの照合も、機体で区間を読み直して指紋と行数だけを受け取る（読み取り専用）
- 連鎖のハッシュは行の書き換え・削除（末尾の削除は、別に持つ先頭・件数との突き合わせで）に気づくためのもので、先頭・件数も同じ DB にあるため、DB を丸ごと作り直せる相手には効かない（docs/observability.md）

## Codex の残り枠

- `probes/codex_limits.py` は各機体で `codex app-server` を起動して `account/rateLimits/read` を問い合わせ、窓の長さ・使用率・リセット時刻だけを出す。認証は Codex が持ち、Tune は Cookie・トークン・auth.json を読まない（`crates/tune-core/src/codex_limits.rs` のテストで、調査スクリプトが認証のファイルに触れないことを確かめている）。このスクリプト自身は機体に何も書かない（Codex が自分の認証を更新するなど、Codex 自身の動きはある）
- 呼ぶのは AI の取り込みのとき（既定 30 分ごと）だけ。**共用機では呼ばない**（`ai_sessions: true` と書いた共用機でも。呼ぶなら `"codex_limits": true`）
- テストは偽の codex（標準入出力で同じ受け答えをするスクリプト）で行い、本物の codex は呼ばない

## 外への送信（Do-gu）

- 送るのは操作者が画面で選び、確認ダイアログで承認したものだけ。ダイアログには全件と「公開ページに載る」ことを出す。
- 送る前に、下書き（除外を反映済み）にある slug だけを通す。確認の後にもう一度下書きを作り直して同じ検証をし、変わっていたら送らない（`lib/dogu.js` の `planPublish`・`samePlan`、テストあり）。
- 既にある道具への紐づけだけを送り、新しい道具は作らない。リトライしない。結果は実行記録に残す。
- Tauri 版の HTTP は OS の curl を使う（依存を増やさない）。API キーは引数に載せず、curl の設定を標準入力で渡す（他のプロセスから見えない）。https だけ・20 秒で打ち切る。テストは HTTP と確認ダイアログを偽物にして、POST の回数と中身を確かめる（`crates/tune-core/src/engine_tools.rs`）。

## ネットワークとセキュリティ

- 手動の「ネットワーク」画面と `tune network` は、以下の詳細netsec収集とは別。経路・IP/DNS設定の有無をその場で返し、明示したときだけ固定2宛先へ短いHTTPSリクエストを送る。結果はメモリ／標準出力だけに置き、アドレス・SSID・通信本文を返さない。詳細は [手動の接続診断](network-connectivity.md)。OSの通信設定や自動スキャンは変更しない。

- 調査（`probes/mac_probe.py`・`win_probe.ps1` の netsec、`Rust の logs-local`・`win_logons.ps1` のログイン）は読み取り専用。パケットの中身・コマンドライン引数・ファイルの中身は取らない。集めるのはプロセスの実行ファイル名・アドレス・ポート・防御の状態・自動起動の名前と実行ファイル名・ログインの日時と種別とアカウント名と送り元だけ。
- 通信の遮断・ファイアウォールの変更・自動起動の削除など、機体を変える処理は無い（所見の助言に手順を書くだけで、実行ボタンは出さない）。管理者権限は求めず、読めないものは「取れない」「権限が無い」と出す（Windows のセキュリティログは管理者か Event Log Readers のグループが要る）。
- 取れなかった部分は errors に理由を残し、空と見なさない（自動起動の一覧が取れなかった種類は削除として記録しない）。各取得に時間の上限があり、全体にも上限がある（macOS 15 秒・Windows 20 秒）。Windows は stdin だけを使う専用子プロセスから完了済みの部分を逐次受け取り、時間切れではその子だけを止めて残りを欠測にする。
- 宛先の IP と送り元は手元の DB にだけ置く。snapshot には残さず（件数だけ）、`net_peers` は 30 日見なければ消す。ログイン（送り元）はログと同じ 30 日。自動起動の増減の記録は 180 日。
- 台帳の機体に `"network": false` と書くと、その機体では netsec もログインの記録も集めない（調査スクリプトに `nonet`・`-NoNetwork` を渡す）。
- 共用機は、外向きの接続先（宛先）を既定で残さない。調査の結果を受け取った直後に宛先の一覧を落とし（`dropPeers`・`drop_peers`）、DB にも画面にも入れず、初めての接続先も覚えない。台帳の `"network_peers": true` で明示したときだけ残し、所見は提案だけにする
- 共用機は、ログインのアカウント名と送り元も既定で集めない。台帳の `"network_logins": true` で明示したときだけ集める。既定値へ戻した後は、以前の接続先とログインの送り元を最新結果・状態・ログ検索・署名・セキュリティ画面へ返さない
- 外向きの接続は分析のときの1回の標本。最初の 7 日は覚えるだけで、知らせない（学習の途中で全部が「初めて」になるのを避ける）。自分の待ち受けの番号で受けた接続（外から来た接続）は外向きに数えない（相手の番号が毎回変わり、誤検知になる）。

### Docker topology

Docker collection is opt-in per explicit local native topology environment. It
uses no action API and exposes no mutating Docker verbs. Context endpoint
inspection precedes daemon access; only local `unix:///...` and
`npipe:////./pipe/...` are accepted. Subsequent reads pin that validated endpoint
with `--host`, removing Docker host/context/TLS/API/header environment overrides.
Remote SSH/TCP/cloud endpoints are excluded with unknown coverage. Nothing starts
Docker Desktop, a daemon, WSL, containers, or another service.

The adapter resolves an absolute Docker binary from known installation paths,
checks its canonical destination (including the Homebrew Docker formula), and
uses fixed argv without a shell. Each owned child has at most 5 seconds, bounded
stdout/stderr, and kill/wait cleanup through the existing bounded collector.
The cumulative collection deadline is at most 60 seconds, with at most 8
explicit contexts, 512 objects per catalog, 128 mount/network/port entries per
container, 1 MiB stdout per command and 8 MiB cumulative output. Configured
smaller topology budgets apply. Output overflow and timeouts are failures, never
empty-success inventories.

Only projected fields are requested: IDs, state/optional health, resource limits,
restart policy, log driver and only max-size/max-file, mount identities,
network membership and published port numbers. IDs and paths become hashes.
No raw inspect, Env, command, complete labels, log messages, authentication,
TLS material or daemon configuration is persisted or printed. The public typed
import boundary rejects unknown fields and validates sanitized policies/hashes.
Network membership has its own edge and never asserts a dependency. Unavailable
health stays unknown; stopped unhealthy containers are not current incidents.
Only running json-file containers with missing max-size become log candidates;
local driver defaults are bounded. Limits of zero remain zero, distinct from
missing values, and do not themselves assert a problem.

Coverage receipts are separate from engine snapshots. Engine IDs deduplicate
aliases. An unknown context cannot erase another engine's successful graph;
unobserved previous engines retain their graph with a partial receipt. Docker
uses existing topology leases, fenced writes, retention, public anonymous export,
and the existing refresh scheduler; it adds no background service or DB schema.

Refresh `entities`/`edges` count observed candidate objects, not applied DB rows.
An unresolved network membership remains partial even for an exited container;
its observation receipt records candidate entity/edge counts, unresolved reference
counts by fixed container state (unknown included), and `scope_graph_applied=false`.
This applies only to that partial scope: other complete engines can still update.
A fresh DB receives no graph from the partial scope; an existing complete graph
is retained. Missing targets do not establish why or when a network disappeared.
Diagnostics contain no network/container identities and public exports omit
receipt failure text.

A missing named-volume target or volume identity is a partial observation. The
affected engine retains its previous complete graph, while other complete
engines may update. Log size values accept bounded decimal/scientific numeric
forms (including bounded hexadecimal literals and digit separators) and
case-insensitive byte/k/m/g/t/p suffixes (including b/ib spellings),
following go-units; a retained -1 sentinel does not claim a valid new setting.

Image mounts use the existing sanitized mount DTO: source/target hashes only,
with no volume reference inference or additional Docker operation.

Observed nonnegative numeric log capacities preserve zero and fractional values
that truncate to zero. These are policy facts; health remains independently
observed, and log candidates still require running json-file with missing size.
