# CLI の使い方と版の確認

アプリ同梱CLIの通常の配置先は macOS で `~/.katala-tune/bin/tune`、Windows で `$HOME\.katala-tune\bin\tune.exe`。PATH未登録ならこのパスで実行する。Windows PowerShellの例:

```powershell
& "$HOME\.katala-tune\bin\tune.exe" --help
& "$HOME\.katala-tune\bin\tune.exe" versions
& "$HOME\.katala-tune\bin\tune.exe" specs
& "$HOME\.katala-tune\bin\tune.exe" specs --saved
```

macOSでは `~/.katala-tune/bin/tune versions` のように実行する。各JSONの標準出力はファイルに保存して比較できる。実機の出力は個人用フォルダーに保存し、ソースリポジトリには追加しない。

`tune --help`（`-h`）は公開コマンド一覧、`tune help specs` または `tune specs --help` は各コマンドの引数・出力形式・副作用を表示する。ヘルプは台帳・DB・接続の状態を開かず、不正な設定ファイルがあっても使用できる。

`tune --version`（`-V`、`tune version`）はインストールされたCLIの版を表示する。`tune version --json` は `katala_cli_version.v1` として版・OS・アーキテクチャ・仕様schema・実行ファイルのSHA-256を返す。版はビルド時のCargo package versionで、`cli_version` は `version` と同じ値。設定・DB・接続は不要。

`tune cli-info --json` は既存のschema version 1のコマンド一覧を返す。各コマンドの `arguments`、`output`、`effects` に加え、CLIの版・OS・アーキテクチャ・仕様schemaを含む。`effects` はオプションやプラットフォームを通じて起こり得る副作用の一覧で、入力検証schemaや実行許可ではない。たとえば `specs` の収集はDBを書き換えるが、`--saved` では書き換えない。

`tune versions [機体ID ...]` は対象のCLIの版・指紋を読み取り、実行側の期待版との一致をJSONで表示する。台帳を読むがDBは開かない。引数省略時は稼働中の収集許可機が対象。共用機は台帳の `specs: true` による明示的な読取許可が必要で、`specs: false` は除外する。未知のID、未対応オプション、収集対象外の指定は接続前に拒否する。古いCLIや接続失敗は結果の欠測・エラーとして確認する。不一致・取得失敗があればJSONを標準出力に残して終了コード1、全機体が一致すれば終了コード0を返す。

`tune specs --saved [機体ID ...]` は保存済みの仕様と最終試行だけをJSONで表示する。SSHやローカル収集を実行せず、既存DBを読取専用で開く。DB未作成の場合は `report: null` を返し、DBやディレクトリを作成しない。引数省略時は台帳の全機体を表示し、退役・共用・収集停止の機体も閲覧できる。出力の `read_only: true` はこの保存済み表示を示し、別プロセスでの収集中かどうかは判定しない。

`tune specs [機体ID ...]` は収集・保存、`tune specs-local` は台帳・DB不要の単体収集。[機体仕様の詳細](machine-specs.md)を参照。指定したIDとオプションはDB初期化前に検証する。その他の従来コマンドのJSON出力形式は変更していない。

`tune status --devenv-report FILE` は Doctor の機械向け v1 JSON を明示的に読み込み、通常の状態 JSON に `devenv_report` を追加する。実行例は `devenv-doctor --offline --json > doctor.json` と `tune status --devenv-report doctor.json`。入力は 256 KiB 以下の通常ファイルで、検査 ID の重複、件数の不一致、`FAIL` と終了コード 0 の併記があるレポートは拒否する。入力が不正または読み取れない場合は DB を開く前に終了コード 1 を返す。

`devenv_report` は schema 版、診断オプション、Doctor の終了コード、状態別件数、検査 ID の数、観測とファイルの鮮度を含む。

`file_mtime_freshness` はファイル更新時刻から 24 時間以内を `RECENT`、それより古いものを `STALE`、時刻を取得できないか未来の場合を `UNKNOWN` とする。`observation_freshness` は Doctor の観測時刻 `observed_at` から同じ基準で判定する。受け付ける時刻の表記は UTC の `YYYY-MM-DDTHH:MM:SSZ`（秒は 00〜59）。旧レポートで時刻がない場合、値が `null`、未来、日時や書式が不正、またはオフセット付きの場合は `UNKNOWN` とする。文字列と `null` 以外の値はレポートの形式エラーとする。コピーや復元で変わるファイル更新時刻を観測時刻の代わりに使うことはない。

元の `UNKNOWN` や非ゼロの終了コードは保持され、`tune status` の終了コード 0 は読み込みと表示の成功を表す。出力には入力ファイル名、元の時刻文字列、検査 ID、説明を含めない。

レポートの内容は保存済みの状態、DB、イベントには反映しない。通常どおり Engine 初期化に伴う書き込みがあり得る。`--recompute` を併用した場合は従来どおり Katala Tune の機能チェックを再計算して保存する。

`tune ssh [--probe] [機体ID ...]` は、この機体の SSH クライアントから台帳の機体へ向けた設定・鍵・known_hosts を読み取り専用で点検する。引数省略時は運用対象のうちこの機体以外が対象。秘密鍵は開かず、出力に接続先の名前・ユーザー名・鍵のパス・指紋・コメントを含めない。DB・設定・known_hosts は変更しない。`--probe` を付けたときだけ BatchMode で接続し、所要時間と失敗の種類（`unreachable`・`auth`・`timeout`・`error`）を返す。所見の種類は [roadmap.md](roadmap.md) の「SSH」を参照。

### SSH 点検の範囲

`tune ssh --probe` は `StrictHostKeyChecking=yes`・`UpdateHostKeys=no` を強制し、未知のホスト鍵を登録しません。ポート転送・エージェント転送・X11 転送・トンネル・LocalCommand・RemoteCommand・バックグラウンド化も無効にし、`exit 0` だけを要求します。設定の所見は元の設定に対して出すため、`accept-new` の設定でも probe は未知のホストを拒否します。

設定ファイルは信頼済みであることが前提です。OpenSSH 自体が `ssh -G` でも `Match exec` を実行することがあり、probe の ProxyCommand / ProxyJump も利用者が定義した経路を使います。任意の設定ファイルを安全に実行するサンドボックスではありません。秘密鍵を開かないのは設定・鍵の点検処理のことで、明示した `--probe` の認証では OpenSSH が秘密鍵を利用する場合があります。台帳の `node_id` は結果を識別するため出力されます。

IdentityFile の `~` と `%d`・`%h`・`%n`・`%p`・`%r`・`%u`・`%%` を展開し、`.pub` を直接指定した構成も読みます。未対応のトークンや環境変数を含むパスでは鍵の検出ができない場合があります。known_hosts は登録の存在だけを調べ、提示されたホスト鍵との一致は probe で確認します。空白を含む単一ファイルのパスに対応し、`ssh -G` の出力で複数パスの区切りを判別できない場合は未登録と断定せず `known_host: null` を返します。
