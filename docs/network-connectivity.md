# 手動の接続診断

HTTPSのリダイレクト（Location）は追わない。3xxも到達したHTTP statusとして表示する。

Tauriアプリの「ネットワーク」と `tune network [--probe] [機体ID ...]` は、機体で軽量な読み取り専用診断を実行する。Nodeランタイムは不要。機体IDを省略したCLIはこの機体だけを調べる。アプリの全機診断も1台ずつ進み、自動スキャンには追加しない。

macOS の GPUI・Tauri・CLI と npm 互換CLIは `tune-agent network-probe --supported` が成功するhelperを必要とする。GPUIは自身の管理ディレクトリ、CLIは実行ファイルの隣または管理ディレクトリ、SSH先とnpm互換CLIは `~/.katala-tune/bin/tune-agent` を使う。古いhelperや欠落は `native_helper_update_required`（未取得）となり、外部照会を開始しない。

アプリはこのサブコマンドを含む版に更新する。開発previewでは同じソースから `cargo build --release -p tune-agent` で作成できる。SSH先はその端末に対応する実行ファイルを `tune agent-push <機体ID> --file <tune-agent>` で配備する。ローカルでは対応版のapp・CLIに同梱されたhelper、npm互換CLIでは同じ版の管理ディレクトリのhelperを使用する。`tune network <機体ID>` の各行で `ok: true` と `implementation: "rust"` を確認する。Python版は比較テストのfixtureにだけ残している。

基本診断は経路の存在、IP・DNS設定の有無、NIC状態だけを返す。IP、SSID、DNS名、通信本文、通信相手、ログ、サービス、ファイアウォール情報は返さない。取得失敗・未知の形式は `null`（未取得）で、正常や経路なしとは扱わない。

`--probe` またはHTTPS診断ボタンでだけ、AppleのHTTPSページとCloudflareの固定IP HTTPSページに各1回リクエストを送る。curlの設定ファイルを読まず、HTTPS・TLS1.2以上、接続2秒・全体4秒の上限で本文を捨てる。継承されたプロキシ設定やVPNを通る場合もある。HTTPエラー応答でもTLS・HTTPの到達は確認できるため、HTTP statusを別表示する。これは帯域・アプリ速度・DNSサーバーの比較試験ではない。

curlの `dns_ms`, `connect_ms`, `tls_ms`, `first_byte_ms`, `total_ms` はリクエスト開始から各段階までの時間（ミリ秒）。合計してはならない。基本診断のコマンドは各5秒、機体全体は35秒上限。アプリ内の同時診断は拒否する。複数端末からの診断は共有ロックを持たないため、運用時は一つの端末から実行する。

結果はアプリのメモリ／CLI標準出力だけにあり、DB・台帳を変更しない。必要な記録は操作者がCLI JSONを保存する。`network:false` は従来の詳細netsec収集を止める設定で、この手動の接続診断とは別。接続診断も止める場合は私有台帳の該当機体に `connectivity:false` を指定する。共用機でも宛先・認証ログ・プロセスを集めないこの診断だけを利用できる。Windowsの電源プラン、Macの低電力モード、対応GPUの電力上限は既存の確認付き操作経路を使用する。Clockは読み取り専用。

Windowsのネイティブアプリ／CLIは、既存の `%ProgramFiles%/Git/usr/bin/ssh.exe` を優先し、存在しなければ `%SystemRoot%/System32/OpenSSH/ssh.exe`、両方なければPATH上の `ssh` を使う。GUIの起動経路によるSSH実体の違いを避けるためで、SSHのインストール、認証、設定、システムPATHは変更しない。遠隔Windowsの互換probeは短い起動コマンドと標準入力のBase64単一行（LF終端）で渡し、コマンド行の長さ制限とEOF待ちを避ける。

Windowsのローカル診断ではCLI・GPUI・Tauriが同じ実行ファイルに組み込んだRust workerを非表示で1回起動する。専用samplerを置く必要はない。遠隔Windowsでは対応する固定helperの `tune-agent network-probe` を使う。Rust は動作中の非ループバックNICを IP Helper API の GetAdaptersAddresses で調べ、GetIpForwardTable2 で実稼働の経路のみを調べる。アドレスやDNSサーバーの値は出力しない。旧版・未配備の遠隔端末は移行中の互換経路を使い、成功行の `implementation` が `legacy_powershell` になる。対応するtune-agent.exeを `tune agent-push` で導入後に同じ診断で `rust` を確認する。HTTPS診断の開始後に再試行しない。
