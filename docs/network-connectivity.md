# 手動の接続診断

HTTPSのリダイレクト（Location）は追わない。3xxも到達したHTTP statusとして表示する。

Tauriアプリの「ネットワーク」と `tune network [--probe] [機体ID ...]` は、機体で軽量な読み取り専用診断を実行する。Nodeランタイムは不要。機体IDを省略したCLIはこの機体だけを調べる。アプリの全機診断も1台ずつ進み、自動スキャンには追加しない。

macOS の GPUI・Tauri・CLI は `tune-agent network-probe` を優先する。ローカルは既存サンプラーと同じ配置、SSH先は `~/.katala-tune/bin/tune-agent` を使う。Rust対応機体にはスクリプトを転送しない。未導入または旧版の場合だけ同梱のPython実装を標準入力で渡し、機体全体の残り時間内で実行する。診断の前に機能の有無だけを確認し、HTTPSを実行した後の再試行を避ける。各行の `implementation` が `legacy_python` なら移行途中の端末。対応する配布物の実行ファイルを `tune agent-push <機体ID> --file <tune-agent>` で更新し、`tune network <機体ID>` の値が `rust` になることを確認する。旧Python経路を削除できる条件は、台帳上の対象Macすべてでこの確認が済み、配布するアプリにも対応helperを同梱できていること。

基本診断は経路の存在、IP・DNS設定の有無、NIC状態だけを返す。IP、SSID、DNS名、通信本文、通信相手、ログ、サービス、ファイアウォール情報は返さない。取得失敗・未知の形式は `null`（未取得）で、正常や経路なしとは扱わない。

`--probe` またはHTTPS診断ボタンでだけ、AppleのHTTPSページとCloudflareの固定IP HTTPSページに各1回リクエストを送る。curlの設定ファイルを読まず、HTTPS・TLS1.2以上、接続2秒・全体4秒の上限で本文を捨てる。継承されたプロキシ設定やVPNを通る場合もある。HTTPエラー応答でもTLS・HTTPの到達は確認できるため、HTTP statusを別表示する。これは帯域・アプリ速度・DNSサーバーの比較試験ではない。

curlの `dns_ms`, `connect_ms`, `tls_ms`, `first_byte_ms`, `total_ms` はリクエスト開始から各段階までの時間（ミリ秒）。合計してはならない。基本診断のコマンドは各5秒、機体全体は35秒上限。アプリ内の同時診断は拒否する。複数端末からの診断は共有ロックを持たないため、運用時は一つの端末から実行する。

結果はアプリのメモリ／CLI標準出力だけにあり、DB・台帳を変更しない。必要な記録は操作者がCLI JSONを保存する。`network:false` は従来の詳細netsec収集を止める設定で、この手動の接続診断とは別。接続診断も止める場合は私有台帳の該当機体に `connectivity:false` を指定する。共用機でも宛先・認証ログ・プロセスを集めないこの診断だけを利用できる。Windowsの電源プラン、Macの低電力モード、対応GPUの電力上限は既存の確認付き操作経路を使用する。Clockは読み取り専用。

Windowsのネイティブアプリ／CLIは、既存の `%ProgramFiles%/Git/usr/bin/ssh.exe` を優先し、存在しなければ `%SystemRoot%/System32/OpenSSH/ssh.exe`、両方なければPATH上の `ssh` を使う。GUIの起動経路によるSSH実体の違いを避けるためで、SSHのインストール、認証、設定、システムPATHは変更しない。Windows probeは短い起動コマンドと標準入力のBase64単一行（LF終端）で渡し、コマンド行の長さ制限とEOF待ちを避ける。
