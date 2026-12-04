# 変更履歴

## 未リリース

- 保存した時間ベースラインからの所見（#34 の一部）: CPU・メモリ・コミットが同じ曜日・時間帯の平常より高い（info）、メモリ・コミットが1日かけて増え続けている（warn）を分析結果に足す。ベースラインが未成熟・読めない・平常内のときは所見を出さない。JS と Rust は共有 fixture で同じ判定・文言（docs/acceptance/baseline-findings.md）。
- macOS のディスク測定で、取得失敗を 0 B/s と扱わない。Python/Rust とも読取・書込を別々に欠測にし、復帰・ディスク交換・counter reset 後は基点を取り直す。欠測を除いた分集計と保存後の再読を合成試験で確認する。
- macOS のネイティブのサンプラー（`tune-agent sample`）: live_mac.py と同じ行・同じ値を sysctl・mach・libproc・IOKit で直接読む。Python 版と同時に動かして行の形と値を突き合わせる試験（`crates/tune-agent/tests/live_mac_parity.rs`）と、計算部分を Python の関数と同じ入力で比べる試験を追加。ライブ表示は `~/.katala-tune/bin/tune-agent` があれば先に使い、無い・動かないときは live_mac.py に戻る。
- サンプラーの配置: Mac の .app に universal の `tune-agent` を同梱し、Mac のハブもほかの Mac の古いサンプラーを入れ替える。違う OS の機体へは新しい `tune agent-push <機体> [--file PATH]` で送る（SHA-256 確認・OS の実行形式の確認つき）。

## 0.7.0-rc.1

検証候補。正式公開・自動配信は Windows の検出調査、helper 配備と実機受入の完了後に判断する。

- Windows の収集・変更操作を固定 helper と期限・出力上限・所有子プロセスの終了確認で囲む。承認済み helper の v2 record が無い Windows 収集は拒否する。既存台帳への配備受入は別工程。
- Windows の継承環境のドライブ情報、文字列化した probe の BOM、GPU 関連付けと NVIDIA 出力の改行処理による失敗を修正。実際の埋め込みスクリプトを動かす回帰試験を追加。
- 入れ子の収集にも出力上限と EOF の期限を設け、local の GPU 操作も固定 receiver を通す。Windows の既存 helper は自動で上書きせず、承認済みバイナリと台帳を組で更新する。
- CLI の help / cli-info と版の照合を統合し、設定・DB を初期化しない発見経路を追加。
- 隔離した Windows QA の収集は専用 data/bin の helper を使い、通常運用の helper を呼び出さない。

- Mac / Windowsのスペック比較（0.6.5-specs.1）: Rustの `tune specs-local` / `tune specs`、部品・版・構成・取得可能な設定、出典付き公式仕様の完全一致照合、失敗時の前回値保持、Tauriの比較表・差分・検索・JSONコピー。詳細は docs/machine-specs.md。

- 所見を AI エージェントへ渡すボタン（Tauri 版）: 所見ごとに「Claude Code で調べる」「Codex で調べる」「AI 用にコピー」。プロンプトは DB の最新の所見から Rust 側で作り、全文を確認ダイアログで見せて承認したときだけ、操作卓の新しいターミナルで CLI を読み取り寄りの権限（Claude は plan、Codex は read-only）の対話として開く。共用機・運用対象外の機体は断り、開いた・開けなかった・中止を実行記録に残す。
- リポジトリの衛生監査（opt-in・読み取り専用）: `npm run hygiene` / `tune hygiene`。dirty・未 push・stash・ghq のパスと origin の不一致を機体横断で集め、読めない・上限超過は未観測として残す。
- 運用対象外になった既存のライブ収集も停止する。分析失敗の日時・理由を保存して再起動後も対象台帳と状態に反映し、新しい成功結果で回復を判定する。`tune ledger` は台帳や DB の初期化・移行を行わず、WSL の取得失敗は未観測として扱う。
- 台帳に機体の運用状態（`status`: online・retired・no-ssh・paused・out-of-scope）を追加。online 以外には接続も変更もせず、到達不能（online）と退役を区別する。対象台帳を「状態」の画面と `tune ledger` に出す。`status` を持たない従来の台帳はそのまま動く。
- Windows の分析に WSL の中の観測を追加（読み取り専用）。動いている distro だけ内側のメモリ・PSI・上位プロセス・ディスクを読み、停止中は起動せず `stopped_unobserved`。内側の逼迫・`vmmem` との差・未観測の所見と、機体の詳細の「WSL の中」。Docker／コンテナの使用量は未対応（docs/acceptance/issue-29.md）。

## 0.6.4

- 現在の状態とトレイの件数から、台帳から外した機体の古いチェックを除外する。DB と状態変化の履歴は保持するため、再登録や調査の記録は失わない。

## 0.6.3

- CPU の測定区間と欠測表示を揃え、収集を無効にしたログの古い cursor を状態判定から外す。収集元の選択を共通化する。
- ウィンドウ状態を読み取れないときもライブ監視を開始しない。

- ウィンドウが隠れている・最小化しているあいだは、画面からのライブ表示を流さない。`--hidden` で常駐した WebView でも `document.visibilityState` が visible のままで、ハブを写している操作卓まで全部の機体を 1 秒ごとに流し続けていた（台数分の ssh・サンプラー・macOS の kernel ログが重なる）。

## 0.6.2

- macOS の AI セッションの取り込みを、標準入力のソースをバイト列で読んで compile する形に変えた。macOS 標準の Python 3.9 は `python3 -` で読ませると、約 1 KB を超える行（続きの位置の埋め込み）のあとの多バイト文字で `SyntaxError: Non-UTF-8 code` になり、実機の取り込みが止まっていた。
- 永続データをキャッシュ候補から分けた（#42）。

## 0.6.1

- リリースのビルドで、macOS の同梱 CLI を各アーキテクチャ（aarch64・x86_64）の名前でも置く（universal のビルドは各アーキテクチャを別にビルドするため）。0.6.0 はこのためにビルドが止まり、公開していない（中身は 0.6.0 と同じ）。

## 0.6.0

- **自動更新**: 6 時間ごとに確かめ、新しい版を裏でダウンロードして署名を確かめ、公開から2時間たったあと、ウィンドウを閉じているときに入れて再起動する（既定オン。メニューの「自動で更新する」・`tune update` で切れる）。状態はダッシュボードの「版」に出す。
- **リリースの自動化**: main で版を上げると `auto-release.yml` がタグを作り、`release.yml` が両 OS をビルド・更新署名を検証して公開する（通常の版は latest、「-」つきは prerelease）。`RELEASE_DRAFT=true` で下書きに戻せる。
- **同梱の道具**: `tune` CLI と Windows の `tune-agent` サンプラーをアプリに同梱し、起動のたびに `~/.katala-tune/bin` へ写す。Windows のハブは、サンプラーが古い・無いほかの Windows の機体へ配り直す。
- 写しを 24 時間ずつのページにして欠けを作らない。分析を重ねないかはハブの分析結果の新しさで決める。常時監視の同時接続を台帳の台数まで広げる。サンプラーの引数を安全な範囲に収める。

- Windows のライブ計測を Rust のネイティブ・サンプラー（`tune-agent sample`）にする。PDH で性能カウンタを直接読み、プロセスは NtQuerySystemInformation 1 回で読む（保護されたプロセスも見える）。`~/.katala-tune/bin/tune-agent.exe` が無ければ従来の PowerShell 版を使う。実機 4 台で初回到着 2.3〜11.1 秒→1.0〜1.8 秒、自身の CPU 1 コア比 3.8〜7.2%→0.6% 以下、RSS 116〜148MB→14〜18MB。
- 常時監視: アプリが開いているあいだ全機体のライブを保ち、終わった 1 分ごとに平均と最大を保存する（14 日）。つなぎ直しても続かない機体は 5 分おきにだけ試す。
- ハブとの同期: Mac・Windows のどの操作卓でも同じ数字を見るため、1 台（ハブ）だけが集め、ほかは 1 分ごとに `tune export` を SSH で写す。ハブの数字が 5 分より古ければ自分で集め、ハブの分析結果が新しいあいだは分析を重ねない。
- 詳細なログの取り込みを既定で 1 時間ごとにする（数字は毎分）。
- 画面「ダッシュボード」: 全機体の今（1 秒）と推移、対応が要るもの、MDM の表（OS・稼働時間・所見・ディスク・防御・電源・停止の回数・サンプラー）。
- CLI: `export`・`hub-pull`・`monitor`・`schedule`・`metrics`・`dashboard`・`monitor-run`。
- 2 回目に開いたときは常駐している方のウィンドウを出す（tauri-plugin-single-instance。常時監視の流れを二重にしない）。

## 0.4.0

- Rust + Tauri 2 を標準の開発・配布経路にし、OS の WebView を利用する。
- 道具の棚卸し、Do-gu の確認つき登録、本文を保存しない AI セッション集計、表示中だけ動くライブ計測。
- Windows ログ取り込みの固定ファイル競合と、SSH 終了後の待機を修復。
- Windows ライブ計測をファイルを残さない標準入力に変更し、スクリプトの実行スコープを修復。
- AI ログの一行を 1 MiB に制限し、超過分のメタデータ欠測を明示する。
- ライブの差分描画とログの文字列処理を軽量化。
- ログ由来のディスク故障の誤判定、launchd 起動制約、意図的な非0終了の扱いを修正。
- Mac universal / Windows x64 の更新署名つきリリース、版の照合、配布 manifest と SHA256 の検証。CI は更新署名を `tauri.conf.json` の公開鍵で暗号として検証する（鍵 ID・本体の署名・global signature・署名に入った版）。
- Rust / Node の版固定、読取専用の環境点検、3 OS の CI と Mac / Windows のアプリリンク検証。

更新は通知と確認を経て実行する。Apple 公証・Windows 発行元コード署名は別途必要で、現時点の配布物には付かない。Tauri updater の更新署名と OS の発行元署名は異なる。
