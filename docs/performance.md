# 高速化の確認

ライブの通常の差分は時刻順に追加し、全体の再送・重複・順序が乱れた差分だけを従来どおり時刻でマージする。直近5分の保持期限と、同じ時刻の点を上書きする規則は変更しない。

ログの伏せ字と同種ログの指紋は、正規表現がマッチしなければ文字列全体をコピーしない。伏せ字の規則、UTF-16単位の上限、指紋の値は変更しない。

## 再測定

```sh
node scripts/benchmark-live.js
cargo run --release -p tune-core --example performance --locked
```

どちらも合成データだけを使い、台帳・SSH・実データベースを使わない。初期化後に7回測り中央値と最小値をJSONで返す。ビルドや他の重い処理を終えてから測る。

ライブは6台を毎秒更新する2万イベントで、通常版と同じ301点の保持を検査する。以前の `renderer/live.js` をファイルに保存した場合は、そのパスを `benchmark-live.js` の引数で渡せる。

ログは2万行の正規化を測る。伏せ字と指紋の正しさは `cargo test --workspace --locked` のJS一致テストで別に検査する。実際の取り込み時間には機体上での収集と通信も含まれるため、正規化の測定値を全機体の分析時間と扱わない。

## 検証

`test/live.test.js` は順序の乱れ・重複・全体の再送を含む1,000イベントについて従来のマージ結果と比較し、点のない状態イベントでも保持期限を守ることを検査する。画面はmacOSのTauri版で、ローカル分析・スコア表示・ライブ更新・画面移動時のサンプラー停止を確認する。

アプリ容量は配布用 `.app`、メモリは本体とWebViewのRSS合計として別々に測る。RSSは共有ページを重複計上し、台帳の機体数やDB内容、画面、OSのメモリ圧迫で変わるため、異なる環境の単発測定を一律の削減率として扱わない。

## Windows の操作が遅いときに既存の記録を読む

「どの操作の、どの区間で、どのスレッドが進行を妨げたか」を問いにする。Tune の保存済み分析では `tune_snapshots.at` が観測時刻、`wall_s` が分析処理の経過秒、`cpu` が機体全体の CPU 使用率を示す。ここから対象プロセスや操作区間を探せるが、これらの数字だけでは個々のスレッドが計算中だったか、待機していたかは判定できない。操作時刻と重なる既存 ETL があれば、手元の解析機で PerfView を開く。

| 確認したいこと | 見る箇所 | 判定の範囲 |
|---|---|---|
| 操作中、どのコードが CPU を使ったか | CPU Stacks を対象の時間範囲・プロセスに絞り、サンプルが集中するスタックとスレッドを読む | CPU 消費箇所の候補。バックグラウンドスレッドでの集計は、操作を遅らせた証拠にはならない |
| 操作を進めるスレッドがどこで止まったか | 同一区間・同一プロセスの Thread Time Stacks で、該当スレッドの BLOCKED_TIME とスタックを読む | スレッドの待機区間。同期・I/O などの対象は、スタックや対応イベントで識別できた場合に記す |
| 待機を解除した側を追えるか | ReadyThread イベントがあれば、Thread Time (with ReadyThread) Stacks の READIED_BY を追う | 実行可能に戻した側を示す。解除後に CPU の割り当てを待つ時間と、解除前の待ち時間を区別する |

別々に動くスレッドの待ち時間を合計して操作時間と比較すると、同じ時間を何度も数えてしまう。操作の先へ進むために必要だったスレッドや引き継ぎを追う。該当する ETL、Thread Time イベント、操作区間のいずれかが欠けたら、確認できた区間と不足した証拠を引き継ぐ。[PerfView の対象用途](https://github.com/microsoft/perfview/blob/f3b925198f7695d15276bf7c9ba258f3157d55a0/documentation/Scenarios.md)・[CPU と Thread Time ビューの説明](https://github.com/microsoft/perfview/blob/f3b925198f7695d15276bf7c9ba258f3157d55a0/src/PerfView/SupportFiles/UsersGuide.htm)

### 経過時間だけでは区別できないことを試す

hyperfine 2.0.0 と Python がある解析機では、合成コマンドだけで比較できる。`--shell=none` でシェルの起動を除き、JSON の各測定の `time_wall_clock` と `time_cpu` を秒単位で読む。[hyperfine](https://github.com/sharkdp/hyperfine/tree/c5161524980522320c7d3425e714cc0965a869a5)

```sh
out=$(mktemp -d)
hyperfine --warmup 1 --runs 7 --shell=none --export-json "$out/triage.json" \
  --command-name compute 'python3 -c "sum(range(24000000))"' \
  --command-name sleep 'python3 -c "import time; time.sleep(0.2)"'
```

macOS arm64 の実測で、計算側の中央値は経過 255.7 ms・CPU 256.7 ms、200 ms 待機する側は経過 251.2 ms・CPU 43.1 ms だった。両条件とも Python の起動を含み、壁時計と CPU 時計は独立に測定している。実機での絶対値は変わる。この比較は既知の待機を含む例であり、Windows の特定の遅延原因を検証するにはその操作の記録が必要となる。
