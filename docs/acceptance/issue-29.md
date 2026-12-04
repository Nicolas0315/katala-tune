# Issue #29 受入記録（WSL の中の観測。一部）

**判定: 未完了。** 観測の収集・停止中の非接触・所見・機体の詳細は実装し、偽の `wsl.exe`（`Invoke-KtWsl` の差し替え）と、動作中・停止中の distro がある Windows 実機で確かめた。Docker／コンテナの使用量と、Windows 実機の「WSL なし」の記録は **未実施**。この記録を Issue #29 を閉じる根拠にしない。

## 受け入れ条件ごとの状況

| 条件 | 状況 | 証拠 |
|---|---|---|
| 既定で WSL に触れず、明示 opt-in 後も停止中・状態不明の distro に入らない | 実装済み。OS側の停止競合は残る | `wsl` 設定の省略・`false` では `wsl.exe` を呼ばない。`wsl: true` では偽の呼び出しを使い、一覧で停止中の distro と running-list の失敗時に `-d` を渡さない。running 確認の直後に停止するOS側競合は排除できず、opt-in の制約として明記。回帰テスト: `test/win-wsl-regression.ps1`（Windows PowerShell 5.1）、`test/wsl.test.js`、`test/collect.test.js` |
| running / stopped_unobserved / 取得失敗が別々に保存・表示される | 達成 | `wsl.distros[].state`（`running`・`stopped_unobserved`・`unknown`）と `reason`（`timeout` など）が snapshot に入る。所見 `wsl-unobserved`、機体の詳細「WSL の中」。`test/wsl.test.js`・`crates/tune-core/src/wsl.rs`（JS と Rust の一致は `tests/parity.rs`） |
| WSL 内のメモリ・上位プロセスが機体ビューに出る（Git Bash 既定シェルの ssh 経由でも動く） | 達成（動いている distro の実機） | 実機（Windows、ssh の既定シェルは Git Bash）で `probeNode` を実行し、動いている 2 つの distro の内側のメモリ・上位プロセス（8 件）・ディスクを取得。Docker Desktop の内部 distro は触らず `internal-distro-skipped` |
| Windows 実機の WSL あり／なし／停止中の 3 条件の記録（#19 とは別） | **一部**: 「あり・動いている」「停止中」は実機。「なし」は偽の `wsl.exe` のみ | 2026-10-12 の全機 probe は全件成功。Windows で動作中の 6 distro を観測し、自然に停止中の 3 distro は `stopped_unobserved` のまま。検証のための停止・起動は行っていない。「なし」の実機は未確認 |

## 実機で確かめたこと（読み取りだけ）

- `wsl.exe -l -v` で distro の一覧と状態を読み、動いている distro のうち内部のものを除いて観測した。2026-10-12 の記録では running 6 件、自然停止 3 件。停止確認のために起動・停止していない。
- 実機のホスト名・distro 名・値はこの記録に書かない。

## 残り

- Docker／コンテナの使用量（`docker system df` などは Docker Desktop を起こしうるので、起こさない方法を決めてから）。
- 全件台帳（#28 の対象台帳）への WSL の欄: source と回帰テストは下の「全件台帳の WSL 欄」で実装。実機の台帳で見た記録は未実施。
- opt-in 時の running 確認と内部実行の間に残るOS側競合（既定無効にしているが、厳密な無起動保証が要る場合の代替API）。
- Windows 実機の「WSL なし」の記録。
- 判定と観測の確認の間に distro が自然に止まると `wsl -d` がそれを起動しうる競合（ミリ秒。ドキュメントに明記）。

## P2 修正（2026-10-26、source と回帰テスト）

- 一覧取得失敗を JS/Rust の所見 `wsl-list-failed` に出し、正常な空一覧と区別する。
- 内部のコマンドの終了状態と項目別の値を確認し、部分取得失敗を `inside.errors` の固定理由で保存する。成功したメモリを保持し、非0終了した項目の部分出力を成功として使わない。画面の機体詳細と JS/Rust の所見 `wsl-partial` に欠測項目・理由を出す。
- 回帰テストは `test/wsl.test.js`、`test/wsl-renderer.test.js`、`test/wsl-inner-script.test.js`、`test/win-wsl-regression.ps1`、Rust の WSL 単体テストと `tests/parity.rs`。いずれも実機の WSL を起動しない fixture を使う。
- これは新しい実機受入記録ではない。P1 の停止競合・Docker/コンテナ・全件台帳・Windows 実機3条件の残件は維持し、Issue #29 を閉じない。merge と実機受入は親の調整下で別途行う。

### P2 の検証結果と統合判断

- [PR #89](https://github.com/katalalab/katala-tune/pull/89) の runtime/test head `16f530013a65f40df09c45a2755b9be4f324a36a` を対象に、[CI 40225139327](https://github.com/katalalab/katala-tune/actions/runs/40225139327) は macOS / Linux / Windows の JS・Rust 全6ジョブが成功。Windows PowerShell 5.1 の偽WSL回帰 step も成功した。独立レビューのCRLF fixture抽出の指摘は同headで修正し、LF/CRLFの実payload回帰で失敗から成功を確認した。
- P2固有の追加必須検査・holdは残っておらず、このP2差分はDraft解除可能と判断する。mergeは親の調整下で行う。上のCI成功は未解決のWindows間欠code 2の原因解明や、通常機体への配布承認を意味しない。
- 今回の差分は内部payload・結果parser・所見・表示に限り、`Get-KtWslObservation` の明示opt-in・running再確認・停止中の拒否と `Invoke-KtWsl` の実行経路、呼出順序・回数・期限は変更していない。内部観測に入る前の admission は同じであり、P1の「最後のrunning確認後、内部実行前の自然停止」の窓を新たに広げる変更はない。厳密な無起動保証は依然として未達であり、deadlineやopt-in変更による解決を主張しない。
- この検証結果の追補は文書のみ。実WSL操作や新しい実機受入は実施していない。P1と実機3条件の解決をこのPRのclose/merge条件に混ぜず、Issue #29 の残件として維持する。

## 全件台帳の WSL 欄（2026-12-04、source と回帰テスト）

- 対象台帳の行に `wsl` を足す。Windows の対象行だけ、最新 snapshot の `data.wsl` から状態を決める。対象外・Windows 以外・未観測の行は `null`。
- 状態は `no_record`（記録なし・旧形式）、`off`（観測を有効にしていない）、`none`（WSL なし）、`list_failed`（一覧取得失敗）、`empty`（distro なし）、`observed`、`partial`（動作中なのに観測できない、または状態不明がある）。件数は 観測・停止中で未観測・内部 distro は対象外・動作中だが観測できず・状態不明 に分ける。
- JS（`lib/ledger.js` の `wslLedger`）と Rust（`nodes::wsl_ledger`）は同じ入力 14 件で一致を確かめる（`crates/tune-core/tests/parity_ledger.rs`）。画面の台帳に WSL 列、CLI の `tune ledger` に `WSL:` を出す（`test/ledger.test.js`、`crates/tune-cli/tests/ledger.rs`）。
- 読むのは保存済み snapshot だけで、WSL・`wsl.exe` を新たに呼ばない。実機の台帳での表示確認と、上の残り（Docker、「WSL なし」の実機、停止競合）は未実施のまま。Issue #29 は閉じない。
