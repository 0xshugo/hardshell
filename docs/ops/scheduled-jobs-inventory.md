# 定期・イベント駆動ジョブの棚卸し（2026-12-16 時点）

Status: 棚卸しと移設先の決定。移設の実装は [`event-core.md`](event-core.md) の PR 群で行う。
関連: [`vps-guardian-runtime.md`](vps-guardian-runtime.md)（役割境界）、[`ops-request-queue.md`](ops-request-queue.md)（opsd キュー）、
[`../feedback-loop.md`](../feedback-loop.md)（フィードバックループ）、[`../rsi/security-check-vps.md`](../rsi/security-check-vps.md)（RSI）。

## なぜ棚卸しするか

2026-12-16 のオーナー依頼: 「定期実行とイベント監視がまだ HardShell に無いなら作り直し、外側のループが毎回指示しなくても動くようにする」。

いまのループは分かれている。ホスト側には systemd timer と cron があるが、ループの多くは Orca のオートメーション
（ボット「Security check VPS」）が外から回している。特に、インシデントのたびにボットが手で書く
**一回限りの待ち**（「runner-prune の結果確認 12/14・12/15・12/16」「factory-nginx 更新の効果確認」
「未来けんさくん DB 修正の効果確認」など）が、オーナーが無くしたいもの。

方針:

- **決定的な部分は HardShell の中に置く**（systemd timer / path unit と、それが呼ぶ `hardshell` コマンド）。
- **判断（LLM）は、HardShell が出したイベントでだけ呼ぶ**。Orca 側は 1 本の常駐 webhook オートメーションが
  その通知を受ける（[`event-core.md`](event-core.md) §5）。

## 区分

| 列 | 意味 |
|---|---|
| 実行場所 | `systemd`（timer / path、リポジトリに unit あり）、`host-only`（ホストにだけある unit）、`cron`（root crontab）、`Orca`（ボットのオートメーション。`*/30` などは Orca のスケジュール） |
| 種類 | `決定的`（同じ入力なら同じ結果。LLM を呼ばない）／`判断`（LLM が読んで決める）／`混在` |
| 移設先 | 作り直し後にどこで動くか |

## 1. ホスト（systemd timer / path、cron）

| ジョブ | 実行場所・周期 | 何をするか | 種類 | 移設先 |
|---|---|---|---|---|
| `hardshell-watch.timer` → `hardshell-watch.service` | systemd、25 分ごと（`OnBootSec=2m`） | early-warning（ベンダー advisory 照合）、Discord HIGH / digest、Pushgateway `hardshell_watch`、終了後に共有コピー（`share-report finish`） | 決定的（AI は助言のみ、無効） | **そのまま**。停止は `HardshellWatchStale` |
| `hardshell-auto-sync.timer` → `hardshell-auto-sync.service` | host-only service + リポジトリの timer、10 分ごと | 本番ツリー `/home/shugo/hardshell` を origin/main に追従 | 決定的 | **そのまま**。失敗は `HardshellAutoSyncAborting` |
| `hardshell-host-health.timer` | systemd、60 秒ごと、`orca-control` | ホスト・`orca-server.service`・コンテナ healthcheck を Pushgateway `host_health` へ | 決定的 | **そのまま**。停止は `HostHealthPushStale` |
| `hardshell-app-restarts.timer` | systemd、60 秒ごと | pm2 の restart 数（AppRestartLoop の入力）を Pushgateway へ | 決定的 | **そのまま**。停止は `AppRestartProbeStale` |
| `hardshell-autoremediate.timer` | systemd、2 分ごと、`orca-control` | AppRestartLoop → `restart-container <postiz>`、daily の runner 残骸 → `runner-prune`、venv のドリフト → `install-wheel`（commit ごとに 1 回）を opsd キューへ依頼し、結果を完了報告に | 決定的 | **イベントコアに吸収**（`install-wheel` を除く 2 種類を経路ルールで依頼し、追跡検証・再試行・打ち切りを足す）。イベントコア有効化時にインストーラが無効化する |
| `hardshell-opsd.path` / `hardshell-opsd.timer` | systemd（root）、spool 変化時 + 5 分ごとの backstop | Tier 1 verb の検証・実行（Stop Switch、10 件/時、24 時間クールダウン、監査ログ） | 決定的 | **そのまま**（イベントコアは依頼側としてだけ使う） |
| `hardshell-broker.path` / `.timer` | systemd（root） | HCAP broker の inbox 処理 | 決定的 | **そのまま**（このループの対象外） |
| `bin/scan.sh daily` | cron（root）、毎日 06:00 JST | 全スキャナ → `reports/daily-*.json`、`bin/metrics.sh` で Pushgateway | 決定的 | **そのまま**（root の trivy キャッシュを使うため cron のまま）。停止は `HardshellScanStale` |
| `bin/scan.sh weekly` | cron（root）、日曜 07:00 JST | 同上（trivy-image を含む） | 決定的 | **そのまま**。停止は `HardshellScanStale` |
| Prometheus ルール評価 / Alertmanager | コンテナ（`task-prometheus` / `task-alertmanager`） | ルール評価、Discord 通知（critical 1 時間・warning 4 時間ごとに再通知） | 決定的 | **そのまま**。Alertmanager の receiver は変えない（RSI §6 の 5） |

## 2. Orca オートメーション（ボット「Security check VPS」）

| オートメーション | 周期 | 何をするか | 種類 | 移設先 |
|---|---|---|---|---|
| `hardshell-alert-triage` | 30 分ごと（precheck `precheck-critical-alerts.sh` が exit 0 のときだけ LLM 起動） | 15 分以上 firing の critical を読み、ランブックの診断を実行して必要なら Orca Item、resolved なら Item を閉じる | 混在（precheck は決定的、診断と Item 判断は判断） | **決定的部分はイベントコア**（取り込み、15 分の閾値、重複排除、resolved の検出、自動修復のある経路の除外）。**判断部分は webhook 起動**（`new_critical` / `resolved` 通知で 1 回だけ起動）。30 分ごとのポーリングは不要 |
| `hardshell-actionable-review` | 30 分ごと（precheck `precheck-actionable.sh`） | `status=actionable` のケースを playbook に沿って「要承認」サマリに整える | 混在 | **決定的部分はイベントコア**（`early-warning.json` の actionable ケースごとに `approval_needed` 通知）。**判断部分は webhook 起動**。30 分ごとのポーリングは不要 |
| HardShell フィードバックループ（日次 8:40） | 毎日 08:40 JST | `feedback_queue.py`、`filer.py --apply`（1 回 5 件・1 日 5 件、Stop Switch）、`evidence_pack.py`、`upstream_metrics.py`、月初に `prepare_release.py --open-pr` | 決定的（スクリプトを順に実行するだけ。LLM は出力の目視確認だけ） | **HardShell の timer**（`hardshell-job@feedback-queue` ほか、[`event-core.md`](event-core.md) §6）。失敗は stale アラートと `job_failed` 通知 |
| RSI 日次記録と自己評価（月曜は週次振り返り） | 毎日 07:30 JST | `score_report.py --out`（決定的）＋自己評価・週次振り返り（判断） | 混在 | **score_report は HardShell の timer**（`hardshell-job@score-report`）。**自己評価・週次振り返りは webhook 起動**（score-report 成功後の `review_due` 通知） |
| Security check: The week's merged changes | 月曜 09:00 JST | 1 週間にマージされた PR の秘密情報・危険なコードの確認 | 判断 | **webhook 起動**（`hardshell-job@review-weekly` が月曜に `review_due` を出す）。スケジュールは HardShell 側 |
| runner-prune 自動実行の結果確認（12/14・12/15・12/16） | 一回限り（インシデントごとに手で作成） | opsd の結果とメトリクスを読み、完了報告か失敗の次手を書く | 決定的（結果ファイルとレポートを読むだけ） | **イベントコアの追跡検証**（runner-prune の結果 → 次の daily で残骸が消えたかを確認 → 完了報告 or 打ち切り通知）。手作業の待ちは不要 |
| factory-nginx 更新の効果確認（12/17） | 一回限り | early-warning のケースが消えたか、`observed_runtimes` の版を確認 | 決定的 | **イベントコアの登録チェック**（`hardshell events check add --kind case-cleared …`、[`event-core.md`](event-core.md) §4.3） |
| DB 修正の効果確認（別ボット「未来けんさくん」の同種の例） | 一回限り | 修正後にアラート／メトリクスが戻ったか確認 | 決定的 | **イベントコアの登録チェック**（`--kind alert-cleared` / `--kind promql-empty`） |
| RSI 段階 0→1 の判定（12/21） | 一回限り | 2 週分の記録から段階を判定 | 判断 | **Orca に残す**（段階の判定はオーナー承認の判断。RSI §4） |

## 3. 作り直し後に不要になる Orca オートメーション

イベントコアとジョブ timer を有効化し、webhook 通知を受ける常駐オートメーションを 1 本作った後:

1. `hardshell-alert-triage`（30 分ごと） — `new_critical` / `resolved` / `chronic_alert` 通知に置き換え
2. `hardshell-actionable-review`（30 分ごと） — `approval_needed` 通知に置き換え
3. HardShell フィードバックループ（日次 8:40） — `hardshell-job@{feedback-queue,feedback-filer,evidence-pack,upstream-metrics,release-prep}` timer に置き換え
4. RSI 日次記録と自己評価 — score_report は timer、自己評価は `review_due` 通知で起動
5. Security check: The week's merged changes — `review_due`（`weekly_merged_pr_review`）通知で起動
6. 一回限りの確認（runner-prune 結果確認、factory-nginx 効果確認、DB 修正の効果確認、今後の同種） — 追跡検証と登録チェックに置き換え

残すもの: RSI 段階判定のような、オーナー承認を伴う一回限りの判断。

## 4. 決めたこと

- **ホストで決定的に回るものは触らない**（watch、scan cron、host-health、app-restarts、auto-sync、opsd、broker）。
  イベントコアはそれらの出力（Alertmanager のアラート、共有ディレクトリのレポート、opsd の結果）を読むだけ。
- **自動修復は opsd キュー経由のみ**。イベントコアが新しく root 権限や verb を持つことはない。
  依頼できるのはオーナー承認済みの tier A（`runner-prune`、`restart-container <postiz>`）だけで、
  ガード（Stop Switch、10 件/時、24 時間クールダウン、resource guard）は opsd が強制する。
- **判断が要るものだけを外へ出す**（打ち切り後の失敗、新しい critical、慢性アラートの根本原因、承認待ち、
  登録チェックの打ち切り、判断ステップの期日）。それ以外はホストで完結し、完了報告をファイルに残す。
