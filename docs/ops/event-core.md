# イベントコア（hardshell events）とジョブ timer

Status: 実装済み（PR 1〜6）。**インストールしても無効のまま**（opsd と同じ）。有効化はオーナーの明示操作（`install-hardshell-events.sh --enable`）のみ。運用手順は §10。
関連: [`scheduled-jobs-inventory.md`](scheduled-jobs-inventory.md)（棚卸しと移設先）、[`ops-request-queue.md`](ops-request-queue.md)（opsd キュー、§4.7 自動修復）、
[`runbook-alerts.md`](runbook-alerts.md)、[`monitoring.md`](monitoring.md)、[`../feedback-loop.md`](../feedback-loop.md)（redaction）。

## 1. 目的と境界

外側のループ（Orca オートメーション）が毎回指示しなくても、HardShell が自分でアラートを受け、承認済みの修復を依頼し、
効果を確かめ、片付けるか人に渡す。判断（LLM）は HardShell が出したイベントでだけ呼ぶ。

| やる | やらない |
|---|---|
| Alertmanager のアラートを取り込み、イベントとして永続化する | Alertmanager の receiver・ルーティング・severity を変える（RSI §6 の 5） |
| 経路ルールに従い、承認済み tier A（`runner-prune`、`restart-container <postiz>`）を **opsd キュー経由で** 依頼する | root で何かを実行する。新しい verb を足す。docker を触る |
| 追跡検証（N 分後に再確認、クールダウン付き再試行、K 回で打ち切り）と完了報告 | 判断。根本原因の推測。Item の作成 |
| 判断が要るものだけを汎用 webhook へ通知（redaction・allowlist・重複排除・レート制限・HMAC） | 秘密情報・ホスト名・コンテナ名・パスを外へ出す |
| 決定的な定期ジョブを timer で実行し、止まったら検知する | ジョブのスクリプトの中身を変える（上限・Stop Switch はスクリプト側のまま） |

Community / Solo Guardian の境界（[`../autonomous-defense-roadmap.md`](../autonomous-defense-roadmap.md) §4）: イベントコア・通知 sink・
ジョブ timer・watchdog はすべて Community（このリポジトリ、MIT）。通知先は任意の URL で、Orca 専用の部分は無い。

## 2. 全体図

```
task-alertmanager (コンテナ, 127.0.0.1:9093)          /var/lib/hardshell-shared/*.json      /var/spool/hardshell-ops/results
        │ GET /api/v2/alerts（pull、ループバックのみ）             │ daily-latest / early-warning           │ opsd の結果
        ▼                                                           ▼                                       ▼
hardshell-events.timer（1 分ごと）→ hardshell-events.service（orca-control）: hardshell events tick
   1. Stop Switch 確認（あれば何もしない、exit 4）
   2. 取り込み: Alertmanager の現在値 + inbox/*.json（Alertmanager webhook v4 形式・登録チェック）
   3. 経路決定（コード内の固定表）→ 新規イベント
   4. 期日の来たフォローアップを処理（opsd 結果の回収、検証、再試行、打ち切り）
   5. 完了報告 reports/<event>.md、状態 state.json（原子的書き込み + flock）
   6. 通知 outbox を送信（allowlist 再構築 → 本文検査 → HMAC 署名 → 重複排除・レート制限）
   7. Pushgateway（job hardshell_jobs, task event-core）へ heartbeat

hardshell-job@<task>.timer（各ジョブ）→ hardshell jobs run <task>
   Stop Switch → 決められたコマンド列 → 成功時刻・終了コードを push → 必要なら review_due / job_failed 通知

Prometheus: HardshellScheduleStale（task ごと）= 期待間隔内に成功が無い → Discord（既存経路）
```

## 3. 受信方式の選択（pull + spool）

選択肢:

| 方式 | 評価 |
|---|---|
| A. ホストの 127.0.0.1 で小さな HTTP 受信器を常駐させ、Alertmanager の webhook receiver を向ける | **不可**。Alertmanager はコンテナ（bridge ネットワーク `ai_network`）で動いており、コンテナ内の 127.0.0.1 はホストではない。届かせるには受信器を bridge のゲートウェイ IP で listen させる必要があり、同じネットワークの全コンテナから到達できる入口が増える。認証の追加と、aoi-system の `alertmanager.yml`（別ツリー、RSI §6 の 5）の変更も要る |
| B. Alertmanager の receiver 設定 + spool | Alertmanager にはファイルへ書く receiver が無いので、結局 A の受信器が要る |
| **C. pull（採用）**: timer が `GET http://127.0.0.1:9093/api/v2/alerts` を読み、Alertmanager webhook v4 と同じ形に変換して処理する。ローカルの他の発生源は `inbox/` に webhook v4 形式の JSON を置く（spool） | listen するソケットが無い（新しい攻撃面ゼロ）。Alertmanager の設定を変えない。ループバックの GET だけで認証不要。遅延は最大 1 分で、アラートの `for:`（1〜15 分）と opsd の周期より短い |

pull では「resolved」は届かないので、**直前の取り込みが成功していて、今回の一覧にその fingerprint が無い**ときに resolved とみなす。
Alertmanager が読めない回は何も resolved にしない（読めないことを解消とみなさない）。連続失敗はメトリクスと stale アラートで見える。

inbox（`/var/lib/hardshell-events/inbox/`、`orca-control` 所有 0750）は同じユーザーだけが書ける。中身は厳格に検証し（サイズ上限 64 KiB、
JSON のみ、既知のキーのみ）、処理後に削除する。将来 Alertmanager をホストネットワークへ移すなら、A の受信器はこの inbox に書くだけでよい。

## 4. イベントと経路

### 4.1 イベント

1 つのアラートの 1 回の発火（episode）が 1 イベント。キーは `alertname` と主要ラベル（`container`、`name`、`unit`、`task`、`mode`、`job`、ケースは `case`）。
id はキーと `startsAt` のハッシュ（16 hex）。状態は `state.json`（スキーマ `hardshell.events/v1`）に持つ:

| フィールド | 意味 |
|---|---|
| `id`, `key`, `source` | イベント id、重複排除キー（12 hex）、`alertmanager` / `report` / `early-warning` / `check` |
| `alertname`, `severity`, `labels` | 経路決定に使う値（ラベルはホストに残るだけで外へは出ない） |
| `route`, `state` | 経路名と状態（下表） |
| `attempts`, `max_attempts` | 修復・検証の試行数と上限 |
| `next_check_at`, `cooldown_until` | 次に見る時刻（単一 timer が拾う）、再依頼してよい時刻 |
| `request_id` | 依頼中の opsd リクエスト |
| `outcome` | 最後の結果コード（`ok`、`verify_failed`、`no_result`、`cooldown`、`queue_unavailable` …） |
| `history` | 時刻付きの遷移（最大 50 件） |
| `first_seen`, `last_seen`, `resolved_at` | 時刻 |

状態: `new` → `requested` → `verifying` → `resolved`／（失敗）`waiting_retry` → `requested` …／（K 回）`given_up`。
通知だけの経路は `observing` → `resolved`。resolved と given_up のイベントは 30 日後に消す。

### 4.2 経路表（コードに固定）

経路はコード（`src/hardshell/eventcore/routes.py`）に固定し、設定ファイルからは変えられない（ボットが verb や対象を足せない）。

| 経路 | 条件 | 動作 | 検証 | 再試行 / 打ち切り | 通知 |
|---|---|---|---|---|---|
| `app-restart-loop` | `AppRestartLoop` で `container` が `RESTART_CONTAINERS`（postiz のみ） | `restart-container <container>` を opsd へ依頼 | 15 分後に同じアラートが消えているか | opsd が実行を始めた時刻（結果の `started_at`）から 24 時間 + 5 分後に 1 回だけ再依頼（opsd のクールダウンの後）、計 2 回で打ち切り | 打ち切りで `remediation_failed` |
| `runner-residue` | daily レポートに古い runner ディレクトリ（`autoremediate.RunnerEvidence.due()`） | `runner-prune` を依頼 | 依頼後に出た次の daily レポートで残骸が消えたか（最長 48 時間待つ） | 同上 | 打ち切りで `remediation_failed` |
| `actionable-case` | 共有 `early-warning.json` の `status=actionable` のケース（`case_id` ごとに 1 イベント） | なし（playbook はオーナー承認が必要） | — | — | ケースごとに `approval_needed`（1 回）、ケースが actionable でなくなったら `resolved` |
| `actionable-summary` | Alertmanager の `HardshellActionableCase`（件数の集計アラート） | なし（ケースは上の経路で個別に追う） | — | — | 無し |
| `critical` | 上記以外の `severity=critical` | なし | — | — | 15 分以上 firing で `new_critical`、解消で `resolved` |
| `warning` | 上記以外の `severity=warning` | なし | — | — | 通常は無し |
| （全経路共通）慢性 | 同じキーが 72 時間以上連続、または 7 日で 3 回以上発火 | — | — | — | `chronic_alert`（同じキーは 7 日に 1 回） |

`HardshellActionableCase` は `status` ラベルしか持たない集計アラートなので、既に 1 件 actionable の間に 2 件目が出ても
新しい発火にならない。そこでケースはアラートではなく `/var/lib/hardshell-shared/early-warning.json` から `case_id` ごとに追い、
新しく actionable になったケースそれぞれに `approval_needed` を出す（ファイルが読めない間は何も解消しない）。

**依頼の前に Prometheus で確かめる**: Alertmanager（`:9093`）の `POST /api/v2/alerts` は認証が無く、ローカルの利用者と
`ai_network` のコンテナから届く。偽の `AppRestartLoop` で postiz を再起動させ 24 時間のクールダウンを消費させられるので、
修復を依頼する前に Prometheus（`127.0.0.1:9099`）の `ALERTS{alertname="…",alertstate="firing",<対象ラベル>="…"}` があるかを確かめる
（`hardshell ops auto-remediate` と同じ）。無い、または Prometheus に届かないときは依頼しない（`not_run:unconfirmed`）。

opsd の結果が `deferred_resource_guard`・`stop_switch`・`rate_limit_exceeded`・`expired`・`runner_busy` など「何も実行していない」なら
試行に数えず 10 分後に再依頼する。ただし未確認を含めて連続 6 回、または 24 時間で打ち切り、`remediation_failed` を 1 回だけ通知する。
1 つのイベントの記録や依頼の値が壊れていても（`RequestInvalid` など）、そのイベントだけを `given_up`（`invalid:<code>`）にして tick は続け、
状態は保存する。`cooldown`（24 時間以内に別経路が実行済み）は実行済みとして検証へ進む。
結果が 30 分出なければ `no_result` として失敗に数える。再依頼がそれでも `cooldown` で断られたら試行に数えず 1 時間後に再依頼する。依頼中にアラートが消えても結果は回収し、完了（または失敗）報告を書いてから解消にする（失敗は `outcome` に残る）。
Alertmanager の応答が 500 件を超えたら読めなかったものとして扱う（切り詰めた一覧で他のイベントを解消しない）。opsd キューが無い・書けない場合は `queue_unavailable` として
すぐ `remediation_failed` を通知する（キューは無効のまま出荷されるので、未有効化のホストでも見落とさない）。

`hardshell-autoremediate.timer` は同じ 2 種類に加えて `install-wheel`（venv のドリフト、[`ops-request-queue.md`](ops-request-queue.md) 4.7）を依頼する。
イベントコアを有効にするとインストーラがこの timer を無効にする。**`install-wheel` の自動依頼はイベントコアには無い**ので、続けるなら timer を有効に戻す。
両方が動いても opsd の 24 時間クールダウンで二重実行はされない（2 本目は `cooldown` になる）。

### 4.3 登録チェック（一回限りの待ちの置き換え）

インシデントの後でボットや人が「N 時間後に効果を確認」と書いていたものは、イベントコアに登録する:

```sh
hardshell events check add --kind alert-cleared --alert AppRestartLoop --label container=<name> \
  --after 1h --every 24h --tries 3 --ref "<PR / Item>"
hardshell events check add --kind promql-empty --expr 'up{job="x"} == 0' --after 30m --every 6h --tries 4
hardshell events check add --kind opsq-ok --request <request-id> --after 10m --every 1h --tries 3
hardshell events check add --kind case-cleared --case <case_id> --after 24h --every 24h --tries 3
```

| kind | 合格条件（読み取り先） |
|---|---|
| `alert-cleared` | そのアラート（とラベル）が firing でない（Alertmanager） |
| `promql-empty` | PromQL の結果が空（Prometheus `127.0.0.1:9099`、GET のみ） |
| `opsq-ok` | opsd の結果が `ok` で helper も `ok`（`results/<id>.json`） |
| `case-cleared` | early-warning の該当ケースが無いか、`not_affected` / `fixed`（`/var/lib/hardshell-shared/early-warning.json`） |

`--after` 後に初回、`--every` ごとに再確認し、`--tries` 回不合格なら `check_failed` を通知して終わる。合格すれば完了報告を書き、
`resolved` を 1 回通知する。読み取り先が読めない回は試行に数えない（10 分後に再試行、`--tries × --every` の 2 倍で打ち切り）。
`--ref` はホストの報告にだけ残り、外へは出ない（通知はイベント id だけ。登録した側が id を控える）。

## 5. 外向き通知（汎用 webhook sink）

判断かオーナーが要るものだけを送る:

| kind | いつ |
|---|---|
| `remediation_failed` | 自動修復が再試行の後も直らない、またはキューが使えない |
| `new_critical` | 自動修復の無い critical が 15 分以上 firing |
| `chronic_alert` | 慢性（72 時間連続、または 7 日で 3 回）。根本原因の調査が要る |
| `approval_needed` | 承認が要る（`HardshellActionableCase`） |
| `check_failed` | 登録チェックが打ち切り |
| `job_failed` | 定期ジョブが失敗した（§6） |
| `review_due` | 判断ステップの期日（日次の自己評価、週次の merged PR レビュー） |
| `resolved` | 以前に通知したイベントが解消した（受け手が Item を閉じられるように） |

- **設定は systemd の credential**: `/etc/hardshell-events/notify-url`・`notify-key`・`notify-deny-terms`（どれも root:root 0600、
  インストーラが空で作り、値はオーナーが `sudoedit` で入れる）。`hardshell-events.service` が `LoadCredential=` で受け取り、通知部だけが
  `$CREDENTIALS_DIRECTORY` から読む。環境変数には入れないので、子プロセス（git、gh、ジョブのスクリプト）には渡らない（子の環境からは
  `HARDSHELL_EVENTS_*` と `CREDENTIALS_DIRECTORY` も消す）。ジョブの unit は credential を持たない（通知はキューに積むだけ）。
  どれかが読めない・大きすぎる・不正なら送信を止め（fail closed）、tick は続け、`hardshell_events_outbox{kind="sink_misconfigured"}` を立てる。
- **root:root 0600 が守るもの・守らないもの**: 守るのは保存されているファイル（orca-control を含む root 以外は読めない）と、リポジトリ・ログ・
  子プロセスの環境への漏れ。守らないのは実行中のサービス: credential は実行中だけ `/run/credentials/hardshell-events.service/` に
  サービスの利用者（orca-control）が読める形で置かれるので、**orca-control として動くプロセス（Orca のボット・エージェントを含む）は
  その間 URL と鍵を読める**。つまり鍵は「orca-control 以外が偽の通知を作れない」ことは保証するが、orca-control 自体を信頼境界の内側に置いている。
- **宛先**: `notify-url`。リポジトリにもログにも URL は出さない。`https://`、またはループバック宛ての `http://` だけ。リダイレクトは追わない。
- **署名**: すべての通知に `X-Hardshell-Signature: t=<unix>,v1=<hex(HMAC-SHA256(secret, "<t>.<body>"))>` を付ける。
  `notify-url` があって `notify-key`（16 文字以上）が空・無い場合は fail closed: sink を拒否して何も送らず、通知は queued のまま残る
  （tick は続き、`sink_error` を返す）。受け手は 5 分より古い `t` を拒否する。
- **ペイロード**（`hardshell.event-notice/v1`）: 記録から **allowlist で作り直す**（`hardshell.feedback.redact` の `obj` / `enum` / `iso_time` /
  `count`）。キーは `schema, kind, dedupe_key, event_id, alertname, severity, route, state, attempts, max_attempts, outcome, verb,
  first_seen, last_change, firing_seconds, runbook, summary, sent_at` に限る。`alertname` は経路表とルールファイルにある名前だけで、
  それ以外は `unlisted`（`Orca*` や `*Discord*` のように追跡・チャットサービス名を含むルール名も `unlisted`）。受け手は
  ホスト上で `hardshell events show <event_id>` を実行してラベル・履歴・完了報告を読む。`summary` は固定テンプレートに検証済みの値を入れ、`check_text()`（アドレス・URL・パス・digest・ホスト名・
  任意の deny 語）を通ったものだけ。ラベル値・コンテナ名・`--ref` は一切入らない。1 件でも検証に落ちたら送らずに数える（fail closed）。
- **重複排除**: `dedupe_key`（kind とイベントキーのハッシュ）が同じものは 24 時間に 1 回。
- **レート制限**: 1 時間 6 件、1 日 30 件（イベントとジョブの outbox で共通。送るのはイベントコアだけで、重複排除の記録も共通）。超えた分は outbox に残して次の枠で送る（優先度: 承認・修復失敗・新 critical → チェック・ジョブ失敗 →
  慢性 → review_due → resolved）。outbox は 200 件まで、超えたら優先度の低い古いものから捨てて数える。
- **送信失敗**: 1・2・4…60 分の backoff で再送し、24 時間で諦めて数える（`HardshellEventNotifyFailing`）。1 回の送信で 2 件失敗したら
  残りは次の tick に回す（受け手の停止で状態のロックを長く握らない）。URL が解析できない設定は拒否として扱い、tick 自体は続ける。
- **Orca 側**: 常駐 webhook オートメーション 1 本が受け、`kind` に応じて手順（triage、承認サマリ、自己評価…）を起動する。
  Community の利用者は任意の受け手（chat の incoming webhook、自前のサーバ）を指せる。

## 6. 定期ジョブの timer 化

`hardshell-job@<task>.service`（テンプレート、`orca-control`）を `hardshell-job-<task>.timer` が起動する。サービスは
`hardshell jobs run <task>` で、コマンド列は **コード内の固定表**。各スクリプトの上限・Stop Switch・dry-run の既定はそのまま使う。

| task | 時刻（JST） | 実行内容 | 期待間隔 |
|---|---|---|---|
| `score-report` | 毎日 07:20 | `scripts/rsi/score_report.py --out <data>/rsi/scores`。成功後に `review_due`（`daily_selfeval`、月曜は `weekly_review`） | 1 日 |
| `feedback-queue` | 毎日 08:40 | `scripts/feedback/feedback_queue.py --queue … --scores … --selfeval … --merged-prs gh` | 1 日 |
| `feedback-filer` | 毎日 08:50 | 当日の `feedback-queue` が成功しているときだけ `scripts/feedback/filer.py --queue … --log <data>/feedback/filer.log --apply`（1 回 5 件・1 日 5 件、Stop Switch。上限は渡さない） | 1 日 |
| `evidence-pack` | 毎日 08:55 | `scripts/feedback/evidence_pack.py --scores … --selfeval … --out <data>/feedback/evidence` | 1 日 |
| `upstream-metrics` | 毎日 09:00 | `scripts/rsi/upstream_metrics.py --queue … --evidence … --out <data>/rsi-upstream` | 1 日 |
| `release-prep` | 毎月 1〜3 日 09:30 | その月の最初の平日だけ `prepare_release.py`（dry-run）→ `--open-pr`。マージ・タグはしない | 31 日 |
| `review-weekly` | 月曜 09:00 | `review_due`（`weekly_merged_pr_review`）を出すだけ | 7 日 |

- 作業ツリーはジョブ専用のクローン（`/var/lib/hardshell-jobs/checkout`）。実行前に `origin/main` へ fast-forward する。
  汚れていたり別のブランチにいたら（途中で失敗した実行の残り）、変更と未追跡ファイルを捨てて（`reset --hard`、`clean -fd`。ignore 済みは残す）
  直し、`checkout heal` の warning ステップに捨てたパスとブランチを記録する。`origin/main` より先のコミットを持たないローカル `release/*` は消す。
  直せなかったときだけ失敗（exit 2）。
  本番ツリー `/home/shugo/hardshell` は使わない（スクリプト側も拒否する）。クローンは全 task で 1 つなので、同期とスクリプト実行は
  共通のロック（`checkout.state`）の下で 1 つずつ行う（停止後に複数の timer が追いついても重ならない）。
- データ置き場（`<data>`）は `jobs.env` の `HARDSHELL_JOBS_DATA`（ボットの既存の置き場をそのまま使える）。
- 表は `hardshell jobs list` で見られる。手で 1 回動かすときは `sudo systemctl start hardshell-job@<task>.service`
  （orca-control の手元なら `hardshell jobs run <task>`。同じ状態ファイルとロックを使う）。
- Stop Switch はジョブの開始時と各ステップの前に確認する。スクリプト自身も確認し、止まったときは exit 4（成功にならない）。
- `feedback-filer` は当日（JST）の `feedback-queue` が成功していなければ走らない（exit 3、`job_failed`）。
- 失敗したら `job_failed`（同じ task は 1 日 1 回）、`score-report` 成功後は `review_due`（`daily_selfeval`、月曜は `weekly_review`）、
  `review-weekly` は `review_due`（`weekly_merged_pr_review`）。ジョブは通知を outbox（`/var/lib/hardshell-jobs/outbox.json`）に積むだけで、
  送るのはイベントコアの毎分の tick（`--jobs-state`）。§5 と同じ規則・同じ枠で送り、失敗は分単位の backoff で再送する。
- 各実行で Pushgateway（`job="hardshell_jobs", task="<task>"`）に `hardshell_job_last_run_timestamp_seconds`、
  `hardshell_job_last_success_timestamp_seconds`、`hardshell_job_last_exit_code`、`hardshell_job_duration_seconds`、
  `hardshell_job_expected_interval_seconds` を push する。失敗したら `job_failed` を通知する。

## 7. Watchdog

`HardshellScheduleStale`（warning、`for: 10m`）: どの `task`（ジョブとイベントコア `event-core`）でも、最後の成功から
`期待間隔 × 1.5 + 10 分` を超えたら発火する。まだ一度も成功していない task は、最初の実行時刻を成功時刻の代わりにする
（初回失敗も 1 間隔後に見える）。Stop Switch を入れている間も発火する（止めたことを忘れないため）。通知経路は既存の
Alertmanager → Discord で、イベントコア自身が止まっていても届く。

`HardshellEventNotifyFailing`（warning、`for: 30m`）: 外向き通知が送れない（`hardshell_events_outbox{kind="failing"}`、
または通知設定を拒否した `kind="sink_misconfigured"`）。

ルールは `operations/monitoring/rules/hardshell-alerts.yml`、promtool テストは `rules/tests/hardshell-alerts.test.yml`。
一度も動いていない task は系列が無いので鳴らない。有効化の直後は `--enable --verify` と `hardshell events status` で確認する。
`--disable` は Pushgateway の系列も消す（古い系列で鳴り続けないように）。

既存の timer は既存のアラートで見る（`HardshellWatchStale`、`HostHealthPushStale`、`AppRestartProbeStale`、`HardshellScanStale`、
`HardshellAutoSyncAborting`）。

## 8. Stop Switch と無効出荷

- `/etc/aoifuture/hardshell-ops.STOP` を **毎回** 確認する（イベントコアの tick の最初と、各依頼・各送信の直前、各ジョブの開始時）。
  `HARDSHELL_OPS_STOP_FILE` はファイルを **足す** ことしかできない（置き換えられない）。filer・evidence pack・release prep と同じ規則。
- STOP 中: 取り込みも依頼も通知もしない。tick は exit 4、ジョブは exit 4（成功にならないので watchdog に出る）。
- インストーラ（`operations/install-hardshell-events.sh`）は unit を置くだけで **何も enable しない**。`--dry-run` で手順の表示、
  `--verify` で無効状態のレシート、`--enable` で timer を有効化（このとき `hardshell-autoremediate.timer` を無効化）、
  `--disable` で元に戻す（`hardshell-autoremediate.timer` を再有効化）。

## 9. PR の分割

| # | 内容 |
|---|---|
| 1 | 棚卸し・設計（この文書）・RSI 台帳 `proposed` |
| 2 | イベントコア: 状態、取り込み（pull + inbox）、経路、opsd 依頼、完了報告、Stop Switch、`hardshell events tick/status` |
| 3 | フォローアップ: 検証・再試行・打ち切り、登録チェック（`hardshell events check add`） |
| 4 | 外向き通知: allowlist ペイロード、HMAC、重複排除、レート制限 |
| 5 | ジョブ timer: `hardshell jobs run`、unit、stale メトリクス |
| 6 | Watchdog ルール + promtool テスト、インストーラ、運用手順 |

RSI 台帳: `rsi-20261216-001`（proposed、risk_class `high`、reduces_detection `false`）。

## 9.1 既知の信頼境界（変えずに受け入れているもの）

- **N4: ジョブは固定されていない `origin/main` から動く。** `feedback-filer --apply` と `release-prep --open-pr` は、ジョブ専用クローンを
  `origin/main` に合わせたスクリプトを orca-control の `gh` ログインで実行する。main にマージできる人は filer の上限なども変えられ、
  1 日以内に効く。`hardshell-auto-sync` と同じ信頼モデルで、digest を固定した wheel（イベントコア本体）とは違う。
- **N5: 文書がこのホストの実パスを書いている。** この文書と `scheduled-jobs-inventory.md` は本番ツリー `/home/shugo/hardshell` と
  ボットのデータ置き場を名前で書く。同じパスは main に既にあるので新しい露出ではないが、他の環境に入れるときはこのホストの記述として読む。

## 10. 運用手順（オーナー、本番ツリーで）

前提: `install-hardshell-executor.sh` と `install-hardshell-opsd.sh --enable-queue` が済んでいる（イベントコアは opsd キューに依頼するだけ）。
すべて root。`--dry-run` で何をするかを先に見る。

```bash
cd /home/shugo/hardshell && git pull --ff-only
# 1. venv を更新（hardshell events / jobs が入る）。wheel はレビュー済みのツリーから作り、digest を固定して渡す
#    キュー稼働後の更新は `hardshell ops request install-wheel`（ops-request-queue.md 4.8: 依存も uv.lock からハッシュ固定）
uv build --wheel --out-dir dist/          # uv が無ければ: python3 -m pip wheel --no-deps -w dist/ .
WHEEL=$(ls -t dist/hardshell-*.whl | head -1); sha256sum "$WHEEL"
sudo operations/install-hardshell-executor.sh --dry-run --wheel "$WHEEL" --wheel-sha256 <上の hex>
sudo operations/install-hardshell-executor.sh --wheel "$WHEEL" --wheel-sha256 <上の hex>
# 2. 無効のまま配置して確認
sudo operations/install-hardshell-events.sh --dry-run
sudo operations/install-hardshell-events.sh
sudo operations/install-hardshell-events.sh --verify
# 3. アラートルール（HardshellScheduleStale / HardshellEventNotifyFailing）
sudo operations/monitoring/apply-monitoring.sh --validate
sudo operations/monitoring/apply-monitoring.sh --apply --merge
# 4. （任意）通知先。値はリポジトリ・チャット・ログに出さない
sudoedit /etc/hardshell-events/notify-url    # https://… の 1 行（インストーラが空の 0600 で作ってある）
sudoedit /etc/hardshell-events/notify-key    # 16 文字以上の署名鍵 1 行
sudoedit /etc/hardshell-events/notify-deny-terms   # 任意: 外に出さない語を 1 行 1 語
# 5. 有効化（hardshell-autoremediate.timer を止め、event core とジョブ timer を有効化）
sudo operations/install-hardshell-events.sh --enable --data-dir /var/lib/orca-control/.orca/bots/security-check-vps --dry-run
sudo operations/install-hardshell-events.sh --enable --data-dir /var/lib/orca-control/.orca/bots/security-check-vps
sudo operations/install-hardshell-events.sh --enable --verify
```

有効化の後（orca-control で読むだけ）:

```bash
hardshell events status          # 直近の tick、未解決イベント、outbox
hardshell jobs list              # 各ジョブの最後の実行と exit
systemctl list-timers 'hardshell-*' --no-pager
```

**ロールバック**: `sudo operations/install-hardshell-events.sh --disable`。event core とジョブ timer を止め、実行中の
`hardshell-events.service` / `hardshell-job@*.service` も止めてから、
`--enable` の前に有効だった場合だけ `hardshell-autoremediate.timer` を再び有効にし（`/etc/hardshell-events/legacy-autoremediate.state` に記録）、`jobs.env` と Pushgateway の系列を消す。状態（`/var/lib/hardshell-events`、
`/var/lib/hardshell-jobs`）と `notify-*` は残るので、`--enable` で同じ状態から再開できる。止めた後は Orca 側のオートメーション
（[`scheduled-jobs-inventory.md`](scheduled-jobs-inventory.md) §3）を元に戻す。

**一時停止**: `/etc/aoifuture/hardshell-ops.STOP` を置く（opsd・filer と共通）。event core もジョブも次の実行から何もしない（exit 4）。
外すと続きから動く。止めている間は `HardshellScheduleStale` が鳴る。

### 10.1 受け手（Orca の常設 webhook オートメーション）

受け手は 1 本でよい。`X-Hardshell-Event`（= `kind`）で手順を選ぶ。署名は次のように確かめる（Python の例。鍵は受け手の秘密保管から読む）:

```python
import hashlib, hmac, time


def verified(body: bytes, header: str, key: bytes, max_age: int = 300) -> bool:
    parts = dict(p.split("=", 1) for p in header.split(","))
    t = int(parts["t"])
    if abs(time.time() - t) > max_age:
        return False
    want = hmac.new(key, f"{t}.".encode() + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, parts["v1"])
```

- 同じ `dedupe_key` は 1 回だけ処理する（再送は `X-Hardshell-Delivery` が変わる）。
- ペイロードにはラベル値もホスト名も無い。詳細は受け手がホスト上で `hardshell events show <event_id>` で読む。
- ジョブ由来の `review_due` / `job_failed` は、ジョブ側では `event_id` 無しで outbox に積まれ、**送る直前にイベントコアが実イベント行（`source: job`、16 hex）を作って**から送る。
  行が作れない通知は送らない（`0000000000000000` のような仮 id は出さない）。行は他のイベントと同じく 30 日で消える。
- `resolved` が来たら、同じ `event_id` で開いた Item を閉じる。

