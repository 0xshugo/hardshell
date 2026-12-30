# アラート対応ランブックとエスカレーション

Discord に届く Prometheus アラートを受けたときに、誰が・何分以内に・何をするかをまとめる。
ルールの定義と収集器は [`monitoring.md`](monitoring.md)、実行主体の境界は
[`vps-guardian-runtime.md`](vps-guardian-runtime.md)、委任の Tier は project-scratch の
`docs/project-control-plane/delegation-policy.md`（Tier 0 / 1 / 2）に従う。

> **なぜこのページがあるか（2026-11-26〜29 インシデント）**: `HardshellWatchStale` が critical として
> 3.5 日間・263 回 Discord に届いたが、誰も対応しなかった。検知はできていた。足りなかったのは
> 「受けた人が何をするか」「誰も受けなかったらどうなるか」の取り決めだった。

## 0. 前提

### 実行主体

| 主体 | できること | できないこと |
|---|---|---|
| **bot**（Orca の `Security check VPS`、ユーザー `orca-control`） | 下記の診断コマンド、`/var/lib/hardshell-shared/` の読み取り、Prometheus `127.0.0.1:9099` / Alertmanager `127.0.0.1:9093` の GET、`docker ps` / `inspect` / `stats`、PR 作成、Linear `AOI` / Orca Item 起票 | sudo、`journalctl`（`systemd-journal` 非所属）、`/home/shugo` の読み取り、docker recreate、Alertmanager の silence 作成 |
| **あらもと wrapper**（`sudo /usr/local/sbin/hardshell-ops`） | `status` / `audit-fw`（read-only）、`sync-hardshell`（マージ済み `main` の fast-forward）、`reload-alerts`（promtool 合格後に HUP）、`apply-compose <secfeed-autonomous-shadow\|freshrss\|umwelt-mvp\|aoi-system>` | 任意コマンド、`systemctl restart`、上記 4 サービス以外の compose。kill switch（`/etc/aoifuture/hardshell-ops.STOP`）が ON なら書き込み系は exit 78 |
| **ops request queue**（`hardshell ops request <verb> ...`、root `hardshell-opsd`。有効化後） | Tier 1 の 10 verb のみ（wrapper の `sync-hardshell` / `reload-alerts` / `apply-compose`、`apply-monitoring.sh --apply --merge`、hardshell-* タイマー/サービスの start/restart、自動修復の `runner-prune` / `restart-container`）。結果は `hardshell ops result <id>`。10 件/時間、Stop Switch で停止 | 上記以外すべて。詳細: [`ops-request-queue.md`](ops-request-queue.md) |
| **Shugo sudo** | 上記以外すべて（`systemctl`、`journalctl`、cron、drop-in、Coolify、イメージ更新プレイブック） | — |

### Tier（delegation-policy.md の要約）

- **Tier 0**: read-only の診断・トリアージ、テスト通過済みの非破壊 PR（閾値・ルール・ランブック修正）。bot が単独で完走。
- **Tier 1**: kill switch OFF かつ CI 通過・可逆・ロールバック手順付きの変更。`hardshell-ops sync-hardshell` / `reload-alerts` / `apply-compose`（allowlist）。事後に監査ログと Linear へ記録。
- **Tier 2**: Shugo 専任判断。破壊的操作、セキュリティ境界の変更、wrapper に無い `sudo`、systemd ユニット・タイマー追加。bot は Orca Item（`Needs you`）で 1 クリック判断の形に整えて提示する。

各アラートの **Tier** 欄は「診断 / 修正」の順に書く。診断はすべて Tier 0。

### コンテナ内のプロセスマネージャは単体で再起動しない

> **ルール（SOC 設計 §1-1 P1、2026-12-13）**: コンテナの中で動くプロセスマネージャ（pm2、supervisord、s6、
> forever など）配下のアプリを、`docker exec` で**単体で再起動・停止しない**。復旧はコンテナ単位で行う。

- **禁止**: `docker exec <c> pm2 restart|reload|stop|delete|kill …`、`supervisorctl restart …`、
  コンテナ内での `kill` / `pkill` によるアプリの入れ替え。人・bot を問わない。目的が「投稿の復旧」などの軽い作業でも同じ。
- **代わりに**: コンテナ 1 つの再起動（`docker restart <c>` 相当）を、承認済みの経路だけで行う。postiz は ops キューの
  verb `restart-container`（#109。Stop Switch・回数上限付き）、それ以外は `operations/playbooks/` のプレイブック。
  Coolify UI の Restart を独立した経路にしない。recreate（`docker compose up -d --force-recreate` など）は別物で、従来どおり
  allowlist／プレイブック経由。
- **理由**: コンテナ内の再起動はコンテナの外から見えず、壊れても気付けない。postiz では
  2026-12-05 に bot が `pm2 restart orchestrator` を実行した。イメージに `ps` が無いため pm2 の TreeKill が子プロセスを
  殺せず、旧プロセスが :3002 を握ったまま残った。新しいプロセスは `EADDRINUSE` で落ち続け、4.5 日で 13,137 回再起動して
  CPU 上限に張り付いた。Docker 上は `running` / `healthy`、`RestartCount` 0 のままで、どのアラートも鳴らなかった。
  コンテナ再起動ならプロセスツリーごと消えるので、孤児は残らない。
- **読み取りは可**: `pm2 jlist` / `pm2 ls` / `pm2 logs --nostream` など状態を見るだけのコマンドは使ってよい。ただし
  `pm2 jlist` / `pm2 show` / `pm2 env` は env（秘密情報）を含むので、`jq` で必要なフィールドだけ抜き、生の出力を
  貼り付け・保存しない。
- **検知**: pm2 の再起動ループは [`AppRestartLoop`](#apprestartloop)（critical、10 分で 4 回以上）で鳴る。収集器は
  `app-restarts-push.sh`（#107）。ホストに `apply-monitoring.sh` で適用するまでは鳴らないので、未適用の間は週次レビューで
  `restart_time` を `jq` で抜いて確認する。
- **共有**: このルールは各 Orca bot のワークスペース（`AGENTS.md`）にも載せる。このリポジトリの外にある bot には、
  オーナー経由で同じ文面を共有する。

### 診断の共通ヘルパ

診断コマンドの `pq` は次の関数（orca-control で実行可）。先に貼り付けておく。

```bash
pq() { curl -sG http://127.0.0.1:9099/api/v1/query --data-urlencode "query=$1" | jq -c '.data.result[] | {m: .metric, v: .value[1]}'; }
```

いま発火中のアラート（Prometheus 側の `activeAt` と、Alertmanager 側の silence 状態）:

```bash
curl -s http://127.0.0.1:9099/api/v1/alerts | jq -r '.data.alerts[] | select(.state=="firing") | "\(.labels.severity)\t\(.labels.alertname)\t\(.activeAt)\t\(.labels.unit // .labels.name // .labels.mode // "")"'
curl -s http://127.0.0.1:9093/api/v2/alerts | jq -r '.[] | "\(.labels.alertname)\t\(.status.state)\t\(.startsAt)"'
```

`journalctl` は orca-control では読めない。ランブック中の `journalctl` 行は「Shugo に依頼する」コマンドとして書いてある。

## 1. アラート一覧

`operations/monitoring/rules/` の 5 グループ（`hardshell_alerts`, `host_health_alerts`, `resource_alerts`,
`container_alerts`, `app_alerts`）。`app_alerts` / `container_alerts` はもともと aoi-system の
`prometheus-alerts.yml` にあったグループで、2026-11-29 に live のルール（`GET /api/v1/rules`）を
`rules/app-alerts.yml` / `rules/container-alerts.yml` に移し、`apply-monitoring.sh --merge` でグループごと置き換える。
発火し得なかったルールは削除または書き直した（[削除したアラート](#削除したアラート)）。

| アラート | severity | グループ | 修正の実行者 | Tier（診断 / 修正） |
|---|---|---|---|---|
| [HardshellWatchStale](#hardshellwatchstale) | critical | hardshell_alerts | Shugo sudo | 0 / 2 |
| [HardshellActionableCase](#hardshellactionablecase) | critical | hardshell_alerts | Shugo sudo（プレイブック） | 0 / 2 |
| [HardshellDiscordNotifyFailing](#hardshelldiscordnotifyfailing) | warning | hardshell_alerts | Shugo sudo | 0 / 2 |
| [HardshellAIUnavailable](#hardshellaiunavailable) | warning | hardshell_alerts | Shugo sudo（認証・資金）/ 待つ | 0 / 0–2 |
| [HardshellAIMonthlyBudgetExhausted](#hardshellaimonthlybudgetexhausted) | warning | hardshell_alerts | Shugo（上限の判断）/ 待つ | 0 / 0–2 |
| [HardshellAIDailyBudgetShort](#hardshellaidailybudgetshort) | warning | hardshell_alerts | bot（調査）→ Shugo | 0 / 0–2 |
| [HardshellSharedStale](#hardshellsharedstale) | warning | hardshell_alerts | Shugo sudo | 0 / 2 |
| [HardshellExecutorWheelDrift](#hardshellexecutorwheeldrift) | warning | hardshell_alerts | 自動（commit ごとに 1 回）→ bot（`install-wheel` を依頼）/ Shugo（ツリーの修復） | 0 / 1 |
| [HardshellFeedGaps](#hardshellfeedgaps) | warning | hardshell_alerts | bot（PR）→ あらもと | 0 / 0–1 |
| [HardshellCoverageGapsGrowing](#hardshellcoveragegapsgrowing) | warning | hardshell_alerts | Shugo sudo（プレイブック） | 0 / 2 |
| [HardshellScanStale](#hardshellscanstale) | warning | hardshell_alerts | Shugo sudo | 0 / 2 |
| [HardshellScannerFailed](#hardshellscannerfailed) | warning | hardshell_alerts | bot（調査）→ Shugo | 0 / 0–2 |
| [HardshellNewCriticalFindings](#hardshellnewcriticalfindings) | warning | hardshell_alerts | bot（トリアージ）→ Shugo | 0 / 0–2 |
| [HardshellDeltaBaselineMissing](#hardshelldeltabaselinemissing) | warning | hardshell_alerts | bot（調査）→ Shugo | 0 / 0–2 |
| [HardshellNewKEV](#hardshellnewkev) | critical | hardshell_alerts | bot（トリアージ）→ Shugo | 0 / 2 |
| [HardshellNewHighEPSS](#hardshellnewhighepss) | warning | hardshell_alerts | bot（トリアージ）→ Shugo | 0 / 0–2 |
| [HardshellScheduleStale](#hardshellschedulestale) | warning | hardshell_alerts | bot（調査）→ Shugo sudo | 0 / 0–2 |
| [HardshellEventNotifyFailing](#hardshelleventnotifyfailing) | warning | hardshell_alerts | Shugo sudo | 0 / 2 |
| [HostHealthPushStale](#hosthealthpushstale) | critical | host_health_alerts | Shugo sudo / あらもと | 0 / 1–2 |
| [HostHealthDockerUnreadable](#hosthealthdockerunreadable) | warning | host_health_alerts | Shugo sudo | 0 / 2 |
| [HostHealthStageTimingOut](#hosthealthstagetimingout) | warning | host_health_alerts | bot（調査・PR）→ Shugo sudo | 0 / 2 |
| [HostHealthListenerDataMissing](#hosthealthlistenerdatamissing) | warning | host_health_alerts | bot（調査・PR）→ Shugo sudo | 0 / 2 |
| [HardshellAutoSyncAborting](#hardshellautosyncaborting) | warning | host_health_alerts | Shugo sudo | 0 / 2 |
| [OrcaServerCgroupUnreadable](#orcaservercgroupunreadable) | warning | host_health_alerts | Shugo sudo | 0 / 2 |
| [OrcaServerTasksNearLimit](#orcaservertasksnearlimit) | warning / critical | host_health_alerts | Shugo sudo | 0 / 2 |
| [OrcaServerTasksLimitHit](#orcaservertaskslimithit) | warning | host_health_alerts | Shugo sudo | 0 / 2 |
| [OrcaServerMemoryNearLimit](#orcaservermemorynearlimit) | warning | host_health_alerts | bot（セッション整理）/ Shugo sudo | 0 / 0–2 |
| [OrcaServerOOMKill](#orcaserveroomkill) | critical | host_health_alerts | Shugo sudo | 0 / 2 |
| [OrcaServerMemoryNearHigh](#orcaservermemorynearhigh) | warning | host_health_alerts | bot（セッション整理） | 0 / 0 |
| [OrcaServerMemoryThrottled](#orcaservermemorythrottled) | warning | host_health_alerts | bot（セッション整理） | 0 / 0 |
| [OrcaSessionsHigh](#orcasessionshigh) | warning | host_health_alerts | bot（セッション整理） | 0 / 0 |
| [OrcaSessionReaperCloseFailures](#orcasessionreaperclosefailures) | warning | host_health_alerts | Shugo sudo | 0 / 2 |
| [OrcaSessionReaperStale](#orcasessionreaperstale) | warning | host_health_alerts | Shugo sudo | 0 / 2 |
| [HostRootDiskHigh](#hostrootdiskhigh) | warning / critical | host_health_alerts | Shugo sudo | 0 / 2 |
| [HostOOMKill](#hostoomkill) | warning | host_health_alerts | Shugo sudo（kernel log）/ あらもと | 0 / 1–2 |
| [HostRebooted](#hostrebooted) | warning | host_health_alerts | 観察 | 0 |
| [HostUnexpectedReboot](#hostunexpectedreboot) | critical | host_health_alerts | Shugo sudo（前回 boot の journal・VPS コンソール） | 0 / 2 |
| [HostMemoryAvailableLow](#hostmemoryavailablelow) | warning | host_health_alerts | あらもと / Shugo sudo | 0 / 1–2 |
| [SystemdUnitInactive](#systemdunitinactive) | critical（service）/ warning（timer） | host_health_alerts | Shugo sudo | 0 / 2 |
| [PublicListenerNew](#publiclistenernew) | warning | host_health_alerts | Shugo sudo（ポートの停止・firewall） | 0 / 2 |
| [PublicListenerUnexpected](#publiclistenerunexpected) | warning | host_health_alerts | Shugo sudo（停止・allowlist 変更） | 0 / 2 |
| [HighMemoryUsage](#highmemoryusage) | warning | resource_alerts | あらもと（allowlist）/ Shugo sudo | 0 / 1–2 |
| [ContainerCPUSaturated](#containercpusaturated) | warning | resource_alerts | 観察 / Shugo sudo（コンテナ再起動はプレイブック経由） | 0 / 1–2 |
| [ContainerCPUHeavyUnlimited](#containercpuheavyunlimited) | warning | resource_alerts | 観察 / 所有プロダクトへ依頼 | 0 / 2 |
| [ContainerCPUChronic](#containercpuchronic) | warning | resource_alerts | 観察 / Shugo sudo | 0 / 1–2 |
| [ScrapeTargetDown](#scrapetargetdown) | critical | app_alerts | あらもと（aoi-system）/ Shugo sudo | 0 / 1–2 |
| [SlowAPIResponses](#slowapiresponses) | warning | app_alerts | Shugo sudo | 0 / 2 |
| [HighErrorRate](#higherrorrate) | critical | app_alerts | あらもと（aoi-system）/ Shugo sudo | 0 / 1–2 |
| [ContainerDown](#containerdown) | critical | container_alerts | あらもと（allowlist）/ Shugo sudo | 0 / 1–2 |
| [ContainerUnhealthy](#containerunhealthy) | warning | container_alerts | あらもと（allowlist）/ Shugo sudo | 0 / 1–2 |
| [AppRestartLoop](#apprestartloop) | critical | app_alerts | Shugo sudo（コンテナ再起動） | 0 / 2 |
| [AppRestartProbeFailing](#apprestartprobefailing) | warning | app_alerts | Shugo sudo | 0 / 2 |
| [AppRestartProbeStale](#apprestartprobestale) | warning | app_alerts | ops queue（`timer-start`）/ Shugo sudo | 0 / 1–2 |

閾値・`for`・severity を変える修正は、どのアラートでも bot が PR（Tier 0）→ マージ後に
`hardshell-ops sync-hardshell` と `reload-alerts`（あらもと、Tier 1）で反映できる。
`app_alerts` / `container_alerts` も他のグループと同じく、このリポジトリのルールファイルが正。aoi-system 側の
`prometheus-alerts.yml` でこれらのグループを直接編集しても、次の `--merge` で上書きされる。

### 削除したアラート

2026-11-29 のランブック整備で、どのスクレイプ対象もメトリクスを出していないため**発火し得ない**ルールが 3 つ見つかった。

| アラート | 旧条件 | 対応 |
|---|---|---|
| `DBConnectionPoolHigh` | `pg_stat_database_numbackends > 80`（app_alerts） | **削除**。postgres_exporter が無い |
| `RedisMemoryHigh` | `redis_memory_used_bytes / redis_memory_max_bytes > 0.9`（app_alerts） | **削除**。redis_exporter が無い。`maxmemory` 未設定だと分母が 0 になる |
| `ContainerUnhealthy` | `container_health_status{health_status="unhealthy"} == 1`（container_alerts） | **書き直し**。cadvisor は healthcheck 状態を出さないので、`host-health-push.sh` が `docker inspect` で読んだ `host_container_health{name,status}` で判定する |

鳴らないルールは「監視している」という誤った安心を生むので、残さずに削除した（`rules/app-alerts.yml`）。
PostgreSQL の接続数や Redis のメモリを監視したい場合は postgres_exporter / redis_exporter を追加する必要があるが、
これは**新しいコンテナの追加（DB への接続情報を持つ常駐プロセス）なので Tier 2 = Shugo の判断**。
bot は Orca Item（`Needs you`）で「exporter を足す / 足さない」の判断材料を出すところまで。
足す場合は exporter の導入後に、ここから削除したルールを `rules/app-alerts.yml` に戻し、promtool テストを付ける。

## 2. アラート別

### HardshellWatchStale

- **意味**: `hardshell-watch` が 90 分（3 回分）以上 Pushgateway に報告していない。公式アドバイザリの照合が止まっている。
- **診断**:
  ```bash
  systemctl list-timers hardshell-watch.timer --all --no-pager   # NEXT が "-" ならトリガーが消えている
  systemctl status hardshell-watch.timer hardshell-watch.service --no-pager
  jq '{written_at, git_commit, watch}' /var/lib/hardshell-shared/version.json
  ```
- **原因**: ① timer の drop-in でトリガーが消えた（11/26: 空の `OnUnitInactiveSec=` が `OnBootSec` も消し、再起動後に一度も動かなかった）② service の失敗（exit 1/3・タイムアウト。`version.json` の `watch.exit_status`）③ Pushgateway 停止で push だけ失敗 ④ 再起動後に timer が enable されていない。
- **修正**: ① drop-in をリポジトリ（`operations/systemd/hardshell-watch.timer.d/`）で直す PR は bot、反映（`sudo systemctl daemon-reload`、`sudo systemctl restart hardshell-watch.timer`）は Shugo。② `sudo journalctl -u hardshell-watch.service -n 50` を Shugo が確認。③ Pushgateway は aoi-system の compose なので `hardshell-ops apply-compose aoi-system`（あらもと）。
- **Tier**: 0 / 2（③ のみ 1）
- **誤検知**: Pushgateway を再作成して永続化が無いと、次の watch 実行（最大 25 分後）まで系列が無く `absent()` で発火し得る。Prometheus の再起動直後は `for: 5m` で吸収される。

### HardshellActionableCase

- **意味**: 公開面の資産が、公式アドバイザリ対象のバージョンで動いている（`cases[].status=="actionable"`）。
- **actionable になる条件**: (1) 公開（`exposure=="public"`）＋影響あり＋severity が critical/major/high、または PHP の同一ブランチ修正版あり、(2) **CISA KEV に載っている CVE**（`kev: true`、reason に `kev_listed`）は exposure が local でも影響ありなら `actionable`。KEV カタログが 48 時間より古い/取得できないときは昇格せず feed_gap `kev_stale_or_missing`（`HardshellFeedGaps`）。EPSS だけでは昇格しない。
- **通知 tier（アラートではない）**: 公開（`exposure=="public"`）で `potentially_affected` の case は、severity が low/minor 以外なら Discord に別メッセージ（`early-warning notice`）を **1 日 1 通まで**、case_id で重複排除して送る（状態は `build/state/early-warning-notify-tier.json`、結果は report の `notify_tier`）。`actionable` にはならず、このアラートも鳴らさない。
- **診断**:
  ```bash
  jq '.cases[] | select(.status=="actionable") | {asset_id, product, installed, fixed, advisory_id, priority, reason, exposure}' /var/lib/hardshell-shared/early-warning.json
  jq '{generated_at, status, notification}' /var/lib/hardshell-shared/early-warning.json
  docker ps --format '{{.Names}}\t{{.Image}}\t{{.Status}}'
  ```
- **原因**: 新しいアドバイザリの公開、Coolify の再作成で古いタグに戻った、プレイブック適用漏れ。
- **修正**: `operations/playbooks/nginx-upgrade.md` / `php-upgrade.md` に沿って bot が承認待ちサマリ（対象・予定コマンド・ロールバック）を作り、Shugo が承認・実行する。Orca automation `hardshell-actionable-review` がこのサマリを作る。
- **Tier**: 0 / 2（公開面の recreate は人間承認必須）
- **誤検知**: Debian 版 nginx（`packaging=="embedded_distro"`）で trivy-image の根拠がまだ無いと、公開リスナー＋高深刻度は `actionable` のまま（reason に `distro_backport_unverified`）。次の weekly 後に `not_affected` になり得る（[`weekly-ops.md`](weekly-ops.md)）。

### HardshellDiscordNotifyFailing

- **意味**: watch 自身の Discord 通知（HIGH / digest）が失敗しているか webhook 未設定。Alertmanager 経由の通知は別系統で生きている。
- **診断**:
  ```bash
  jq '.notification' /var/lib/hardshell-shared/early-warning.json
  pq 'hardshell_watch_discord_failures'
  systemctl cat hardshell-watch.service --no-pager | grep -n -i discord
  ```
- **原因**: webhook の失効・ローテーション、`20-discord.conf` drop-in の欠落、Discord 側のレート制限・障害。
- **修正**: `build/state/discord.env` と drop-in の確認・再設定は Shugo（秘密情報なので bot は見ない）。
- **Tier**: 0 / 2
- **誤検知**: Discord の一時障害は次回 watch（25 分後）で `consecutive_failures` が 0 に戻れば解消する。

### HardshellAIUnavailable

- **意味**: AI プロバイダ（`llm`、ポリシーで有効にした場合の `haiku`）の準備確認が、予算上限の消化**以外**の理由で 2 時間続けて失敗している（日次・月次の消化は対象外。[`HardshellAIMonthlyBudgetExhausted`](#hardshellaimonthlybudgetexhausted) / [`HardshellAIDailyBudgetShort`](#hardshellaidailybudgetshort)）。AI は助言のみ（ケースの追加・削除・格下げをしない）なので、検知・共有・Discord 通知は止まらない。決定表（`ai_review.rules`）の助言はモデルが全部不可でも付く。止まるのは表で決まらない（`uncertain`）ケースへのモデルの助言だけで、全部不可のときにその分が `ai_pipeline_unavailable` で `deferred` になる。watch は exit 3（AI degraded）で終わるが、`early-warning.json` と daily / weekly は公開され、unit は `SuccessExitStatus=2 3` なので failed にならない（exit 1 は failed）。
- **診断**:
  ```bash
  jq .ai /var/lib/hardshell-shared/version.json
  pq 'hardshell_watch_ai_unavailable == 1'
  docker inspect --format '{{.Name}} {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}' hardshell-llm
  ```
  `.ai.providers.<provider>.reason` が原因（`.ai.unavailable` は準備できていないプロバイダ、`.ai.call_failed` は準備はできたが呼び出しが失敗したケースがあるか）。`.ai` が `null` なら `build/early-warning.json` を読めていない（`watch.exit_status` も確認）。
- **原因**:
  - **Haiku**（`haiku`、有効にした場合だけ）: `provider_key_missing`（`ANTHROPIC_API_KEY` がない）、`price_quote_expired`、`budget_not_configured` / `unpriced_or_unpinned_model`、`usage_contract_violation`。
  - **LLM**（`llm`）: `local_model_unavailable`（`hardshell-llm` コンテナが停止・unhealthy、または指定モデルが無い）、`invalid_local_model_config`（`HARDSHELL_LLM_URL` が `http://127.0.0.1:<port>/v1` 形式でない、`HARDSHELL_LLM_MODEL` が policy の `model` と違う）。LLM のモデル確認は上限を使い切っていても行うので、予算切れの間の停止もここに出る。
- **修正**: bot ができること: `jq .ai` で理由と各プロバイダの状態を報告する。人が必要なこと（Shugo）: Haiku の `provider.env` / `policy.json` の修正（秘密情報なので bot は見ない）。LLM は Shugo が `hardshell-llm` を確認・再起動（`operations/compose.cpu-llm.yml`）。いずれも検知は動いているので急がない。
- **Tier**: 0 / 0–2
- **誤検知**: 上限消化では鳴らない。使う設定のプロバイダが 1 つでも不可なら exit 3 になり、`hardshell_watch_ai_ready{provider}` が 0 のプロバイダが不可の側（理由は `hardshell_watch_ai_unavailable{provider,reason}`）。決定表の助言と検知は動き続ける。

### HardshellAIMonthlyBudgetExhausted

- **意味**: プロバイダの月次上限を使い切った。翌月 1 日（UTC）まで新しい判定はしない（台帳の回答の再生は続く）。検知・共有・通知は止まらない。
- **診断**:
  ```bash
  jq .ai /var/lib/hardshell-shared/version.json
  pq 'hardshell_watch_ai_calls_total'
  pq 'hardshell_watch_ai_deferred_cases'
  ```
- **原因**: ケースの急増、判定済みケースの再判定（モデル・`cache_revision`・入力形式の変更）、上限が需要より小さい。
- **修正**: bot は使用量の推移と原因を報告する。待てば翌月に戻る。`policy.json` の上限を変えるのは Shugo（`calls`・`input_tokens`・`output_tokens` を日次と月次でそろえる。bot は変えない）。
- **Tier**: 0 / 0–2
- **誤検知**: なし（月末まで鳴り続けるのは仕様）。月末に近ければ待つ判断でよい。

### HardshellAIDailyBudgetShort

- **意味**: プロバイダの日次上限を 3 日続けて使い切った。新しいケースの AI 助言が 1 日以上待たされている。1 日だけの消化では鳴らない。
- **診断**:
  ```bash
  pq 'hardshell_watch_ai_unavailable{reason="daily_budget_exhausted"}'
  pq 'hardshell_watch_ai_deferred_cases'
  pq 'increase(hardshell_watch_ai_calls_total[3d])'
  ```
- **原因**: ケースの継続的な増加、キャッシュキーが変わる入力の揺れ（再判定）、日次上限が需要より小さい。
- **修正**: bot は呼び出し数とキャッシュ再生数（`hardshell_watch_ai_run_events`）を見て原因を報告し、実装が原因なら PR。上限の変更は Shugo。
- **Tier**: 0 / 0–2
- **誤検知**: 大きなスキャン対象の追加直後は一時的に消化が続く。消化が 1 日でも無ければ解消する。

### HardshellSharedStale

- **意味**: `/var/lib/hardshell-shared` の `early-warning.json`（2 時間超）、`daily-latest.json`（30 時間超）または `weekly-latest.json`（8 日超）が更新されていない。bot と RSI score report はこのコピーを読むので、検知が動いていても古い結果を見る。ラベル `file` でどちらか分かる。
- **診断**:
  ```bash
  jq '{watch, ai, shared_files, share_results}' /var/lib/hardshell-shared/version.json
  pq 'time() - hardshell_shared_file_timestamp'
  pq 'time() - hardshell_watch_last_run_timestamp'
  ```
  `watch.share_decision` が `skip` なら、watch が exit 0 / 2 / 3 以外（exit 1・シグナル・タイムアウト）で終わっている。`publish` で `share_results` が `ok` なのに古いなら、元の `build/early-warning.json` または `reports/{daily,weekly}-*.json` 自体が古い（daily / weekly は `HardshellScanStale` も見る）。`share_results` が `skipped` なら理由（`too_large` など）がそのまま原因。
- **原因**: watch が exit 1 で落ち続けている（`journalctl` は Shugo）、daily / weekly スキャンが走っていない、ファイルが `HARDSHELL_SHARE_MAX_BYTES` 超過、共有ヘルパ（`/usr/local/libexec/hardshell/share-report`）が古くて exit 3 を公開しない（2026-12-03〜05 の事故。`operations/grant-orca-readonly.sh` で再導入が必要）。
- **修正**: ヘルパ・drop-in の再導入（`sudo operations/grant-orca-readonly.sh`、`daemon-reload`）と `journalctl -u hardshell-watch.service -n 50` は Shugo。watch の失敗原因が実装なら bot が PR。
- **Tier**: 0 / 2
- **誤検知**: Pushgateway を再作成して永続化が無いと系列が消えるだけで発火はしない（古い値が残る場合のみ発火）。daily は元レポートの mtime で判定するため、cron の daily が 30 時間止まると `HardshellScanStale` と同時に出る。

### HardshellExecutorWheelDrift

- **意味**: ジョブ・イベントコア・opsd が動かす `/opt/hardshell-executor/venv` のコードが、本番ツリーの HEAD より 24 時間以上古い（`src/` か `pyproject.toml` に差がある）か、入っている commit が分からない。merge 済みの修正が実際には動いていない。
- **診断**:
  ```bash
  jq '.executor_wheel, .git_commit, .git_branch, .git_dirty' /var/lib/hardshell-shared/version.json
  pq 'hardshell_executor_wheel_code_drift'
  hardshell ops verbs | jq '.["install-wheel"]'
  ```
  `drift_reason` が `code_changed` なら更新漏れ。`not_recorded` / `commit_unknown` は手で `--source-commit` 無しに入れた（または受領書が無い）venv、`commit_not_in_tree` はツリーに無い commit から入れた venv。
- **原因**: venv を更新する経路が `install-wheel` か手作業しかない（`hardshell-auto-sync` はツリーだけ進める）。`install-wheel` が拒否・失敗している（ツリーが dirty / main 以外 / `origin/main` に無い、PyPI 障害で `build_failed`）。
- **自動修復**: `hardshell-autoremediate.timer` がメトリクスが 1 になった時点で `install-wheel` を本番 commit ごとに 1 回だけ依頼する（`ops-request-queue.md` 4.7）。このアラートが出たなら、それが失敗・拒否されたか、依頼できていない（Stop Switch、ツリーが dirty / main 以外、timer 停止）。報告は `/var/lib/hardshell-autoremediate/reports/`。
- **修正**: 原因を直してから、bot が `hardshell ops request install-wheel --reason … --ref …` を依頼し、結果の `REPORT` 行（`git_commit`・`wheel_sha256`・`stage`）を確認する。`refused` ならツリーの状態を直すのは Shugo（Tier 2 のまま）。手で入れる場合は `docs/ops/ops-request-queue.md` 4.8 のロールバック手順と同じコマンドに `--source-commit` を付ける。
- **Tier**: 0 / 1
- **誤検知**: docs・tests だけの commit では発火しない。受領書の導入前（この PR の適用前）の venv は `not_recorded` で 24 時間後に発火する。初回の `install-wheel` で消える。

### HardshellFeedGaps

- **意味**: 公式ベンダーフィードの取得失敗が 1 時間続いている。そのベンダーのアドバイザリは照合されていない。
- **診断**:
  ```bash
  jq '.feed_gaps' /var/lib/hardshell-shared/early-warning.json
  jq '.source_requests' /var/lib/hardshell-shared/early-warning.json
  pq 'hardshell_watch_feed_gaps_total'
  ```
- **原因**: ベンダー側の障害・URL/形式変更、送信元 IP のレート制限、VPS の外向き通信障害。
- **修正**: 形式・URL 変更ならパーサ修正 PR（bot）→ マージ後 `hardshell-ops sync-hardshell`（あらもと）。一時障害なら待つ。
- **Tier**: 0 / 0–1
- **誤検知**: ベンダーの短時間メンテナンス（`for: 1h` で大半は吸収）。

### HardshellCoverageGapsGrowing

- **意味**: 検証できない資産が 24 時間前より増えた。
- **診断**:
  ```bash
  jq '.coverage_gaps[] | {asset_id, reason, priority, blocks_status}' /var/lib/hardshell-shared/early-warning.json
  jq '[.coverage_gaps[] | .reason] | group_by(.) | map({reason: .[0], n: length})' /var/lib/hardshell-shared/early-warning.json
  pq 'hardshell_watch_coverage_gaps_total - hardshell_watch_coverage_gaps_total offset 1d'
  ```
- **原因**: Coolify 再作成で nginx が古いタグに戻った（`coolify_recreate_*`）、新しいコンテナの追加（PHP シグナルがあるのに `php` が応答しない等）。
- **修正**: `weekly-ops.md` の残債レビュー手順でトリアージ（bot）。タグ固定は `nginx-upgrade.md#coolify-pin`（Shugo、Coolify UI）。誤判定なら config の除外を PR（bot）。
- **Tier**: 0 / 0–2
- **誤検知**: 新しい内部専用コンテナの追加（`priority:"low"`, `blocks_status:false`）でも件数は増える。

### HardshellScanStale

- **意味**: daily（26h 超）または weekly（8 日超）のスキャン結果が Pushgateway に届いていない。ラベル `mode` でどちらか分かる。
- **診断**:
  ```bash
  jq '{shared_files, report_sources, share_results}' /var/lib/hardshell-shared/version.json
  jq '{timestamp, status, scanner_status}' /var/lib/hardshell-shared/daily-latest.json
  pq 'time() - hardshell_scan_timestamp'
  ```
- **原因**: root cron の `bin/scan.sh` エントリ欠落・失敗、スキャン中の `/tmp` 枯渇（trivy-image）、`bin/metrics.sh` の push 失敗。
- **修正**: `sudo crontab -l` と `bin/scan.sh` の再実行は Shugo。
- **Tier**: 0 / 2
- **誤検知**: weekly の初回実行前（系列が無いと発火しない）。手動の `hardshell scan` は push しないので解消しない。

### HardshellScannerFailed

- **意味**: 最新の daily / weekly スキャンでスキャナが失敗し（`scanner_ok == 0`）、そのスキャナの検出がレポートに無い（`status=="partial"`）。ラベル `mode` と `scanner` で特定する。
- **診断**:
  ```bash
  jq '{timestamp, status, scanner_status}' /var/lib/hardshell-shared/daily-latest.json
  jq '.scanner_evidence | to_entries[] | select(.value.failure) | {scanner: .key, failure: .value.failure, returncode: .value.returncode, retried: .value.retried, stderr_tail: .value.stderr_tail}' /var/lib/hardshell-shared/daily-latest.json
  pq 'hardshell_scanner_ok == 0'
  ```
- **原因**: trivy が実行中に消えたファイルで walk を中断（`lstat … no such file or directory`。1 回再実行しても同じファイルが消えた場合）、タイムアウト、DB 取得失敗、スキャナ未導入（`unavailable`）。
- **修正**: 原因をレポートで確認し、skip 対象の追加や設定修正は bot が PR。次の成功スキャンで自動解消する。再実行（`bin/scan.sh`）は Shugo。
- **Tier**: 0 / 0–2
- **誤検知**: スキャン中の一過性エラーは再実行 1 回で救済済みなので、鳴った時点で 2 回連続の失敗。weekly だけの `trivy-image` / `lynis` は weekly 実行後にのみ系列が出る。

### HardshellNewCriticalFindings

- **意味**: daily スキャンに、前回の daily に無かった critical の指紋（`id | affected | version | 修復単位のルート | image`）がある。件数の純増ではないので、解消と新規が同数でも鳴る。値は次のスキャンまで保持され、翌日の daily で消える。
- **診断**:
  ```bash
  jq '{prev_report, baseline_ok, counts, new_clusters: .new_clusters[:10]}' /var/lib/hardshell-shared/daily-delta-latest.json
  jq -r '.new_findings[] | select(.severity=="critical") | [.id, .affected, .current_version, .cluster] | @tsv' /var/lib/hardshell-shared/daily-delta-latest.json
  pq 'hardshell_new_findings{mode="daily"}'
  ```
- **原因**: 新しい CVE の公開・スキャナ DB の更新、パッケージやイメージの導入、既知の CVE を含む新しい場所（新しい worktree・runner の新しい externals など。`new_clusters` に出る）。
- **修正**: bot が cluster 単位でトリアージし、Linear `AOI` に記録。修正（パッケージ更新・古いディレクトリの削除）はプレイブック経由で Shugo、他プロダクトの依存はオーナーへ依頼。
- **Tier**: 0 / 0–2
- **誤検知**: worktree の作成など、既知の脆弱性が新しい場所に複製されただけのとき（`new_clusters` を見れば分かる）。前回スキャンでスキャナが失敗していた場合は鳴らない（`HardshellDeltaBaselineMissing`）。

### HardshellDeltaBaselineMissing

- **意味**: daily の差分を前回レポートと比較できなかった（`hardshell_delta_baseline_ok == 0`）。新規 finding の検知が止まっている。
- **診断**:
  ```bash
  jq '{current_report, prev_report, baseline_reason}' /var/lib/hardshell-shared/daily-delta-latest.json
  ls -lt /home/shugo/hardshell/reports/ | head
  jq '.scanner_status' /var/lib/hardshell-shared/daily-latest.json
  ```
- **原因**: 前回の daily が無い（初回・90 日の自動削除）、壊れている、前回はスキャナが失敗していた（`previous_report_partial:<scanner>`）、`hardshell delta` の失敗。
- **修正**: 前回が部分失敗なら次の正常な daily で自然に消える。`hardshell delta` の失敗は bot が PR。スキャンの再実行は Shugo。
- **Tier**: 0 / 0–2
- **誤検知**: 前日がスキャナの一過性失敗だった翌日（意図どおり。全件が新規に見えるのを防いでいる）。

### HardshellNewKEV

- **意味**: CISA KEV（悪用確認済み）に該当する finding が前日より増えた。最優先。
- **診断**:
  ```bash
  jq '.findings[] | select(.in_cisa_kev) | {id, affected, current_version, fixed_version, location, scanner}' /var/lib/hardshell-shared/daily-latest.json
  pq 'hardshell_kev_count{mode="daily"} - hardshell_kev_count{mode="daily"} offset 1d'
  jq '.cases[] | select(.status=="actionable" or .status=="potentially_affected") | {asset_id, advisory_id}' /var/lib/hardshell-shared/early-warning.json
  ```
- **原因**: KEV カタログへの追加（既存 CVE の格上げ）、新規パッケージの導入。
- **修正**: bot が公開面かどうか・修正版の有無を整理し、承認待ちサマリを Orca Item（`Needs you`）に出す。適用は Shugo（プレイブック）。
- **Tier**: 0 / 2
- **誤検知**: 前日スキャンが部分失敗で件数が少なかった場合。公開面に無いパッケージ（ビルド時のみ等）は実リスクが低いが、アラートは区別しない。

### HardshellNewHighEPSS

- **意味**: EPSS >= 0.7 の finding が前日より増えた。
- **診断**:
  ```bash
  jq '.findings[] | select((.epss_score // 0) >= 0.7) | {id, affected, epss_score, location}' /var/lib/hardshell-shared/daily-latest.json
  pq 'hardshell_epss_high_count{mode="daily"} - hardshell_epss_high_count{mode="daily"} offset 1d'
  jq '{timestamp, status}' /var/lib/hardshell-shared/daily-latest.json
  ```
- **原因**: EPSS スコアの日次更新、新規 finding。
- **修正**: bot がトリアージして Linear へ記録。修正はプレイブック経由で Shugo。
- **Tier**: 0 / 0–2
- **誤検知**: EPSS は毎日変動するので、0.7 前後を行き来する CVE で鳴る。

### HardshellScheduleStale

- **意味**: event core（`hardshell-events.timer`、1 分ごと）か HardShell ジョブタイマー（`hardshell-job-<task>.timer`）が、予定間隔の 1.5 倍 + 10 分のあいだ成功していない（`task` ラベル）。`event-core` ならアラートのルーティングと事後確認が止まっている。ジョブなら feedback / 証拠パック / スコア / リリース準備のどれかが止まっている。
- **診断**:
  ```bash
  systemctl list-timers 'hardshell-*' --all --no-pager
  hardshell events status
  pq 'hardshell_job_last_exit_code{job="hardshell_jobs"} or hardshell_job_stop_switch{job="hardshell_jobs"}'
  ```
- **原因**: ① Stop Switch（`/etc/aoifuture/hardshell-ops.STOP`）が ON（`hardshell_job_stop_switch == 1`、exit 4）② ジョブのスクリプトが失敗（exit 1。`hardshell jobs list` の `last_exit`）③ ジョブ用クローン `/var/lib/hardshell-jobs/checkout` が汚れていて同期を拒否 ④ タイマーが disable された ⑤ Pushgateway 停止で push だけ失敗。
- **修正**: ① 意図した停止なら待つ。解除は Shugo。② ③ は bot が原因を調べて PR、クローンの掃除や `journalctl -u hardshell-job@<task>` は Shugo sudo。④ `sudo operations/install-hardshell-events.sh --enable --data-dir …` を Shugo が再実行。⑤ は `hardshell-ops apply-compose aoi-system`（あらもと）。
- **Tier**: 0 / 0–2
- **誤検知**: タイマーを一度も動かしていない task は系列が無いので鳴らない（逆に、無効化した task の古い系列が Pushgateway に残ると鳴り続ける。無効化時は `--disable` が系列を消す）。

### HardshellEventNotifyFailing

- **意味**: event core の外部通知（リトライ後の失敗・新規 critical・慢性化・承認待ち）が 30 分以上送れていない。`kind="failing"` は受け手がエラーを返し続けている、`kind="sink_misconfigured"` は通知設定を拒否した。Alertmanager から Discord への通知は別系統で生きている。
- **診断**:
  ```bash
  hardshell events status
  ls -l /etc/hardshell-events/
  pq 'hardshell_events_outbox{job="hardshell_jobs"}'
  ```
- **原因**: 受け手（Orca の常設 webhook automation）の停止・URL の変更、署名鍵の不一致（受け手が 401）、`/etc/hardshell-events/notify-*` の欠落・権限・読めない内容、スキーム（https 以外、または loopback 以外の http）の誤り。
- **修正**: `notify-url` / `notify-key` / `notify-deny-terms` は秘密情報なので Shugo が直す（root:root 0600、`sudoedit`）。受け手側の再設定も Shugo。bot は値を見ない。
- **Tier**: 0 / 2
- **誤検知**: 受け手の一時障害は再送（1〜60 分のバックオフ）で解消すれば 30 分以内に消える。

### HostHealthPushStale

- **意味**: host-health 収集器が 5 分以上 push していない。`host_health_alerts` の他のアラートはすべて盲目。
- **診断**:
  ```bash
  systemctl list-timers hardshell-host-health.timer --all --no-pager
  systemctl status hardshell-host-health.timer hardshell-host-health.service --no-pager
  curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9091/-/healthy
  ```
- **journal を読めないとき**（orca-control）: 復旧後に Prometheus（`http://127.0.0.1:9099`）で、止まった区間の直後の run の `host_health_run_duration_seconds` / `host_health_step_duration_seconds{step}` / `host_health_last_start_timestamp_seconds` を見る。duration が長ければ最大の `step` が遅い呼び出し、duration が通常で start だけ遅ければ run が始まらなかった（timer / systemd / 前の run の残り）。他 job の `push_time_seconds` が止まっていなければ Pushgateway・ネットワークではない。
- **原因**: timer 停止、Pushgateway 停止（`push to ... failed`）、スクリプトの root 所有コピーの欠落、収集器の外部呼び出し（`df` / `systemctl` / `docker` / `ss`）のハング（各 10 秒・run 全体 22 秒で打ち切る。それでも終了しない D 状態のプロセスは unit に残り、`TimeoutStartSec=30` + `TimeoutStopSec=10` 後まで次の run が始まらない）。
- **修正**: Pushgateway なら `hardshell-ops apply-compose aoi-system`（あらもと）。timer / コピーは `sudo systemctl restart hardshell-host-health.timer` か `apply-monitoring.sh --apply`（Shugo）。
- **Tier**: 0 / 1–2
- **誤検知**: Pushgateway 再作成直後（次の 60 秒周期で解消、`for: 2m`）。

### HostHealthDockerUnreadable

- **意味**: 収集器が Docker を読めない（`host_health_docker_readable == 0` が 15 分）。この間 `ContainerDown` と `ContainerUnhealthy` は盲目（系列が消えるので鳴らない）。`docker_snapshot` ステージの時間切れ（遅いだけ）は 0 にせず系列ごと出さないので、ここには入らない（[HostHealthStageTimingOut](#hosthealthstagetimingout)）。2026-12-23 の 10 回の発報はこの区別が無かったための誤報。
- **診断**:
  ```bash
  id <収集器ユーザー>                      # docker グループに入っているか
  docker ps --format '{{.Names}}'          # 収集器ユーザーのシェルで実行（権限エラー・timeout を確認）
  systemctl status hardshell-host-health --no-pager
  ```
- **原因**: `docker.service` の停止、収集器ユーザーの docker グループ喪失・ソケット権限の変更、`docker ps` / `docker inspect` のエラー終了。
- **修正**: docker.service が止まっていれば復旧（`SystemdUnitInactive` も出る）。権限は収集器ユーザーを docker グループへ戻す（Shugo）。復旧後は次の 60 秒サイクルで解消する。
- **Tier**: 0 / 2
- **誤検知**: Docker 再起動直後の一時的な失敗（`for: 15m` で吸収）。

### HostHealthStageTimingOut

- **意味**: 収集器の並行ステージ（ラベル `step`: `docker_snapshot` / `rootfs` / `units` / `auto_sync`）が 15 分間、毎回予算（`HOST_HEALTH_STAGE_BUDGET`、既定 12 秒）を使い切った。その系列は push されない。`docker_snapshot` なら `ContainerDown` / `ContainerUnhealthy`、`units` なら `SystemdUnitInactive` が盲目。`listeners` は [HostHealthListenerDataMissing](#hosthealthlistenerdatamissing) が受け持つ。
- **診断**:
  ```bash
  pq 'host_health_step_duration_seconds'
  pq 'host_load1'
  systemctl show hardshell-host-health.service -p CPUQuotaPerSecUSec -p CPUUsageNSec
  ```
- **原因**: 呼び出し先が遅い（Docker デーモンの応答遅延、D-Bus の詰まり）、unit の `CPUQuota` に対して run の CPU が多すぎる（2026-12-23: `CPUQuota=10%` と 50 ms ごとの poll ループで stage が CPU 待ちになり、run の半分で時間切れ。poll を廃止し 25% に上げた）、ホストの CPU 飽和。
- **修正**: 呼び出しを軽くする・予算を見直す PR（bot、Tier 0）→ 反映は `apply-monitoring`（opsd / Shugo）。Docker デーモン自体の不調は Shugo。1 回だけの時間切れは `host_health_step_timed_out{step}` に出るだけで鳴らない。
- **Tier**: 0 / 2
- **誤検知**: 長い高負荷（大きなビルド・スキャン）の間。負荷が下がって次の run が予算内に収まれば解消する。

### HostHealthListenerDataMissing

- **意味**: 3 回続けて（60 秒周期で `for: 2m`）`host_public_listener` のデータが無い（`host_health_listener_data_missing == 1`）。公開ポートの検知（`PublicListenerNew` / `PublicListenerUnexpected`）が欠けている。
- **診断**:
  ```bash
  pq 'host_health_listeners_readable'
  pq 'host_health_step_timed_out{step="listeners"}'
  ss -ltnHp | head -5
  ```
- **原因**: `host_health_listeners_readable == 0` なら `ss` が失敗した（バイナリ・権限・netlink の制限）。`host_health_listeners_readable` が無く `host_health_step_timed_out{step="listeners"} == 1` なら時間切れ（[HostHealthStageTimingOut](#hosthealthstagetimingout) と同じ原因）。
- **修正**: 欠けている間は `ss -ltnp` を手で見て公開ポートを確認する（bot）。収集器の修正は PR（bot、Tier 0）→ 反映は `apply-monitoring`（opsd / Shugo）。
- **Tier**: 0 / 2
- **誤検知**: 1〜2 回だけの欠落は鳴らない。Pushgateway が止まっている間は値が古いまま残るので `HostHealthPushStale` を先に見る。

### HardshellAutoSyncAborting

- **意味**: `hardshell-auto-sync.service`（10 分ごと）の失敗が 30 分以上続いている。本番ツリーが古いコミットに固定され、マージ済みの修正が配備されない。検知は動き続ける。
- **診断**:
  ```bash
  systemctl show hardshell-auto-sync.service -p Result -p ExecMainStatus
  tail -n 5 /var/log/aoifuture/hardshell-ops.log
  jq '{git_commit, git_dirty, git_dirty_files}' /var/lib/hardshell-shared/version.json
  ```
- **原因**: exit 2 `ABORT_DIRTY_WORKTREE`（本番ツリーに未コミットの変更。未追跡ファイルだけでも中断するが `git_dirty_files` には出ない）、exit 3 `ABORT_UNMERGED_BRANCH`、exit 4 配備後の確認失敗でロールバック、その他は `git fetch` の失敗やタイムアウト。Stop Switch（exit 78）は成功扱いで鳴らない。
- **修正**: bot は中断理由とファイル名を報告する（中身は読まない・変えない）。Shugo が `sudo -u shugo git -C /home/shugo/hardshell status` と `diff --stat` で確認し、必要なものは PR にしてから片付ける。確認前に破棄しない。
- **Tier**: 0 / 2
- **誤検知**: 本番ツリーで意図的に作業している間は鳴る。作業後に tree が戻れば次の実行で解消する。

### OrcaServerCgroupUnreadable

- **意味**: 収集器が `orca-server.service` の cgroup を読めず、`OrcaServer*` が発火できない。
- **診断**:
  ```bash
  systemctl status orca-server.service --no-pager
  ls /sys/fs/cgroup/system.slice/orca-server.service/ | head
  pq 'systemd_unit_active{unit="orca-server.service"}'
  ```
- **原因**: orca-server.service の停止（`SystemdUnitInactive` も出る）、cgroup パスの変更（unit 名・slice の変更）。
- **修正**: service 停止なら [SystemdUnitInactive](#systemdunitinactive)。パス変更なら収集器の `HOST_HEALTH_CGROUP_DIR` を PR（bot）→ 反映は Shugo。
- **Tier**: 0 / 2
- **誤検知**: orca-server の再起動中（`for: 10m` で通常は吸収）。

### OrcaServerTasksNearLimit

- **意味**: orca-server.service のタスク数が TasksMax の 80%（warning）/ 95%（critical）を超えた。上限で fork/clone が EAGAIN になる。
- **診断**:
  ```bash
  pq 'orca_server_pids_current / orca_server_pids_max'
  systemctl status orca-server.service --no-pager | head -40
  systemctl show orca-server.service -p TasksCurrent -p TasksMax
  ```
- **原因**: 暴走したエージェント（ループでの子プロセス生成）、閉じられないターミナルの蓄積、正当な並列負荷の増加。
- **修正**: 不要なセッションを Orca で閉じる（bot）。TasksMax の引き上げ（drop-in）は Shugo。
- **Tier**: 0 / 0–2
- **誤検知**: 大規模ワークフローの一時的な並列実行（`for: 5m` を超えて続く場合は本物）。

### OrcaServerTasksLimitHit

- **意味**: 直近 10 分に TasksMax で fork/clone が実際に拒否された。
- **診断**:
  ```bash
  pq 'increase(orca_server_pids_events_max_total[1h])'
  systemctl show orca-server.service -p TasksCurrent -p TasksMax
  systemctl status orca-server.service --no-pager | head -40
  ```
- **原因**: [OrcaServerTasksNearLimit](#orcaservertasksnearlimit) と同じ。
- **修正**: 同上。TasksMax の引き上げは Shugo。
- **Tier**: 0 / 2
- **誤検知**: なし（カウンタが実際に増えたときだけ鳴る）。

### OrcaServerMemoryNearLimit

- **意味**: anon メモリが MemoryMax の 85% を超えた。MemoryMax でサービス内 OOM kill が起きる。
- **診断**:
  ```bash
  pq 'orca_server_memory_anon_bytes / orca_server_memory_max_bytes'
  systemctl show orca-server.service -p MemoryCurrent -p MemoryHigh -p MemoryMax
  ps -o pid,rss,etime,args --sort=-rss -u orca-control | head -15
  ```
- **原因**: 開きっぱなしの Orca ターミナル、巨大なエージェントプロセス、メモリリーク。
- **修正**: アイドルなセッションを閉じる（bot）。MemoryMax の引き上げは Shugo。
- **Tier**: 0 / 0–2
- **誤検知**: MemoryMax が `max` のときは `+Inf` なので発火しない（逆に検知漏れになる）。

### OrcaServerOOMKill

- **意味**: カーネルが orca-server.service 内のプロセスを OOM kill した。
- **診断**:
  ```bash
  pq 'increase(orca_server_memory_events_oom_kill_total[1h])'
  systemctl status orca-server.service --no-pager | head -20
  ps -o pid,rss,etime,args --sort=-rss -u orca-control | head -15
  ```
- **原因**: MemoryMax 到達（[OrcaServerMemoryNearLimit](#orcaservermemorynearlimit) の先）。
- **修正**: `sudo journalctl -k | grep -i oom` で kill されたプロセスを特定（Shugo）。MemoryMax の見直しは Shugo、セッション整理は bot。
- **Tier**: 0 / 2
- **誤検知**: なし。

### OrcaServerMemoryNearHigh

- **意味**: anon メモリが MemoryHigh の 90% を超えた。超えるとカーネルがサービス内でスロットリングを始める。
- **診断**:
  ```bash
  pq 'orca_server_memory_anon_bytes / orca_server_memory_high_bytes'
  pq 'orca_session_reaper_terminals'
  ps -o pid,rss,etime,args --sort=-rss -u orca-control | head -15
  ```
- **原因**: 開きっぱなしの Orca ターミナル（主因）、reaper の停止。
- **修正**: 不要なセッションを閉じる（bot）。reaper 停止なら [OrcaSessionReaperStale](#orcasessionreaperstale)。
- **Tier**: 0 / 0
- **誤検知**: 大きなビルド・テストの一時的な実行（`for: 10m`）。

### OrcaServerMemoryThrottled

- **意味**: 直近 10 分に MemoryHigh でスロットリングされた。
- **診断**:
  ```bash
  pq 'increase(orca_server_memory_events_high_total[1h])'
  pq '{__name__=~"orca_server_memory_(current|anon|file|shmem|kernel|sock)_bytes"}'
  pq 'orca_session_reaper_terminals'
  ```
- **履歴で中身を見る**: 発報時刻の前後を Prometheus の range query（Grafana Explore）で見る。`memory.current` の内訳は `orca_server_memory_anon_bytes`（プロセスのヒープ・回収不可）、`_file_bytes`（page cache、回収可能）、`_shmem_bytes`（tmpfs / 共有メモリ、swap 無しでは回収不可）、`_kernel_bytes`（slab・スタック・ページテーブル）、`_sock_bytes`。anon が MemoryHigh に迫っていればセッション・エージェントの増加、file が大きく anon が低ければビルドやログ読みによる page cache で、スロットリングは回収で収まる（実害は小さい）。shmem / kernel の増加は tmpfs への書き込みやプロセス・スレッドの急増を疑う。
- **原因**: [OrcaServerMemoryNearHigh](#orcaservermemorynearhigh) と同じ。page cache（file）だけで MemoryHigh を超えた場合もカウンタは増える。
- **修正**: 同上（bot がセッション整理）。
- **Tier**: 0 / 0
- **誤検知**: 短いバーストでも 1 回カウンタが増えれば鳴る。繰り返さなければ様子見でよい。

### OrcaSessionsHigh

- **意味**: reaper 実行後も 12 を超えるターミナルが 30 分残っている。
- **診断**:
  ```bash
  pq 'orca_session_reaper_terminals'
  pq 'orca_session_reaper_close_failures'
  pq 'orca_session_reaper_oldest_age_seconds'
  ```
- **原因**: 保護対象（`security-check-vps`、`aoi-broadcasting`）のターミナルが多い、close の失敗、並列ワーカーの多用。
- **修正**: 不要なワーカー・ターミナルを閉じる（bot）。reaper の設定変更は orca-fleet 側の PR。
- **Tier**: 0 / 0
- **誤検知**: 意図的な多数並列実行（ワークフロー中）。

### OrcaSessionReaperCloseFailures

- **意味**: 直近の reaper 実行で close に失敗したターミナルがある。
- **診断**:
  ```bash
  pq 'orca_session_reaper_close_failures'
  systemctl status orca-session-reaper.service orca-server.service --no-pager
  pq 'orca_session_reaper_terminals'
  ```
- **原因**: orca-server の API 応答不良、ターミナルの状態不整合。
- **修正**: `sudo journalctl -u orca-session-reaper.service -n 50` で理由を確認（Shugo）。
- **Tier**: 0 / 2
- **誤検知**: orca-server の再起動と重なった 1 回限りの失敗。

### OrcaSessionReaperStale

- **意味**: reaper が 1 時間以上 push していない。古いセッションが閉じられずメモリが増え続ける。
- **診断**:
  ```bash
  systemctl list-timers orca-session-reaper.timer --all --no-pager
  systemctl status orca-session-reaper.timer orca-session-reaper.service --no-pager
  pq 'time() - orca_session_reaper_last_run_timestamp_seconds'
  ```
- **原因**: timer 停止、Pushgateway 停止、reaper の起動失敗。
- **修正**: timer の再起動・修正は Shugo。Pushgateway は `apply-compose aoi-system`（あらもと）。
- **Tier**: 0 / 1–2
- **誤検知**: Pushgateway 再作成で系列が消えた直後（次の reaper 実行 = 最大 15 分で解消）。

### HostRootDiskHigh

- **意味**: / の使用率が 85%（warning）/ 92%（critical）を超えた。埋まると Docker・Prometheus・journald が止まる。
- **診断**:
  ```bash
  df -h /
  docker system df
  pq 'host_rootfs_used_ratio'
  ```
- **原因**: Docker イメージ・ビルドキャッシュの蓄積、`/home/shugo/hardshell/reports` の古いレポート（daily 約 27 MB/日）、journal の肥大、trivy-image の一時 tar（`/tmp`、最大約 5 GB）。
- **修正**: `docker image prune` / `docker builder prune`、古いレポート削除、`journalctl --vacuum-size` はいずれも Shugo（削除は破壊的操作）。
- **Tier**: 0 / 2
- **誤検知**: weekly の trivy-image 実行中の一時 tar（スキャン終了で戻る）。

### HostOOMKill

- **意味**: 直近 15 分にホストのどこかでカーネルが OOM kill した（`increase(host_health_oom_kills_total[15m]) > 0`、元は `/proc/vmstat` の `oom_kill`）。グローバル OOM と各 cgroup の MemoryMax / コンテナの `mem_limit` による kill の両方を数える。orca-server.service 内なら `OrcaServerOOMKill`（critical）も同時に出る。2026-12-22〜23 に 1 件起きたが当時は無警報だった。
- **診断**:
  ```bash
  pq 'increase(host_health_oom_kills_total[1h])'
  docker ps -a --filter status=exited --format '{{.Names}}	{{.Status}}' | head
  docker inspect -f '{{.Name}} {{.State.OOMKilled}}' $(docker ps -aq) | grep -w true
  ```
- **原因**: コンテナの `mem_limit` 到達（`State.OOMKilled=true`）、orca-server.service の MemoryMax 到達、ホスト全体のメモリ枯渇（[HostMemoryAvailableLow](#hostmemoryavailablelow) も出る）。
- **修正**: kill されたプロセスは `sudo journalctl -k --since -1h | grep -iE 'oom|killed process'` で特定する（Shugo、bot は kernel log を読めない）。allowlist のコンテナなら `mem_limit` の PR → `apply-compose`（あらもと）。それ以外の制限変更は Shugo。
- **Tier**: 0 / 1–2
- **誤検知**: なし（カウンタが実際に増えたときだけ鳴る。再起動でのリセットは増加に数えない）。

### HostRebooted

- **意味**: ホストが 30 分以内に起動した（`time() - host_boot_time_seconds < 1800`）。計画した再起動でも鳴る。起動直後は全コンテナの `ContainerDown` が一斉に出て 15 分以内に解消するのが普通。
- **診断**:
  ```bash
  uptime -s
  last -x -n 4 reboot shutdown
  pq 'host_previous_shutdown_clean'
  ```
- **原因**: 計画した再起動 / kernel 更新、または電源断・panic・ハード reset（その場合は [HostUnexpectedReboot](#hostunexpectedreboot) も出る）。
- **修正**: なし（観察のみ）。全コンテナと `systemd_unit_active` が戻ったか、`HostHealthPushStale` が出ていないかを見る。
- **Tier**: 0
- **誤検知**: 計画した再起動で必ず鳴る（意図どおり）。

### HostUnexpectedReboot

- **意味**: 起動から 60 分以内で、wtmp に直前の shutdown 記録が無い（`host_previous_shutdown_clean == 0`）。電源断・panic・ハード reset の疑い。2026-12-30 10:26 JST の再起動は無警報で 21 時間誰も気付かなかった。
- **診断**:
  ```bash
  last -x -n 4 reboot shutdown
  pq 'time() - host_boot_time_seconds'
  docker ps -a --filter status=exited --format '{{.Names}}	{{.Status}}' | head
  ```
- **原因**: プロバイダ側のホスト障害・migration、電源断、kernel panic / watchdog reset、OOM 後の hang。前回 boot の末尾は `journalctl -b -1 -n 50 --no-pager` に残る（system journal は Shugo sudo）。
- **修正**: 原因の特定は Shugo（journal・プロバイダのコンソール/ステータス）。再起動後のサービスは `ContainerDown` / `SystemdUnitInactive` の復旧を確認する。コンテナの復旧は承認済みの経路（`restart-container` かプレイブック）のみ。
- **Tier**: 0 / 2
- **誤検知**: systemd が shutdown を記録できなかった正常再起動（`reboot -f`、wtmp の欠損）では鳴る可能性がある。逆に、shutdown 記録を残してから落ちた異常は検知できない（不明な場合は系列ごと出さないので鳴らない）。

### HostMemoryAvailableLow

- **意味**: ホスト全体の MemAvailable が 10% 未満。グローバル OOM killer が近い。
- **診断**:
  ```bash
  free -h
  docker stats --no-stream --format '{{.Name}}\t{{.MemUsage}}' | sort -k2 -h -r | head -15
  systemd-cgtop -m -n 1 --raw | head -20
  ```
- **原因**: メモリ制限の無いコンテナの増加、orca-server のセッション蓄積、Ollama などの大きなモデルのロード。
- **修正**: allowlist のサービス（`secfeed-autonomous-shadow` / `freshrss` / `umwelt-mvp` / `aoi-system`）の `mem_limit` 設定は PR → `apply-compose`（あらもと）。それ以外の停止・制限は Shugo。
- **Tier**: 0 / 1–2
- **誤検知**: 一時的なバッチ（`for: 10m`）。

### SystemdUnitInactive

- **意味**: 監視対象 unit（`orca-server.service`, `docker.service`, `hardshell-watch.timer`, `secfeed-monitor.timer`）が 5 分 active でない。ラベル `unit` を見る。意図して止めた unit は `/etc/hardshell/paused-units` にある間は鳴らない（下の「計画停止の記録」）。
- **診断**:
  ```bash
  systemctl status <unit> --no-pager
  systemctl list-timers --all --no-pager | grep -E 'hardshell|secfeed'
  systemctl is-enabled <unit>
  ```
- **原因**: 再起動後に enable されていない、起動失敗（設定・依存）、手動停止のまま。
- **修正**: `sudo journalctl -u <unit> -n 50` で理由を確認し、`sudo systemctl start <unit>`（Shugo）。
- **Tier**: 0 / 2
- **計画停止の記録**: 意図した停止は root 所有・mode 0644 の `/etc/hardshell/paused-units`（1 行 1 unit、`#` 以降はコメント、ファイルが無くてもよい）に unit を書くことで記録する。`echo 'secfeed-monitor.timer  # 2026-12-04 定期ジョブ停止' | sudo tee -a /etc/hardshell/paused-units`（Shugo）。収集器が次の 60 秒サイクルで `systemd_unit_paused{unit} 1` を push し、アラートは消える（silence 不要）。unit を再開したら行を削除する（残すと本当に落ちても鳴らない）。bot はこのファイルを書かない。root 以外の所有、または group/world 書き込み可だと収集器は無視する（`ignoring ...: not root-owned or writable by others`）。作成時は `sudo install -m 0644 -o root -g root`。
- **誤検知**: 計画停止は上の記録で除外する。記録が無い手動停止は誤検知ではなく「記録漏れ」: Shugo に paused-units への追記を頼む。

### PublicListenerNew

- **意味**: 非 loopback・非 Tailscale・非プライベートのアドレスで listen している TCP ポートが、24 時間前にはなかった（allowlist の 22/80/443 を除く）。新しいポートが外から届く状態になった合図。ラベル `port` / `addr_scope`（`all` = 0.0.0.0/::、`public` = 個別の公開アドレス）/ `process`（`unknown` は root 所有で読めない）を見る。
- **診断**:
  ```bash
  ss -ltnp "sport = :<port>"
  docker ps --filter publish=<port> --format '{{.Names}}\t{{.Image}}\t{{.Ports}}'
  pq 'host_public_listener{port="<port>"}'
  ```
- **原因**: コンテナを `network_mode: host` や `ports: "<port>:..."`（0.0.0.0 公開）で起動した、socat/ncat などの中継（例: `supabase-proxy` が 15432 で外部 Postgres へ転送）、デバッグ用サービスの起動。DB・中継ポートは最も危険（認証なしでバックエンドに届く）。
- **修正**: 意図したものでなければ loopback / Tailscale にバインドし直す、またはコンテナを止める（`docker stop` / compose 変更は Shugo、Tier 2）。意図したものなら `PublicListenerUnexpected` の対応（allowlist）に進む。bot は `hardshell` の SYS-PORT-* 所見（DB・中継ポートは high）と突き合わせて Orca Item を出すところまで。
- **Tier**: 0 / 2
- **誤検知**: collector を入れて 24 時間以内（既存の listener がすべて新規に見える）、`ss` が一時的に読めなかった直後（`host_health_listeners_readable == 0` のとき系列が消えて戻るだけ）、コンテナ再作成でのプロセス名変化（`process` は照合に使わない）。

### PublicListenerUnexpected

- **意味**: 公開アドレスで listen しているポートが **期待する公開ポートの allowlist（22, 80, 443）にない**状態が 30 分続いた。`PublicListenerNew` と違い、24 時間以上前からあるポート（3080 / 8081 / 8890 など）も拾う。
- **診断**:
  ```bash
  ss -ltnp "sport = :<port>"
  docker ps --filter publish=<port> --format '{{.Names}}\t{{.Image}}\t{{.Ports}}'
  pq 'host_public_listener{port!~"22|80|443"}'
  ```
- **原因**: 既存サービスが 0.0.0.0 で公開されている（Docker の `ports:` / host ネットワーク）、socat/ncat/SOCKS の中継、DB ポートの公開。
- **修正**: 第一選択は loopback / Tailscale へのバインド変更（Shugo、Tier 2）。外部に公開する必要があるポートだけ allowlist に足す。
  - **期待する公開ポートの allowlist**: `22, 80, 443`。`operations/monitoring/rules/host-alerts.yml` の `PublicListenerNew` / `PublicListenerUnexpected` の `port!~"22|80|443"` に同じ正規表現が 2 か所ある（片方だけ変えるとテスト `test_listener_alerts_share_one_allowlist_of_22_80_443` が落ちる）。
  - **変更方法**: **オーナー（Shugo）の判断**。bot は「ポート・プロセス・公開する理由・代替（Tailscale / リバースプロキシ）」を Orca Item（`Needs you`）で出すだけで、勝手に allowlist を広げない。承認後に両方の正規表現を変える PR（Tier 0）を作り、マージ後に `apply-monitoring.sh --merge` でルールを反映する。DB・中継ポート（5432, 15432, 3306, 6379, 27017, 9200, 11211）は allowlist に入れず、公開自体をやめる。
- **Tier**: 0 / 2
- **誤検知**: 計画した一時公開（silence を付けて期限を決める）。

### HighMemoryUsage

- **意味**: メモリ上限のあるコンテナの working set が上限の 90% を 5 分超えた。
- **診断**:
  ```bash
  pq 'container_memory_working_set_bytes{name=~".+"} / container_spec_memory_limit_bytes{name=~".+"} > 0.7'
  docker stats --no-stream <name>
  docker inspect -f '{{.HostConfig.Memory}} {{.State.OOMKilled}} {{.RestartCount}}' <name>
  ```
- **原因**: バッチのバースト、上限が実需に対して小さい、リーク。
- **修正**: allowlist のサービスなら `mem_limit` を上げる PR → `hardshell-ops apply-compose <svc>`（あらもと）。それ以外のコンテナは Shugo（プレイブック経由）。
- **Tier**: 0 / 1–2
- **誤検知**: secfeed-autonomous-shadow のようなバッチの定期的なピーク（working set 基準に変えて大きく減った）。

### ContainerCPUSaturated

- **意味**: CPU 上限のあるコンテナが、自分の上限（`container_spec_cpu_quota / container_spec_cpu_period`）の 90% 超を 15 分以上使っている（CFS スロットル中）。2026-12-13 に `HighCPUUsage` から分割した。
- **診断**:
  ```bash
  pq 'rate(container_cpu_usage_seconds_total{name="<name>"}[5m]) / on(name) group_left() (container_spec_cpu_quota{name="<name>"} / container_spec_cpu_period{name="<name>"})'
  docker stats --no-stream <name>
  docker top <name> -o pid,etime,pcpu,args
  ```
- **原因**: コンテナ内の再起動ループ（2026-12 の postiz: pm2 の orchestrator が `EADDRINUSE` で 30 秒ごとに再起動し、4.5 日張り付いた）、暴走プロセス、上限が実需に対して小さい。
- **修正**: ループや孤児プロセスなら**コンテナ単位**で再起動する。コンテナ内の pm2 などを単体で restart しない。
  postiz はオーナー承認済みの ops queue verb `restart-container`（AppRestartLoop で自動実行、#109）が受け持つ。
  それ以外のコンテナは承認済みプレイブック（`operations/playbooks/`）の手順に従って Shugo が行う。Coolify UI を
  プレイブック外の独立した復旧経路として使わない。上限不足ならオーナーと上限の見直しを相談する。
- **Tier**: 0 / 1–2
- **誤検知**: 上限の小さいコンテナでの長いバッチ（15 分超）。15 分未満のバースト（secfeed のフィード取得 約 8 分）は鳴らない。

### ContainerCPUHeavyUnlimited

- **意味**: CPU 上限のないコンテナ（`container_spec_cpu_quota` が無い）が 2 コア超（ホスト 8 コアの 25%）を 15 分以上使っている。
- **診断**:
  ```bash
  pq 'rate(container_cpu_usage_seconds_total{name="<name>"}[5m])[2h:1m]'
  docker stats --no-stream <name>
  docker inspect -f '{{.Config.Image}} {{.HostConfig.NanoCpus}} {{.State.StartedAt}}' <name>
  ```
- **原因**: バッチの非効率（例: pgvector で seq scan の N+1 ループ）、ビルド、暴走プロセス。
- **修正**: 他プロダクトのコンテナなら所有者へ依頼する（クエリ・インデックス・CPU 上限の設定）。HardShell からは変更しない。
- **Tier**: 0 / 2
- **誤検知**: 15 分を超える正当なバッチ（weekly スキャン、LLM 推論）。pgvector の毎時バースト（数分）は鳴らない。

### ContainerCPUChronic

- **意味**: コンテナの 6 時間平均が 0.75 コアを超えた。上限の大小に関係なく、静かに続く負荷を拾う。履歴の無い時間は 0 として数える。
- **診断**:
  ```bash
  pq 'sum_over_time(rate(container_cpu_usage_seconds_total{name="<name>"}[5m])[6h:5m]) / 72'
  pq 'rate(container_cpu_usage_seconds_total{name="<name>"}[5m])[1d:30m]'
  docker inspect -f '{{.RestartCount}} {{.State.StartedAt}}' <name>
  ```
- **原因**: コンテナ内の再起動ループ（pm2 など）、ポーリングの暴走、恒常的な負荷の増加。
- **修正**: ループならコンテナ単位で再起動する（Shugo、プレイブック経由。pm2 単体の restart はしない）。恒常的な負荷なら所有者と上限・構成を見直す。
- **Tier**: 0 / 1–2
- **誤検知**: 常時重いのが正常なコンテナ（LLM 推論サーバなど）。その場合はルールに除外を足す PR を出す。

### ScrapeTargetDown

- **意味**: Prometheus のスクレイプ対象（`aoi-orchestrator`, `cadvisor`, `prometheus`, `pushgateway`, `task-api`）が 2 分応答しない。ラベル `job` / `instance` を見る。
- **診断**:
  ```bash
  curl -s http://127.0.0.1:9099/api/v1/targets?state=active | jq -r '.data.activeTargets[] | "\(.labels.job)\t\(.health)\t\(.lastError)"'
  docker ps -a --format '{{.Names}}\t{{.Status}}' | grep -E 'orchestrator|cadvisor|pushgateway|task-api|prometheus'
  docker inspect -f '{{.State.Status}} {{.State.ExitCode}} {{.RestartCount}}' <container>
  ```
- **原因**: コンテナの停止・再起動ループ、Docker ネットワークの変更。
- **修正**: aoi-system のコンテナなら `hardshell-ops apply-compose aoi-system`（あらもと）。それ以外は Shugo。
- **Tier**: 0 / 1–2
- **誤検知**: `pushgateway` / `cadvisor` が落ちると、それに依存する他のアラート（`HardshellWatchStale` など）も連鎖して鳴る。まずこれを直す。

### SlowAPIResponses

- **意味**: `http_request_duration_seconds` の P95 が 2 秒を超えた（現状 `task-api` のみが出している）。
- **診断**:
  ```bash
  pq 'histogram_quantile(0.95, sum by (le, job) (rate(http_request_duration_seconds_bucket[5m])))'
  pq 'sum by (job) (rate(http_requests_total[5m]))'
  docker stats --no-stream task-api
  ```
- **原因**: DB の遅延、CPU 飽和、外部 API の遅延。
- **修正**: アプリ側の担当（Shugo）。
- **Tier**: 0 / 2
- **誤検知**: リクエストがほぼ無いときは少数の遅いリクエストで P95 が跳ねる。ルールは `job` で集約していないので、ラベルごとに別アラートになる。

### HighErrorRate

- **意味**: job 単位で集約した 5xx の割合（5xx / 全リクエスト、5 分平均）が 5% を超えた（現状 `task-api`）。
  リクエストが 0.1 req/s（5 分で 30 件）未満の job は判定しない。
- **診断**:
  ```bash
  pq 'sum by (job) (rate(http_requests_total{status_code=~"5.."}[5m])) / sum by (job) (rate(http_requests_total[5m]))'
  docker ps --format '{{.Names}}\t{{.Status}}' | grep task-api
  docker logs --since 15m --tail 50 task-api
  ```
- **原因**: デプロイ不良、DB / 依存サービスの停止。
- **修正**: aoi-system のコンテナ再作成は `hardshell-ops apply-compose aoi-system`（あらもと）。アプリ修正は担当者。
- **Tier**: 0 / 1–2
- **誤検知**: 低トラフィックの job では数件の 5xx でも割合が跳ねるので、0.1 req/s 未満は判定しない（その間の 5xx は鳴らない。`docker logs` で見る）。
  2026-11-29 までの live の式は同じラベル（`status_code` を含む）の系列同士を割っていたため、5xx が 1 件でもあれば 100% になっていた。`sum by (job)` で集約する形に修正済み。

### ContainerDown

- **意味**: 動いているべきコンテナを cadvisor が 60 秒以上見ていない状態が 5 分続いた。ラベル `name` を見る。「動いているべき」は `host_container_expected{name}`（`docker ps -a` で restart policy が `no` 以外、または compose / Coolify ラベル付き。収集器が push）。使い捨ての `docker run --rm`（乱数名・policy もラベルも無い）と、再デプロイで置き換わった旧名（`docker rm` 済み、または同じ `<id>` の `<id>-<YYYYMMDDTHHMMSS>` が動いている旧 Coolify コンテナ）では鳴らない。
- **診断**:
  ```bash
  docker ps -a --filter name=<name> --format '{{.Names}}\t{{.Status}}\t{{.Image}}'
  docker inspect -f '{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}} {{.RestartCount}}' <name>
  docker logs --tail 50 <name>
  ```
- **原因**: クラッシュ、OOM kill、手動停止（`docker stop`）、再起動ループ。収集器が docker を読めないと（`host_health_docker_readable == 0`）gauge が消えてこのアラートは鳴らなくなる（`HostHealthPushStale` が鳴るのは収集器自体が止まったとき）。
- **修正**: allowlist のサービスなら `hardshell-ops apply-compose <svc>`（あらもと）。それ以外・公開面は Shugo（プレイブック経由）。意図して止めたコンテナは `docker rm` する（gauge から消えて鳴らなくなる）か、止めたままにするなら Shugo に判断を仰ぐ。
- **Tier**: 0 / 1–2
- **誤検知**: 再デプロイ・使い捨てジョブでは鳴らない設計。それでも鳴ったときは、`pq 'host_container_expected{name="<name>"}'` と `docker ps -a` で本当に止まっているかを確認する。`docker rm` したコンテナは、置き換えの有無にかかわらず鳴らない（意図した削除と区別できないため。消えたまま困るサービスは restart policy で `docker ps -a` に残る状態を見る）。

### ContainerUnhealthy

- **意味**: Docker の healthcheck が unhealthy のコンテナがある（3 分継続）。ラベル `name` を見る。メトリクスは `host-health-push.sh` が 60 秒ごとに `docker inspect` の `.State.Health.Status` を読んで push する `host_container_health{name,status}`。
- **診断**:
  ```bash
  docker ps --filter health=unhealthy --format '{{.Names}}\t{{.Status}}'
  docker inspect -f '{{json .State.Health}}' <name> | jq '.Log[-3:]'
  pq 'host_container_health{status!="healthy",status!="none"}'
  ```
- **原因**: アプリの異常、依存先（DB など）の停止、healthcheck コマンド自体の不備。
- **修正**: allowlist は `apply-compose`（あらもと）、他は Shugo。
- **Tier**: 0 / 1–2
- **誤検知**: healthcheck の `start_period` が短すぎるコンテナは起動直後に unhealthy になり得る（3 分以内に healthy に戻れば鳴らない）。収集器が docker を読めないと（`host_health_docker_readable == 0`）系列が消えてこのアラートは鳴らなくなる。収集器自体が止まった場合は `HostHealthPushStale` が鳴る。

### AppRestartLoop

- **意味**: コンテナ内の pm2 が同じアプリを直近 10 分で 4 回以上再起動した。ラベル `container` / `app` / `pm_id` を見る。
  コンテナ自体は `running` / `healthy` のままなので、ContainerDown・ContainerUnhealthy は鳴らない。
- **診断**（収集器の `--print` は app 名と回数だけを出す。pm2 の生出力 `pm2 jlist` / `pm2 env` / `pm2 show` は env＝秘密情報を含むので、表示・貼り付けしない）:
  ```bash
  pq 'increase(hardshell_app_restarts_total[10m])'
  bash operations/monitoring/app-restarts-push.sh --print
  docker logs --since 15m --tail 100 <container>
  ```
- **原因**: アプリのクラッシュ（依存先の停止、設定・シークレットの不整合、メモリ不足）。または pm2 単体の restart による
  孤児プロセス: postiz のイメージには `ps` が無く、pm2 の TreeKill が子プロセスを殺せない。2026-12-05 に bot が
  `pm2 restart orchestrator` を実行した結果、旧 node が :3002 を握ったまま残り、新しい orchestrator が `EADDRINUSE` で
  約 30 秒ごとに落ち続けた（4.5 日で 13,137 回、CPU 上限に張り付き）。
- **修正**: **pm2 単体（`pm2 restart` / `pm2 reload` / `pm2 kill`）は使わない。コンテナごと再起動する**
  （`docker restart <container>` 相当を承認済みの経路で。postiz は ops キュー verb `restart-container`（#109）、それ以外は
  `operations/playbooks/` のプレイブック。Coolify UI の Restart を独立した経路にしない）。再起動後 2 分、`restart_time` が増えないことを
  `pq 'hardshell_app_restarts_total'` で確認する。コンテナ再起動で止まらなければアプリ側の修正（担当者）。
- **Tier**: 0 / 2
- **誤検知**: デプロイ直後に意図して pm2 を数回再起動した場合。10 分で 3 回までは鳴らない。

### AppRestartProbeFailing

- **意味**: allowlist のコンテナ（`app-restarts-push.sh` の `APP_RESTARTS_CONTAINERS`、現状 postiz のみ）は稼働中だが、
  `pm2 jlist` が 15 分失敗し続けている。その間 AppRestartLoop は盲目。
- **診断**:
  ```bash
  pq 'hardshell_app_restarts_probe_ok'
  bash operations/monitoring/app-restarts-push.sh --print   # stderr に失敗理由
  docker ps --filter name=<container> --format '{{.Names}}\t{{.Status}}'
  ```
- **原因**: pm2 デーモンの停止（アプリも止まっている可能性が高い）、イメージ更新で pm2 が無くなった、docker exec の timeout（高負荷）。
- **修正**: pm2 デーモンが落ちているならコンテナごと再起動（AppRestartLoop と同じく pm2 単体は触らない）。
  イメージが pm2 を使わなくなったなら allowlist から外す PR（Tier 0）。
- **Tier**: 0 / 2
- **誤検知**: ホストの高負荷で 15 秒の timeout を超え続けた場合。

### AppRestartProbeStale

- **意味**: `hardshell-app-restarts.timer` の収集器が 5 分以上 push していない。
- **診断**:
  ```bash
  systemctl status hardshell-app-restarts.timer hardshell-app-restarts.service --no-pager
  systemctl list-timers hardshell-app-restarts.timer --no-pager
  pq 'time() - push_time_seconds{job="hardshell_app_restarts"}'
  ```
  `journalctl -u hardshell-app-restarts.service -n 20`（Shugo に依頼）
- **原因**: timer 停止、未インストール（`apply-monitoring.sh --apply` 前）、Pushgateway 停止（ScrapeTargetDown も鳴る）。
- **修正**: `apply-monitoring.sh --apply`（ops queue の `apply-monitoring` verb または Shugo sudo）で再導入・起動。
- **Tier**: 0 / 1–2
- **誤検知**: 導入前（系列なし）は `absent()` で鳴る。導入と同時にルールを反映すること。

## 3. エスカレーション

> **DECIDED – Shugo 2026-11-29**: SLA は下記のとおり。エスカレーション先は **Orca Item（`Needs you`）のみ**。
> Discord DM は使わず、Alertmanager の receiver も変えない（critical → `discord-critical` 1 時間ごと、
> warning → `discord-warning` 4 時間ごとの現行設定のまま）。

### 定義

- **ack（受領）**: 対応者が「見た・誰が持つ」を残すこと。Discord の該当通知へのリアクション（👀）＋一言、
  または Orca Item / Linear `AOI` へのコメント。bot が ack した場合も、修正に Tier 2 が要るなら Shugo への Item が必要。
- **resolve（解消）**: アラートが resolved になる、または原因が分かっていて期限付き silence（コメントに Item / Issue の URL）を付けた状態。

### critical

| 時点（発火から） | 起きること | 担当 |
|---|---|---|
| 0 | Discord `discord-critical`（以後 1 時間ごとに再通知。現行どおり） | Alertmanager |
| 〜30 分 | `hardshell-alert-triage`（§4）が診断コマンドを実行し、結果・SLA 期限・ランブックの節・修正案を Orca Item（`Needs you`）1 件にまとめる | bot（Tier 0） |
| **2 時間** | **ack の期限**（08:00–23:00 JST の発火）。夜間（23:00–08:00 JST）の発火は **10:00 JST** まで | Shugo（Tier 2 が要る場合）/ bot（Tier 0–1 で直せる場合） |
| **24 時間** | **resolve の期限**。過ぎたら「直す」か「ルール・閾値を直す PR」のどちらかを Shugo が選ぶ Tier 2 Item にする | bot が起票 |

### warning

- **毎日 09:00 JST にレビュー**し、発火中の warning を一覧して Linear `AOI` に記録する（bot が一覧、Shugo が判断）。bot が Tier 0–1 で直せるものはその日のうちに直す。
- 24 時間以上鳴り続ける warning は `weekly-ops.md` の「アラート健全性」の対象。**72 時間を超えたら慢性化**として、critical と同じく「直す / ルールを直す」の Tier 2 Item にする。
- warning では Orca Item を自動で作らない（`hardshell-alert-triage` は critical だけを見る）。

### 誰も ack しない場合

1. 発火から 30 分以内: `hardshell-alert-triage` が Orca Item を `Needs you` で作る。これが唯一のエスカレーション先。
2. ack 期限（2 時間 / 夜間は 10:00 JST）を過ぎても Item は `Needs you` のまま残る。Discord DM・Alertmanager の receiver 追加はしない。
3. 24 時間: Item に「慢性化」と書き、ルール見直し（閾値・`for`・severity の変更、または廃止）の PR を bot が用意する。鳴り続けるアラートは誰も読まなくなるので、放置は許さない。
4. silence は Shugo が Alertmanager UI で付ける（期限 24 時間以内・コメントに Item の URL 必須）。bot は silence を作らない。
5. 一度 resolved になって再発火した critical は、新しい `activeAt` で新しい Item になる（§4 の precheck）。

11/26 のインシデントにこれを当てはめると、発火から 30 分以内に Orca Item が `Needs you` で立ち、
ack 期限（夜間発火なら 11/26 10:00 JST）を過ぎても残り続け、24 時間でルール・drop-in の見直し Item ができていたことになる。

### 決定事項（Shugo 2026-11-29）

1. エスカレーションの通知先: **Orca Item（`Needs you`）のみ**。Discord DM なし、Alertmanager の receiver 変更なし。
2. critical の ack 期限: **2 時間**（08:00–23:00 JST の発火）。夜間の発火は **10:00 JST まで**。
3. 未 ack の追加エスカレーション: なし（Item が `Needs you` のまま残ることがエスカレーション）。
4. critical の resolve 期限: **24 時間**。warning の慢性化しきい値: **72 時間**。
5. warning の日次レビュー: **09:00 JST**（bot が一覧・Shugo が判断）。
6. 自動チェック `hardshell-alert-triage` を導入する（§4）。

## 4. オーナーシップ

### 持ち主

- Discord チャンネルは通知の窓口のまま（Alertmanager 設定は変えない）。**critical の持ち主は Orca Item**（`Needs you`）で、
  `hardshell-alert-triage` が作り、Shugo が ack・判断する。warning は 09:00 JST の日次レビューで扱う。
- bot（`Security check VPS`）は Discord を読まない。見るのは `GET http://127.0.0.1:9099/api/v1/alerts`（Prometheus、`activeAt` 付き）と
  `GET http://127.0.0.1:9093/api/v2/alerts`（Alertmanager、silence / inhibit の状態付き）。
- 既存の Orca automation（`hardshell-actionable-review`、`hardshell-ops-monitor`）は early-warning と watch の健全性を見る。
  11/26 の `HardshellWatchStale` が bot から見えていなかった穴は、下の `hardshell-alert-triage` が埋める。

### 自動アラートチェック `hardshell-alert-triage`

> **DECIDED – Shugo 2026-11-29**（実装: 本節のファイル）

| 部品 | パス | 内容 |
|---|---|---|
| precheck（30 分ごと、orca-control、root 不要） | `operations/automations/precheck-critical-alerts.sh` | `GET /api/v1/alerts` → `state=firing` かつ `severity=critical` で **発火から 15 分以上経った**新しいものがあれば exit 0、無ければ exit 1。対応済みの alert が resolved になったときも exit 0（Item を閉じるため） |
| 実行（Sonnet） | `operations/automations/hardshell-alert-triage.prompt.md` | `pending.json` の各アラートについて本ページの診断を実行する。自然に解消する・既知の無害な原因なら Item を作らず 1 行のメモだけ残す。**Shugo の作業か判断が要るときだけ** Orca Item を **1 実行 1 件** `Needs you` で作る。resolved になった alert の Item は `orca bot item done` で閉じる |
| テスト | `tests/test_precheck_critical_alerts.py` | fake `curl` でフィクスチャを返し、新規 / 同一 / 再発火 / warning のみ / 15 分未満 / resolved / 到達不能カウンタを確認 |

**precheck の判定**（最終行に `precheck: decision=<run|skip> reason=<...>` を出す）:

- `reason=new_critical`（exit 0）: firing の critical のうち、`seen.json` に無いもの、または `activeAt` が変わったもの（再発火）が 1 件以上。
  それらを `pending.json` に書いてから `seen.json` に記録する。
- `reason=resolved`（exit 0）: `seen.json` にあった critical が resolved になった。`pending.json` の `resolved[]` を agent に渡し、
  その alert で起票した Item を閉じさせる（新規 critical が同時にあれば `reason=new_critical resolved=N`）。
- `reason=waiting_min_age`（exit 1）: firing の critical はあるが、いずれも `activeAt` から 15 分（`HARDSHELL_ALERT_TRIAGE_MIN_AGE_SECONDS`、既定 900）に達していない。
  自然に解消する flap はここで止まり、agent は起動せず `seen.json` にも載らない（15 分を超えたあとの最初の実行で新規として拾う）。
  `activeAt` は rule が最初に成立した時刻なので、rule の `for:` の待ち時間を含む（`for: 5m` の alert は発火して約 10 分で対象になる）。
- `reason=nothing_new`（exit 1）: 新しい critical が無い（warning・`pending` 状態のアラートは対象外）。
- `reason=prometheus_unreachable`: curl 失敗または応答が壊れている。連続 3 回目（約 90 分）だけ exit 0 で
  `pending.json` を `{"prometheus_unreachable": true, ...}` にし、「監視が止まっている」Item を作らせる。1〜2 回目と 4 回目以降は exit 1（1 回の停止で 1 件）。
  取得に成功するとカウンタは消える。
- `reason=precheck_error`（exit 1）: precheck 自体の異常終了。pending.json 無しで LLM を 30 分ごとに起動しないためにスキップ扱い。
  この行は Orca の automation ログに残る。

**state dir**: `${XDG_STATE_HOME:-$HOME/.local/state}/hardshell-alert-triage/`（orca-control なら
`/var/lib/orca-control/.local/state/hardshell-alert-triage/`、mode 700）。`HARDSHELL_ALERT_TRIAGE_STATE_DIR` で上書き可。

| ファイル | 中身 |
|---|---|
| `seen.json` | いま firing で 15 分以上経った critical: キー（`alertname` を含むラベルをソートした JSON）→ `{alertname, activeAt}`。resolved になったものは次の実行で消えるので、後の再発火は新規として拾う |
| `pending.json` | 直近の exit 0 で agent に渡した内容（`alerts[]` に `labels`・`annotations`・`activeAt`・`value`・`refired`、`resolved[]` に閉じる対象の `alertname`・`labels`・`activeAt`） |
| `unreachable.count` | Prometheus に届かなかった連続回数 |

**リセット**: `rm -r /var/lib/orca-control/.local/state/hardshell-alert-triage`（orca-control で実行）。
次の実行で、いま firing の critical がすべて新規として 1 件の Item にまとめて起票される。1 つだけ再通知させたいときは
`seen.json` からそのキーを消す（`jq 'with_entries(select(.value.alertname != "<name>"))'` で書き戻す）。

**環境変数**: `HARDSHELL_PROMETHEUS_URL`（既定 `http://127.0.0.1:9099`）、`HARDSHELL_ALERT_TRIAGE_UNREACHABLE_RUNS`（既定 3）、
`HARDSHELL_ALERT_TRIAGE_MIN_AGE_SECONDS`（既定 900。0 で待ちなし）。

**Needs-you にする条件**: Shugo の作業か判断が要るときだけ。診断で自然に解消する・ランブックの既知の無害な原因と分かった場合は Item を作らず、
bot のチャット結果に 1 行の静かなメモを残す。Item には Shugo に必要な作業を具体的に書き、bot 側の選択肢を先に置く。

**しないこと**: 修復、silence の作成、Alertmanager 設定の変更、Discord への送信、`/home/shugo` の読み取り、
Item の削除（resolved になった alert の Item を閉じるのは bot の仕事: `orca bot item done <n> --note "<1 行>"`）。
