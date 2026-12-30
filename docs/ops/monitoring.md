# 監視とアラート（Prometheus / Alertmanager / Discord）

VPS 上の既存スタック（`task-prometheus` 127.0.0.1:9099、Alertmanager 127.0.0.1:9093、
Pushgateway 127.0.0.1:9091、Grafana、cadvisor）に対する HardShell 側のルールと収集器。
ファイルはすべて `operations/monitoring/` にある。

| ファイル | 役割 |
|---|---|
| `host-health-push.sh` | ホスト・`orca-server.service`・コンテナの healthcheck 状態を 60 秒ごとに Pushgateway へ PUT（job `host_health`） |
| `hardshell-host-health.service` / `.timer` | 上記を `User=orca-control`・ハードニング付きで 60 秒ごとに実行 |
| `rules/hardshell-alerts.yml` | `hardshell_alerts` グループ（既存グループを置換） |
| `rules/host-alerts.yml` | `host_health_alerts` グループ（追加） |
| `rules/resource-alerts.yml` | `resource_alerts` グループ（aoi-system の既存グループを置換。HighMemoryUsage を working set 基準に） |
| `rules/container-alerts.yml` | `container_alerts` グループ（aoi-system の既存グループを置換。ContainerUnhealthy を `host_container_health` 基準に） |
| `rules/app-alerts.yml` | `app_alerts` グループ（aoi-system の既存グループを置換。発火し得ない DBConnectionPoolHigh / RedisMemoryHigh を削除） |
| `rules/tests/*.test.yml` | `promtool test rules` の単体テスト |
| `apply-monitoring.sh` | オーナーが sudo で実行するインストーラ（既定は dry-run） |
| `merge-alert-groups.py` | `--merge` 時に aoi-system のアラートファイルへグループを統合 |

アラートを受けたときの対応手順（診断コマンド・修正の実行者・Tier・誤検知）とエスカレーションは
[`runbook-alerts.md`](runbook-alerts.md) にまとめてある（全グループの全アラート）。

監視データをもとにした検知・報告の採点と改善の仕様（段階0、仕様のみ）は
[`../rsi/security-check-vps.md`](../rsi/security-check-vps.md)。

## 通知先（Discord）

Alertmanager は `severity` ラベルだけでルーティングする。これ以外の値は Discord に届かない。

| severity | receiver | 再通知 |
|---|---|---|
| `critical` | `discord-critical` | 1 時間ごと |
| `warning` | `discord-warning` | 4 時間ごと |

ここにあるアラートはすべて `critical` か `warning` で、`summary` と、何をすればよいかと
このページへのリンクを書いた `description` を持つ（`tests/test_monitoring_rules.py` で強制）。
例外は `ContainerDown` / `ScrapeTargetDown` / `SlowAPIResponses` で、
`ContainerDown` 以外の annotation は aoi-system の live の文言のまま（テストで固定）。`ContainerDown` は
2026-12-04 に絞り込んだ（下の [ContainerDown](#containerdown)）。

## 何を監視しているか

| 対象 | メトリクス | 出どころ |
|---|---|---|
| hardshell watch（25 分ごと） | `hardshell_watch_last_run_timestamp`, `hardshell_watch_cases_total{status}`（`actionable` / `potentially_affected` / `needs_evidence` / `not_affected`。`not_affected` はディストリ版 nginx で trivy-image が修正済みと示した case: `weekly-ops.md` の `embedded_distro` 判定）, `hardshell_watch_feed_gaps_total`, `hardshell_watch_coverage_gaps_total`, `hardshell_watch_discord_failures` | `src/hardshell/watch_metrics.py`（job `hardshell_watch`） |
| スキャン（daily 06:00 / weekly 日曜 07:00） | `hardshell_findings_total{severity}`, `hardshell_kev_count`, `hardshell_epss_high_count`, `hardshell_scanner_findings_total{scanner}`（実行したスキャナは 0 件でも出る。`scanner="trivy"` はホスト rootfs、`scanner="trivy-image"` は稼働コンテナのイメージ、weekly のみ。`grype` は 2026-11-29 から定期スキャンでは回さないので系列も出ない）, `hardshell_trivy_image_images{state="total\|scanned\|skipped\|failed"}`（weekly のみ）, `hardshell_scan_timestamp`, 前回レポートとの差分 `hardshell_new_findings{severity}` / `hardshell_resolved_findings{severity}` / `hardshell_new_kev_findings` / `hardshell_new_clusters{severity}` / `hardshell_delta_baseline_ok`（`reports/delta/<report>.delta.json` から）（すべて `mode` ラベル付き） | `bin/metrics.sh`（job `hardshell`） |
| orca-server.service | `orca_server_pids_{current,max}`, `orca_server_pids_events_max_total`, `orca_server_memory_{current,anon,max,high}_bytes`, 内訳 `orca_server_memory_{file,shmem,kernel,sock}_bytes`（`memory.stat`）, `orca_server_memory_events_{high,max,oom,oom_kill,low}_total`, `host_health_orca_server_cgroup_readable` | `host-health-push.sh`（`/sys/fs/cgroup/system.slice/orca-server.service`） |
| ホスト | `host_rootfs_used_ratio`, `host_memory_available_ratio`, `host_load1`, `host_health_oom_kills_total`（`/proc/vmstat` の `oom_kill`、起動からの累計） | `host-health-push.sh`（`df`, `/proc`） |
| systemd unit | `systemd_unit_active{unit}`（`hardshell-watch.timer`, `secfeed-monitor.timer`, `orca-server.service`, `docker.service`） | `host-health-push.sh`（`systemctl is-active`。timer は待機中も `active`） |
| 公開 listener | `host_public_listener{port,proto,addr_scope,process}`（loopback・Tailscale・プライベート以外で listen する TCP ソケットごとに 1）, `host_health_listeners_readable`, `host_health_listener_data_missing`（その push に listener データが無ければ 1） | `host-health-push.sh`（`ss -ltnHp`、非 root、最大 200 件） |
| 動いているべきコンテナ | `host_container_expected{name}`（restart policy が `no` 以外、または compose / Coolify ラベル付き。停止中も含む） | `host-health-push.sh`（`docker ps -aq` と `docker inspect --format`。read-only） |
| 計画停止の unit | `systemd_unit_paused{unit}`（`/etc/hardshell/paused-units` の各行） | `host-health-push.sh`（ファイルが無ければ出さない） |
| コンテナの healthcheck | `host_container_health{name,status}`（稼働中コンテナごとに 1。`status` は `healthy` / `unhealthy` / `starting` / `none`＝healthcheck なし）, `host_health_docker_readable` | `host-health-push.sh`（`docker ps -q` と `docker inspect --format` の read-only 呼び出しのみ。各 10 秒の timeout、最大 200 コンテナ。時間切れの run は `host_health_docker_readable` を出さない） |
| 収集器の自己計測 | `host_health_last_start_timestamp_seconds`, `host_health_run_duration_seconds`, `host_health_step_duration_seconds{step}`, `host_health_step_timed_out{step}` | `host-health-push.sh`（run の開始時刻・収集時間・ステップ別の秒数） |
| 収集器自身 | `push_time_seconds{job="host_health"}` | Pushgateway が付与 |
| コンテナ内のプロセスマネージャ（pm2） | `hardshell_app_restarts_total{container,manager,app,pm_id}`（pm2 の `restart_time`。pm2 自体が再起動すると 0 に戻る counter）, `hardshell_app_restarts_probe_ok{container,manager}`, `push_time_seconds{job="hardshell_app_restarts"}` | `app-restarts-push.sh`（60 秒ごと。allowlist のコンテナ＝現状 `postiz-nklfpjy8ssp6du6itxinr4jd` にだけ固定コマンド `pm2 jlist` を exec し、出力は jq で name / pm_id / restart_time だけ抜く。env を含む生出力は保存もログ出力もしない） |
| コンテナ（制限付き） | `container_memory_working_set_bytes`, `container_spec_memory_limit_bytes`, `container_cpu_usage_seconds_total`, `container_spec_cpu_quota`（CPU 上限のあるコンテナだけが出す）, `container_spec_cpu_period` | cadvisor |
| コンテナの生存 | `container_last_seen` | cadvisor |
| アプリ | `up`, `http_request_duration_seconds_bucket`, `http_requests_total`（`task-api`） | Prometheus のスクレイプ |

### 廃止したアラート

`HardshellCriticalFindings` / `HardshellKEVExploit` / `HardshellHighEPSS` は件数の絶対値で
判定していた。本番は critical 約 376 件・KEV 7 件・EPSS-high 3〜8 件が恒常的にあるため常時発火し、
1 時間ごとに Discord を鳴らすだけで情報がなかった。24 時間前より増えたときだけ鳴る
`HardshellNewCriticalFindings` / `HardshellNewKEV` / `HardshellNewHighEPSS` に置き換えた。
件数そのものは Grafana と週次レビュー（`weekly-ops.md`）で見る。

### HighMemoryUsage の判定を working set に変更

aoi-system の `resource_alerts` にあった `HighMemoryUsage` は `container_memory_usage_bytes` で
判定していた。usage は page cache を含むため、secfeed-autonomous-shadow（上限 512 MiB）のバースト
（working set のピーク 498 MiB、平常時は約 110 MiB）のたびに、終わった後も page cache が残って
約 30 分発火し続けていた。page cache はカーネルが OOM kill の前に回収するので、OOM killer が見る
`container_memory_working_set_bytes` で判定するよう `rules/resource-alerts.yml` で置き換えた
（閾値 0.9・for 5m・warning は同じ）。`HighCPUUsage` は 2026-12-13 に 3 本へ分けた（次の節）。

### HighCPUUsage を 3 本に分割（2026-12-13）

aoi-system から引き継いだ `HighCPUUsage`（全コンテナ一律で 0.8 コア × 5 分）は、正常な負荷で
鳴り、本当の障害は偶然でしか拾えていなかった（調査: `soc-autoremediation-20261213` §1）。

- secfeed（上限 1 コア）は 6 時間ごとのフィード取得で約 8 分間 0.95 コアになり、7 日で 3 回鳴った。
- pgvector（future-search、上限なし）は毎時 2.4 コアのバーストが数分続き、そのたびに鳴った。
  8 コアのホストで上限なしのバッチが数分 2.5 コア使うのは健全な範囲。
- postiz は pm2 の再起動ループで 4.5 日間上限 1 コアに張り付いていた。上限がたまたま 0.8 に近かった
  から鳴っただけで、上限 4 コアのコンテナなら同じ障害でも鳴らなかった。

これを次の 3 本に置き換えた（すべて warning）。

| ルール | 対象 | 条件 |
|---|---|---|
| `ContainerCPUSaturated` | CPU 上限のあるコンテナ | 使用量 / 自分の上限（`quota / period`）> 0.9 が 15 分 |
| `ContainerCPUHeavyUnlimited` | CPU 上限のないコンテナ | 2 コア超（8 コアの 25%）が 15 分 |
| `ContainerCPUChronic` | すべて | 6 時間平均 > 0.75 コア（履歴が無い時間は 0 として数える） |

過去 7 日に当てはめると、postiz は Saturated と Chronic で鳴り、secfeed（8 分）と pgvector（15 分未満の
バースト、6 時間平均 約 0.5）は鳴らない。promtool テストに 3 件の再現データを入れてある。

### 発火し得ないルールの整理（app_alerts / container_alerts）

aoi-system の `app_alerts` / `container_alerts` には、どのスクレイプ対象も出していないメトリクスを使う
ルールが 3 つあった（2026-11-29）。両グループを `rules/app-alerts.yml` / `rules/container-alerts.yml` に
移して丸ごと置き換え、残りのルール（`ScrapeTargetDown`, `SlowAPIResponses`, `HighErrorRate`,
`ContainerDown`）は式・`for`・ラベル・annotation・グループの `interval: 30s` まで無変更で引き継いだ
（`ContainerDown` はその後 2026-12-04 に絞り込んだ）
（`HighErrorRate` の式はその後 job 単位の集約に修正した。下の [HighErrorRate](#higherrorrate)）。

- `ContainerUnhealthy`: cadvisor は `container_health_status` を出さない。`host-health-push.sh` が
  `docker inspect` の `.State.Health.Status` を `host_container_health{name,status}` として push し、
  `host_container_health{status="unhealthy"} == 1` が 3 分続いたら warning にした。収集器の unit は
  `SupplementaryGroups=docker`（orca-control は既に docker グループ）で、docker の呼び出しは `ps -q` と
  `inspect --format` のみ（テストで固定）。
- `DBConnectionPoolHigh`（`pg_stat_database_numbackends`）と `RedisMemoryHigh`
  （`redis_memory_used_bytes / redis_memory_max_bytes`）: postgres_exporter / redis_exporter が無いので削除した。
  exporter の追加は新しいコンテナの追加なので Tier 2（Shugo の判断）。経緯は
  [`runbook-alerts.md`](runbook-alerts.md#削除したアラート)。

## アラート一覧と対応

| アラート | 条件 | severity |
|---|---|---|
| HardshellWatchStale | `time() - hardshell_watch_last_run_timestamp > 5400`（または系列なし）5m | critical |
| HardshellActionableCase | `hardshell_watch_cases_total{status="actionable"} > 0` 1m | critical |
| HardshellDiscordNotifyFailing | `hardshell_watch_discord_failures > 0` 1m | warning |
| HardshellAIUnavailable | `hardshell_watch_ai_ready == 0` 2h（provider ごと。理由が日次・月次の予算消化のときは除く） | warning |
| HardshellAIMonthlyBudgetExhausted | `hardshell_watch_ai_unavailable{reason="monthly_budget_exhausted"} == 1` 2h | warning |
| HardshellAIDailyBudgetShort | 同じ指標の `daily_budget_exhausted` が 3 日連続 | warning |
| HardshellSharedStale | `hardshell_shared_file_timestamp` が `early-warning.json` で 2h 超、`daily-latest.json` で 30h 超（file ごと） | warning |
| HardshellExecutorWheelDrift | `hardshell_executor_wheel_code_drift == 1` 24h（venv のコードが本番ツリーより古い、または不明） | warning |
| HardshellFeedGaps | `hardshell_watch_feed_gaps_total > 0` 1h | warning |
| HardshellCoverageGapsGrowing | coverage gaps が 24h 前より多い 30m | warning |
| HardshellScanStale | daily > 26h / weekly > 8d（mode ごとに判定） | warning |
| HardshellScannerFailed | `hardshell_scanner_ok == 0`（最新スキャンで失敗したスキャナ。mode / scanner ごと） | warning |
| HardshellNewCriticalFindings | daily に前回レポートに無い critical の指紋がある（baseline あり） | warning |
| HardshellDeltaBaselineMissing | daily の前回レポートを比較に使えなかった（`hardshell_delta_baseline_ok == 0`） | warning |
| HardshellNewKEV | daily KEV 件数が 24h 前より多い | critical |
| HardshellNewHighEPSS | daily EPSS-high 件数が 24h 前より多い | warning |
| HardshellScheduleStale | `time() - hardshell_job_last_success_timestamp_seconds` が task ごとの `expected_interval * 1.5 + 600` 超 10m（event core と HardShell ジョブタイマー） | warning |
| HardshellEventNotifyFailing | `hardshell_events_outbox{kind=~"failing\|sink_misconfigured"} > 0` 30m | warning |
| HostHealthPushStale | `push_time_seconds{job="host_health"}` が 300s 超古い（または系列なし）2m | critical |
| HostHealthDockerUnreadable | `host_health_docker_readable == 0` 15m（ContainerDown / ContainerUnhealthy が盲目。時間切れは含まない） | warning |
| HostHealthStageTimingOut | `host_health_step_timed_out{step!="listeners"} == 1` 15m（ステージが毎回時間切れ） | warning |
| HostHealthListenerDataMissing | `host_health_listener_data_missing == 1` 2m（3 回続けて listener データなし） | warning |
| HardshellAutoSyncAborting | `sum_over_time(host_auto_sync_failed[15m]) > 0` 30m（自動同期の中断が続く） | warning |
| OrcaServerCgroupUnreadable | cgroup ファイルを読めない 10m | warning |
| OrcaServerTasksNearLimit | pids / TasksMax > 0.8 5m（warning）、> 0.95 1m（critical） | warning / critical |
| OrcaServerTasksLimitHit | `increase(orca_server_pids_events_max_total[10m]) > 0` | warning |
| OrcaServerMemoryNearLimit | anon / MemoryMax > 0.85 10m | warning |
| OrcaServerOOMKill | `increase(orca_server_memory_events_oom_kill_total[10m]) > 0` | critical |
| OrcaServerMemoryNearHigh | anon / MemoryHigh > 0.9 10m | warning |
| OrcaServerMemoryThrottled | `increase(orca_server_memory_events_high_total[10m]) > 0` | warning |
| OrcaSessionsHigh | `orca_session_reaper_terminals > 12` 30m | warning |
| OrcaSessionReaperCloseFailures | `orca_session_reaper_close_failures > 0` | warning |
| OrcaSessionReaperStale | 最終実行から 1 時間超、またはメトリクス欠落 5m | warning |
| HostRootDiskHigh | / 使用率 > 0.85 10m（warning）、> 0.92 5m（critical） | warning / critical |
| HostOOMKill | `increase(host_health_oom_kills_total[15m]) > 0`（ホストのどこかで OOM kill） | warning |
| HostRebooted | `time() - host_boot_time_seconds < 1800`（起動から 30 分間） | warning |
| HostUnexpectedReboot | 起動から 60 分間、かつ `host_previous_shutdown_clean == 0`（直前の shutdown 記録が無い） | critical |
| HostMemoryAvailableLow | MemAvailable / MemTotal < 0.10 10m | warning |
| SystemdUnitInactive | `systemd_unit_active == 0` 5m（service は critical、timer は warning） | critical / warning |
| PublicListenerNew | 24h 前にはなかった公開 listener（22/80/443 を除く）10m | warning |
| PublicListenerUnexpected | allowlist（22/80/443）外の公開 listener 30m | warning |
| HighMemoryUsage | working set / メモリ上限 > 0.9（上限ありのコンテナのみ）5m | warning |
| ContainerCPUSaturated | CPU 使用量 / 自分の CPU 上限 > 0.9（上限ありのコンテナのみ）15m | warning |
| ContainerCPUHeavyUnlimited | CPU 使用量 > 2 コア（上限なしのコンテナのみ）15m | warning |
| ContainerCPUChronic | 6 時間平均の CPU 使用量 > 0.75 コア | warning |
| ContainerDown | `host_container_expected` のコンテナを cadvisor が 60 秒超見ていない 5m（置き換え済みの旧名・使い捨てを除く） | critical |
| ContainerUnhealthy | `host_container_health{status="unhealthy"} == 1` 3m | warning |
| ScrapeTargetDown | `up == 0` 2m | critical |
| SlowAPIResponses | `http_request_duration_seconds` の P95 > 2s 5m | warning |
| HighErrorRate | job 単位の 5xx の割合 > 5%（0.1 req/s 以上の job のみ）5m | critical |
| AppRestartLoop | `increase(hardshell_app_restarts_total[10m]) > 3`（pm2 がアプリを 10 分で 4 回以上再起動。`for` なし） | critical |
| AppRestartProbeFailing | `hardshell_app_restarts_probe_ok == 0` 15m（稼働中なのに pm2 が応答しない） | warning |
| AppRestartProbeStale | `push_time_seconds{job="hardshell_app_restarts"}` が 300s 超古い（または系列なし）5m | warning |

### HardshellWatchStale

`hardshell-watch.timer` が 90 分（3 回分）報告していない。公式アドバイザリの照合が止まっている。

```bash
systemctl status hardshell-watch.timer hardshell-watch.service
journalctl -u hardshell-watch.service -n 50
```

`SystemdUnitInactive{unit="hardshell-watch.timer"}` も同時に出ていれば timer 停止、出ていなければ
サービスの失敗（タイムアウト・Pushgateway 到達不可）を疑う。

### HardshellActionableCase

公開資産が公式アドバイザリ対象のバージョンで動いている。`build/early-warning.json`
（orca-control からは `/var/lib/hardshell-shared/early-warning.json`）の `cases[] | select(.status=="actionable")`
を確認し、`operations/playbooks/` の該当プレイブックをオーナー承認のうえで実施する。
この Workspace から直接修復しない（`vps-guardian-runtime.md`）。

### HardshellDiscordNotifyFailing

watch 自身の Discord 通知（HIGH / digest）が失敗しているか webhook 未設定。Alertmanager 経由の
通知は別系統なので届いている。`jq .notification build/early-warning.json` と drop-in
`20-discord.conf` を確認する。

### HardshellAIUnavailable

AI（ローカル LLM と、有効にした場合の Haiku）の準備確認（`ai_readiness`）が、予算消化以外の理由で 2 時間続けて失敗している。AI は助言のみで、
検知・共有・通知には影響しない（watch は exit 3 で終わるが `early-warning.json` などは公開され、unit は
`SuccessExitStatus=2 3` なので failed にならない）。決定表の助言はモデルが全部不可でも付く。
止まるのは表で決まらない（`uncertain`）ケースへのモデルの助言だけ。理由は orca-control から読める。

```bash
jq .ai /var/lib/hardshell-shared/version.json
```

`providers.<llm|haiku>.reason` が原因。Haiku の主な値は `provider_key_missing` /
`price_quote_expired`、LLM の `local_model_unavailable` /
`invalid_local_model_config` が主な値。LLM は `docker ps` で `hardshell-llm` コンテナの状態を確認する。
Tier とコマンドは [`runbook-alerts.md`](runbook-alerts.md#hardshellaiunavailable)。

理由は `hardshell_watch_ai_unavailable{provider,reason}` にも出る（ready は `reason="none"` の 0。push は POST なので
全プロバイダの系列を毎回出して古い理由を残さない）。

### HardshellAIMonthlyBudgetExhausted

月次上限を使い切り、翌月 1 日（UTC）まで新しい判定をしない（キャッシュの再生は続く）。上限の変更はオーナー判断。
Tier とコマンドは [`runbook-alerts.md`](runbook-alerts.md#hardshellaimonthlybudgetexhausted)。

### HardshellAIDailyBudgetShort

日次上限の消化は通常の状態なので単独では通知しない（ダッシュボードの `hardshell_watch_ai_unavailable` で見る）。
3 日連続で使い切ったときだけ鳴る。`severity: info` にしないのは、Alertmanager が `critical` / `warning` 以外を
既定の receiver（`discord-critical`）へ送るため。
Tier とコマンドは [`runbook-alerts.md`](runbook-alerts.md#hardshellaidailybudgetshort)。

### HardshellSharedStale

`/var/lib/hardshell-shared` のコピーが古い。bot と RSI score report はこのコピーを読むので、検知自体が
動いていても古い結果を見ることになる（2026-12-03〜05 に exit 3 で公開が止まった事故）。共有ステップが
各 watch の後に `hardshell_shared_file_timestamp{file}`（共有ファイルの mtime = 元レポートの mtime）を
Pushgateway（job `hardshell_share`）へ push する。`early-warning.json` は 2h 超、`daily-latest.json` は
30h 超、`weekly-latest.json` は 8d 超で発火する。上限（`HARDSHELL_SHARE_MAX_BYTES`、既定 256 MiB）を
超えたレポートはコピーされないので、このアラートと `share_results` の `too_large` で分かる。

```bash
jq '{watch, ai, shared_files, share_results}' /var/lib/hardshell-shared/version.json
```

`watch.share_decision` が `skip` なら watch が exit 0/2/3 以外で終わっている（`watch.exit_status`）。
`publish` なのに古いなら、元の `build/early-warning.json` / `reports/daily-*.json` 自体が古い
（daily は `HardshellScanStale` も見る）。Tier とコマンドは
[`runbook-alerts.md`](runbook-alerts.md#hardshellsharedstale)。

### HardshellExecutorWheelDrift

ジョブ・イベントコア・opsd が動かす `/opt/hardshell-executor/venv` のコードが、本番ツリー `/home/shugo/hardshell` より
24 時間以上古い。`hardshell-auto-sync` はツリーしか進めないので、merge 済みの修正が実際には動いていない。share-report が
各 watch の後に `/opt/hardshell-executor/installed-wheel.json`（`install-hardshell-executor.sh` が書く）を読み、入っている
commit とツリーの HEAD の間で `src/` か `pyproject.toml` に差があれば `hardshell_executor_wheel_code_drift` を 1 にする
（docs・tests だけの変更は 0）。commit が記録されていない（手で `--source-commit` 無しに入れた、受領書が無い・読めない、
commit がツリーに無い）ときも 1。理由は `drift_reason`。

1 になると `hardshell-autoremediate.timer` が `install-wheel` を本番 commit ごとに 1 回だけ自動で依頼する
（[`ops-request-queue.md`](ops-request-queue.md) 4.7）。このアラートは、その実行が失敗したか依頼できなかったときに残る。

```bash
jq .executor_wheel /var/lib/hardshell-shared/version.json
hardshell ops request install-wheel --reason "venv lags the tree" --ref "HardshellExecutorWheelDrift"
```

`install-wheel` はツリーが `main`・変更なし・`origin/main` に含まれるときだけ動く（[`ops-request-queue.md`](ops-request-queue.md) 4.8）。
拒否されたら `reason` を見てツリーを直す（Tier 1、オーナー）。

### HardshellFeedGaps

公式ベンダーフィードの取得失敗が 1 時間続いている。そのベンダーのアドバイザリは照合されていない。
`jq .feed_gaps build/early-warning.json` で対象と理由を確認する。一時的なネットワーク障害なら次回で消える。

### HardshellCoverageGapsGrowing

検証できない資産が 24 時間前より増えた（例: Coolify 再作成で nginx が古いタグに戻った）。
`jq '.coverage_gaps' build/early-warning.json` で一覧し、`weekly-ops.md` の残債レビュー手順に従う。

inventory 収集が失敗した回（`feed_gaps` に `inventory_failed`、`coverage_gaps` キーなし）は
`hardshell_watch_coverage_gaps_total` を push しない。Pushgateway には直前に測れた値が残るので、
失敗回が 0 として記録され、翌日その時刻と比べて「増えた」と誤って鳴ることはない。

非 root の watch は `/proc/1/root` を読めないため、ファイル探索（`php_absence.look_for_php`）は
毎回最初で止まり、`host` の `php_runtime_unverified` が常に 1 件残る（`blocks_status: false`、
exit 2 にはならない）。これは定常値で、増減の原因ではない。

### HardshellScanStale

daily（26h 超）または weekly（8 日超）のスキャン結果が Pushgateway に届いていない。
mode ごとに括弧で独立判定しているので、ラベル `mode` を見ればどちらかわかる。root cron の
`bin/scan.sh` エントリと最新の `reports/<mode>-*.json` を確認する。

Pushgateway は永続化していないので、再起動（ホスト再起動を含む）で系列が消える。系列が無い間このアラートは鳴らないため、
`hardshell watch` が毎回、消えている `hardshell_scan_timestamp` と `hardshell_scanner_ok` を `reports/` の最新レポートから
戻す（`src/hardshell/scan_restore.py`）。時刻はレポート内の `timestamp` なので、古いスキャンは古いままでアラートが鳴る。
系列があるときは何も push しない（`bin/metrics.sh` と同じロックで排他）。件数系（`hardshell_findings_total` など）は戻さず、
次のスキャンで戻る。`Scan metrics not restored` / `restore skipped` は `journalctl -u hardshell-watch.service` で確認する。

### HardshellScannerFailed

最新の daily / weekly スキャンで、あるスキャナ（ラベル `scanner`）が失敗し、そのスキャナの検出結果がレポートに
入っていない（`status: partial`）。スキャン自体は metrics を push するので `HardshellScanStale` は鳴らない。
`bin/metrics.sh` が `scanner_status` から `hardshell_scanner_ok{scanner}` を 1（ok）/ 0（それ以外）で push し、
Pushgateway は最新実行の系列だけを持つので、次に成功したスキャンで自動的に解消する。
`jq '.scanner_evidence' /var/lib/hardshell-shared/daily-latest.json` で `failure` と伏字済み `stderr_tail` を確認する。
trivy の rootfs で実行中に消えるファイル（SQLite の `-shm` など）が原因の場合は、`*-shm` / `*-wal` / `*-journal` と
実行時ロック名を skip し、該当エラーのときだけ 1 回再実行する（`scanner_evidence.trivy` の `retried` と `first_error`）。
2 回目も失敗したときだけ `failed` になる。

`runtime-eol` は例外で、範囲の一部しか見られなかったとき（`failure: inventory_incomplete`）も `failed` になるが、
読めた binary の finding はレポートに残る。何が抜けたかは `scanner_evidence["runtime-eol"]` を見る:
`incomplete_roots`（探索が時間切れ）、`dropped_binaries` / `dropped_sample`（1000 件の上限超え）、
`not_fully_read`（`truncated`: 512 MiB を超える、`time_budget`: 読み取り全体の 600 秒超過、
`not_regular`: 探索後に FIFO や symlink へ差し替わった、`unreadable`: 読めない）。該当パスはどのローカルユーザーでも
作れるので、身に覚えのないファイルは所有者と中身を確認する。

### HardshellNewCriticalFindings

daily スキャンに、前回の daily レポートに無かった critical の finding がある。比較は件数ではなく
**指紋**で行う（2026-12-13 から）。指紋は `id | affected | current_version | 修復単位のルート | image`
の sha1 で、ルートは `node_modules` より前の場所（runner の `externals.<版>`、nvm の版、worktree、
アプリのディレクトリなど。`src/hardshell/clusters.py`）。同じ CVE でも新しい worktree に出れば新規に
なり、同じルートの中で場所が変わっただけなら新規にならない。

以前は「critical の件数が 24h 前より 10 件超増えた」で判定していたため、10 件解消して 10 件増えると
0 になって見逃し、Pushgateway の再起動で `offset 1d` の値が欠けると判定できなかった。

`bin/scan.sh` が前回の daily を `bin/metrics.sh` の第 3 引数に渡し、metrics.sh が
`hardshell delta`（`reports/delta/daily-<date>.delta.json`）の件数を push する。値は次のスキャンまで
変わらないので、アラートは新規がある日のあいだ鳴り、次の daily で消える。一覧は
`/var/lib/hardshell-shared/daily-delta-latest.json`（`new_findings` と `new_clusters`）。
`hardshell_new_clusters` は前回に 1 件も無かったルートの数（新しい worktree など）。

### HardshellDeltaBaselineMissing

daily の差分が計算できなかった（`hardshell_delta_baseline_ok == 0`）。前回のレポートが無い、
読めない、または今回 ok だったスキャナが前回は失敗していた（全件が新規に見えてしまう）。この間は
`HardshellNewCriticalFindings` を鳴らさない。理由は `daily-delta-latest.json` の `baseline_reason`。
次の正常な daily で消える。

### HardshellNewKEV

CISA KEV（悪用確認済み）に該当する finding が前日より増えた。最優先で確認する。

```bash
jq '.findings[] | select(.in_cisa_kev)' reports/daily-<date>.json
```

修正は `operations/playbooks/` 経由で計画する。

### HardshellNewHighEPSS

EPSS >= 0.7 の finding が前日より増えた。

```bash
jq '.findings[] | select((.epss_score // 0) >= 0.7)' reports/daily-<date>.json
```

### HardshellScheduleStale

event core（`hardshell-events.timer`、1 分ごと）か HardShell のジョブタイマー（`hardshell-job-<task>.timer`）が、
予定間隔の 1.5 倍 + 10 分のあいだ成功していない。`task` ラベルで対象が分かる。一度も成功していない task は初回実行時刻を
成功時刻として push するので、初回から失敗し続けても 1 間隔後に見える。Stop Switch
（`/etc/aoifuture/hardshell-ops.STOP`）が ON の間も成功しないので発火する（`hardshell_job_stop_switch == 1` で区別できる）。
タイマーを一度も動かしていない task は系列が無いので発火しない（有効化直後は `install-hardshell-events.sh --verify` で確認する）。
詳細: [`event-core.md`](event-core.md) §7。

```bash
systemctl list-timers 'hardshell-*' --all --no-pager
hardshell events status
pq 'hardshell_job_last_exit_code{job="hardshell_jobs"}'
```

### HardshellEventNotifyFailing

event core の外部通知（失敗・新規 critical・慢性化・承認待ち）が送れていない。`kind="failing"` は受け手が
エラーを返し続けている、`kind="sink_misconfigured"` は `/etc/hardshell-events/notify-*` の URL・署名鍵・deny 語を
event core が拒否した（値は表示しない）。通知はキューに残り、24 時間で破棄される。

### HostHealthPushStale

収集器のデッドマンスイッチ。これが出ている間は `host_health_alerts` の他のアラートはすべて盲目。

```bash
systemctl status hardshell-host-health.timer hardshell-host-health.service
journalctl -u hardshell-host-health.service -n 20
```

スクリプトは常に exit 0 で、失敗理由は journal に出る（`push to ... failed` なら Pushgateway 停止）。

journal を読めないときは Prometheus で収集器の自己計測を見る（push した最後の run の値。PUT は group を置換する）:

- `host_health_last_start_timestamp_seconds`: その run の開始時刻。`push_time_seconds` との差が `host_health_run_duration_seconds` より大きければ、run は遅かったのではなく **開始が遅れた**（timer / systemd 側、または前の run が unit に残っていた）。
- `host_health_run_duration_seconds`: 収集にかかった秒数（push は含まない）。通常は数秒（`df` / `systemctl` / `docker` / `ss` は並行実行）。予算 22 秒（`HOST_HEALTH_BUDGET`）に近ければ遅い run。
- `host_health_step_duration_seconds{step}`: `cgroup` / `rootfs` / `memory` / `load` / `vmstat` / `units` / `auto_sync` / `paused_units` / `docker_snapshot` / `containers` / `expected_containers` / `listeners` ごとの秒数。どの呼び出しが遅いかが分かる。`docker_snapshot` は `docker ps -aq` + `docker inspect` の 1 回分（`containers` と `expected_containers` はそれを読み分けるだけ）。
- `host_health_step_timed_out{step}`: 並行ステージ（`rootfs` / `units` / `auto_sync` / `docker_snapshot` / `listeners`）が自分の予算（`HOST_HEALTH_STAGE_BUDGET`、既定 12 秒）を使い切ったら 1。その系列は欠けるが、他のステージの結果はそのまま push される（run が `TimeoutStartSec` で殺されない）。並行数は `HOST_HEALTH_MAX_PARALLEL`（既定 4）。`docker_snapshot` / `listeners` が時間切れの run は「遅い」だけなので `host_health_docker_readable` / `host_health_listeners_readable` を 0 にせず出さない（0 は本当に読めなかったときだけ）。

2026-12-23〜24 に `docker_snapshot` と `listeners` が run の約半分で 12 秒の予算を使い切った（`HostHealthDockerUnreadable` の誤報 10 回）。原因は呼び出し先ではなく CPU: 呼び出し自体は 0.1〜0.4 秒だが、unit の `CPUQuota=10%`（毎秒 0.1 CPU 秒）に対し、stage の完了待ちが 50 ms ごとに `sleep` と `$(jobs)` を fork する poll ループで 1 秒あたり約 0.12 CPU 秒を使い、stage が CPU 待ちになっていた。poll をやめ（stage が FIFO に完了を書き、`read -t` で待つ）、値ごと・ソケットごとの `$(...)` を減らし（1 run 約 0.55 CPU 秒）、`CPUQuota=25%` に上げた。

外部呼び出し（`df`・`systemctl`・`docker`・`ss`）はすべて `timeout -k 1` で 1 回 10 秒（`HOST_HEALTH_STEP_TIMEOUT`）かつ run 全体の予算内に制限される。予算を使い切ると残りの呼び出しは実行せず、その系列だけ欠ける。unit は `TimeoutStartSec=30` / `TimeoutStopSec=10`。

### HostHealthDockerUnreadable

収集器が Docker を読めない（`host_health_docker_readable == 0` が 15 分）。この間 `host_container_expected` /
`host_container_health` が出ないので、`ContainerDown` と `ContainerUnhealthy` は盲目になる（鳴らないだけで、
コンテナが落ちていないとは限らない）。対応は [`runbook-alerts.md`](runbook-alerts.md#hosthealthdockerunreadable)。

### HostHealthStageTimingOut

並行ステージ（`step` ラベル）が 15 分間、毎回予算を使い切った。1 回だけの時間切れは
`host_health_step_timed_out{step}` に出るだけで鳴らない。`docker_snapshot` が続けば `ContainerDown` /
`ContainerUnhealthy`、`units` が続けば `SystemdUnitInactive` が盲目。`host_health_step_duration_seconds{step}`
と unit の CPU 制限を見る（上の HostHealthPushStale の自己計測と 2026-12-23 の経緯）。`listeners` は次の
アラートが受け持つ。対応は [`runbook-alerts.md`](runbook-alerts.md#hosthealthstagetimingout)。

### HostHealthListenerDataMissing

3 回続けて（60 秒周期、`for: 2m`）その push に `host_public_listener` が無い（`ss` の失敗か `listeners` ステージの
時間切れ）。この間 `PublicListenerNew` / `PublicListenerUnexpected` は盲目で、新しい公開ポートを見逃す。
`host_health_listeners_readable == 0` なら `ss` の失敗、系列が無ければ時間切れ。対応は
[`runbook-alerts.md`](runbook-alerts.md#hosthealthlistenerdatamissing)。

### HardshellAutoSyncAborting

`hardshell-auto-sync.service` の失敗が 30 分以上続き、マージ済みの変更が配備されていない。収集器
（`host-health-push`）が `systemctl show` で直近の実行結果を `host_auto_sync_failed`（0 / 1）と
`host_auto_sync_exit_status` にする。1 回だけの失敗は次の実行（10 分後）で消えるので鳴らない。

`ABORT_DIRTY_WORKTREE` のときは `version.json` の `git_dirty_files` に変更された追跡ファイルの**名前だけ**が
出る（最大 50 件。中身と差分は出さない。未追跡ファイルは出ない）。Tier とコマンドは
[`runbook-alerts.md`](runbook-alerts.md#hardshellautosyncaborting)。

### OrcaServerCgroupUnreadable

`/sys/fs/cgroup/system.slice/orca-server.service` を読めないので `OrcaServer*` が発火できない。
多くは orca-server.service の停止（その場合 `SystemdUnitInactive` も出る）。journal の理由を確認する。

### OrcaServerTasksNearLimit

orca-server.service のタスク（スレッド+プロセス）数が TasksMax に近い。上限に達すると新しい
スレッド・プロセスの生成が EAGAIN で失敗する（2026-11-23 に TasksMax=160 で 1070 回発生、当時は無警報）。
`systemctl status orca-server.service` で暴走しているエージェントを探し、正当な負荷なら drop-in で
TasksMax を上げる（現在 1024）。

### OrcaServerTasksLimitHit

`pids.events` の `max` が増えた。直近 10 分に fork/clone が実際に拒否された。原因を確認し、
TasksMax の引き上げを検討する。

### OrcaServerMemoryNearLimit

anon メモリが MemoryMax の 85% を超えている。page cache は回収可能なので `memory.current` ではなく
`memory.stat` の `anon` で判定する。MemoryMax に達するとサービス内で OOM kill が起きる。
大きいエージェントプロセスを特定し、MemoryMax（3G → 6G に引き上げ中）を検討する。

### OrcaServerOOMKill

`memory.events` の `oom_kill` が増えた。サービス内のプロセスがカーネルに kill された。
`journalctl -k | grep -i oom` と MemoryMax を確認する。

### OrcaServerMemoryNearHigh

anon メモリが MemoryHigh（drop-in `40-memoryhigh.conf`、5G）の 90% を超えた。超えるとカーネルがサービス内で
スロットリング・回収を始める。主因は開きっぱなしの Orca ターミナル。reaper の動作を確認し、不要なセッションを閉じる。

### OrcaServerMemoryThrottled

`memory.events` の `high` が増えた。MemoryHigh でスロットリングされている。MemoryMax（6G）で OOM kill される前に
アイドルなターミナルを閉じる。発報時の中身は Prometheus の履歴で見る: `orca_server_memory_current_bytes` の内訳が
`_anon_bytes`（プロセスのメモリ）、`_file_bytes`（page cache、回収可能）、`_shmem_bytes`（tmpfs）、`_kernel_bytes`、
`_sock_bytes`（いずれも `memory.stat`）。file が大半なら回収で収まるスロットリングで、anon が大半ならセッションを減らす。

### OrcaSessionsHigh

reaper 実行後も 12 を超えるターミナルが 30 分残っている。保護対象（`security-check-vps`、`aoi-broadcasting`）が多いか、
close が失敗している。

```bash
sudo journalctl -u orca-session-reaper.service -n 50
```

### OrcaSessionReaperCloseFailures

直近の reaper 実行で close に失敗したターミナルがある。上記ログと orca-server.service の状態を確認する。

### OrcaSessionReaperStale

reaper（`orca-session-reaper.timer`、15 分毎）が 1 時間以上 Pushgateway に push していない。古いセッションが閉じられず
メモリが増え続ける。

```bash
systemctl status orca-session-reaper.timer orca-session-reaper.service
```

### HostRootDiskHigh

ルートファイルシステムの使用率（`df` の Use% と同じ定義）が高い。92% を超えると critical。
`docker system df`、`/home/shugo/hardshell/reports` の古いレポート、`journalctl --vacuum-size` で空ける。
/ が埋まると Docker・Prometheus・journald が止まる。

### HostOOMKill

`/proc/vmstat` の `oom_kill`（起動からの累計、`host_health_oom_kills_total`）が直近 15 分に増えた。グローバル OOM と、
コンテナの `mem_limit` や unit の MemoryMax による kill の両方を数える（orca-server.service 内なら
`OrcaServerOOMKill` も出る）。kill されたプロセスは kernel log にしか出ないので Shugo が
`journalctl -k` で特定する。対応は [`runbook-alerts.md`](runbook-alerts.md#hostoomkill)。

### HostRebooted

`/proc/stat` の btime（`host_boot_time_seconds`）が 30 分以内。正常な再起動でも鳴る（通知は Alertmanager の warning 経路のみ。
イベントコアの warning 経路は通知しない）。起動直後は全コンテナの `ContainerDown` が一斉に出てから解消する。
対応は [`runbook-alerts.md`](runbook-alerts.md#hostrebooted)。

### HostUnexpectedReboot

起動から 60 分以内で、wtmp に直前の shutdown 記録が無い（`host_previous_shutdown_clean == 0`）。
収集器は wtmp（誰でも読める）を `last -x -n 2 reboot shutdown` で読み、先頭の boot の次が `shutdown` なら 1、
また `reboot` なら 0 を出す。電源断・kernel panic・ハード reset が該当する。
60 分にしてあるのはイベントコアの critical 経路が 15 分以上 firing で初めて通知するため
（短いと 2026-12-30 のように誰にも通知されず解消する）。
**検知できないもの**: systemd が shutdown を記録してから落ちた異常（記録があれば「正常」と読む）、wtmp がローテートされて
前の記録が無い場合（不明は系列を出さないので鳴らない）、`reboot -f` など記録なしの正常再起動（誤って鳴り得る）、
起動後に収集器 / Pushgateway が動かない間（先に `HostHealthPushStale`）。
対応は [`runbook-alerts.md`](runbook-alerts.md#hostunexpectedreboot)。

### HostMemoryAvailableLow

ホスト全体の MemAvailable が 10% 未満。グローバル OOM killer が近い。`systemd-cgtop -m` と Grafana
の cadvisor ダッシュボードで大きい消費者を探す。

### SystemdUnitInactive

`systemctl is-active` が 5 分間 active でない。service（`orca-server.service`, `docker.service`）は
critical、timer（`hardshell-watch.timer`, `secfeed-monitor.timer`）は warning。
`systemctl status <unit>` と journal を見てから再起動する。timer は `systemctl list-timers` も確認する。

**計画停止の記録**: 意図して止めた unit は root 所有・mode 0644 の `/etc/hardshell/paused-units` に 1 行 1 unit で書く
（`#` 以降はコメント、ファイルが無くてもよい）。root 以外の所有、または group/world 書き込み可のファイルは
収集器が無視する（`ignoring ...: not root-owned or writable by others` を journal に出す）。収集器が `systemd_unit_paused{unit} 1` を push し、
ルールは `... == 0 unless on(unit) (systemd_unit_paused == 1)` でその unit を黙らせる。unit を再開したら行を消す
（消さないと、その unit が本当に落ちても鳴らない）。例: 定期ジョブの停止で `secfeed-monitor.timer` を止めたなら
`secfeed-monitor.timer  # 2026-12-04 定期ジョブ停止`。

### PublicListenerNew

`host-health-push.sh` が `ss -ltnHp` から作る `host_public_listener{port,proto,addr_scope,process}` が、24 時間前には
なかった。loopback・Tailscale・プライベート（RFC1918/ULA）・link-local は対象外。`addr_scope` は `all`（0.0.0.0 / ::）か
`public`（個別の公開アドレス）。collector を入れた直後の 24 時間は既存の listener もすべて「新規」になる。
所有者の特定と判断手順は [runbook](runbook-alerts.md#publiclistenernew)。

### PublicListenerUnexpected

allowlist（22, 80, 443）以外のポートが公開アドレスで listen している。30m 続くと発火する。
allowlist の変更はオーナー判断（[runbook](runbook-alerts.md#publiclistenerunexpected)）。

### HighMemoryUsage

メモリ上限のあるコンテナの working set（page cache を除く、OOM killer が見る値）が上限の 90% を
5 分超えている。上限に達するとコンテナ内で OOM kill が起きる。Grafana の cadvisor ダッシュボードで
`container_memory_working_set_bytes{name="<name>"}` の推移を見て、一時的なバーストか増加傾向かを
判断する。恒常的なら上限の引き上げかワークロードの見直しを検討する（コンテナの再作成は
`operations/playbooks/` 経由でオーナー承認のうえ行う）。

### ContainerCPUSaturated

CPU 上限（`--cpus` / Coolify の CPU 制限）のあるコンテナが、自分の上限の 90% 超を 15 分以上使っている。
CFS スロットルで処理が遅れている状態。2026-12 の postiz（上限 1 コア、pm2 の再起動ループ）がこれに
当たる。正常なバッチが一時的に張り付く程度（secfeed の 8 分など）では鳴らない。対応は
[`runbook-alerts.md`](runbook-alerts.md#containercpusaturated)。

### ContainerCPUHeavyUnlimited

CPU 上限のないコンテナが 2 コア超（ホスト 8 コアの 25%）を 15 分以上使っている。cadvisor は上限の
あるコンテナにだけ `container_spec_cpu_quota` を出すので、それが無いコンテナが対象になる。
pgvector の毎時バースト（数分）は鳴らない。対応は
[`runbook-alerts.md`](runbook-alerts.md#containercpuheavyunlimited)。

### ContainerCPUChronic

コンテナの 6 時間平均が 0.75 コアを超えた。上限の大小に関係なく、静かに続く負荷（再起動ループ、
ポーリングの暴走）を拾う。履歴の無い時間は 0 として数える（72 ステップの合計 / 72）ので、
起動直後の短い高負荷では鳴らない。`for` は無く、平均が 0.75 を下回ると消える。対応は
[`runbook-alerts.md`](runbook-alerts.md#containercpuchronic)。

### ContainerDown

動いているべきコンテナを cadvisor が 60 秒以上見ていない（5 分継続）。動いているべき＝`docker ps -a` で
restart policy が `no` 以外、または compose / Coolify のラベルがあるもの。収集器が
`host_container_expected{name}` として push する。次は鳴らない:

- `docker run --rm` の使い捨て（`adjective_surname` の乱数名で policy もラベルも無い）。
- 再デプロイで置き換わった旧コンテナ: `docker rm` された名前は gauge から消える。まだ残っている
  Coolify の旧名（`<id>-<YYYYMMDDTHHMMSS>`）は、同じ `<id>` の別コンテナが動いている間は対象外。

`docker rm` で消したコンテナは、置き換えの有無にかかわらず鳴らない（意図した削除と区別できないため）。
止まっているだけのコンテナや再起動を繰り返すコンテナは `docker ps -a` に残るので鳴る。
対応は [`runbook-alerts.md`](runbook-alerts.md#containerdown)。

### ContainerUnhealthy

Docker の healthcheck が unhealthy のコンテナがある（3 分継続）。`host_container_health` は
`host-health-push.sh` が 60 秒ごとに push するので、収集器が止まると系列ごと消える（その場合は
`HostHealthPushStale` が鳴る）。docker を読めないときは `host_health_docker_readable` が 0 になり（時間切れのときは系列ごと出ない）、
journal に理由が出る。`docker inspect -f '{{json .State.Health}}' <name>` で直近の healthcheck 結果を見る。
対応は [`runbook-alerts.md`](runbook-alerts.md#containerunhealthy)。

### ScrapeTargetDown

Prometheus のスクレイプ対象が 2 分応答しない。live ルールを無変更で引き継いだ。
`pushgateway` / `cadvisor` が落ちると他のアラートも連鎖するので、これを最初に直す。
対応は [`runbook-alerts.md`](runbook-alerts.md#scrapetargetdown)。

### SlowAPIResponses

`http_request_duration_seconds` の P95 が 2 秒を超えた（現状 `task-api` のみ）。live ルールを無変更で
引き継いだ。対応は [`runbook-alerts.md`](runbook-alerts.md#slowapiresponses)。

### HighErrorRate

job 単位で集約した 5xx の割合（`sum by (job)` の 5xx / 全リクエスト）が 5% を超えた。
リクエストが 0.1 req/s（5 分で 30 件）未満の job は、1 件の失敗で鳴らないよう判定しない。
live から引き継いだ式は同じラベル（`status_code` を含む）の系列同士を割っていて、5xx が 1 件でも
あれば 100% になっていたので修正した（`for: 5m`・severity・summary は live のまま）。対応は
[`runbook-alerts.md`](runbook-alerts.md#higherrorrate)。

### AppRestartLoop

コンテナ内のプロセスマネージャ（pm2）が、同じアプリを直近 10 分で 4 回以上再起動した。Docker からは
PID 1 しか見えないので、pm2 配下のアプリがクラッシュループしてもコンテナは `running` / `healthy` のまま、
`RestartCount` も 0 で、ContainerDown・ContainerUnhealthy は鳴らない（2026-12-05〜09 の postiz で 13,137 回、
pm2 単体の restart が残した孤児プロセスが原因）。
`hardshell_app_restarts_total` は pm2 自身の `restart_time` で、`app-restarts-push.sh` が 60 秒ごとに push する。
コンテナが再起動すると pm2 の値は 0 に戻るが、`increase()` は counter のリセットとして扱うので誤発火しない。
`for` を付けないのは、ループ中は 1 回の評価で十分に確定しているため（10 分で 3 回までの散発的な再起動は鳴らない）。
**pm2 単体を restart しない。コンテナごと再起動する。** 対応は [`runbook-alerts.md`](runbook-alerts.md#apprestartloop)。

### AppRestartProbeFailing

allowlist のコンテナは稼働中なのに、`pm2 jlist` が失敗した（pm2 デーモンが落ちている、timeout、出力が JSON でない）
状態が 15 分続いた。その間 AppRestartLoop は鳴らない。停止中・存在しないコンテナは系列を出さない
（ContainerDown が受け持つ）。対応は [`runbook-alerts.md`](runbook-alerts.md#apprestartprobefailing)。

### AppRestartProbeStale

`app-restarts-push.sh`（`hardshell-app-restarts.timer`）が 5 分以上 push していない。AppRestartLoop と
AppRestartProbeFailing はその間盲目。対応は [`runbook-alerts.md`](runbook-alerts.md#apprestartprobestale)。

## インストール（オーナー、本番ツリーで）

```bash
cd /home/shugo/hardshell && git pull
sudo operations/monitoring/apply-monitoring.sh                  # 1. dry-run（何も変えない）
sudo operations/monitoring/apply-monitoring.sh --validate       # 2. promtool check + test
sudo operations/monitoring/apply-monitoring.sh --apply          # 3. 収集器 service/timer（host-health, app-restarts）を導入
# 4a. ルール統合を手で行う場合: 3. の出力の "Manual merge" 手順に従う
# 4b. 自動で行う場合（差分確認 → 適用。YAML コメントは失われる、バックアップあり）
sudo operations/monitoring/apply-monitoring.sh --merge
sudo operations/monitoring/apply-monitoring.sh --apply --merge
curl -s http://127.0.0.1:9099/api/v1/rules | jq -r '.data.groups[].name'   # 5. 確認
curl -s http://127.0.0.1:9099/api/v1/rules \
  | jq -r '.data.groups[] | select(.name=="resource_alerts" or .name=="container_alerts" or .name=="app_alerts") | .rules[] | "\(.name): \(.query)"'
```

注意:

- `prometheus-alerts.yml` は単一ファイルとして bind mount されている。`mv` や `sed -i` で置き換えると
  inode が変わり、コンテナは古い内容を見続ける。必ず同じファイルに書き込む（`cp new file`、vim/nano）。
  スクリプトの `--merge` は `cp` で上書きする。
- Prometheus は `web.enable-lifecycle=false` なので、リロードは `docker kill -s HUP task-prometheus`。
- ロールバック手順は `apply-monitoring.sh --rollback` で表示される。

## AI トリアージ（決定表が主）

`hardshell watch --ai` の対象は `potentially_affected` / `needs_evidence` の php・nginx ケース。
まず決定表（`src/hardshell/analysis/rules.py`）が根拠（`reason`、`packaging`、`exposure`、
`distro_evidence`、KEV、EPSS）から `choice` と手順を決め、`ai_review.rules` に記録する。モデルも予算も
使わない。表に行がない形（未知の `reason`、露出不明、distro の行がない等）は `uncertain` で、
そのケースだけがモデルに回る。2026-12-14 時点の LLM 回答 46 件との一致は choice 46/46、手順 40/46
（`tests/test_advice_rules.py` で固定）。一致しない 6 件のうち 3 件は、根拠が同一の件に LLM が別の
手順を返したもの。watch が作るケースには今のところ KEV / EPSS がないので、その行は発火しない。

順序は 決定表 → ローカル qwen3 → Haiku（任意）。

- **ローカル LLM**: `uncertain` だけ。入力は根拠のみ（キャッシュキーは根拠が変わらない限り同じ）。
- **Haiku 5.5**（`providers.haiku`、既定 `enabled: false`、`ANTHROPIC_API_KEY` が必要）: ローカル LLM が
  不可、`timeout` / `http_error` で失敗、または同じ要求の過去の失敗で再送しないときだけ。
  `parse_error`、1 回の実行の上限、日次・月次の消化では使わない。送るのは検証済みの `model_state`
  フィールドだけ。
- **準備確認はプロバイダごと**。`ai_readiness` で ready なプロバイダだけで実行する（`*_budget_exhausted` は
  キャッシュ再生のため ready 扱い）。
  - 全部不可のときだけ、`uncertain` のケースを `deferred`（`ai_pipeline_unavailable`）にする。
    決定表で決まるケースには助言が付く。
  - 使う設定のプロバイダが 1 つでも不可なら watch は exit 3（「AI degraded」）。`hardshell-watch.service` は
    `SuccessExitStatus=2 3` なので unit は failed にならない（exit 1・シグナル・タイムアウトは failed）。
    劣化は `hardshell_watch_ai_ready == 0` / `HardshellAIUnavailable` で見る。
- **1 回の watch 実行あたりの上限はプロバイダごと**（`ai-policy.json` の `providers.<name>` で上書き可）:

  | キー | LLM 既定 | Haiku 既定 | 意味 |
  | --- | --- | --- | --- |
  | `timeout_seconds` | 90 | 20 | 1 回の呼び出しの上限（全体のデッドライン） |
  | `run_budget_seconds` | = timeout × `max_calls_per_run` | = 同左 | その実行で使える時間。timeout 未満にはならない |
  | `max_calls_per_run` | 1 | 1 | キャッシュに無い呼び出しの回数 |

  呼び出しは「その timeout 全体が残り予算に収まる」ときだけ開始する。収まらない・上限に達したケースは
  `deferred`（`run_time_budget` / `run_call_limit`）で次の実行に回り、予約は取り消すので日次上限も
  キャッシュも消費しない。キャッシュの再生は常に無料。LLM（qwen3:1.7b・1 CPU）は最大約 60 秒/回なので
  timeout 90 秒が必要で、これを下回ると毎回 `timeout` で失敗する。日次上限（既定 10 回）が 1 日の LLM
  呼び出し数の上限になる。失敗した試行は自動再試行しない（台帳の `previous_attempt_requires_review`）。
- **watch 全体の締切**: `ai-policy.json` のトップレベル `watch_deadline_seconds`（既定 210、プロセス開始
  からの経過）。呼び出しは「経過 + その呼び出しの timeout 全体 + 余裕 15 秒」が締切に収まるときだけ開始し、
  収まらないケースは `deferred`（`watch_deadline`）にする。unit の `TimeoutStartSec`（旧 240 秒）で watch が
  kill されて共有が止まるのを、unit の更新前でも防ぐための上限。
- 失敗した呼び出しは `ai_review.<provider> == "failed"` のまま `ai_review.failure_reasons.<provider>` に
  `timeout` / `http_error` / `refusal`（Haiku が回答を拒否）/ `parse_error` を記録する。
- AI の出力は助言のみ。`ai_review` 以外は書き換えず、ケースの削除・severity/priority の引き下げ・実行はしない。
- モデルに出るのは正規化済みの product / version / packaging / codename / dpkg バージョン / 公開 advisory ID と
  本文、固定の区分値 `web_exposure` / `vendor_backport`（根拠がなければ送らない）だけ（ホスト名・コンテナ名・
  digest・パスは出さない）。
- 順序は公開露出 → severity → priority。日次上限を超えた分は `deferred`（理由付き）として
  レポートに残し、翌日以降に回す。同じ入力（advisory・product・version・packaging、`cache_revision`）は
  台帳のキャッシュから再生されるので、watch を繰り返しても再課金されない。

メトリクス（Pushgateway、`ai_triage` が無い実行では出さない）: `hardshell_watch_ai_run_events{provider,event}`
（call / cache_hit / failed）、`hardshell_watch_ai_run_failures{provider,reason}`
（reason = timeout / http_error / refusal / parse_error）、`hardshell_watch_ai_rules_cases{choice}`
（review = 決定表で決まった件、uncertain = モデルに回した件）、`hardshell_watch_ai_run_skips{provider,reason}`、
`hardshell_watch_ai_run_deferrals{reason}`、`hardshell_watch_ai_deferred_cases`、台帳の累計
`hardshell_watch_ai_calls_total{provider}`。プロバイダ不可で呼ばなかった分は
`ai_run_skips{provider="llm",reason="llm_unavailable"}`、
両方不可は `ai_run_deferrals{reason="ai_pipeline_unavailable"}` と `ai_deferred_cases` に出る。

準備確認の結果は `hardshell_watch_ai_ready{provider}`（1 = ready、0 = unavailable。`--ai` の実行のみ）と
`hardshell_watch_ai_unavailable{provider,reason}`（理由）、
watch の終了コードは `hardshell_watch_exit_status`（0 / 2 / 3）として毎回 push する。

## 既知のギャップ

- node_exporter がない。ディスク I/O、ネットワーク、ファイルシステム別の容量、inode、
  CPU steal は見ていない（host-health は / の使用率、MemAvailable、load1 のみ）。`host_load1` は
  記録だけでアラートはない（コア数に依存するため閾値未定）。
- cadvisor は `docker_only=true` なので、`orca-server.service` 以外の systemd サービスのリソースは見えない。
- `HighMemoryUsage`（resource_alerts）はメモリ制限のあるコンテナにしか効かない。制限のない
  コンテナはホスト全体の `HostMemoryAvailableLow` でしか検知できない。
- `--merge` は `resource_alerts` / `container_alerts` / `app_alerts` を `rules/` のファイルで丸ごと
  置き換えるので、aoi-system 側でこれらのグループを直接編集しても次の `--merge` で上書きされる。
- PostgreSQL の接続数と Redis のメモリは監視していない（exporter が無い。追加は Tier 2）。
- `host_container_health` は稼働中のコンテナだけを見る。停止したコンテナは `ContainerDown` の担当。
- MemoryMax / TasksMax が `max`（無制限）のときは `+Inf` を push するので、比率アラートは発火しない。
- 収集器の監視対象 unit は固定 4 つ。増やすときは `HOST_HEALTH_UNITS` を service の drop-in で設定する。
- `HardshellNew*` は 24h 前の値と比較するので、Prometheus 再起動直後や retention（15d）外の比較はできない。
  前日の値がないときは発火しない。

## 週次確認

`weekly-ops.md` の「アラート健全性」を参照（1 日以上発火し続けているアラートがないこと）。
