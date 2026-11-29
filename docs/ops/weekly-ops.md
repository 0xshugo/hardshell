# 週次運用（Solo VPS Guardian）

## 毎週（自動 + 人間レビュー）

1. **フルスキャン**（既存 timer / 手動）
   ```bash
   cd /home/shugo/hardshell
   ./bin/scan.sh --enrich
   ```
   - weekly は daily のスキャナに加えて `trivy-image`（稼働中コンテナのイメージ CVE）、`grype`、`lynis` を回す。
     host の `trivy`（rootfs）は `/var/lib/docker` を除外しているので、**コンテナ内の CVE は `trivy-image` でしか見えない**。
   - `trivy-image` の対象: `docker ps` に出る稼働コンテナのイメージを image ID で重複排除（2026-11 時点で約 53 コンテナ / 約 50 イメージ）。
     trivy はローカル Docker デーモンからのみ読む（`--image-src docker`、レジストリから pull しない）。逐次実行、1 イメージ 10 分で打ち切り、全体 45 分予算。
   - 所要時間の目安（見積もり。本番での実測は初回 weekly の `elapsed_seconds` で確認する）:
     レイヤーキャッシュ（trivy の cache dir。root cron なので `/root/.cache/trivy`、rootfs スキャンと共有）が温まった 2 回目以降は
     1 イメージ数秒〜20 秒、合計 5〜15 分。初回は稼働イメージ合計約 25 GB を Docker から書き出して解析するため、
     大きいイメージ（ollama 約 5 GB、dify-worker / dify-api 約 3 GB）は 1 つ 2〜5 分、合計 15〜40 分。予算 45 分を超えた分は `budget_exhausted` で次週に回る。
     trivy はイメージを一時 tar に書き出すので `/tmp` に最大イメージ分（約 5 GB）の空きが要る。
   - カバレッジ確認（timeout / 予算切れ / 失敗したイメージ）:
     ```bash
     jq '.scanner_evidence["trivy-image"] | {coverage, images_total, images_scanned, images_skipped, images_failed, elapsed_seconds, skipped, failures: [.failures[] | {image_ref, reason}]}' reports/weekly-<date>.json
     ```
   - イメージ別の critical / KEV（どのコンテナが使っているか付き）と、ホスト側 finding の場所（`location` = trivy の PkgPath / Target）:
     ```bash
     jq -r '.findings[] | select(.scanner=="trivy-image" and (.severity=="critical" or .in_cisa_kev)) | [.id, .metadata.image_ref, (.metadata.containers|join(",")), .affected, .current_version, (.fixed_version//"-"), .location] | @tsv' reports/weekly-<date>.json
     jq -r '.findings[] | select(.scanner=="trivy") | [.id, .affected, .location] | @tsv' reports/weekly-<date>.json
     ```
     イメージの CVE は再ビルド / 上流タグ更新で直す（`operations/playbooks/` の承認付き手順で。ここから docker recreate はしない）。
2. **Discord weekly** — `bin/discord-status.sh build/reports/<latest>.json weekly`
3. **early-warning / Discord 通知健全性**
   ```bash
   hardshell status
   hardshell ops-check
   jq '{status, notification, actionable:(.cases|map(select(.status=="actionable"))|length), potentially_affected:(.cases|map(select(.status=="potentially_affected"))|length), gaps:(.coverage_gaps|group_by(.reason)|map({reason:.[0].reason,count:length}))}' \
     build/early-warning.json
   ```
4. **残債レビュー**
   - Coolify 再作成で nginx が古いタグに戻っていないか（自動検知: `coverage_gaps[].reason=="coolify_recreate_reverts_nginx"` → `operations/playbooks/nginx-upgrade.md#coolify-pin`）
     ```bash
     jq '.coverage_gaps[] | select(.reason|startswith("coolify_recreate")) | {asset_id, reason, fixed, priority, blocks_status, exposure: .exposure_context.summary, networks: .exposure_context.networks, proxy: .exposure_context.proxy}' build/early-warning.json
     ```
     - `exposure_context.summary=="internal_only"`（ホストバインドなし・一致するプロキシなし）は `priority:"low"`, `blocks_status:false`。一覧には残るが watch exit 2 / `ops-check` follow-up にはならない。週次でタグ固定の要否だけ判断する（ルール: `nginx-upgrade.md` §4a）
     - `public_listener` / `proxy_routed` / その他は従来どおり follow-up 対象。follow-up 対象だけを見る:
       ```bash
       jq '[.coverage_gaps[] | select(.reason!="php_runtime_unverified" and .blocks_status!=false)] | length' build/early-warning.json
       ```
   - postiz 等の埋め込み nginx の更新方針（`packaging=="embedded"` の case。`exposure_context.summary` で `internal_only` / `local_only` / `local_bind_behind_tunnel` / `proxy_routed` / `public_listener` を確認）
     ```bash
     jq '.cases[] | select(.product=="nginx" and .packaging=="embedded") | {asset_id, installed, status, exposure_context}' build/early-warning.json
     ```
   - PHP 搭載コンテナ（`freshrss` / `coolify`）が最新セキュリティリリース・Debian バックポートに追従しているか
   - `coverage_gaps` / `feed_gaps` や Discord 通知失敗（`notification.status`）が増えていないか
5. **アラート健全性**（ルールと対応: [`monitoring.md`](monitoring.md)）
   - 1 日以上発火し続けているアラートがないこと。あれば原因を直すか、閾値・ルールを見直す
     （鳴り続けるアラートは誰も読まなくなる）
     ```bash
     curl -s http://127.0.0.1:9099/api/v1/alerts \
       | jq -r --arg cut "$(date -u -d '-1 day' +%FT%TZ)" \
           '.data.alerts[] | select(.state=="firing" and .activeAt < $cut) | "\(.labels.alertname) \(.labels.severity) since \(.activeAt)"'
     ```
   - 収集器が生きていること（`HostHealthPushStale` が出ていない、`systemctl list-timers hardshell-host-health.timer`）
   - 件数の絶対値（critical / KEV / EPSS-high）は Discord に出ないので Grafana で推移を確認する

## 月次

- Business 仕様（`RemediationIntent` / receipt）との差分レビュー
- Discord webhook・timer drop-in・Orca automation `hardshell-actionable-review` / `hardshell-ops-monitor` の生存確認
