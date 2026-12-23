# 週次運用（Solo VPS Guardian）

## 毎週（自動 + 人間レビュー）

1. **フルスキャン**（既存 timer / 手動）
   ```bash
   cd /home/shugo/hardshell
   ./bin/scan.sh --enrich
   ```
   - weekly は daily のスキャナに加えて `trivy-image`（稼働中コンテナのイメージ CVE）と `lynis` を回す。
     CVE スキャナは Trivy に一本化した（2026-11-29）。`grype` は定期スキャンでは回さない。手動の突き合わせ用に
     `hardshell scan -s grype` は残っており、失敗（非ゼロ終了・壊れた JSON・DB なし / 古い DB での 0 件）は
     `ok` ではなく `scanner_status.grype=="failed"` と `scanner_evidence.grype`（`failure`, `returncode`, 伏字済み `stderr_tail`, `db`）になる。
     host の `trivy`（rootfs）は `/var/lib/docker` を除外しているので、**コンテナ内の CVE は `trivy-image` でしか見えない**。
   - `trivy-image` の対象: `docker ps` に出る稼働コンテナのイメージを image ID で重複排除（2026-11 時点で約 53 コンテナ / 約 50 イメージ）。
     trivy はローカル Docker デーモンからのみ読む（`--image-src docker`、レジストリから pull しない）。逐次実行、1 イメージ 10 分で打ち切り、全体 45 分予算。
   - 所要時間の目安（見積もり。本番での実測は初回 weekly の `elapsed_seconds` で確認する）:
     レイヤーキャッシュ（trivy の cache dir。root cron なので `/root/.cache/trivy`、rootfs スキャンと共有）が温まった 2 回目以降は
     1 イメージ数秒〜20 秒、合計 5〜15 分。初回は稼働イメージ合計約 25 GB を Docker から書き出して解析するため、
     大きいイメージ（ollama 約 5 GB、dify-worker / dify-api 約 3 GB）は 1 つ 2〜5 分、合計 15〜40 分。予算 45 分を超えた分は `budget_exhausted` で次週に回る。
     trivy はイメージを一時 tar に書き出すので `/tmp` に最大イメージ分（約 5 GB）の空きが要る。
   - スキャナ単位の成否（`ok` 以外が 1 つでもあれば `status=="partial"`。失敗理由は `scanner_evidence`）:
     ```bash
     jq '{status, scanner_status, failed: [.scanner_evidence // {} | to_entries[] | select(.value.failure) | {scanner: .key, failure: .value.failure, returncode: .value.returncode}]}' reports/weekly-<date>.json
     ```
     `failure` は `scanner_nonzero`（非ゼロ終了）/ `scanner_invalid_report`（JSON として読めない）/
     `scanner_db_unavailable`・`scanner_db_stale`（grype 手動実行時のみ: DB なし・無効・`grype_db_max_age_hours` 超で 0 件）。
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
   jq '{status, notification, actionable:(.cases|map(select(.status=="actionable"))|length), potentially_affected:(.cases|map(select(.status=="potentially_affected"))|length), needs_evidence:(.cases|map(select(.status=="needs_evidence"))|length), not_affected:(.cases|map(select(.status=="not_affected"))|length), gaps:(.coverage_gaps|group_by(.reason)|map({reason:.[0].reason,count:length})), php_probe_excluded:(.php_probe_excluded // [] | length)}' \
     build/early-warning.json
   ```
   - **PHP の観測とカバレッジギャップの意味**（AOI-70 以降）:
     `php` を exec するのは、イメージのメタデータが PHP を示すコンテナだけ。
     Env の `PHP_VERSION`（あれば exec せずにその値を版にする: `observed_runtimes[].version_source=="image_env"`）/ `PHP_INI_DIR`、
     Entrypoint / Cmd / イメージラベル / イメージ名に `php`（php-fpm, frankenphp, docker-php-entrypoint, serversideup/php 等）があれば exec して確認（`version_source=="exec"`）。
     Entrypoint / Cmd の `apache2` / `httpd`（mod_php。freshrss がこれ）も exec するが、`php` が無くてもギャップにしない。
     シグナルの無いコンテナ（DB / キャッシュ / Python / Node 等）は exec しない。
     それとは別に、動いているプロセスからも PHP と nginx を探し、版の証拠と結び付かないものは、製品ごと・コンテナごとに `php_runtime_unverified` / `embedded_nginx_unverified` になる（起動スクリプト経由、PATH の外、同居など）。
     動いていない PHP（cron など）は、ホスト、動いているコンテナ、Docker の image の保存場所のファイル名から毎回探す。版の証拠と結び付かないものと、調べ終えられなかった回は `php_runtime_unverified`（`blocks_status: false`、`asset_id` はコンテナ名か `host`）になる。古い image に残った別の版の PHP も `host` に出る。
     したがって `php_runtime_unverified` は「PHP があるのに版を確かめていない」か「PHP がないと確かめきれなかった」穴で、イメージから分かったものには `php_signals` に根拠が付く。
     件数が 0 でないなら中身を見る（watch exit 2 / ops-check の対象には今も含めない）:
     ```bash
     jq '.coverage_gaps[] | select(.reason=="php_runtime_unverified") | {asset_id, php_signals}' build/early-warning.json
     jq '.observed_runtimes[] | select(.product=="php") | {asset_id, version, version_source, image_ref}' build/early-warning.json
     jq '.php_probe_excluded' build/early-warning.json
     ```
     PHP を持たないと分かっているのにシグナルが出るコンテナは、config の `[[early_warning.php_probe_exclude]]`（`container` / `image` の glob と必須の `reason`）で exec から外す。
     外したコンテナは確かめていないので、`excluded: true` の付いた `php_runtime_unverified` として残る（watch の終了コードは変わらない）。
     逆にメタデータに何も出ない埋め込み PHP は `[[early_warning.php_probe_include]]` で exec 対象にする（例: `hardshell.toml.example`）。
     config が読めないときは `early_warning_config_invalid`（ブロッキング）になる。
   - `needs_evidence`: 稼働中の PHP マイナー系列（例 8.4.x）に修正版が出ていない advisory（例 8.5.13 のみ）。
     advisory データには「影響する API / 導入版」の情報が無いため自動で not_affected にはしない。
     8.5 で導入された API（例 `Uri\Rfc3986`）の CVE なら 8.4.x は影響外、と `references` を読んで人が判断する。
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
       （`php_runtime_unverified` は上記「PHP の観測」で別途確認する）
       ```bash
       jq '[.coverage_gaps[] | select(.reason=="php_runtime_unverified")] | length' build/early-warning.json
       ```
   - postiz 等の埋め込み nginx の更新方針（`packaging` が `embedded` / `embedded_distro` の case。`exposure_context.summary` で `internal_only` / `local_only` / `local_bind_behind_tunnel` / `proxy_routed` / `public_listener` を確認）
     ```bash
     jq '.cases[] | select(.product=="nginx" and (.packaging|startswith("embedded"))) | {asset_id, installed, distro_package_version, status, reason, priority, exposure: .exposure_context.summary}' build/early-warning.json
     ```
   - **`packaging` の意味**（`packaging_evidence` が根拠。イメージ名だけでは決めない）:
     - `official_image`: 上流ビルドの nginx。イメージ Env の `NGINX_VERSION` が `nginx -v` と一致（`image_env_nginx_version`。`nginx:*` を FROM した自作イメージもここ）。メタデータが無いときだけイメージ名で判定（`image_name`）。上流の修正版フロア（nginx.org）で判定する
     - `embedded_distro`: ディストリのパッケージ（Debian/Ubuntu の apt）から入った nginx。イメージ履歴に `apt(-get) install … nginx`（`image_history_apt_install`）、または最新 weekly の trivy-image が dpkg 版（例 `1.22.1-9+deb12u10`）を報告（`trivy_image_dpkg_version` → `distro_package_version` に記録）。Debian は版文字列 1.22.1 を変えずにセキュリティ修正をバックポートするので、上流フロアとの比較では判定しない。postiz（v2.26.0 に上げても Debian の nginx のまま）がこれ
     - `embedded`: 出自不明の埋め込み nginx。従来どおり上流フロアで判定（`check_distro_security_tracker` 付き）
   - **`embedded_distro` の判定**（最新 `reports/weekly-*.json` の trivy-image = Debian/Ubuntu OVAL ベース、同じイメージ ID のみ）:
     | status / reason | 意味 | 対応 |
     |---|---|---|
     | `not_affected` / `distro_backport_fixed`（`priority:"P3"`） | そのイメージは trivy-image でスキャン済みで、この CVE が nginx パッケージに出ていない（ディストリ側で修正済み / 非該当）。advisory を hardshell が初めて見たのがスキャンの 3 日以上前（trivy-db 反映待ち対策、`build/state/nginx-advisory-first-seen.json`）の場合だけ | 対応不要。一覧には残る（report `status` / `potentially_affected` 件数には数えない）。`distro_evidence` に根拠レポート |
     | `needs_evidence` / `distro_backport_unverified`（`priority:"P3"`） | まだ根拠が無い: そのイメージが trivy-image 未スキャン（`distro_evidence.image_scan=="image_not_scanned"`）か、advisory がスキャンより新しい（`note=="advisory_newer_than_image_scan"`） | 次の weekly（日曜 07:00）を待つ。急ぐなら Debian security tracker で `distro_package_version` を確認 |
     | `potentially_affected`（公開＋高深刻度なら `actionable`）/ `distro_package_unfixed` | trivy-image がこの CVE をそのパッケージで未修正と報告（`distro_evidence.trivy_image` に installed / fixed）。**自動では消さない** | Debian の修正版が出ていればイメージ再ビルド（`operations/playbooks/nginx-upgrade.md`、承認付き） |

     公開リスナーで高深刻度の `actionable` は、trivy-image の根拠が無いうちは `actionable` のまま（reason に `distro_backport_unverified` が付く）。
     ```bash
     jq '.distro_evidence_source' build/early-warning.json
     jq '.cases[] | select(.packaging=="embedded_distro") | {advisory_id, status, reason, distro_evidence}' build/early-warning.json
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
