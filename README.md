# hardshell

VPS security hardening tool — scan, enrich with CTI, prioritize, remediate.

hardshell unifies multiple security scanners (Trivy, Grype, Lynis, Nuclei) with a built-in system checker, enriches findings using public threat intelligence (EPSS, CISA KEV), scores risks, and optionally generates AI-powered remediation plans.

## Official Overview & Solo Guardian

- **Product overview & architecture**: https://aoifuture.com/apps/hardshell/
- **Terms & legal notice (Tokushoho)**: https://aoifuture.com/apps/hardshell/terms

**Hardshell Community** (this repository, MIT) is free, local-first, and requires no account or subscription. **Hardshell Solo Guardian**, the paid version, is **in preparation and cannot be bought right now** (new purchases are paused). It is planned to register up to 3 VPS nodes, send posture summaries off-host on a schedule and publish them as a page you can share. The page shows what your own node reported; it is not a third-party certification. Alerts when a node stops reporting and remote approval are not part of it. [Join early access (free)](https://aoifuture.com/contact?topic=hardshell-early-access). Community scans and monitored VPS uptime remain fail-open even if a subscription expires or the relay is unreachable.

Roadmap: [Autonomous Defense (Community)](docs/autonomous-defense-roadmap.md).

## Security Control Adapters (HCAP)

Hardshell can coordinate external control planes through the Hardshell Control Adapter Protocol. The core stays fail-closed: observation does not grant mutation, provider changes return typed receipts, and queued/ambiguous effects require independent readback before they become verified success.

Built-in reference: Coolify REST adapter. The same contract is designed for Docker read-only verification, local firewall executors, Cloudflare/Kubernetes adapters and application-owned security APIs.

Third-party Python packages can register adapters through the `hardshell.adapters` entry-point group. See `docs/control-adapter-protocol.md` and `docs/application-security-contract.md`.

## Features

- **Built-in system scanner** — OS packages, SSH config, firewall, fail2ban, Docker audit (no external tools required)
- **AI agent registry scanner** — Read-only checks for agent kill switches and writable tool exposure
- **MCP/tool posture scanner** — Network egress allowlists and audit logging for MCP servers
- **Secret config scanner** — Plaintext and unscoped credential metadata checks
- **External scanner wrappers** — Trivy, Grype, Lynis, Nuclei (auto-detected, graceful skip if missing)
- **Node.js runtime check** — `runtime-eol` finds `node` binaries on the host (runner, nvm, brew, apt, IDE servers), reads their version without running them and reports `RUNTIME-NODE-OUTDATED` (high, behind the newest security release of its major line) or `RUNTIME-NODE-EOL` (critical). Release data from nodejs.org and endoflife.date is cached for a day; offline it fails open
- **Container image CVE scan** — `trivy-image` scans the images of running containers (read-only, local Docker daemon only, de-duplicated by image ID, per-image timeout + overall budget); findings carry image ref/ID, container names and the in-image path
- **Traceable findings** — trivy findings keep the package path / Target (`location`) so a host or image CVE can be traced to the file or venv it lives in
- **Safer scanner execution** — Argument-based subprocess execution to reduce command injection risk from scan targets
- **Input hardening for web scans** — Nuclei targets are validated (`http/https`) before execution
- **Resilient AI analysis** — LLM (`claude -p`) analysis has a timeout to avoid long hangs on low-resource VPS
- **CTI enrichment** — EPSS exploit probability + CISA KEV known exploited vulnerabilities
- **Risk scoring** — Severity × exploit factor, prioritized output
- **LLM analysis** — Optional `claude -p` integration for contextual remediation advice
- **Multiple output formats** — Rich terminal, JSON, Markdown

## Install

Install from this repository. This project is not on PyPI: the package named `hardshell` there is a
different product by another author, so `pip install hardshell` does not install this tool.

```bash
git clone https://github.com/0xshugo/hardshell.git
cd hardshell

# With pip (Python 3.12 or later, in a virtual environment)
pip install .

# With uv (application only)
uv pip install .
```

## Development

Uses the same lockfile workflow as [CI](.github/workflows/ci.yml):

```bash
uv sync --all-extras
uv run ruff check src/ tests/
uv run pytest -v
```

Optional editable install without the lockfile: `uv pip install -e ".[dev]"`.

### Tests must not leave fixtures in `/tmp`

HardShell's production scans (runtime-eol, early-warning, watch) read `/tmp`, including the
`PrivateTmp` of services such as orca-server. Files a test run leaves there are scanned as if
they were real: a leftover `pytest-of-<user>` tree once produced fake Node.js EOL findings, an
`inventory_incomplete` scanner failure and coverage-gap alerts.

- Build every fixture (huge sparse files, fifos, fake `bin/node` binaries) under `tmp_path`, or
  clean it up in a fixture teardown. Do not write to `/tmp` directly.
- `pyproject.toml` sets `tmp_path_retention_policy = "failed"` and `tmp_path_retention_count = 1`;
  do not loosen them. Do not "fix" a scan by excluding `/tmp` or pytest paths in the scanners.
- After a local run, `/tmp/pytest-of-$USER` must be absent or empty; delete it if a run was killed.

## Usage

```bash
# Full scan with all available scanners
hardshell scan

# System checks only
hardshell scan --scanner system

# Multiple scanners
hardshell scan --scanner system,trivy

# With CTI enrichment (EPSS + CISA KEV). The default scanner is `system`, which checks settings
# and finds no vulnerabilities; name a vulnerability scanner (trivy, grype, trivy-image) as well
hardshell scan --scanner system,trivy --enrich

# With LLM analysis (requires claude CLI)
hardshell scan --analyze

# JSON report
hardshell scan --format json --output build/reports/report.json

# AI-agent posture JSON artifact for review/audit
hardshell scan --scanner agent-registry,tool-mcp,secret-config \
  --config hardshell.toml.example \
  --format json \
  --output build/hardshell-agent-posture.json

# Markdown report
hardshell scan --format markdown --output report.md

# Show available scanners
hardshell status

# Show config
hardshell config

# Guardian (paid): show what would be sent; uses no network
hardshell guardian send --scan scan.json --early-warning early-warning.json --dry-run
```

`hardshell guardian activate / send / status / unpublish / publish / deactivate` registers a machine, sends a
posture summary every 15 minutes and publishes a trust page, which you can take down at any time. What is sent,
and how to set it up:
[docs/guardian.md](docs/guardian.md) (Japanese). All other commands work without it.

## Configuration

Copy `hardshell.toml.example` to one of:
- `./hardshell.toml`
- `~/.config/hardshell/config.toml`
- `/etc/hardshell/config.toml`

```toml
[scan]
scanners = ["system", "trivy"]
enrich = true
analyze = false
format = "terminal"

# Optional AI-agent registry manifests for read-only posture checks.
# Run with: hardshell scan --scanner agent-registry,tool-mcp,secret-config --config hardshell.toml
agent_registry_paths = ["./examples/mythos-agent-registry.json"]

# trivy / trivy-image (all optional; defaults shown)
# trivy_cache_dir = "/var/cache/trivy"   # shared --cache-dir; default is trivy's own
trivy_image_timeout_seconds = 600        # per image; timed-out images are skipped
trivy_image_budget_seconds = 2700        # whole trivy-image run; the rest is skipped
trivy_image_parallelism = 1              # 1-2 concurrent trivy processes
```

Minimal agent registry format (see [`docs/agent-registry-schema.md`](docs/agent-registry-schema.md) and [`docs/mythos-agent-security-template.md`](docs/mythos-agent-security-template.md) for the full Mythos-era posture workflow):

```json
{
  "agents": [
    {
      "id": "mythos/orchestrator",
      "kill_switch": true,
      "tools": [
        {"id": "mcp:filesystem", "permissions": ["read"]}
      ]
    }
  ]
}
```


## Operational Safety & Compatibility

Recent hardening changes improve reliability for personal VPS environments with limited resources:

- Scanner command execution avoids shell interpolation, reducing risk when handling user-provided targets.
- Nuclei runs only with valid `http/https` targets, preventing accidental malformed target execution.
- Optional LLM analysis now times out automatically, so scans do not block indefinitely.

These changes make rollout easier across a wider range of small VPS setups, including hosts with stricter runtime constraints or minimal operational buffers.

## Cron Wrapper Scripts (`bin/`)

The wrapper scripts under `bin/` (daily/weekly scan, Discord status, metrics push, scratch sync) auto-detect their install location and the owning user, so no per-user paths need to be edited. Everything is overridable via environment variables:

| Variable | Default | Purpose |
|----------|---------|---------|
| `HARDSHELL_HOME` | repo root (derived from script location) | Install directory (reports/build live here) |
| `HARDSHELL_USER` | owner of `HARDSHELL_HOME` | Operating user; used to resolve home-dir paths and to drop privileges from root cron |
| `HARDSHELL_CONFIG` | `<user home>/.config/hardshell/config.toml` | Config file passed to `hardshell scan` |
| `HARDSHELL_ENV_FILE` | `<user home>/.env` | Env file sourced for webhook URLs etc. |
| `HERMES_CONFIG` | `<user home>/.hermes/config.yaml` | Hermes config for the agent registry collector |
| `HARDSHELL_BIN` | `/usr/local/bin/hardshell` | hardshell executable |
| `HARDSHELL_AGENT_REGISTRY` | `$HARDSHELL_HOME/build/hardshell-agent-posture.json` | Agent posture registry read by `discord-status.sh` |
| `HARDSHELL_STATUS_WEBHOOK_URL` | *(unset = skip)* | Discord webhook for the always-on status report |
| `DISCORD_WEBHOOK_URL` | *(unset = skip)* | Discord webhook for delta notifications |
| `HARDSHELL_PUSHGATEWAY_URL` | `http://localhost:9091` | Prometheus Pushgateway endpoint |
| `AI_SCRATCH_DIR` | `<user home>/project/scratch` | Git repo that receives the security-status summary |

Note: paths are resolved from the script location and the owning user — not from `$HOME` — so the wrappers behave identically under `sudo`/root cron (where `HOME=/root`).

## Docker

```bash
docker build -t hardshell .
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock hardshell scan
```

## Scanners

| Scanner | Type | Requires |
|---------|------|----------|
| system | Built-in | Nothing (always available) |
| agent-registry | Built-in | JSON registry path in config |
| tool-mcp | Built-in | JSON registry path in config |
| secret-config | Built-in | JSON registry path in config |
| trivy | Wrapper | `trivy` binary (host rootfs; skips `/var/lib/docker`) |
| runtime-eol | Built-in | `find`; network to nodejs.org / endoflife.date (cached 24h, fails open offline) |
| trivy-image | Wrapper | `trivy` + `docker` CLI with daemon access (images of running containers) |
| grype | Wrapper | `grype` binary (manual cross-check only; not in the scheduled daily/weekly scans) |
| lynis | Wrapper | `lynis` binary |
| nuclei | Wrapper | `nuclei` binary + target URLs |

## Requirements

- Python 3.12+
- Linux (primary target) / macOS (partial support)

## License

MIT

## 公式速報からの早期確認（改修候補）

`hardshell watch` はPHP公式のリリース/ニュース配信と nginx.org の security advisories を直接読み、
実稼働のPHP/nginx版と照合して承認待ちの候補を保存します。PHPの重大な公開予告はCVE番号がなくても候補化します。
現在の対象はPHPとnginxです。他の製品を公式速報で網羅しているとは扱いません。

```sh
hardshell watch -o build/early-warning.json
# Dockerを照会せず、観測済みの正規化JSONで確認する場合
hardshell watch --inventory build/runtime-inventory.json -o build/early-warning.json
```

このコマンドは更新・再起動・修復を実行しません。コンテナの名前とイメージID、
`php -n -r 'echo PHP_VERSION;'` と `nginx -v`、公開80/443の有無だけを照会し、Envやラベルは取り込みません。
PHPがPATHにないコンテナ、nginxバイナリを確認できないnginx系イメージ、ホスト側や埋込みランタイムは未確認として残ります。
公式の版比較だけでは配布元のバックポートやWeb経路を確定できないため、
`actionable` / `potentially_affected` / `needs_evidence` を使い、サーバ全体の保護完了を断定しません。
公開リスナ上の重大度の高いnginx該当は `actionable` になります。
`DISCORD_WEBHOOK_URL` または `HARDSHELL_STATUS_WEBHOOK_URL` があるときだけ、新規 `actionable` を Discord HIGH として通知します（case_id で重複抑制）。
候補IDは資産・イメージ・導入版・アドバイザリに紐づきます。

`operations/systemd/` はローカル確認15分間隔です。PHP/nginx への外部取得は各URLで最低1時間空けます。
提供ユニットは `--ai` を使いますが、本番 drop-in で AI-less 運用できます。Typesafe 未整備時はルールベース通知のみです。
日次フルスキャンを置き換えるものではありません。

### Solo VPS Guardian（この VPS の運用面）

ランタイム境界: [`docs/ops/vps-guardian-runtime.md`](docs/ops/vps-guardian-runtime.md)

| 資産 | パス |
|---|---|
| 本番 Core | `/home/shugo/hardshell` |
| 本 Workspace | `/var/lib/orca-control/workspaces/hardshell-security` |
| secfeed | `/home/shugo/services/secfeed`, `secfeed-autonomous` |
| 公開エッジ | aoi-system `factory-nginx` |
| nginx 修復プレイブック | `operations/playbooks/nginx-upgrade.md` |
| 週次運用 | `docs/ops/weekly-ops.md` |
| 修復ティア（auto / approve / delegate）と完了報告・承認依頼の書式 | `docs/ops/remediation-reports.md` |
| 修復クラスタ（場所ごとの集計・owner・tier） | `docs/ops/remediation-clusters.md` |
| RSI（自己改善）段階0 仕様 | `docs/rsi/security-check-vps.md` |
| 本番反映 | `bin/deploy-production.sh`（**shugo** / docker fallback） |

導線: `install → timer → hardshell watch → Discord HIGH → approve_then_apply → receipt`。

```bash
hardshell status   # scanners + actionable + coverage_gaps + last remediation
hardshell watch -o build/early-warning.json
```

### AI の助言（決定表が主、モデルは補助）

`--ai` を付けると、ケースに助言（`ai_review`）を追加します。順序は次のとおりです。

1. **決定表**（`src/hardshell/analysis/rules.py`、既定）: ケースの根拠（`reason`、`packaging`、
   `exposure`、`distro_evidence`、KEV、EPSS）から `choice` と手順を表で決めます。モデル・API キー・
   予算は要りません。表に行がない形のケースだけが `uncertain` になります。
2. **ローカル LLM**: `uncertain` のケースだけを、`HARDSHELL_LLM_URL`（loopback の OpenAI 互換 `/v1`
   URL）と `HARDSHELL_LLM_MODEL` のモデルへ 1 回の実行につき 1 件送ります。
3. **Claude Haiku 5.5**（任意、既定はオフ）: ローカル LLM が使えないか応答しない（timeout / HTTP
   エラー）ときだけ使います。予算ポリシーの `providers.haiku.enabled: true` と、自分の
   `ANTHROPIC_API_KEY` の両方が必要です。

2〜3 は、明示的な予算ポリシーがなければ呼びません。実運転前に提供元・送信範囲・費用上限を
確認してください。

モデルに送るのは、検証済みの製品名・版・パッケージ形態・公開アドバイザリ・露出とベンダー修正の区分値
だけです。サーバ名・コンテナ名・イメージID・パス・秘密・生ログは送りません。
モデルの応答は64KiBと時間で制限し、提案手順は固定の選択肢だけ受け付けます。
API異常、曖昧さ、非該当というモデル回答でも既存候補を消したり優先度を下げたりしません。
検知・ケースの status と priority は AI に依存しません。モデル出力から shell を実行する経路はありません。

### スキャンの証拠状態

スキャン結果には `status` と `scanner_status` を追加しています。
Trivyの異常終了・不正/空レポート、要求したscannerの欠落は `partial` と終了コード2で報告し、
検出0件の成功として扱いません。`--scanner all` は全scannerの要求なので、未導入のものを
`unavailable` として記録し `partial` にします（既定の `system` だけのスキャンは変わりません）。
対象のない `nuclei` は失敗です。scannerが対象の一部しか見られなかったとき、対象がなかったときは
`scanner_evidence` の `coverage`（`partial` / `none`）に残します。古いレポートの既定状態は `legacy_unverified` です。

### 取得負荷と費用の制限

外部取得は永続SQLiteで、PHP公式ホスト全体をローリング1時間4回・24時間60回に制限します。
通常の2フィードは各URLで最低1時間＋0〜5分のジッター、リリース詳細は最低24時間空けます。
ETag/Last-Modifiedが返る場合に条件付き取得し、304なら保存済みの本文を再利用します。
429とRetry-After、5xx/通信障害はホスト単位の待機・指数バックオフ、401/403は自動再取得停止です。
再起動・並行実行・出力先変更では制限をリセットしません。停止中の旧情報は確認不足として扱います。
これは配信元が許容する頻度を保証するものではなく、この監視の内部上限です。
正常時も外部の新情報確認は概ね1時間以上間隔となり、5分以内の検知は保証しません。

AIの既定予算はゼロです。`build/state/ai/policy.json` がない、無効、破損、期限切れ、
価格未確定、モデル不一致の場合はモデルを呼び出しません（決定表の助言は出ます）。
`operations/ai-policy.example.json` は無効状態の設定例で、自動適用しません。
UTCの日次/月次でプロバイダごとの回数、Haiku の入力トークン・金額、ローカルLLMの入出力予約枠を制限します。
Haiku は 1 回につき入力 16,384・出力 1,024 トークンを予約します（$0.10 / $0.50 per MTok、
`price_valid_until` を過ぎると停止）。
同一の入力・モデル・ポリシー版は保存応答を再利用し、入力や根拠が変わった場合だけ再判定します。
予算切れやAI停止でもスクリプトによる検知・案件表示は継続します。

送信前に予算を原子的に予約し、失敗・タイムアウトでも予約を戻さず、同一要求を自動再送しません。
契約超過が返れば以後停止します。
Haiku は固定モデルと有効期限のある価格確認が必要です。金額枠は確認済み単価での予約枠であり、
提供元の実課金に対する保証ではありません。厳密な金額制限には提供元側の上限も併用します。
`ai_readiness` に理由を保存し、`watch --ai` は使う設定のモデルが利用不可の場合に終了コード3を返します。
ローカルLLMは非課金のローカル実行を明示した設定のみ対応し、8KiB入力・256出力トークンまでです。
予算台帳には保守的に8192入力・500出力トークンを予約します。専用Ollamaコンテナは
CPU 1コア・メモリ3GiB・スワップなし・同時1件・VPSループバック11436番だけに制限します。
`operations/compose.cpu-llm.yml` と `operations/Modelfile.cpu` が再現用の定義です。
モデルの一覧取得と残予算確認には推論を使いません。実推論の成功は別途canaryで確認します。
ローカル入力トークン枠は保守的な予約枠で、GPU時間や電力の厳密な上限ではありません。
従来の `scan --analyze` にあった無制限のClaude CLI呼出しは停止し、週次結果には解析保留と表示します。

試算（30日、取得先PHPのみ）:
旧5分案は通常17,280リクエスト/月、保存済みXML 1,503,200 bytesを毎回取得すると展開後約13.0GB/月。
改修案は通常最大1,440リクエスト/月、ホスト全体の上限は1,800回/月相当（各24時間60回）。
304・圧縮なしで毎回200の場合の展開後データは通常約1.08GB/月で、実転送量は圧縮・304で変わります。
これはVPSの転送課金額やCPU使用量の実測ではありません。既存Secfeedの他フィードは別集計です。
利用不可でも検知レポートを書き、終了コード3で監視異常を示します。
