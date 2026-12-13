# 修復クラスタ（`hardshell cluster`）

daily のホストスキャンは数万件の finding を出すが、その大半は数十の「場所」にまとまっている
（runner の古い `externals`、nvm の特定バージョン、worktree の `node_modules` など）。その場所を
消すか更新すれば、配下の finding はまとめて消える。CVE の一覧ではなく、この**修復単位（cluster）**
ごとに件数・所有者・対処を見る（SOC 設計レポート `soc-autoremediation-20261213` §2-1・§3-3）。

## 仕組み

| 部品 | 役割 |
|---|---|
| `src/hardshell/clusters.py` の `cluster_id` | finding の場所から cluster id を決める（上から順に最初に一致した規則） |
| `operations/remediation/clusters.yaml` | cluster id の正規表現 → `owner` / `tier` / `fix` / `verify` / `rollback` |
| `hardshell cluster <report>` | レポートを cluster ごとに集計し、件数の多い順に出す（`-f json -o <file>` で JSON） |
| `bin/scan.sh` | 当日のスキャン後に `reports/clusters/<report>.clusters.json` を書く |
| share-report | daily 分を `/var/lib/hardshell-shared/daily-clusters-latest.json` として共有する |

cluster id の規則（`clusters.py`）:

| 規則 | cluster id の例 |
|---|---|
| `actions-runner/{externals.<v>, bin.<v>, _work/_update, _work/__externals__/nodeNN, _work/<repo>/<repo>}` | `runner:externals.2.338.0` |
| `.nvm/versions/node/<v>` | `nvm:v24.12.0` |
| linuxbrew の `Cellar/<formula>`・`lib/node_modules`・`bin/<x>` | `brew:node` |
| `usr/lib/node_modules` | `apt:nodejs` |
| `.{cursor,vscode,antigravity}-server/…/<hash>` | `ide:cursor:<hash>` |
| `.worktrees/<repo>/<branch>` | `worktree:aoifuture-web/news-update-recovery` |
| 最初の `node_modules` / `site-packages` の親 | `app:opt/mcp-servers/memory-os-mcp` |
| trivy の OS パッケージ | `os:ubuntu 24.04` |
| コンテナイメージ（`metadata.image_ref`、digest を除く） | `image:n8nio/n8n:latest` |
| 上記以外（Go バイナリなど） | 場所そのもの（`usr/local/bin/trivy`） |

同じ cluster id は `hardshell delta` の指紋（`HardshellNewCriticalFindings`）にも使う。

## tier（§3-1）

| tier | 意味 | 現在の対象 |
|---|---|---|
| `auto` | 実行して完了報告（SOC-A）。可逆・検証可能・allowlist 済みのものだけ | runner の残骸（古い `externals.*` / `bin.*`、`_work/_update`、`__externals__/nodeNN`）。現行の symlink 先は除外し、runner がアイドルのときだけ |
| `approve` | 1 クリック承認の後に実行（SOC-B） | npm -g / nvm / brew / apt の node、IDE サーバの古い版、放置 worktree、イメージ更新、OS パッケージ |
| `delegate` | 起票・依頼のみ（SOC-C） | 他プロダクトの依存（aoi-system / aoifuture-web / memory-os-mcp / nictia）、どの規則にも当たらない cluster |

**このファイルから何かが実行されることはない。** `auto` の実行には、別途 Tier 2 の承認を受けた
opsd verb（`runner-prune` など、§3-5 の 6）が必要で、まだ存在しない。

## 使い方

```bash
hardshell cluster /var/lib/hardshell-shared/daily-latest.json --top 20
jq -r '.clusters[:20][] | [.findings, .by_severity.critical, .tier, .owner, .cluster] | @tsv' \
  /var/lib/hardshell-shared/daily-clusters-latest.json
```

`clusters.yaml` の変更は PR で行う（Tier 0）。`tests/test_cluster_summary.py` が §2-1 の各行の
対応と、`auto` が runner の残骸だけであることを固定している。
