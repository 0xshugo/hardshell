# 修復ティアと報告テンプレート

SOC 設計レポート `soc-autoremediation-20261213` §3-1・§3-4 の実装。**この仕組み自体は何も実行しない。**
実行できるのは従来どおり `hardshell fix --execute` の `AUTO` ルール（証明書更新・fail2ban 再起動・
unattended-upgrades 有効化）だけで、その範囲はテストで固定している。

## ティア（`src/hardshell/remediate/actions.py` の `RemediationTier`）

| tier | SOC | 憲法 Tier | 条件 | 扱い |
|---|---|---|---|---|
| `auto` | A | 0 / 1 | 可逆またはデータ損失なし・ロールバック手順あり・事前事後の検証が機械判定できる・allowlist 済み | 実行して完了報告 |
| `approve` | B | 2（1 クリック） | パッケージ・ユーザー領域の変更、イメージ更新、DB 設定、他人の worktree の削除 | 承認依頼 → 承認後に実行 |
| `delegate` | C | 2 / 他ドメイン | データ削除、他プロダクトのコード・依存、セキュリティ境界、課金・公開 | 起票・依頼のみ |

旧名の `propose` は `approve`、`alert` は `delegate` の別名として残している（`--tier propose` も動く）。
Stop Switch が ON のときは `auto` もすべて承認待ちに格下げする（§3-1。実行系を足すときの前提）。

各ルールは次の記述を持つ（実行はしない）。

| 項目 | 内容 |
|---|---|
| `verify` | 事後の確認。終了コード 0 で修復済み |
| `rollback` | 戻し方、または不要な理由 |
| `owner` | `root` / `runner` / `user:<name>` / `product:<repo>` / `image` / `apt` |
| `cluster_pattern` | `operations/remediation/clusters.yaml` のキー（場所単位の修復と結びつける） |

## 完了報告（SOC-A）: `CompletionReport.render()`

1 件の自動修復につき 1 通。Linear `AOI`・Orca Item・`scratch-log`・Discord に同じ本文を送る。

```markdown
### ✅ 自動修復完了: runner の古い externals を削除（SOC-A / Tier 1）
- 実行: 2026-12-14 04:10 JST / 実行者: hardshell-opsd（verb: runner-prune）/ 承認: 事前委任（Tier 1）
- 対象 cluster: runner:externals.2.338.0, runner:_work/_update
- 根拠: 現行 externals → externals.2.339.0（symlink）、runner アイドル
- 実行内容: `rm -rf …/externals.2.338.0 …/_work/_update`
- 事前 / 事後の検証:
  - runner サービス: active → active
- 解消見込み: 276 件（C5 / H174）。次回 dailyで確定する
- ロールバック: 不要（次回の自己更新で再作成される）
- 監査: /var/log/aoifuture/hardshell-ops.log #L1234、commit/PR: なし
- 残課題: runner:externals.2.339.0 の node24 npm 由来 12 件 → upstream 待ち
```

## 承認依頼（SOC-B）: `ApprovalRequest.render()`

同じ骨格で、「実行内容」を「実行予定」に変え、承認の場所・期限・却下時の代替を加える。
事前の確認は実行前にもう一度行う前提で書く。

```markdown
### 🟡 承認依頼: 放置 worktree の削除（SOC-B / Tier 2）
- 依頼: 2026-12-14 04:10 UTC / 依頼者: security-check-vps bot
- 対象 cluster: worktree:aoifuture-web/news-update-recovery
- 根拠: 最終コミット 11-25（18 日放置）、critical 2 / high 48
- 実行予定: `git worktree remove …/news-update-recovery`
- 事前の確認（実行前に再確認する）:
  - 未 push のコミット: 0 件
- 解消見込み: 115 件（C2 / H48）。次回 dailyで確定する
- ロールバック: push 済みブランチから git worktree add
- 承認: Orca Item `Needs you` / 期限: 2026-12-16 04:10 UTC
- 却下・期限切れの場合: 次回 daily で再提案しない。週次レビューの残課題に載せる
- 残課題: なし
```

慢性アラート（例: CPU の張り付き）の報告は、**原因 / 証拠 / 修正案 / リスク / ティア / 次アクション**の
6 項目で書く（レポート §1 の形式）。

## 自動で出る完了報告

`hardshell-autoremediate.timer`（`hardshell ops auto-remediate`）は、ops queue の `restart-container`・
`runner-prune`・`install-wheel`（トリガーが依頼したもの）の結果から `CompletionReport` を自動で作る。失敗時は「❌ 自動修復が完了しなかった」通知になる。
出力先と転記の分担は [`ops-request-queue.md`](ops-request-queue.md) の 4.7 を参照。
