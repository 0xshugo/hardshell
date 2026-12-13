# VPS security Workspace rules

- この Workspace 以外でセキュリティ修復を始めない。
- 修復は承認付きプレイブックのみ（`operations/playbooks/`）。`orca-control` から docker recreate しない。
- コンテナ内のプロセスマネージャ（pm2 など）を `docker exec` で単体 restart / stop / reload しない。復旧はコンテナ単位で、承認済みの経路（ops キュー verb `restart-container` かプレイブック）だけ。詳細: `docs/ops/runbook-alerts.md#コンテナ内のプロセスマネージャは単体で再起動しない`
- 本業タスク・他プロダクト実装を持ち込まない。
- 観測は `hardshell watch` / early-warning。本番ツリーは `/home/shugo/hardshell`。
- 詳細: `docs/ops/vps-guardian-runtime.md`
