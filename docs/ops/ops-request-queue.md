# Ops request queue（root 側リクエストキュー）

Status: 実装済み・**未インストール・無効のまま出荷**。有効化は Shugo の明示操作（`--enable-queue`）のみ。
関連: [`vps-guardian-runtime.md`](vps-guardian-runtime.md)（役割境界）、[`runbook-alerts.md`](runbook-alerts.md)（Tier と各アラートの修正者）、
[`../hcap-broker.md`](../hcap-broker.md)（inbox・owner チェック・quarantine の元設計）。

## 1. なぜ作るか

2026-12-04 のオーナー指摘: 「毎回自分が対応するのでは、AI 一人社長を支えているとは言えない」。
bot（`orca-control`、`NoNewPrivileges`）は sudo できないため、委任ポリシーで **Tier 1（事前承認済み）** の
ルーチン root 操作でも、Shugo かあらもと（Mac から SSH。一度切れた）を待っていた。

このキューは **Tier 1 の既存 5 種類だけ** を bot が自力で依頼できるようにする細い扉であり、権限の新設ではなく
「待ち時間の除去」。2026-12-13 にオーナー承認の自動修復 2 種類（`runner-prune` / `restart-container`、4.7）を追加し、2026-12-27 に `install-wheel`（4.8）の自動依頼も承認された。Tier 2（ファイアウォール、sshd、ユーザー/グループ、sudoers、パッケージ、HardShell ツリー外のパス）は
**表現すらできない**。

## 2. 流れ

```
orca-control                          root (hardshell-opsd, oneshot)
-------------                         --------------------------------
hardshell ops request <verb> [args]
  --reason ... --ref ...
  └─ .<id>.tmp → rename → requests/<id>.json   (1730 root:hardshell-ops-req, 書き込み専用)
                                      hardshell-opsd.path が起動
                                      1. Stop Switch を確認（ON なら何も claim しない）
                                      2. requests/ → work/ へ rename で claim
                                      3. ファイル検査: 通常ファイル・symlink でない・nlink=1・
                                         owner が許可 uid（root は常に不可）・4 KiB 以下
                                      4. 1 回だけ読んで JSON を厳格検証（verb/arg の enum）
                                      5. 年齢（claim 前の ctime 基準）・重複 id（結果ファイル＋90 日 id 索引）・Stop・レート制限
                                      6. 監査ログへ「実行意図」を追記してから固定コマンド実行
                                      7. results/<id>.json（group 読み取り）+ 監査ログ + Pushgateway
hardshell ops result <id>  ◄───────── results/<id>.json
```

### リクエスト形式

```json
{"verb": "apply-compose", "args": ["aoi-system"], "requested_by": "orca-control",
 "reason": "mem_limit を上げた PR のコンテナ反映", "ref": "Orca item #123 / PR #80"}
```

キーはこの 5 つのみ（未知キー・欠落・重複キー・`NaN` は拒否）。`reason` ≤ 500 文字、`ref` ≤ 200 文字、制御文字・
bidi 制御文字は不可。`requested_by` は自己申告で、監査上の主体は **ファイル owner の uid**。

## 3. verb allowlist（完全一覧）

コマンドは `src/hardshell/opsq/verbs.py` のテーブルで固定。リクエスト・config・環境変数から verb も引数も増やせない。
シェルは経由せず argv の固定リストで実行する。

| verb | 引数（enum のみ） | 実行されるコマンド | 備考 |
|---|---|---|---|
| `sync-hardshell` | なし | `/usr/local/sbin/hardshell-ops sync-hardshell` | main の fast-forward のみ（自動ロールバックは wrapper 側）。結果の `output_tail` は 500 文字まで |
| `reload-alerts` | なし | `/usr/local/sbin/hardshell-ops reload-alerts` | promtool 合格後のみ（wrapper 側） |
| `apply-compose` | `secfeed-autonomous-shadow` \| `freshrss` \| `umwelt-mvp` \| `aoi-system` | `/usr/local/sbin/hardshell-ops apply-compose <svc>` | wrapper の既存 allowlist と同一 |
| `apply-monitoring` | なし | `/home/shugo/hardshell/operations/monitoring/apply-monitoring.sh --apply --merge` | スクリプトと**`/` までの全親ディレクトリ**が root か `shugo` 所有・symlink 不可・group/other 書き込み不可であることを実行前に検査（4.2）。結果の `output_tail` は 500 文字まで |
| `timer-start` / `timer-restart` | `hardshell-watch.timer` \| `hardshell-host-health.timer` | `/usr/bin/systemctl start\|restart <timer>` | |
| `service-start` / `service-restart` | `hardshell-watch.service` \| `hardshell-host-health.service` | `/usr/bin/systemctl start\|restart <service>` | oneshot は完了まで待つ（最大 10 分） |
| `runner-prune` | なし | `/usr/local/libexec/hardshell/opsd-runner-prune` | **SOC-A（2026-12-13 オーナー承認）**。GitHub Actions runner（`/home/runner-user/actions-runner`）の古いディレクトリだけを削除: 現行 `externals` symlink の参照先以外の `externals.*`、`_work/_update`、`_work/__externals__/node16`、現行 externals に node20 が無いときの `_work/__externals__/node20`。runner がアイドル（`Runner.Worker` と自己更新なし、最大 10 分待つ）のときだけ。削除は一時 systemd unit（`systemd-run --wait --collect -p User=runner-user`、最小サンドボックス、書込みは runner ディレクトリのみ）で **runner-user として**行い（`setpriv` は NoNewPrivileges+RestrictSUIDSGID 下で CAP_SETUID を失い EPERM になるため使わない）、root はバックアップ（`/var/backups/hardshell/runner-prune-*.tar.gz`、0600、7 日保持）だけを作る。事後に runner サービスが active のままか検証。24 時間に 1 回・負荷時は延期 |
| `restart-container` | `postiz-nklfpjy8ssp6du6itxinr4jd` のみ | `/usr/local/libexec/hardshell/opsd-restart-container <container>` | **SOC-A（2026-12-13 オーナー承認、§1-1 P3）**。`docker restart --time 30` のみ（recreate・pull・イメージ変更なし）。60 秒後と 120 秒後に health と pm2 の `restart_time` を見て、healthy かつ増えていなければ成功。24 時間に 1 回・負荷時は延期 |
| `install-wheel` | なし | `/usr/local/libexec/hardshell/opsd-install-wheel` | **Tier 0 PR（オーナーレビュー必須、root 権限を広げる）**。本番ツリー（固定）が `main` 上・追跡ファイルの変更なし・HEAD が `origin/main` に含まれるときだけ、その HEAD から wheel を作り sha256 を固定して `install-hardshell-executor.sh --dry-run` → 本番で venv を更新。依存は同じコミットの `uv.lock` からハッシュ固定（4.8）。30 分に 1 回・負荷時は延期。詳細 4.8 |

- `hardshell ops verbs` で現在の allowlist と enum を JSON で確認できる。
- helper verb（`runner-prune` / `restart-container` / `install-wheel`）の実行ファイルは `install-hardshell-opsd.sh` が置く root 所有のコピーで、
  runner は root 所有・通常ファイル・symlink なし・group/other 書込不可でなければ実行しない（`executable_untrusted`）。
  コンテナ名の allowlist（`RESTART_CONTAINERS`）はコードとヘルパーの両方に固定され、テストが一致を確認する。
- キュー自身（`hardshell-opsd.*`）、broker、executor のユニットは **enum に含めない**（自分の門番を再起動できない）。
- **永久に対象外（Tier 2・オーナー専任）**: firewall/ufw/iptables/nft、sshd、ユーザー・グループ、sudoers、パッケージの
  導入/削除、HardShell ツリー外のパス、任意コマンド、`docker` の任意実行（`restart-container` の allowlist 1 件への `docker restart` だけが例外）。`verbs.self_check()` が禁止語と enum の閉じ方を
  検査し、テストと `--verify`（`verb_table`）で毎回確認する。

## 4. 脅威モデル

### 4.1 前提

キューは **`orca-control` が root として起動できるものを広げる**。守るべき不変条件は「広がる範囲が、すでに
Tier 1 として事前承認された操作に一致し、それ以上ではない」こと。`orca-control` が完全に乗っ取られた場合を想定して書く。

### 4.2 `orca-control` が侵害された場合にキュー経由でできること

| できること | 上限 |
|---|---|
| 上表 11 verb のいずれかを依頼する | **1 時間あたり 10 件**（永続スライディングウィンドウ。設定上限 60）。1 度に 1 件ずつ・1 run 最大 10 件 |
| `apply-compose` で 4 つの allowlist サービスを再作成する | すでに Tier 1。イメージ・compose 定義は PR レビュー/マージ済みの内容（bot はそれを変えられない: `/home/shugo` は読めない） |
| `sync-hardshell` で本番ツリーを `origin/main` の fast-forward に進める | main のみ・ff のみ・自動ロールバック。**信頼の根は main への merge（ブランチ保護とレビュー）** であり、bot が merge できないことが前提 |
| `apply-monitoring` で、merge 済みのスクリプトを root で再実行する | 上と同じ。merge 済みコードしか動かない。スクリプトと `/` までの全親ディレクトリが root/shugo 所有・非 symlink・非 group/other 書込でなければ実行しない（下の **shugo ツリー依存**） |
| hardshell-* タイマー/サービスの start/restart | 2 つのタイマーと 2 つのサービスのみ。多数回の restart による負荷は 10 件/時間で頭打ち |
| `restart-container` で postiz を再起動する | allowlist の 1 コンテナ・**24 時間に 1 回**（`cooldowns.json`、失敗しても消費）。最悪でも 1 日 1 回、投稿処理が 1〜2 分止まる（Temporal が再試行） |
| `runner-prune` で runner の古いディレクトリを消す | 固定の 4 種類のパスだけ・24 時間に 1 回・runner アイドル時のみ・削除は runner-user 権限（root では消さない）・7 日分のバックアップあり。現行 externals・`bin.*`・`_work/<repo>` は対象外 |
| `install-wheel` で venv を作り直す | 引数なし。**merge 済みの `main` の HEAD しか入らない**（ツリーが汚れている・別ブランチ・`origin/main` に無いコミットなら拒否）。最悪でも「main の最新コードを今すぐ入れる」だけで、30 分に 1 回。信頼の根は `sync-hardshell` と同じく main への merge |
| 結果ファイル（redact 済み・末尾）の読み取り | wrapper 出力の末尾のみ（`sync-hardshell`/`apply-monitoring` は 500 文字、他は 2000 文字）。全文は root 専用の監査ログ。結果には `log_ref` だけ返す。秘密は best-effort で伏字化（4.4） |

**shugo ツリー依存（信頼の前提）**: `apply-monitoring.sh` は `shugo` 所有のツリー（`/home/shugo/hardshell`）にあり、root が実行する。
つまり **`shugo` アカウント（またはそのツリーに書き込める者）が、このキュー経由の root コード実行の信頼の根の一部**になる。
runner は実行の都度、スクリプトと `/` までの全親ディレクトリが「root または `script_owner_users`（既定 `shugo`）所有で、group/other 書き込み不可、
symlink なし」であることを検査し、満たさなければ実行せず `script_path_untrusted` で拒否して監査ログに `opsd.script_untrusted` を残す。
同じ検査をインストーラの `--verify`（レシートの `executables`）でも行う。検査は実行直前のもので、`shugo` 自身が検査後にスクリプトを差し替える競合は
防げない（`shugo` の侵害は元々この経路の前提）。`sync-hardshell` も同じツリーを fast-forward するため、ツリーの完全性は main の保護に依存する。

### 4.3 できないこと（なぜ）

- **任意コマンド・任意引数**: verb・引数は enum 照合で、argv は固定テーブルから生成。シェルなし。ファイル内容は 1 回読んだコピーだけが使われ、
  読んだ後に書き換えても無関係（`test_a_file_swapped_after_the_claim_cannot_change_what_runs`）。
- **Tier 2 の領域**: 表現できる語彙に含まれない。`FORBIDDEN_TOKENS` テストが全 enum 組み合わせの argv を総当たりで検査する。
- **ゲートの無効化**: STOP ファイルは `/etc` 配下の root 専用。キューのユニット・キュー設定・broker・executor は enum 外。
  ユニットは `ProtectSystem=strict` で、root でも書き込めるのは spool・state・log、HardShell ツリー・compose サービス、
  `apply-monitoring.sh` が配置する `/usr/local/libexec/hardshell` と `/etc/systemd/system` のみ（sudoers・sshd・firewall の設定は書込不可）。
  `/etc/systemd/system` が書けるのは `apply-monitoring` の merge 済みコード経由であり、bot が任意のユニットを置けるわけではない。
- **監査の改ざん**: 監査ログは root 所有・`chattr +a`・ハッシュチェーン。`orca-control` は読めない。
- **他アカウントのなりすまし**: owner uid が許可リスト（既定 `orca-control` のみ）にないファイルは quarantine。**root は常に不可**。
  `shugo` などログインユーザーを入れるには config に明示が必要で、`--verify` がグループ構成を検査する。
- **spool 経由の攻撃**: ファイルは symlink・FIFO・ディレクトリ・hard link・不正な名前・4 KiB 超・古い（既定 1 時間超）ものを拒否または quarantine。
  `O_NOFOLLOW`・`fstat` の inode 照合（claim 前の `lstat` との照合を含む）を行う。requests は書き込み専用（1730・sticky）で、他人のファイルを列挙・読取・削除できない。
  年齢は **claim の rename より前の `lstat` の ctime**（owner が設定できない）で測る。rename は ctime を更新するため、rename 後に測ると常に約 0 秒になる。
- **ゴミファイル洪水による DoS（ディスク・inode・監査ログ・起動制限）**: 侵害された `orca-control` は大量・巨大・疎なファイルを requests に置ける。
  対策は 4.4 の 2。この経路で守れるのは **ディスク/inode/ログの枯渇と unit の恒久的な failed 化の防止**であり、**キューの可用性は保証しない**
  （洪水中は正規リクエストの処理が遅れる/止まる。復旧手段は従来どおり Shugo の手動 Tier 1/2 経路）。
- **shugo ツリー依存**: `apply-monitoring` と `sync-hardshell` は `shugo` 所有のツリーを信頼する（4.2）。`shugo` の侵害、またはツリーの親ディレクトリが
  group/other 書き込み可になった場合、その内容が root で動く。runner と `--verify` が親ディレクトリの所有者・書込ビットを検査するが、`shugo` 本人は防げない。

### 4.4 残るリスクと許容理由

1. **wrapper と `apply-monitoring.sh` は root で動く既存コード**。キューはそれらの入口を増やすだけで、中身は変えない。
   新しい能力は「Shugo/あらもとの手を介さず起動できる」ことのみ。委任ポリシーが事前承認した範囲に限定される。
2. **リクエスト洪水・ゴミファイル洪水**: 正規リクエストは 10 件/時間で頭打ち（超過は `rate_limited`、結果ファイルあり）。ゴミ（巨大・大量・疎・不正名）は次で抑える:
   - **1 run あたりの claim 予算** `max_files_per_run`（既定 10、最大 50）。**拒否・quarantine・消えたファイルを含む全ての claim 試行**を数え、超えたら claim をやめる
     （`stopped_by: claim_budget`）。requests/ の一覧は run ごとに 1 回・予算件数だけ取る。
   - **run の時間予算** `run_budget_seconds`（既定 2400 秒 < `TimeoutStartSec=45min`）。次の claim の前に、残り時間が最長 verb のタイムアウト（900 秒）＋ 60 秒の余裕
     未満なら止める（verb は claim 後でないと分からないため最長で見積もる）。`stopped_by: time_budget`。
   - **4 KiB 超のファイルは保管せず削除**する。名前とサイズは監査ログ（`opsd.rejected`）にのみ残り、結果ファイルには `too_large` が出る。
   - **保持件数の上限** `max_retained_per_dir`（既定 1000）: `done`/`rejected`/`quarantine`/`results` は新しい順にこの件数だけ残し、古いものは run の最後に削除
     （`opsd.pruned` を監査ログに記録）。90 日の tmpfiles 掃除は併用。
   - **run の単一化**: `state_dir/run.lock` の `flock` を run 全体で保持。2 つ目の run は何もせず exit 0（ログ 1 行、`stopped_by: lock_held`）。
   - **起動回数**: `hardshell-opsd.path` は 60 秒に 6 回まで（`TriggerLimitBurst=6`）。超えると **path ユニットだけが failed になり監視をやめ**、5 分タイマーが
     処理を続ける（劣化運転）。サービス側は `StartLimitIntervalSec=0`（start-limit-hit にならない）ので、サービスとタイマーは恒久的に止まらない。
     洪水の対処後に再開: `sudo systemctl reset-failed hardshell-opsd.path && sudo systemctl start hardshell-opsd.path`。
   - **可視化**: Pushgateway の `hardshell_opsd_requests_pending`（run 後に requests に残った件数。洪水中は増え続ける）。
   - リクエスト id は 90 日間再利用不可（`state_dir/seen-ids.json`、上限 5000 件）。失敗・タイムアウト・結果が消えた id も再利用できない。
3. **結果ファイルの情報流出**: wrapper の出力末尾が `orca-control` に見える。伏字化は best-effort（`KEY=value` 形式の秘密、Bearer、
   既知トークン形式、URL 内認証情報）。wrapper が秘密を出力しないことは wrapper 側のレビュー事項。
4. **本物のレビューが唯一の門**: `sync-hardshell` と `apply-monitoring` は「main にある内容を信頼する」設計。bot に merge 権限を与える場合は
   このキューの脅威モデルを再評価すること（**本 PR は merge 権限を前提にしない**）。
5. **kill の失敗**: タイムアウト時にプロセスグループへ SIGKILL を送るが、uid を切り替えた子には CAP_KILL が必要（ユニットに付与）。それでも失敗した場合は握りつぶさず
   ログに残し、結果の reason を `timeout_kill_failed`（outcome は `timeout`）にする。この場合は子が残っている可能性があるので手動確認する。
6. **ネットワーク**: ユニットは loopback のみ許可（Pushgateway 用）。wrapper の `sync-hardshell` が `git fetch` で外向き通信を必要とする場合、
   緩和は Tier 2 判断（4.6）。

### 4.5 監査証跡

- `/var/log/hardshell-opsd/opsd.jsonl`: ハッシュチェーン付き JSON Lines、`chattr +a`、root:root 0640。**実行意図（`opsd.exec`）を実行前に追記**し、
  書けなければ何も実行しない（`audit_unavailable` で reject、unit は exit 7）。実行後は `opsd.result`、それ以外は `opsd.<outcome>`。
  記録: id・verb・args・argv・requested_by（自己申告）・reason・ref・owner uid・sha256・exit code・所要時間。
- **ログのローテーション**: `chattr +a` が付いているため logrotate や `mv`/truncate は失敗する（意図どおり）。ローテーションは手動で:
  先に Stop Switch（`sudo touch /etc/hardshell-opsd/STOP`）で run を止め、実行中の run がないことを確認 →
  `sudo chattr -a /var/log/hardshell-opsd/opsd.jsonl` → `sudo mv opsd.jsonl opsd.jsonl.<日付>` →
  `sudo install -m 0640 -o root -g root /dev/null opsd.jsonl && sudo chattr +a opsd.jsonl`（ハッシュチェーンは新ファイルで GENESIS から始まる）→
  旧ファイルにも `chattr +a` を付け直して保管 → `audit-verify` を両方に実行 → STOP を解除。`--verify` が append-only を再確認する。
- 検証: `sudo /opt/hardshell-executor/venv/bin/hardshell opsd audit-verify`。状態: `hardshell opsd status`（読み取り専用）。
- `results/<id>.json`（`orca-control` 可読）と、処理済みリクエスト本体は `done|rejected|quarantine/` に 90 日保持（tmpfiles）。
- Pushgateway: `hardshell_opsd_requests_total{verb,outcome}`（verb は allowlist ＋ `invalid`、outcome は
  `ok|failed|timeout|rejected|rate_limited|quarantined|unknown` で、ラベル数は固定）、`hardshell_opsd_kill_switch_engaged`、
  `hardshell_opsd_requests_pending`（run 後に requests に残った件数）、`hardshell_opsd_last_run_ok`、`hardshell_opsd_last_run_timestamp`。
- 運用ルール（CLAUDE.md 共通運用）: 作業完了ごとに `scratch-log` で記録、Linear/Orca Item に `ref` を残す。

### 4.6 Tier 2 のまま残す判断

- ユニットのネットワークを広げる（`sync-hardshell` が外向き通信必須と判明した場合）。`--verify` の露出スコアが 2.3 を超えるなら、閾値を上げる判断も Shugo。
- verb の追加。コード変更と本ドキュメントの脅威モデル更新が必須。
- `orca-control` 以外を許可 owner に追加する。

### 4.7 自動修復（SOC-A）: helper verb とトリガー

2026-12-13 にオーナーが 2 つの操作を「自動実行 + 完了報告」として承認した（SOC 設計 §3-1 A①②、item 107）。
`runner-prune` と `restart-container` がその verb。2026-12-27 に 3 つ目として、既存の verb `install-wheel`（4.8）の自動依頼も
承認した（12-26 に 3 回の merge の後、venv が古いまま 21 時間残ったため）。依頼するのは bot ではなく **トリガー**
`hardshell-autoremediate.timer`（2 分ごと、`orca-control`、`hardshell ops auto-remediate`）:

| トリガー | 依頼 | 条件 |
|---|---|---|
| Prometheus の `AppRestartLoop` が firing（`container` ラベルが allowlist） | `restart-container <container>` | 同じコンテナは 24 時間に 1 回 |
| 最新の daily レポートに runner の残骸の finding（`_work/_update`、`_work/__externals__/node16`、または 2 つ以上の `externals.<v>`） | `runner-prune` | 24 時間に 1 回、同じレポートは 1 度だけ見る。node20 だけでは依頼しない（現行が使っている可能性がある） |
| Prometheus の `hardshell_executor_wheel_code_drift == 1`（`HardshellExecutorWheelDrift` の条件。`for: 24h` は待たない） | `install-wheel` | **本番 commit ごとに最大 1 回**。`version.json` で本番ツリーが `main`・変更なし・`code_drift` が false でないとき |

`install-wheel` の commit ごと 1 回は、トリガーの `state.json`（`wheel_commits`）で守る（opsd 側のクールダウンは 30 分なので、これだけは
トリガー側が本体）。依頼を書く前に状態を保存し、保存できなければ依頼しない。実行して失敗・拒否（`refused`）した commit は報告して終わりで、
本番ツリーの commit が変わるまで再依頼しない（同じ commit をもう一度試すのは手動の `hardshell ops request install-wheel`）。
Stop Switch 中は依頼せず、commit も消費しない。延期・レート超過・`cooldown` など何も実行していない結果も消費せず、35 分後に再依頼する。
ツリーが汚れている・`main` でない間は待つだけ。version.json は watch ごと（25 分）に更新されるので、merge から依頼まで 30 分ほどかかる。
この依頼を出すのは `hardshell-autoremediate.timer` だけで、イベントコアには経路が無い。`install-hardshell-events.sh --enable` はこの timer を
止めるので、その後も自動更新を続けるなら timer を有効に戻す。

ガード（上の commit ごと 1 回を除き、すべて root 側の runner が強制する。トリガー側の 24 時間は礼儀で、外しても root 側で止まる）:

- **Stop Switch**: どちらかの STOP ファイルで claim 自体が止まる（5 章）。トリガーを止めるだけなら
  `sudo systemctl disable --now hardshell-autoremediate.timer`。
- **1 時間あたりの上限**: 既存の 10 件/時間を全 verb で共有。
- **同一クラスタは 24 時間に 1 回**（`install-wheel` は 30 分に 1 回）: verb + 引数ごとに `state_dir/cooldowns.json` に開始時刻を記録（`cooldown`）。
  実行した時点で記録するので、失敗したものを繰り返さない。延期・レート超過・Stop では記録しない。
- **負荷時は延期**: `load1 > CPU 数 × 1.5` または `MemAvailable < 2 GiB`（bot の `resource-guard.sh` と同じ基準。
  config `resource_guard_load_factor` / `resource_guard_min_mem_mb`）なら `deferred_resource_guard` で拒否し、何も消費しない。
  トリガーは次の周期で再依頼する。runner の内側からは他ユーザーのプロセスが見えない（`ProtectProc=invisible`）ので、
  `resource-guard.sh` の「重いジョブが動いている」判定は使わない。
- **監査**: 既存の `opsd.jsonl`（実行意図 → 結果、ハッシュチェーン）。延期の理由（`resource_guard`）も記録する。

**完了報告（§3-4）**: トリガーは次の周期で結果を読み、helper が最後に出す `REPORT {json}` 行から
`CompletionReport`（成功）または失敗通知を作る。出力先は `/var/lib/hardshell-autoremediate/reports/<id>.md`、
journal（`journalctl -u hardshell-autoremediate.service`）、`/etc/hardshell-opsd/autoremediate.env` に
`HARDSHELL_AUTOREMEDIATE_DISCORD_WEBHOOK=<url>` があれば Discord。Linear・Orca Item・`scratch-log` への転記は
security-check-vps bot が reports/ から行う。`runner-prune` が「消すものなし」だった場合は報告しない。

**ユニット側の追加権限**（`hardshell-opsd.service`）: `ReadWritePaths` に `/home/runner-user/actions-runner` と
`/var/backups/hardshell`（tmpfiles で root 0700、7 日で掃除）。capability は増やしていない（runner-user への切り替えは
既存の `CAP_SETUID/SETGID`、docker.sock は既存の AF_UNIX）。

### 4.8 `install-wheel`: venv の更新（Tier 0 PR、オーナーレビュー対象）

**なぜ**: `hardshell-auto-sync` は本番ツリー `/home/shugo/hardshell` を fast-forward するが、ジョブ・イベントコア・opsd が
実際に動かすのは `/opt/hardshell-executor/venv` の sha256 固定 wheel。更新する verb が無く、merge 済みの修正（#152、#157）が
数日入らなかった。

**流れ**（`operations/opsd/opsd-install-wheel.sh`）:

1. opsd（サンドボックス内）はツリーに触らず、`systemd-run --wait --pipe` で一時ユニット `hardshell-install-wheel-<stamp>`
   （root、**IP ネットワークなし**、`RuntimeMaxSec=840` < verb の 900 s、`ProtectHome=read-only`）を起動する。opsd 内では
   `setpriv` が EPERM になる（`runner-prune` と同じ理由）ので、ツリー所有者としての処理はすべてこのユニットで行う。
2. ツリー所有者として検査: ブランチ `main`、追跡ファイルの変更なし（`git status --porcelain --untracked-files=no`）、
   HEAD が `refs/remotes/origin/main` に含まれる。どれかが外れれば `refused`（`tree_dirty` / `not_on_main` /
   `head_not_on_origin_main` / `tree_missing` / `no_head`）で何もしない（exit 2）。
3. HEAD の sha を `git archive` して **root 所有のディレクトリに展開**（未追跡ファイルは入らない。以降 root が実行するもの
   ＝インストーラと uv.lock 変換はこのコピーから。ツリーのファイルは root で実行しない）。
4. 依存: root がそのコピーの `uv.lock` を `operations/opsd/uv-lock-export.py` でハッシュ固定の requirements に変換
   （runtime のみ・dev 除外・marker 評価・wheel のハッシュだけ。解決はしない。候補が無い/複数/レジストリ外/wheel 無しなら中止）。
5. ビルド: 別の一時ユニットで**ツリー所有者として**（root ではない。`ProtectSystem=strict`、書込みは作業ディレクトリの `out/` だけ、
   ネットワークは PyPI 用に可）。`install-wheel-build-requirements.txt`（hatchling と依存をバージョン + sha256 で固定）と
   手順 4 の依存 wheel を `pip download --require-hashes --only-binary=:all: --no-deps` で取り、`pip wheel --no-index --no-deps`
   でオフラインに wheel を作る。
6. root が wheel を root 所有ファイルにコピーしてその sha256 を取り、依存 wheel も root 所有ディレクトリへ。
   `install-hardshell-executor.sh --dry-run --wheel … --wheel-sha256 … --source-commit … --deps-requirements … --deps-dir …`、
   成功したら同じ引数で本番。依存は `pip install --no-index --find-links <dir> --require-hashes --only-binary=:all: --no-deps`
   （pip が全ファイルのハッシュを照合）で wheel より先に入れる。失敗はその段階名（`dry_run_failed` / `install_failed`）で止まる。
7. スモーク（`import hardshell.cli, hardshell.opsq.runner, hardshell.eventcore.core` と `hardshell --help`）。入れた wheel を
   `/var/lib/hardshell-install-wheel/wheels/<sha256>/<元のファイル名>`（root 0600、新しい 3 つ。pip はファイル名を変えた wheel を拒否するので名前はそのまま）に残す。受領書は `…/last.json`。
8. `hardshell-events.timer` が有効なら、走っている tick の終了を待って（切らない、最大 120 s）新しいコードで 1 tick
   `systemctl start hardshell-events.service`（`events_tick`: `ok` / `failed` / `busy` / `skipped_timer_disabled`）。
9. opsd 自身: 依頼したのは今走っているこの run なので、ここで再起動すると結果ファイルを失う。そこで成功時だけ
   `systemd-run --no-block` で別ユニット `hardshell-install-wheel-restart-<stamp>` を予約し、**この run が終わって結果を書いた後**
   （`hardshell-opsd.service` が inactive になるまで最大 2700 s 待つ）、キューが有効なら `systemctl start --no-block hardshell-opsd.service`
   を 1 回（新しいコードで起動することの確認。oneshot なので次の起動から常に新しい venv を使う）。結果は
   `/var/lib/hardshell-install-wheel/last-opsd-restart.json` と journal。

**結果**: `output_tail` の最後の `REPORT {json}` 行に `git_commit`、`wheel`、`wheel_sha256`、`deps_sha256`、`deps_pinned`、
`installed_at`、`events_tick`、`opsd_restart`（`scheduled` / `schedule_failed` / `not_scheduled`）、失敗時は `stage` と `reason`。
venv 側にも `/opt/hardshell-executor/installed-wheel.json`（wheel、sha256、commit、deps_sha256、時刻）が残り、share-report が
`version.json` の `executor_wheel` と `hardshell_executor_wheel_code_drift` に出す（アラート `HardshellExecutorWheelDrift`）。

```bash
hardshell ops request install-wheel --reason "deploy #157" --ref "PR #157"
hardshell ops result <id> | jq -r .output_tail | grep '^REPORT ' | sed 's/^REPORT //' | jq .
jq .executor_wheel /var/lib/hardshell-shared/version.json
```

**広がる権限（オーナー判断）**: これまで opsd が root で起こせたのは固定の wrapper・systemctl・helper だけだった。この verb で
opsd は **サンドボックス外の root 一時ユニット**を起動し、そこで (a) 本番ツリーの merge 済みコミットからビルドしたコードを
root 所有 venv（opsd・executor・broker・イベントコアが root/専用ユーザーで動かすコード）に入れ、(b) そのコミットの
`install-hardshell-executor.sh` を root で実行する（ユニット・sysusers・tmpfiles の再適用を含む）。信頼の根は
`apply-monitoring` / `sync-hardshell` と同じく **main への merge**（＋本番ツリー所有者）。bot が選べるのは「今の main を入れるか」だけ。

**残るリスクと割り切り**:

- ビルドは PyPI からのダウンロードを含む（ツリー所有者、サンドボックス内）。取るファイルはすべて sha256 固定なので、改ざんは
  pip が拒否する。PyPI が落ちていれば `build_failed` で何も変わらない。
- `pip install --force-reinstall` は opsd の run が動いている venv を置き換える。runner は必要なモジュールを起動時に読み込み済みで、
  この run の残り（結果の書込み）は影響を受けないが、同じ run の後続リクエストは新旧混在になりうる（次の run からは新しいコード）。
- uv.lock に無いパッケージが venv に残っていても消さない（`pip install` は追加・更新だけ）。
- `hardshell-executor.service`（常駐）は再起動しない。新しいコードは次回の起動から。必要ならオーナーが
  `sudo systemctl restart hardshell-executor.service`。
- `/usr/local/libexec/hardshell` の `share-report` や opsd helper 自身はこの verb では更新しない（それぞれ
  `grant-orca-readonly.sh` / `install-hardshell-opsd.sh`、collector は既存の `apply-monitoring` verb）。

**ロールバック**（オーナー、root）:

```bash
sudo ls -t /var/lib/hardshell-install-wheel/wheels/
W=/var/lib/hardshell-install-wheel/wheels/<sha256>/hardshell-0.1.0-py3-none-any.whl
sudo operations/install-hardshell-executor.sh --dry-run --wheel "$W" --wheel-sha256 <sha256>
sudo operations/install-hardshell-executor.sh --wheel "$W" --wheel-sha256 <sha256>
```

verb を止めるだけなら Stop Switch（5 章）。verb 自体を外すのはコード変更（`VERBS` から削除）と
`sudo rm -f /usr/local/libexec/hardshell/opsd-install-wheel`（helper が無ければ runner は `executable_untrusted` で拒否する）。

## 5. Stop Switch（Shugo が止める方法）

どちらかのファイルが存在すれば、ランナーは **次の claim の前に停止** し、実行中でない限り何も実行しない。
存在確認ができない場合（`lstat` が ENOENT 以外）も停止扱い。

```sh
sudo touch /etc/aoifuture/hardshell-ops.STOP   # 共通 Stop Switch（wrapper・executor・broker と共有）
sudo touch /etc/hardshell-opsd/STOP            # このキュー専用
# 解除
sudo rm /etc/aoifuture/hardshell-ops.STOP /etc/hardshell-opsd/STOP
```

- 停止中に届いたリクエストは requests/ に残る。解除後 5 分以内（タイマー）に処理されるが、**1 時間（`max_request_age_seconds`）を超えたものは
  `expired` で拒否**される（古い意図を後から実行しない）。年齢は claim 前の ctime で測るので、停止中に溜まったものも確実に失効する（実ファイルの ctime で検証するテストあり）。requests/ は tmpfiles が 1 日で掃除する。
- 実行直前にも再確認する（claim 後に STOP が置かれたら `stop_switch` で reject、結果ファイルあり）。実行中のコマンドは止めない。
- 完全に無効化する: `sudo systemctl disable --now hardshell-opsd.path hardshell-opsd.timer`。
  `sudo gpasswd -d orca-control hardshell-ops-req` で依頼自体もできなくなる。
- `--verify` は両 STOP パスが config にあり、親ディレクトリが root 専用書込で、ユニットの `InaccessiblePaths=` に隠されていないことを検査する。

## 6. インストール（root、一度だけ）

事前に wrapper（`/usr/local/sbin/hardshell-ops`）と executor の venv（`/opt/hardshell-executor/venv`）が必要。

```sh
cd /home/shugo/hardshell && git pull --ff-only          # マージ後
sudo operations/install-hardshell-opsd.sh --dry-run     # 全ステップを表示（変更なし）
sudo operations/install-hardshell-opsd.sh               # 無効のままインストール
sudo systemctl restart <Orca bot のサービス>            # orca-control が新グループを取得するため
sudo operations/install-hardshell-opsd.sh --verify      # 無効状態のレシート（inert）
```

有効化は別の明示ステップ:

```sh
sudo operations/install-hardshell-opsd.sh --enable-queue --dry-run
sudo operations/install-hardshell-opsd.sh --enable-queue   # 無効状態のレシートが通らなければ有効化しない
sudo operations/install-hardshell-opsd.sh --enable-queue --verify
```

**順序（再インストール時も）**: 依頼を実行させたまま unit と helper を入れ替えない。インストーラは次の順で動く。

1. `hardshell-opsd.path`・`hardshell-opsd.timer`・`hardshell-autoremediate.timer`（あるもの）を stop する。
2. 実行中の `hardshell-opsd.service` があれば終了を待つ（stop はしない。960 秒で終わらなければ何も書き換えずに中止し、止めたものを戻す）。
3. unit と helper を書き換え、`systemctl daemon-reload` の完了を待つ。
4. 止めた時点で active か enabled だったものを start する（`--enable-queue` では `enable --now`）。
   待っていたリクエストは start した timer が拾う（起動後 5 分を過ぎていれば `OnBootSec=` によりすぐ）。

途中で失敗した場合、トリガーは止めたままになる（インストーラが表示する）。原因を直して再実行すれば、enabled のものは戻る。
enabled のまま手で `stop` していたトリガーも再インストールで start されるので、止め続けるときは STOP ファイル（5 節）か
`disable --now` を使う。2026-12-13 はこの順序が無く、unit を 15:30:12、helper を 15:30:13 に入れ、待っていたリクエストが
15:30:27 に**古い unit**（`ProtectHome=tmpfs`、runner の `ReadWritePaths` 無し）で動き、`daemon-reload` の完了は 15:30:36 だった
（`runner-prune` は `runner_not_found` で失敗）。

インストールが行うこと（冪等）: sysusers でグループ `hardshell-ops-req`（空）→ tmpfiles で spool/state/log →
config（無ければ example）→ 監査ログ（`chattr +a`）→ ユニット 3 つ（旧 drop-in `60-home-mode.conf` は削除、7.1）＋ `daemon-reload`（enable/start しない）→
`usermod -aG hardshell-ops-req orca-control`。しないこと: リクエスト作成、verb 実行、`shugo` などログインユーザーのグループ追加、
sshd・firewall・sudoers・パッケージへの変更、`--enable-queue` なしの enable。

`--verify` のレシート（`/var/lib/hardshell-opsd/hardening-receipt.json`、失敗時 exit 6）:
`systemd-analyze security` ≤ 閾値（既定 2.3、現ユニットの実測も 2.3、7 節）かつ OK ／ oneshot・root ／ verb テーブル自己検査 ／ トリガーユニット（既定は inert、
`--enable-queue` なら enabled・active・requests を監視。稼働中のキューには `--enable-queue` が必要）／ spool の owner・group・mode（requests 1730、results 2750、private 0700）／
`hardshell-ops-req` が許可アカウントのみ（root・ログインユーザー不可）／ STOP パス ／ 監査ログ append-only ／
`running_groups`（`orca-server` の稼働中グループとアカウントの `id -G` の差。警告だけで、fail にはしない。下記）／
wrapper・systemctl・`apply-monitoring.sh` が root 管理（スクリプトは `/` までの親ディレクトリも検査、4.2）／
ユニットの設定が `apply-monitoring.sh` と runner ディレクトリを隠していない（`sandbox_needed_paths`、7.1）／
同じ信頼チェックを**ユニットのサンドボックス内**で実行（`sandbox_script_chain`、7.1）。
インストーラは preflight と `--verify` で **venv（`/opt/hardshell-executor/venv` とその親・中身）が root 所有かつ group/other 書込不可**であることも確認する（root が実行するため。満たさなければ中止）。
`--enable-queue` の「既に有効」判定は `.path` と `.timer` の両方。

**サンドボックス化された依頼元（Orca bot など）の場合**: `orca-server.service` のような `ProtectSystem=strict` のユニットは、
`ReadWritePaths` に書かれた場所以外に書けない。グループ権限が正しくても `hardshell ops request` は
`Read-only file system` で失敗する。ユニット名を `--requester-unit` で渡すと、そのユニットに
`/etc/systemd/system/<unit>.d/50-hardshell-ops-queue.conf`（`ReadWritePaths=/var/spool/hardshell-ops/requests` のみ、0644）を入れて
daemon-reload する。ユニットは再起動しない（インストーラが再起動が必要と表示する）。spool のルートと `results/` は書き込み可にしない。

```sh
sudo operations/install-hardshell-opsd.sh --requester-unit orca-server.service --dry-run
sudo operations/install-hardshell-opsd.sh --requester-unit orca-server.service
sudo systemctl restart orca-server.service                  # drop-in とグループの両方（インストーラは行わない。オーナー承認）
sudo operations/install-hardshell-opsd.sh --verify --requester-unit orca-server.service   # ReadWritePaths は警告のみ
```

**グループはアカウントではなく、稼働中のメインプロセスで見る。** `usermod` のあと `id` や `sudo -u orca-control` は新しいプロセスなので、今のグループを持っている。`orca-server.service` は起動時の補助グループのままである。2026-12-13 16:35 に `nexus-outcome` を足した作業は `nexus-core` だけ再起動し、`sudo -u` の読み取り確認で終わった。その直後の再起動判断は、プロセスが `hardshell-ops-req` を持っていることだけを見て反映済みとした。アカウント側の `id` には `nexus-outcome` があり、`/proc/<MainPID>/status` の `Groups` には無かった。

再起動は自動化しない。オーナーが承認してから `sudo systemctl restart orca-server.service` する。再起動後:

```sh
pid=$(systemctl show -p MainPID --value orca-server.service)
id -G orca-control
grep -E '^(Gid|Groups):' /proc/"$pid"/status
```

期待する集合は `id -G`（プライマリと補助）。ハードコードしたグループ名の一覧ではない。`Groups` に無くても `Gid` にあるプライマリは差に数えない。`--verify` の `running_groups` がこの差を警告にする。レシートの `result` は pass のまま（exit 6 にしない）。警告はレシートの `warnings` と stderr に出る。

**再起動後のボット再接続。** `orca-server.service` は `StandardOutput=null` と `StandardError=null` なので、`journalctl -u orca-server` には systemd の Started/Stopped しか残らない。ボット名（Security check VPS、dailynews VPS、Contabo-Fleet）はそこでは確認できない。

サーバ自身のログで、Started より後の `client-hello-accepted` を数える。表示名は無く、role は `control` と `stream` である。2026-12-14 19:13 の再起動では 19:13:38 JST に control 5 件と stream 4 件が出た。

```sh
sudo grep client-hello-accepted /var/lib/orca-control/.config/orca/logs/daemon.log
```

名前まで見るには、同じユーザーで現在のリリースの `orca-ide agent list --json` を使い、workspace または title が対象ボットで、`updatedAt` が再起動以降か、`state` が再起動後に working か waiting になっていることを見る。done のチャットは再起動後も一覧に残り、`updatedAt` は最後の発言時刻なので、再起動より前の行は再接続の証拠にならない。2026-12-14 19:13 の直後、Security check VPS の最新行は 18:24 のままで、この方法では再接続を証明できなかった。一覧に古い done しか無いときは、再接続済みと書かない。

`:6768` の確立ソケットはクライアントが Tailscale 経由で戻ったことまで分かる。ローカル側のプロセスは `orca-server.service` で、相手のボット名は出ない。

ロールバック（インストーラも表示する）:

```sh
sudo systemctl disable --now hardshell-opsd.path hardshell-opsd.timer
sudo systemctl stop hardshell-opsd.service
sudo systemctl reset-failed 'hardshell-opsd.*'
sudo gpasswd -d orca-control hardshell-ops-req
sudo rm -f /etc/systemd/system/hardshell-opsd.{service,path,timer} && sudo systemctl daemon-reload
sudo rm -f /etc/sysusers.d/hardshell-opsd.conf /etc/tmpfiles.d/hardshell-opsd.conf
# --requester-unit を使った場合のみ: drop-in を外してから依頼元ユニットを再起動する
sudo rm -f /etc/systemd/system/orca-server.service.d/50-hardshell-ops-queue.conf && sudo systemctl daemon-reload
sudo systemctl restart orca-server.service
# /var/spool/hardshell-ops と /var/log/hardshell-opsd は証跡として残す
```

## 7. ユニットの強化内容

`hardshell-opsd.service` は **root の oneshot** だが（wrapper が unit 再起動・コンテナ再作成をするため）、できることを絞っている:
`CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_SETUID CAP_SETGID`、`NoNewPrivileges`、
`ProtectSystem=strict`（書込は spool/state/log と HardShell ツリー・compose サービス・collector の配置先のみ）、
`ProtectHome=read-only` ＋ `ReadWritePaths=-/home/shugo/hardshell -/home/shugo/services`、`PrivateDevices`、`MemoryDenyWriteExecute`、`SystemCallFilter=@system-service`（`@resources @mount @debug @module @clock` 等を除外）、
ネットワークは `AF_UNIX AF_INET` ＋ `IPAddressDeny=any`/`IPAddressAllow=127.0.0.1`、`CPUQuota=50%`、`MemoryMax=512M`。
露出スコア（systemd 255.4、2026-12-14 実測）は測り方で違う。

| 測り方 | drop-in なし | `60-home-mode.conf` あり |
|---|---|---|
| `systemd-analyze security --offline=true <unit ファイル>` | 2.2 OK | 2.3 OK |
| 稼働中ユニットの `systemd-analyze security`（`--verify` が使う） | **2.3 OK** | 未実測 |

オフラインと稼働中の差は `IPAddressDeny=` の項目だけ。稼働中の判定は IPv4 の localhost を `127.0.0.0/8` でしか数えないので、
`IPAddressAllow=127.0.0.1`（/32）は「non-localhost」扱いになる。2026-12-14 の Shugo の判断で、`--verify` の既定の閾値は **2.3**、
`IPAddressAllow` は `127.0.0.1` のみのまま（`127.0.0.0/8` には広げない）。

稼働中のキューを検査するときは `--enable-queue` を付ける。付けないと「inert であること」を検査するので `trigger_units` が fail する。

```sh
sudo operations/install-hardshell-opsd.sh --verify --enable-queue
```

`CAP_KILL` を追加した（タイムアウト時の `killpg` が uid を切り替えた子に対して EPERM にならないように。root は有効な ambient を必要としないので `AmbientCapabilities=` は空のまま）。
サービスは `StartLimitIntervalSec=0`、path は `TriggerLimit` 60 秒 6 回（4.4）。

### 7.1 `/home` の見え方と信頼チェック（`ProtectHome` の選択）

`apply-monitoring` は実行前に、スクリプトから `/` までの全親ディレクトリが root か `shugo` 所有で group/other 書込不可であることを検査する（4.2）。
この検査はサンドボックス内の `/home` に対して行われる。以前のユニットは `ProtectHome=tmpfs` ＋ `BindPaths` で、サンドボックス内の `/home` が **mode 1777 の tmpfs** になり、
ホストの実際の `/home` は問題なくても `script_path_untrusted`（`why: world_writable`、`path: /home`）で毎回拒否された（2026-12-05 本番）。

- **対応**: `ProtectHome=read-only`。`/home` はホストの実ディレクトリの read-only 表示（実際の所有者・mode のまま）で、書込は `ReadWritePaths` の 2 つのツリーのみ。`BindPaths` は不要になったので削除した。
- **信頼チェック自体は緩めていない**: sticky でも world-writable な親は拒否する（`test_a_sticky_world_writable_parent_is_still_untrusted`）。ホストの `/home` のモードも、auto-sync の umask も変えていない。
- **代案（採用せず）**: `ProtectHome=no` ＋ `TemporaryFileSystem=/home:mode=0755` ＋ `BindPaths`。信頼チェックは通るがスコアは **2.3** で、選定時の基準 2.2 を超える（`ProtectHome=no` は 0.2、`read-only`/`tmpfs` は 0.1 の減点で、`TemporaryFileSystem` は加点されない）。
- 露出スコア（同一ユニットで home 関連の行だけ変更、`systemd-analyze security --offline`）: 旧 `tmpfs` 2.1 ／ **`read-only` 2.2（採用）** ／ 代案 2.3。
- 副作用: root の本ユニットから他ユーザーの `/home/*` が **読める**（書けない）ようになる。実行できるのは固定の Tier-1 verb のみで、capability は上記の範囲に限られる。

**旧 drop-in `60-home-mode.conf` は残してはいけない**: ホストに `/etc/systemd/system/hardshell-opsd.service.d/60-home-mode.conf`
（`ProtectHome=no` ＋ `TemporaryFileSystem=/home:mode=0755`、あらもとが用意）が入っていることがある。これは `BindPaths` を持つ旧ユニットが前提で、
現在のユニット（`BindPaths` なし）に重ねると、drop-in が優先されて opsd の `/home` は**空の tmpfs** になる（`ReadWritePaths` は中身を戻さない）。
`apply-monitoring.sh` も `/home/runner-user/actions-runner` も見えなくなるので、冗長でも無害でもない
（2026-12-14 に本番で確認。drop-in を外すと `sandbox_script_chain` は通る。`runner-prune` の `runner_not_found` はこれが原因）。

- インストーラは、この drop-in が既知の内容（`[Service]`・`ProtectHome=no`・`TemporaryFileSystem=/home:mode=0755` のみ。コメントと空行は可）なら削除してから `daemon-reload` する。
  それ以外の内容（symlink を含む）なら、何も変更せずに中止する。中身を確認して削除（残す設定は別名の drop-in へ）してから再実行する。
- `--verify` の `sandbox_needed_paths` は、ユニットの実効プロパティ（drop-in 込み）で `TemporaryFileSystem=` か `ProtectHome=yes|tmpfs` が
  `apply-monitoring.sh` か runner ディレクトリを隠し、`BindPaths=` / `BindReadOnlyPaths=` で戻していなければ失敗する。
  drop-in のファイル名は問わない。この検査は venv の `hardshell` が実行するので、wheel も更新する（`install-hardshell-executor.sh --wheel`）。

`--verify` のレシートには `sandbox_script_chain` が加わる: ユニットの実効プロパティ（drop-in 込み。`systemctl show`）を読み、`ProtectHome=tmpfs` や
group/other 書込可の `TemporaryFileSystem=` が `/home` 配下のスクリプトを覆っていれば失敗にし、さらに同じプロパティで
`systemd-run --wait --pipe`（一時的な root の短命プロセス。何も書かない）から `hardshell opsd check-script-chain` を実行して、**サンドボックス内で**ランナーと同じ信頼チェックを行う。
`systemd-run` 自体が動かない場合は静的チェックのみになり、detail に `static check only` と出る。

### 有効化前チェックリスト（Shugo の判断事項。この PR では **変更していない**）

`IPAddressDeny=any` と `NoNewPrivileges=yes` は意図的に厳しいまま出荷している。次を確認してから `--enable-queue` する:

- [ ] **`sync-hardshell` のネットワーク要件**: wrapper が `git fetch` で外向き通信（GitHub など）を行うなら、`IPAddressDeny=any`/`IPAddressAllow=127.0.0.1` と
      `RestrictAddressFamilies` ではそのまま失敗する（結果ファイルに出る）。必要な宛先を確認し、許可するかを決める。広げるのは Tier 2 判断で、`--verify` の露出スコアも変わる（4.6）。
- [ ] **`sudo -u shugo` と `NoNewPrivileges=yes`**: wrapper が `sudo -u shugo` で git/compose を実行する場合、`NoNewPrivileges` 下では setuid/sudoers の昇格が効かず失敗する。
      wrapper の実装（`sudo`/`setpriv`/`su` のどれか）を確認し、必要なら `NoNewPrivileges` を外す（Tier 2）か wrapper を直接 uid 切替に変える。
- [ ] 初回は `ref` 付きの無害な verb（例 `timer-start hardshell-watch.timer`）で通し、`output_tail` と監査ログで sandbox の影響が無いことを確認する。
- [ ] `--verify --enable-queue` のレシートが全て pass（サンドボックス内の `sandbox_script_chain` と `sandbox_needed_paths` を含む。
      露出スコアの閾値は 2.3、7 節）。

**未検証事項（ホスト未適用）**: この環境では wrapper を実行できないため、sandbox が wrapper の実際の動作
（git as shugo、docker.sock、`/etc/systemd/system` への書込など）を妨げないかは、有効化後の最初の実行で確認が必要。
問題があれば結果ファイルの `output_tail` に出る。緩和は 4.6 の Tier 2 判断。

## 8. 将来の検討（未実装）

- `HardshellOpsdFailing` 系のアラート（`hardshell_opsd_last_run_ok == 0`、`rate_limited` 急増）。無効のまま出荷のため本 PR では追加しない。
- `status` / `audit-fw` の読み取り専用 verb（オーナーが必要と判断した場合）。
- 非 root へのドロップ（verb ごとに専用ユーザー）。wrapper の内部構造を確認してから。
