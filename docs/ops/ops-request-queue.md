# Ops request queue（root 側リクエストキュー）

Status: 実装済み・**未インストール・無効のまま出荷**。有効化は Shugo の明示操作（`--enable-queue`）のみ。
関連: [`vps-guardian-runtime.md`](vps-guardian-runtime.md)（役割境界）、[`runbook-alerts.md`](runbook-alerts.md)（Tier と各アラートの修正者）、
[`../hcap-broker.md`](../hcap-broker.md)（inbox・owner チェック・quarantine の元設計）。

## 1. なぜ作るか

2026-12-04 のオーナー指摘: 「毎回自分が対応するのでは、AI 一人社長を支えているとは言えない」。
bot（`orca-control`、`NoNewPrivileges`）は sudo できないため、委任ポリシーで **Tier 1（事前承認済み）** の
ルーチン root 操作でも、Shugo かあらもと（Mac から SSH。一度切れた）を待っていた。

このキューは **Tier 1 の既存 5 種類だけ** を bot が自力で依頼できるようにする細い扉であり、権限の新設ではなく
「待ち時間の除去」。Tier 2（ファイアウォール、sshd、ユーザー/グループ、sudoers、パッケージ、HardShell ツリー外のパス）は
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
                                      5. 年齢・重複 id・Stop・レート制限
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
| `sync-hardshell` | なし | `/usr/local/sbin/hardshell-ops sync-hardshell` | main の fast-forward のみ（自動ロールバックは wrapper 側） |
| `reload-alerts` | なし | `/usr/local/sbin/hardshell-ops reload-alerts` | promtool 合格後のみ（wrapper 側） |
| `apply-compose` | `secfeed-autonomous-shadow` \| `freshrss` \| `umwelt-mvp` \| `aoi-system` | `/usr/local/sbin/hardshell-ops apply-compose <svc>` | wrapper の既存 allowlist と同一 |
| `apply-monitoring` | なし | `/home/shugo/hardshell/operations/monitoring/apply-monitoring.sh --apply --merge` | スクリプトは root か `shugo` 所有・symlink 不可・group/other 書き込み不可を実行前に検査 |
| `timer-start` / `timer-restart` | `hardshell-watch.timer` \| `hardshell-host-health.timer` | `/usr/bin/systemctl start\|restart <timer>` | |
| `service-start` / `service-restart` | `hardshell-watch.service` \| `hardshell-host-health.service` | `/usr/bin/systemctl start\|restart <service>` | oneshot は完了まで待つ（最大 10 分） |

- `hardshell ops verbs` で現在の allowlist と enum を JSON で確認できる。
- キュー自身（`hardshell-opsd.*`）、broker、executor のユニットは **enum に含めない**（自分の門番を再起動できない）。
- **永久に対象外（Tier 2・オーナー専任）**: firewall/ufw/iptables/nft、sshd、ユーザー・グループ、sudoers、パッケージの
  導入/削除、HardShell ツリー外のパス、任意コマンド、`docker` 直接実行。`verbs.self_check()` が禁止語と enum の閉じ方を
  検査し、テストと `--verify`（`verb_table`）で毎回確認する。

## 4. 脅威モデル

### 4.1 前提

キューは **`orca-control` が root として起動できるものを広げる**。守るべき不変条件は「広がる範囲が、すでに
Tier 1 として事前承認された操作に一致し、それ以上ではない」こと。`orca-control` が完全に乗っ取られた場合を想定して書く。

### 4.2 `orca-control` が侵害された場合にキュー経由でできること

| できること | 上限 |
|---|---|
| 上表 8 verb のいずれかを依頼する | **1 時間あたり 10 件**（永続スライディングウィンドウ。設定上限 60）。1 度に 1 件ずつ・1 run 最大 10 件 |
| `apply-compose` で 4 つの allowlist サービスを再作成する | すでに Tier 1。イメージ・compose 定義は PR レビュー/マージ済みの内容（bot はそれを変えられない: `/home/shugo` は読めない） |
| `sync-hardshell` で本番ツリーを `origin/main` の fast-forward に進める | main のみ・ff のみ・自動ロールバック。**信頼の根は main への merge（ブランチ保護とレビュー）** であり、bot が merge できないことが前提 |
| `apply-monitoring` で、merge 済みのスクリプトを root で再実行する | 上と同じ。merge 済みコードしか動かない。スクリプトが root/shugo 所有・非 symlink・非 group/other 書込でなければ実行しない |
| hardshell-* タイマー/サービスの start/restart | 2 つのタイマーと 2 つのサービスのみ。多数回の restart による負荷は 10 件/時間で頭打ち |
| 結果ファイル（redact 済み・末尾 2000 文字）の読み取り | wrapper 出力の末尾のみ。秘密は best-effort で伏字化（4.4） |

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
  `O_NOFOLLOW`・`fstat` の inode 照合を行う。requests は書き込み専用（1730・sticky）で、他人のファイルを列挙・読取・削除できない。

### 4.4 残るリスクと許容理由

1. **wrapper と `apply-monitoring.sh` は root で動く既存コード**。キューはそれらの入口を増やすだけで、中身は変えない。
   新しい能力は「Shugo/あらもとの手を介さず起動できる」ことのみ。委任ポリシーが事前承認した範囲に限定される。
2. **リクエスト洪水**: 10 件/時間と `TriggerLimitBurst` で頭打ち。超過分は `rate_limited` で拒否（結果ファイルあり）。
3. **結果ファイルの情報流出**: wrapper の出力末尾が `orca-control` に見える。伏字化は best-effort（`KEY=value` 形式の秘密、Bearer、
   既知トークン形式、URL 内認証情報）。wrapper が秘密を出力しないことは wrapper 側のレビュー事項。
4. **本物のレビューが唯一の門**: `sync-hardshell` と `apply-monitoring` は「main にある内容を信頼する」設計。bot に merge 権限を与える場合は
   このキューの脅威モデルを再評価すること（**本 PR は merge 権限を前提にしない**）。
5. **ネットワーク**: ユニットは loopback のみ許可（Pushgateway 用）。wrapper の `sync-hardshell` が `git fetch` で外向き通信を必要とする場合、
   緩和は Tier 2 判断（4.6）。

### 4.5 監査証跡

- `/var/log/hardshell-opsd/opsd.jsonl`: ハッシュチェーン付き JSON Lines、`chattr +a`、root:root 0640。**実行意図（`opsd.exec`）を実行前に追記**し、
  書けなければ何も実行しない（`audit_unavailable` で reject、unit は exit 7）。実行後は `opsd.result`、それ以外は `opsd.<outcome>`。
  記録: id・verb・args・argv・requested_by（自己申告）・reason・ref・owner uid・sha256・exit code・所要時間。
- 検証: `sudo /opt/hardshell-executor/venv/bin/hardshell opsd audit-verify`。状態: `hardshell opsd status`（読み取り専用）。
- `results/<id>.json`（`orca-control` 可読）と、処理済みリクエスト本体は `done|rejected|quarantine/` に 90 日保持（tmpfiles）。
- Pushgateway: `hardshell_opsd_requests_total{verb,outcome}`（verb は allowlist ＋ `invalid`、outcome は
  `ok|failed|timeout|rejected|rate_limited|quarantined|unknown` で、ラベル数は固定）、`hardshell_opsd_kill_switch_engaged`、
  `hardshell_opsd_requests_pending`、`hardshell_opsd_last_run_ok`、`hardshell_opsd_last_run_timestamp`。
- 運用ルール（CLAUDE.md 共通運用）: 作業完了ごとに `scratch-log` で記録、Linear/Orca Item に `ref` を残す。

### 4.6 Tier 2 のまま残す判断

- ユニットのネットワークを広げる（`sync-hardshell` が外向き通信必須と判明した場合）。`--verify` の露出スコアが 2.0 を超えるので、閾値を上げる判断も Shugo。
- verb の追加。コード変更と本ドキュメントの脅威モデル更新が必須。
- `orca-control` 以外を許可 owner に追加する。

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
  `expired` で拒否**される（古い意図を後から実行しない）。requests/ は tmpfiles が 1 日で掃除する。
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

インストールが行うこと（冪等）: sysusers でグループ `hardshell-ops-req`（空）→ tmpfiles で spool/state/log →
config（無ければ example）→ 監査ログ（`chattr +a`）→ ユニット 3 つ＋ `daemon-reload`（enable/start しない）→
`usermod -aG hardshell-ops-req orca-control`。しないこと: リクエスト作成、verb 実行、`shugo` などログインユーザーのグループ追加、
sshd・firewall・sudoers・パッケージへの変更、`--enable-queue` なしの enable。

`--verify` のレシート（`/var/lib/hardshell-opsd/hardening-receipt.json`、失敗時 exit 6）:
`systemd-analyze security` ≤ 2.0 かつ OK ／ oneshot・root ／ verb テーブル自己検査 ／ トリガーユニット（既定は inert、
`--enable-queue` なら enabled・active・requests を監視）／ spool の owner・group・mode（requests 1730、results 2750、private 0700）／
`hardshell-ops-req` が許可アカウントのみ（root・ログインユーザー不可）／ STOP パス ／ 監査ログ append-only ／
wrapper・systemctl・`apply-monitoring.sh` が root 管理。

ロールバック（インストーラも表示する）:

```sh
sudo systemctl disable --now hardshell-opsd.path hardshell-opsd.timer
sudo gpasswd -d orca-control hardshell-ops-req
sudo rm -f /etc/systemd/system/hardshell-opsd.{service,path,timer} && sudo systemctl daemon-reload
sudo rm -f /etc/sysusers.d/hardshell-opsd.conf /etc/tmpfiles.d/hardshell-opsd.conf
# /var/spool/hardshell-ops と /var/log/hardshell-opsd は証跡として残す
```

## 7. ユニットの強化内容

`hardshell-opsd.service` は **root の oneshot** だが（wrapper が unit 再起動・コンテナ再作成をするため）、できることを絞っている:
`CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_SETUID CAP_SETGID`、`NoNewPrivileges`、
`ProtectSystem=strict`（書込は spool/state/log と HardShell ツリー・compose サービス・collector の配置先のみ）、
`ProtectHome=tmpfs` ＋ `BindPaths`、`PrivateDevices`、`MemoryDenyWriteExecute`、`SystemCallFilter=@system-service`（`@resources @mount @debug @module @clock` 等を除外）、
ネットワークは `AF_UNIX AF_INET` ＋ `IPAddressDeny=any`/`IPAddressAllow=127.0.0.1`、`CPUQuota=50%`、`MemoryMax=512M`。
`systemd-analyze security --offline` の露出スコアは **2.0 OK**（基準 ≤ 2.0）。

**未検証事項（ホスト未適用）**: この環境では wrapper を実行できないため、sandbox が wrapper の実際の動作
（git as shugo、docker.sock、`/etc/systemd/system` への書込など）を妨げないかは、有効化後の最初の実行で確認が必要。
問題があれば結果ファイルの `output_tail` に出る。緩和は 4.6 の Tier 2 判断。

## 8. 将来の検討（未実装）

- `HardshellOpsdFailing` 系のアラート（`hardshell_opsd_last_run_ok == 0`、`rate_limited` 急増）。無効のまま出荷のため本 PR では追加しない。
- `status` / `audit-fw` の読み取り専用 verb（オーナーが必要と判断した場合）。
- 非 root へのドロップ（verb ごとに専用ユーザー）。wrapper の内部構造を確認してから。
