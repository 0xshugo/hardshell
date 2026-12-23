# Hardshell Guardian（有料版）の使い方

有料版でできることは次の3つです。

1. **登録**: 受け取ったライセンスキーで、このマシンを登録する
2. **定期送信**: 点検結果の要約を15分ごとに送る
3. **証明ページ**: 送った要約を、自分で決めた公開名のページに出す

無料の点検（`hardshell scan`、`hardshell watch` など）は、これまでどおり登録なしで動きます。
有料版の送信に失敗しても、無料の点検は止まりません。

## 用意するもの

- `hardshell` を入れた Linux サーバー（以下の例では `/opt/hardshell/venv` に入れたものとします）
- ライセンスキー（`HS-` で始まる文字列）
- 24時間以内の点検結果2つ

```bash
hardshell scan --enrich --format json --output scan.json
hardshell watch --output early-warning.json
```

`--enrich` を付けないと、悪用が確認された脆弱性（CISA KEV）を照合しません。その場合、
送られる「悪用が確認された件数」は0になります。有料版では `--enrich` を付けてください。

24時間より古い結果は送りません。1日1回の点検では、少し遅れただけで送信が止まります。
12時間ごとの点検をおすすめします。

## 1. 保存場所を作る

専用の利用者と、その利用者だけが読めるフォルダを作ります。

```bash
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin hardshell-guardian
sudo install -d -m 0755 /etc/hardshell
sudo install -d -m 0700 -o hardshell-guardian -g hardshell-guardian /etc/hardshell/guardian
```

## 2. 送る内容を先に見る

`--dry-run` は通信をしません。送る内容を全部表示します。登録の前でも使えます。

```bash
hardshell guardian send --scan scan.json --early-warning early-warning.json --dry-run
```

キーと認証用の文字列は `(not shown)` と表示します。登録前や、別の利用者で実行したときは、
保存した登録を読めないという注意が出ますが、要約の内容は同じです。

## 3. 登録する

キーはコマンドの引数に書けません（履歴やプロセス一覧に残るためです）。次を実行すると入力を
求められます。入力した文字は画面に出ません。

```bash
sudo -u hardshell-guardian /opt/hardshell/venv/bin/hardshell guardian activate \
  --node-id web-01 --key-file -
```

- `--node-id` は自分で決める名前です（英数字と `_ . : -`、4〜128文字）。サーバーのホスト名を
  自動で使うことはありません。
- キーをファイルから読むときは `--key-file <ファイル>` とします。ファイルは実行する利用者の
  もので、モードは `0600` にしてください。登録後は元のファイルを消してかまいません。

## 4. 送信して、証明ページを公開する

```bash
sudo -u hardshell-guardian /opt/hardshell/venv/bin/hardshell guardian send \
  --scan <scan.json> --early-warning <early-warning.json> --slug my-server
```

`--slug` は公開名です（英小文字・数字・`-`、3〜63文字）。**`--slug` を一度付けると、
`https://hardshell.aoifuture.com/trust/<公開名>` で誰でも見られるようになります。**
付けるまで証明ページはできません。公開名は保存され、次からは付けなくても同じ名前で送ります。

2つのファイルは `hardshell-guardian` が読める必要があります。次の systemd の例では、root が
複製を渡すので、元のファイルの権限を変えずに済みます。

## 5. 定期送信

`operations/systemd/hardshell-guardian.service` と `hardshell-guardian.timer` が例です。
`ExecStartPre` の2つの元ファイルと `ExecStart` の場所を、自分の環境に合わせて直してください。
点検そのものは行わないので、点検のほうも別に定期実行してください。

```bash
sudo cp operations/systemd/hardshell-guardian.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start hardshell-guardian.service   # まず1回
sudo systemctl enable --now hardshell-guardian.timer
systemctl list-timers hardshell-guardian.timer
```

> この systemd の例は、実際の Linux サーバーでの動作を**未確認**です。

最後の送信から61分を過ぎると、証明ページは途絶（stale）の表示になります。次の送信が成功すると
戻ります。途絶をメールなどで知らせる機能はありません。

## 6. 状態を見る

```bash
sudo -u hardshell-guardian /opt/hardshell/venv/bin/hardshell guardian status
```

マシンの名前、登録の期限、最後に送信できた時刻、証明ページのURLを表示します。通信はしません。
キーと認証用の文字列は表示しません。

## 送るもの

ここにないものは送りません。点検結果のファイルそのものは送らず、数え直した値だけを新しく組み立てます。

| 項目 | 内容 |
|---|---|
| 点検 | 重大度別の件数、悪用が確認された件数、総合判定、点検時刻、失敗した点検ツール名 |
| 早期警戒 | 点検できなかった理由ごとの件数、見つかった製品名（`nginx`、`php`） |
| 対処記録 | 件数と、直近25件のファイルのSHA-256。記録のフォルダを読めないときは送りません |
| 自分で決めた名前 | 登録したマシンの名前、公開名 |
| 送信のためのもの | 送信間隔、認証用の文字列。登録と更新のときだけライセンスキー |
| 形式の情報 | 要約の形式の名前と版、要約のSHA-256 |

- 理由・ツール名・製品名は、決まった語だけを送ります。知らない語は `other` に置き換えます。
- 脆弱性の番号や説明、ファイルの場所、パッケージ名、コンテナ名、ホスト名は送りません。
- 通信なので、送信元のIPアドレスは接続先に伝わります。
- 対処記録は `$HARDSHELL_HOME/build/remediation`（`HARDSHELL_HOME` がなければ実行した場所の
  `build/remediation`）から読みます。systemd の例のままでは読まないので、送りません。

総合判定は次の3つです。

| 値 | 意味 |
|---|---|
| `attention_required` | 重大（critical）、悪用が確認されたもの、対応が必要な警戒のどれかがある |
| `partial_verified` | 上はないが、点検できなかった部分や、判断できていない警戒がある |
| `verified` | 上のどれもなく、点検が全部終わっている |

`verified` でも、high 以下の件数は0とは限りません。件数も一緒に見てください。

## 保存するもの

`/etc/hardshell/guardian/`（モード `0700`）に、キー（`key`）、認証用の文字列（`token`）、
公開名と最後の送信時刻（`state.json`）を別々のファイル（モード `0600`）で保存します。
権限が緩いとき、リンクになっているとき、別の利用者のものであるときは、何も送らずに止まります。

接続先は `https://hardshell.aoifuture.com` に固定です。変える設定はありません。転送（redirect）には
従わず、プロキシの環境変数も使いません。

## 終了コードと対処

| コード | 意味 | 対処 |
|---|---|---|
| 0 | 成功 | なし |
| 1 | 一時的な失敗（通信、混雑、サーバー側の障害、保存先の空き不足） | 次の回が最新の結果を送ります。失敗した分をためて送ることはしません |
| 2 | 対応が必要（解約・期限切れ、台数の上限、公開名が使用済み、設定や権限） | 表示された文に従ってください |
| 3 | 点検結果がない、壊れている、24時間より古い | 点検をやり直してください。何も送りません |

登録の更新だけに失敗したときは、今の登録が有効な間は送信を続け、注意を表示します。

## やめるとき

```bash
sudo systemctl disable --now hardshell-guardian.timer
```

送信を止めると、証明ページは61分後に途絶の表示になります。キーも消すときは、中を確かめてから
`/etc/hardshell/guardian/` を消してください。
