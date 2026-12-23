# Hardshell Guardian（有料版）の使い方

> 有料版は**準備中**で、新しい購入は止めています。先行利用の申し込みは
> <https://aoifuture.com/contact?topic=hardshell-early-access> で受け付けています。
> 以下は、ライセンスキーを受け取った人のための手順です。

有料版でできることは次の3つです。

1. **登録**: 受け取ったライセンスキーで、このマシンを登録する
2. **定期送信**: 点検結果の要約を15分ごとに送る
3. **証明ページ**: 送った要約を、自分で決めた公開名のページに出す

**証明ページの内容は、サーバーの持ち主による自己申告です。** 点検はそのサーバーの中で動き、
結果は持ち主が送ります。Hardshell や第三者が、そのサーバーの安全を調べて認証したものではありません。

無料の点検（`hardshell scan`、`hardshell watch` など）は、これまでどおり登録なしで動きます。
有料版の送信に失敗しても、無料の点検は止まりません。

## 導入の前に知っておいてほしいこと

**ふつうの Ubuntu や Debian のサーバーは、更新をすべて入れていても、総合判定が
`attention_required`（要対応）になることが多いです。** 修正版がまだ出ていない重大（critical）の
脆弱性も数えるためです。修正版がなければ、持ち主が更新して消すことはできません。ですから
`attention_required` は、持ち主の手入れ不足を意味するとは限りません。証明ページにも同じ判定が
出るので、公開するかどうかは、このことを踏まえて決めてください。

クラウド用の標準イメージに更新をすべて入れて再起動し、Docker を加えたサーバーを、2026-12-23 に
Trivy 0.77.0 で調べると、次の件数でした。どれも修正版がまだないものです。件数は日によって変わります。

| OS | 重大（critical） | 総合判定 |
|---|---|---|
| Ubuntu 24.04 | 516件（43種類の脆弱性が、カーネル関係の12個のパッケージに1件ずつ） | `attention_required` |
| Debian 12 | 13件 | `attention_required` |
| Debian 13 | 10件 | `attention_required` |

**見つけられない nginx と PHP があり、その場合も `verified` になりえます。** 次のものは、
サーバーにあっても報告に出ません。`verified` は、これらがないという保証ではありません。

- **無関係な名前に変えた nginx と PHP**: プログラムは名前で探します。見つけるのは、名前に `nginx` か
  `php` を含むものと `swoole-cli` です。たとえば `nginx` を `webapp` という名前に変えると、
  動いていても見つけられません。
- **動いていない nginx**: nginx は、動いているプロセスと、動いているコンテナの image の情報から探します。
  入れてあるだけで点検のときに止まっているものは調べません。PHP は、cron などで
  ときどきしか動かないものも、ファイルの名前から探します。

## 用意するもの

- `hardshell` を入れた Linux サーバー（以下の例では `/opt/hardshell/venv` に入れたものとします）
- Python 3.12 以降。Ubuntu 24.04 と Debian 13 は OS に付いています。Debian 12 の Python は 3.11 なので、
  別に用意してください
- ライセンスキー（`HS-` で始まる文字列）
- 脆弱性を調べるツール（標準は [Trivy](https://github.com/aquasecurity/trivy)）
- 24時間以内の点検結果2つ
- 総合判定を `verified` にしたいときは Docker（理由は次の「`verified` になる条件」）

`hardshell` は、この GitHub のリポジトリから入れます。Ubuntu 24.04 の例です。

```bash
sudo apt-get update
sudo apt-get install -y git python3-venv
git clone https://github.com/0xshugo/hardshell.git
cd hardshell
sudo python3 -m venv /opt/hardshell/venv
sudo /opt/hardshell/venv/bin/pip install .
/opt/hardshell/venv/bin/hardshell guardian --help
```

**`pip install hardshell` では入りません。** PyPI にある `hardshell` は、別の作者による別の製品です。
このツールは PyPI に登録していません。

以下のコマンドは、この `hardshell` フォルダの中で実行します。

点検結果には、見つかった弱点の一覧が入ります。同じサーバーのほかの利用者に読まれないように、
**root だけが読めるフォルダ**を先に作り、その中に書きます。

```bash
sudo install -d -m 0700 -o root -g root /var/lib/hardshell
sudo /opt/hardshell/venv/bin/hardshell scan --scanner system,trivy --enrich --format json --output /var/lib/hardshell/scan.json
sudo /opt/hardshell/venv/bin/hardshell watch --output /var/lib/hardshell/early-warning.json
```

**`hardshell scan` の既定は `system` だけで、脆弱性は調べません。** `system` が見るのは SSH や
ファイアウォールなどの設定です。脆弱性の件数を確かめるには、次のどれかを `--scanner` に
書いてください。どれも別に入れる必要があり、`hardshell` は自動では入れません。

| 名前 | 調べるもの | 入れるもの |
|---|---|---|
| `trivy`（標準） | サーバー本体のパッケージとライブラリ | Trivy 0.67 以降。[公式の手順](https://github.com/aquasecurity/trivy#get-trivy)で入れる |
| `grype` | 同上 | Grype 0.106 以降。[公式の手順](https://github.com/anchore/grype#installation)で入れる |
| `trivy-image` | Docker で動いているコンテナ（サーバー本体は見ません） | Trivy と Docker |

入ったかどうかは `trivy --version` で分かります。root で点検するので、root から見える場所
（`/usr/bin` や `/usr/local/bin`）に入れてください。**`system,trivy` はコンテナの中を見ません。**
コンテナも使っているなら `--scanner system,trivy,trivy-image` とします。

`trivy` か `grype` が、サーバー本体の OS のパッケージまで調べ終えていないときは、重大度別の件数と、
悪用が確認された件数の0は「未確認」として送り、総合判定は `verified` になりません。
`trivy-image` だけでは、サーバー本体を調べたことになりません。

### `verified` になる条件

重大（critical）の脆弱性が1件でもあれば、修正版がまだ出ていなくても `attention_required` です
（「導入の前に知っておいてほしいこと」）。同じ脆弱性でも、該当するパッケージごとに1件と数えます。

調べた証拠が結果に残っているものだけを「終わった」と数えます。次のときは「一部だけ」の扱いです。

- **Docker がない**: `hardshell watch` が動いているコンテナを確かめられないので、`verified` には
  なりません。
- **OS の版が、照合できると確かめた一覧にない**: 一覧は Debian 12・13、Ubuntu 22.04・24.04・26.04・
  26.10、Alpine 3.22〜3.24、Rocky Linux と AlmaLinux の 8〜10、Fedora 44（Grype だけ）です。
  Debian の testing・sid や Kali では、ツールは正常に終わっても1件も照合しないので、
  0件とは言えません。
- **サポートが切れた OS、またはイメージ**: 新しい脆弱性の情報が出ないので、0件とは言えません。
- **OS のパッケージがないイメージ**（1つのプログラムだけを入れたものなど）: `trivy-image` は
  一部だけの扱いになります。
- **ツールが古い**: Trivy 0.67 より前と Grype 0.106 より前は、必要な証拠を出さないことがあります。
- **検出を減らす設定がある**: Trivy は、`hardshell` を実行した場所の `trivy.yaml`・`.trivyignore`
  （`.yaml`・`.yml` も）と、`TRIVY_SEVERITY` などの環境変数を読みます。これらがあると、
  結果が減っていても区別できません（キャッシュの場所や証明書など、件数に関係しない環境変数は
  かまいません）。Grype も、除外や絞り込みの設定があれば同じ扱いです。
- **Grype が OS のパッケージで1件も照合しなかった**: 調べて0件だったのか、調べていないのかを
  結果から区別できません。0件を確かめるには Trivy を使ってください。
- **重大度が分からない脆弱性がある**: 1件でもあれば、ほかの重大度の0は「未確認」になります。
  Trivy は、Debian のパッケージの一部や、Docker の実行ファイルに含まれる部品で、これを出すことが
  あります。
- **`system` が設定の一部を読めなかった**: `ss` がない、`apt` も `dnf` もない、設定ファイルを
  読めないときなど。Docker や fail2ban を入れていないことは、これに当たりません。
- **見つけた nginx や PHP の版を確かめられない**: `hardshell watch` は、動いているプロセス、Docker の
  image の情報、コンテナの中での確認の3つで nginx と PHP を探します。どれかで見つけたものは、
  製品ごと・コンテナごとに版を確かめ、確かめられないものを1つずつ、点検できなかった件数に数えます。
  ほかの製品やコンテナの版を確かめられても、打ち消しません。例:
  - 起動スクリプトから動いている、コマンドの場所（`PATH`）にない、image の情報に出てこない、などで、
    コンテナの中で版を聞いても答えがない。聞いて分かった版と、動いているプログラムの版が違う。
  - 名前に `nginx` や `php` を含むが本体ではないプログラム（PHP-FPM の監視ツールなど）が動いている。
    本体かどうかを名前からは決められないので、版を確かめられないものとして数えます。
  - `docker ps` に出るコンテナの外で動いている。サーバー本体のほか、Podman・Kubernetes・LXC の中の
    もの、Apache に組み込まれた PHP、FrankenPHP も当たります。どのコンテナのものか分からないときも
    同じです。
- **動いていない PHP の版を確かめられない**: PHP は、動いていなくても cron などから使われるので、
  `hardshell watch` は毎回、サーバー本体、動いているコンテナ、Docker の image と止まっているコンテナの
  中のファイルも名前で探します。見つけた PHP が、版を確かめたものと結び付かなければ、点検できなかった
  件数に数えます。使っていない古い image に別の版の PHP が残っているときも当たるので、要らない image と
  コンテナは消してください。サーバー本体に入れた PHP は、いつも当たります。
  全部を調べ終えられなかったときも1件と数えます。
  見つけたものを数えないのは、次のときだけです。

  | 見つけたもの | 数えない条件 |
  |---|---|
  | 動いているコンテナの中の PHP 本体 | 同じコンテナで、同じ版の PHP を確かめた |
  | image か、止まっているコンテナの中の PHP 本体 | どれかのコンテナで、同じ版の PHP を確かめた |
  | PHP の名前が付いた、本体ではないもの（スクリプト、`php.ini` などの設定、サーバー本体と動いているコンテナの中の行き先のないリンク） | どれかのコンテナで PHP を見つけている |

  - image の中の `php` というリンクの行き先が同じ層（レイヤー）になく、読めないときは、ほかで版を
    確かめていても数えます。別の層にある PHP へのリンクも、これに当たります。
  - 名前に `php` を含み、**実行権限が付いたファイル**は、`php.js` のように PHP と関係のないものでも
    「本体ではないもの」に入ります。PHP のないサーバーでは、これが1つあるだけで未確認になります。
    実行する必要がないファイルなら、`chmod a-x <ファイル>` で権限を外すと当たらなくなります。
- **設定の `php_probe_exclude` で除いたコンテナが動いている**: 確かめていないので、点検できなかった
  件数に1つずつ数えます。
- **設定の `allowlist` で除いた検出がある**: 1件でもあれば、点検は「一部だけ」の扱いです。
- **`lynis` の結果が今回のものでない、または途中で終わっている**。

**点検（`hardshell scan`）は12時間ごとに `--enrich` を付けて、`hardshell watch` は1時間ごとに
行うのが標準です。**

- `--enrich` は、悪用が確認された脆弱性の一覧（CISA KEV）と照合します。付けないときや、一覧を
  取れなかったときは、「悪用が確認された件数」を0ではなく「未確認」として送ります。
- `hardshell watch` は、配布元のサイトに負担をかけないように、1か所への問い合わせを1時間に4回までに
  しています。そのため**始めの数回（多くは2〜4回）は、PHP の情報がそろわず、終了コード2で
  終わります**（`verified` にはなりません）。1時間ごとに動かすと、数時間のうちにそろいます。
  そのあとも、情報を取り直す1日1回ほどは、同じようになります。12時間ごとに動かすと、
  ほとんどの回でそろいません。
  - **PHP が入っていないと確かめられたサーバーでは、PHP の情報がそろわなくても未確認に数えません。**
    確かめるのは、サーバー本体、動いている全部のコンテナ、Docker の image と止まっているコンテナの
    中のファイルの名前です。本体に無いことだけでは、入っていないとはしません。
  - 1つでも確かめられないところがあれば、未確認です。PHP の情報がそろった回も同じです。読めないフォルダがある、ネットワークの
    ディスクをつないでいる、Docker の保存の方式が `overlay2`・`overlayfs` 以外、2分で調べ終わらない、
    root で動かしていない、などのときです。
  - 無関係な名前に変えた PHP と、ほかのプログラムや圧縮ファイル、仮想ディスクの中の PHP は
    見つけられません（「導入の前に知っておいてほしいこと」）。
- 24時間より古い結果は送りません。12時間ごとなら、点検が1回失敗しても、
  送信が止まるのは次の点検が終わるまでの短い間です。
- 終了コード2には2つの意味があります。
  - 使えない、または失敗した点検ツールがある: 結果は保存され、「一部だけ点検できた」として
    送ります。`--scanner all` は全部のツールを指定した扱いなので、入っていないものがあれば
    これになります。
  - コマンドの書き方が違う: 点検は始まらず、結果も保存されません。ファイルの時刻を見て、
    新しい結果ができたか確かめてください。

## 1. 登録の保存場所を作る

専用の利用者と、その利用者だけが読めるフォルダを作ります。

```bash
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin hardshell-guardian
sudo install -d -m 0755 /etc/hardshell
sudo install -d -m 0700 -o hardshell-guardian -g hardshell-guardian /etc/hardshell/guardian
```

## 2. 送る内容を先に見る

`--dry-run` は通信をしません。送る内容を全部表示します。登録の前でも使えます。

```bash
sudo /opt/hardshell/venv/bin/hardshell guardian send \
  --scan /var/lib/hardshell/scan.json --early-warning /var/lib/hardshell/early-warning.json --dry-run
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

証明ページは自己申告の内容を出すもので、第三者の認証ではありません。

送信は `hardshell-guardian` で動くので、元のファイルの権限は変えずに、この利用者だけが読める複製を
渡します。

```bash
sudo install -d -m 0700 -o hardshell-guardian -g hardshell-guardian /var/lib/hardshell-guardian
sudo install -m 0600 -o hardshell-guardian -g hardshell-guardian \
  /var/lib/hardshell/scan.json /var/lib/hardshell/early-warning.json /var/lib/hardshell-guardian/
sudo -u hardshell-guardian /opt/hardshell/venv/bin/hardshell guardian send \
  --scan /var/lib/hardshell-guardian/scan.json \
  --early-warning /var/lib/hardshell-guardian/early-warning.json --slug my-server
sudo rm /var/lib/hardshell-guardian/scan.json /var/lib/hardshell-guardian/early-warning.json
```

`--slug` は公開名です（英小文字・数字・`-`、3〜63文字）。**`--slug` を一度付けると、
`https://hardshell.aoifuture.com/trust/<公開名>` で誰でも見られるようになります。**
付けるまで証明ページはできません。公開名は保存され、次からは付けなくても同じ名前で送ります。
公開は `guardian unpublish` でいつでもやめられます（「[やめるとき](#やめるとき)」）。

次の systemd の例は、この複製を毎回自動で作って消します。

## 5. 定期送信

`operations/systemd/` に例が3組あります。

| 例 | 内容 |
|---|---|
| `hardshell-guardian-scan.service` / `.timer` | 12時間ごとに `scan` を実行し、結果を `/var/lib/hardshell/` に書く（root で動く。使うのは `system` と `trivy`） |
| `hardshell-guardian-watch.service` / `.timer` | 1時間ごとに `watch` を実行し、結果を同じ場所に書く（root で動く） |
| `hardshell-guardian.service` / `.timer` | 15分ごとに、その結果の要約を送る |

自分で定期的に点検しているなら、1組目と2組目は要りません。その場合は `hardshell-guardian.service` の
`ExecStartPre` の2つの元ファイルを、自分の環境に合わせて直してください。

1組目は Trivy を先に入れてから使ってください。入っていなくても止まりませんが、脆弱性は
「未確認」になります。ほかのツールを使うときは、`ExecStart` の `--scanner` を直してください。

```bash
sudo cp operations/systemd/hardshell-guardian{,-scan,-watch}.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start hardshell-guardian-scan.service   # まず点検を1回
sudo systemctl start hardshell-guardian-watch.service  # 早期警戒も1回
sudo systemctl start hardshell-guardian.service        # 続けて送信を1回
sudo systemctl enable --now hardshell-guardian{,-scan,-watch}.timer
systemctl list-timers 'hardshell-guardian*'
```

> この手順と systemd の例は、試験用の Ubuntu 24.04 の仮想マシンで、導入から定期送信、再起動、
> 非公開、再公開、`deactivate` まで動くことを確かめました。ほかの OS と、長い期間の運転は**未確認**です。

最後の送信から61分を過ぎると、証明ページは途絶（stale）の表示になります。次の送信が成功すると
戻ります。途絶をメールなどで知らせる機能はありません。

## 6. 状態を見る

```bash
sudo -u hardshell-guardian /opt/hardshell/venv/bin/hardshell guardian status
```

マシンの名前、登録の期限、最後に送信できた時刻、証明ページのURLを表示します。公開をやめているときは
`unpublished` と表示します。通信はしません。別のマシンから公開をやめたときは、次の送信のあとに反映されます。
キーと認証用の文字列は表示しません。

## 送るもの

ここにないものは送りません。点検結果のファイルそのものは送らず、数え直した値だけを新しく組み立てます。

| 項目 | 内容 |
|---|---|
| 総合判定 | 下の3つの語のどれか |
| 点検 | 点検時刻、点検の状態、重大度別の件数、悪用情報と照合したかどうか、悪用が確認された件数、正常に終わった点検ツール名、失敗した点検ツール名 |
| 早期警戒 | 対応が要る件数、点検できなかった件数の合計と理由ごとの件数、見つかった製品名（`nginx`、`php`） |
| 対処記録 | 件数と、直近25件のファイルのSHA-256。記録のフォルダを読めないときは送りません |
| 自分で決めた名前 | 登録したマシンの名前、公開名 |
| 送信のためのもの | 送信間隔、認証用の文字列。ライセンスキーは、登録、更新、公開の停止と再開、登録の解除のときだけ |
| 形式の情報 | 要約の形式の名前と版、要約のSHA-256 |

- 送るのは、数、真偽、時刻、SHA-256、決まった語だけです（自分で決めた名前と認証用のものを除く）。
  理由・ツール名・製品名・重大度の知らない語は `other` に置き換えます。
- **確かめていない0は送りません。** `trivy` か `grype` がサーバー本体の OS の
  パッケージまで調べ終えていないとき、点検が途中までのとき、重大度が分からない脆弱性があるとき、
  照合していないときの0は、「未確認」（`null`）として送ります。
  1件以上見つかっていれば、その件数を送ります。このときの意味は「少なくともこの件数」です。
- 「悪用情報と照合した」とするのは、`trivy` か `grype` がサーバー本体を調べ終え、見つかった脆弱性の全部を
  照合できたときだけです。一覧は CVE 番号だけなので、GHSA などの番号で見つかったものは、
  `grype` が示す関連の CVE 番号で照合します。関連の CVE 番号がないもの（`trivy` が見つけたものを含む）が
  1件でもあれば、照合できなかったものとして扱います。
- 点検の状態は、`complete`（指定したツールが全部終わった）、`partial`（一部が失敗したか、
  使えなかったか、範囲の一部しか調べられなかったか、`allowlist` で除いた検出がある）、`unverified`（何かを調べた記録がない）の
  どれかです。`complete` は、指定しなかったツールのことは言っていません。何を調べた結果かは、
  正常に終わった点検ツール名で分かります。
- `runtime-eol`（Node.js の点検）は、`runtime_eol_roots` の場所を、同じファイルシステムの中だけ探します。
  `/` を外したとき、指定した場所がないか読み切れないとき、別のディスク（別に分けた `/home` など）が
  残っているときは、一部しか調べていないものとして扱い、`verified` になりません。別のディスクは、
  その場所を `runtime_eol_roots` に足すと調べます（例: `["/", "/home"]`）。`/snap`、`/boot`、
  コンテナの保存場所、メモリ上の場所は、探さず、残っているとも数えません。
- 調べる対象がなかったツール（コンテナが1つもないときの `trivy-image` など）は、正常に終わったものにも
  失敗したものにも入れません。
- 設定の `allowlist` で除いた検出も、重大度別の件数と「悪用が確認された件数」に入れて送ります。
  除いた中に重大（critical）か悪用が確認されたものがあれば、総合判定は `attention_required` です。
  手元の `scan` の画面・一覧・終了コードは今までどおり、除いたものを含みません。手元の点検結果には、
  除いた件数だけ（`allowlisted`）が残ります。何件を除いたかを示す項目は送りません。
- 脆弱性の番号や説明、ファイルの場所、パッケージ名、コンテナ名、ホスト名は送りません。
- 公開の停止と再開、登録の解除では、ライセンスキーとマシンの名前（再開では、指定した公開名も）だけを送ります。
  そのあとの確認で、公開ページのURLを開きます。
- 通信なので、送信元のIPアドレスは接続先に伝わります。
- 対処記録のフォルダは `--remediation-dir <フォルダ>` で指定します。指定しないときは
  `$HARDSHELL_HOME/build/remediation`（`HARDSHELL_HOME` がなければ実行した場所の
  `build/remediation`）を読みます。systemd の例は指定していないので、対処記録を送りません。
  送るときは `ExecStart` に足し、`hardshell-guardian` が読めるフォルダにしてください。

総合判定は次の3つです。

| 値 | 意味 |
|---|---|
| `attention_required` | 重大（critical）、悪用が確認されたもの、対応が必要な警戒のどれかがある |
| `partial_verified` | 上はないが、点検できなかった部分や、判断できていない警戒がある。サーバー本体の脆弱性を調べ終えていないときや、悪用情報と照合していないときも、これになる |
| `verified` | 上のどれもなく、脆弱性を含む点検と、悪用情報との照合が全部終わっている |

`verified` でも、high 以下の件数は0とは限りません。件数も一緒に見てください。

## 保存するもの

`/etc/hardshell/guardian/`（モード `0700`）に、登録の内容（`registration.json`。キーと認証用の文字列）と、
公開名、公開をやめているかどうか、最後の送信時刻（`state.json`）を、別々のファイル（モード `0600`）で保存します。
登録の内容は1つのファイルを一度に置き換えるので、保存の途中で失敗しても、前のキーと新しい
認証用の文字列が混ざることはありません。
権限が緩いとき、リンクになっているとき、別の利用者のものであるときは、何も送らずに止まります。

接続先は `https://hardshell.aoifuture.com` に固定です。変える設定はありません。転送（redirect）には
従わず、プロキシの環境変数も使いません。

## 終了コードと対処

| コード | 意味 | 対処 |
|---|---|---|
| 0 | 成功 | なし |
| 1 | 一時的な失敗（通信、混雑、サーバー側の障害、保存先の空き不足、ほかの `guardian` コマンドが実行中）。公開ページの状態を確かめられなかったときも含む | 送信は、次の回が最新の結果を送ります。失敗した分をためて送ることはしません。`unpublish`、`publish`、`deactivate` は自動でやり直さないので、もう一度実行してください |
| 2 | 対応が必要（解約・期限切れ、台数の上限、公開名が使用済み、設定や権限、コマンドの書き方の誤り） | 表示された文に従ってください |
| 3 | 点検結果がない、壊れている、24時間より古い、大きすぎる（128 MB まで） | 点検をやり直してください。何も送りません |

コマンドの書き方が違うときは、書いた内容を画面に出しません。キーを誤って書いたときに、記録に
残さないためです。

登録の更新だけに失敗したときは、今の登録が有効な間は送信を続け、注意を表示します。

## やめるとき

やめ方は3つあります。どれも、契約が切れていても使えます。

| したいこと | コマンド | 公開ページ | サーバーの登録 | 手元のキー |
|---|---|---|---|---|
| ページだけ隠す | `guardian unpublish` | 消える | 残る | 残る |
| 全部やめる | `guardian deactivate` | 消える | 消える（台数の枠が空く） | 消える |
| 手元だけ消す | `guardian deactivate --local-only` | **残る** | **残る** | 消える |

送信のタイマーを止めただけでは、公開ページは消えません（61分後に途絶の表示になるだけです）。

### 公開をやめる・再び公開する

```bash
sudo -u hardshell-guardian /opt/hardshell/venv/bin/hardshell guardian unpublish
sudo -u hardshell-guardian /opt/hardshell/venv/bin/hardshell guardian publish
```

- `unpublish` のあとも、登録と定期送信はそのまま続きます。送信でページが戻ることはありません。
  その間は `--slug` を付けて送っても、公開名は送らず、注意を表示します。
- 公開名は、あなたの契約のために取り置かれます。
- `publish` は、サーバーが最後に受け取った要約をすぐに公開します。古い内容のことがあるので、続けて1回
  送信してください。有効な契約が必要です。一度も送信していないときは、次の送信のあとに公開されます。
- `publish --slug <別の公開名>` とすると、名前を変えて公開します。前の名前のページは消え、
  取り置きもなくなります。

### 全部やめる

```bash
sudo systemctl disable --now hardshell-guardian{,-scan,-watch}.timer
sudo systemctl stop hardshell-guardian{,-scan,-watch}.service
sudo -u hardshell-guardian /opt/hardshell/venv/bin/hardshell guardian deactivate
```

2行目は、いま動いている送信と点検を止めます（1行目は次の回を止めるだけです）。
手で実行した送信と重なったときは、`deactivate` はその終わりを最大30秒待ちます。
待っても終わらないときは、何もせずに終了コード1で止まるので、もう一度実行してください。

`deactivate` は、先にサーバーへ公開停止と登録の解除を頼み、済んだという返事を受け取ってから、
このマシンのキー、認証用の文字列、送信の記録を消します。同じフォルダにある、ほかのファイルには
触れません。登録に使った元のキーのファイルは、自分で消してください。

**通信に失敗したときや断られたときは、手元のキーを消さず、`NOT DONE` と `STILL PUBLIC`
（公開が続いているものとして扱ってください）を表示します。** 返事だけが届かなかったこともあるので、
同じコマンドをもう一度実行してください。何度実行しても問題ありません。

同じ名前でもう一度登録しても、`publish` を実行するまでページは公開されません。

### 手元のファイルがないマシンの登録を解除する

壊れたマシンや、`--local-only` で先に手元を消したマシンは、ライセンスキーと登録した名前があれば、
`hardshell` を入れたどのマシンからでも解除できます。

```bash
sudo -u hardshell-guardian /opt/hardshell/venv/bin/hardshell guardian deactivate \
  --node-id web-01 --key-file -
```

登録した名前が違う別のマシンで実行しても、そのマシンのファイルは消しません。
キーを再発行したあとは、新しいキーを使ってください。

### 反映までの時間と確認

- サーバーは、受け付けるとすぐにページを出さなくなります。途中のキャッシュに最大30秒残ることがあります。
- `unpublish`、`deactivate`、`publish` は、最後に公開ページのURLを実際に開いて確かめ、結果を表示します。
  前の状態が残っていれば、31秒待ってもう一度だけ確かめます。
- `Checked: ... can no longer be opened.` と出れば、見えなくなっています。まだ見えるときと、
  通信できずに確かめられないときは、その旨を表示して終了コード1で終わります。サーバーへの操作は
  済んでいるので、少し待ってからブラウザで URL を開いて確かめてください。
- 検索エンジン、アーカイブのサイト、ほかの人が保存した画面に残ったものは、このコマンドでは消せません。

### サーバーに残る記録

公開をやめても、登録を解除しても、次のものは公開されない形でサーバーに残ります。
これらを消すコマンドはありません。

- 操作の記録（登録、送信、公開停止、再公開、登録の解除の種類と時刻、契約の内部番号、マシンの名前、
  公開名、送った要約のSHA-256）
- マシンごとの、最後に送った要約と、その時刻
- 登録の記録（登録・最後の更新・解除の時刻、登録のときに送った名前）
- 公開をやめているという設定と、取り置いている公開名

契約や支払いの解約は、このコマンドではできません。
