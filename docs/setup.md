# 導入と更新

導入・更新と、本番環境（RHEL 10・Ubuntu 24.04 LTS・HTTPS）の設定の手順をまとめています。

[README へ戻る](../README.md)

## 目次

- [対応 OS](#対応-os)
- [前提条件](#前提条件)
- [自動セットアップ（AlmaLinux / RHEL 10・Ubuntu 24.04 LTS・おすすめ）](#自動セットアップalmalinux--rhel-10ubuntu-2404-ltsおすすめ)
- [プロキシ環境での導入（`setup.sh`）](#プロキシ環境での導入setupsh)
- [Ubuntu 24.04 LTS で使う（実機未確認）](#ubuntu-2404-lts-で使う実機未確認)
- [起動（本番）](#起動本番)
- [HTTPS 化（step-ca などで発行した証明書の取り込み）](#https-化step-ca-などで発行した証明書の取り込み)
- [RHEL 10 本番設定](#rhel-10-本番設定)

## 対応 OS

| OS | 状態 | 導入・運用の道具 |
|---|---|---|
| AlmaLinux 10 | **確認済み** | dnf（podman-compose は EPEL）・firewalld・SELinux |
| Ubuntu 24.04 LTS | スクリプトは対応済み。**実機での導入は未確認** | apt・ufw・AppArmor |
| RHEL 10・Rocky Linux 10・CentOS Stream 10 | 同じ手順で動く想定（AlmaLinux 以外は実機で確認していません。判定は ok） | dnf（podman-compose は EPEL）・firewalld・SELinux |
| Debian 12 以降 | 未確認（Ubuntu と同じ手順で試します。実行時に警告を出します） | apt・ufw・AppArmor |
| 上記以外 | 対象外 | `setup.sh` は（dnf があっても）対象外の OS と判定して、パッケージを入れる前に止まります。`check_env.sh` は警告を出します |

- `scripts/` のスクリプト（`setup.sh`・`check_env.sh`・`import_cert.sh`・`backup.sh`・`restore.sh`・`collect_logs.sh`）は、同じものを両方の OS で使います。OS の判定と、OS ごとに違う操作（パッケージの導入・ファイアウォール）は `scripts/lib/os.sh` の 1 か所にまとめています（`/etc/os-release` の `ID`・`VERSION_ID`・`ID_LIKE` で判定）
- AlmaLinux / RHEL 10 系での動きは変えていません（分岐を足しただけです）。ただし `setup.sh` だけをダウンロードして初回に実行したときは、リポジトリが無く OS の共通部品（`lib/os.sh`）を読めないため、先に git を入れてリポジトリを取得してから読み込みます（取得の前に、`/etc/os-release` で明らかに対象外の OS なら止まります。リポジトリの中の `setup.sh` も、対象外の OS なら、パッケージを入れる前に止まります）
- **Ubuntu 24.04 LTS は、偽のコマンドを使ったテスト（`backend/tests/test_os_scripts.py`・`backend/tests/test_setup_script.py`）で動きを確かめただけで、実機での導入・更新は確認していません**。実機で試すときは、下の「Ubuntu 24.04 LTS で使う」の確認項目を順に見てください
- 画面の左下には、アプリの版だけを表示します（OS 名は表示しません）

## 前提条件

```bash
# Podman + podman-compose のインストール（AlmaLinux / RHEL 10）
sudo dnf install -y podman podman-compose git

# Ubuntu 24.04 LTS の場合
sudo apt-get update
sudo apt-get install -y podman podman-compose git netavark aardvark-dns uidmap

# または Docker を使用する場合
sudo dnf install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
sudo systemctl enable --now docker
```

## 自動セットアップ（AlmaLinux / RHEL 10・Ubuntu 24.04 LTS・おすすめ）

Podman のインストール（RHEL 系は dnf、Ubuntu は apt-get）から `.env` の生成、ビルド・起動、自動起動設定、ファイアウォール開放、起動確認（画面の応答に加えて、収集を実行する worker・スケジューラーが動くかまで）を行います（初回は対話形式）。

```bash
curl -fsSLO https://raw.githubusercontent.com/s-michiaki/netconfig-manager/master/scripts/setup.sh   # またはリポジトリを clone 済みなら scripts/setup.sh
bash setup.sh
```

- `[ ]` 内の値は Enter でそのまま採用されます（初期管理者のパスワードはランダム生成。入力した値も画面には出しません）
- 初期管理者のパスワードは、最後の案内に **1 回だけ** 表示します（途中のログには出しません）。「1 回だけ」は画面への表示のことで、値は `.env` の `ADMIN_PASSWORD` と控え（`/root/netconfig-manager-backup/env-<日時>`）に残ります。最初のログインでパスワードの変更を求めます。`.env` の行を消す順序と、失ったときのことは[「セキュリティ」の「初期管理者のパスワード（控え方と、失ったとき）」](security.md#初期管理者のパスワード控え方と失ったとき)
- `.env` の秘密値（DBパスワード・JWT鍵・機器パスワード暗号化キー・Redis の認証 `REDIS_PASSWORD`）は自動生成し、`/root/netconfig-manager-backup/` にも控えを保存します（`REDIS_PASSWORD` は新規の導入だけ。既存の環境には足しません。[「Redis の認証」](security.md#redis-の認証)）
- 2回目以降の実行は「更新」として動作します（`git pull` → イメージの取り直し → 再ビルド → 再起動。既存の `.env` は変更しません）
  - PostgreSQL・Redis のイメージと、ビルドの土台（Python・Node.js・nginx）のイメージを毎回取り直し、セキュリティ修正を取り込みます（同じタグでも中身は更新されるため）。取り直せない（インターネットに出られない等）ときは、警告を出して手元のイメージで続けます。使われなくなった古いイメージは消します（`podman image prune`）
  - backend・frontend のビルドでは、OS のパッケージも更新します（`apt-get upgrade` / `apk upgrade`。公式のイメージが作り直される前に出た修正を取り込むため。ビルドのキャッシュがあっても日に 1 回はやり直します）
  - `.env` は、更新で変えるものがあっても、最初に変える前に `/root/netconfig-manager-backup/` へバックアップします（`env-<日時>`。新しい 10 個を残して古いものは消します。残す数は `.env` の `ENV_BACKUP_KEEP`（10 進。`0` で消さない。数字以外は 10 として警告）。消すのは `setup.sh`・`import_cert.sh` が作った `env-YYYYmmdd-HHMMSS` の名前のファイルだけで、`restore.sh` の控え・証明書の控え・手で置いたファイルには触れません）。足りないキー（`HTTP_PORT` など）を足すときは、`.env` の末尾が改行で終わっていなければ改行を補ってから別の行として足します（既存の行は変えません）。ポートは、前後の引用符と CR（CRLF の `.env`）を除いて読みます（`.env` は書き換えません）
  - backend・worker・beat は root 以外（uid・gid 10001）で動きます（v1.73.0 から。[「コンテナの権限」](security.md#コンテナの権限)）。ビルドのあと・作り直しの前に、コンフィグ履歴・known_hosts・ターミナルの記録のボリュームの中身の所有者を uid 10001 に合わせます（root で動いていた版からの更新の 1 回だけ。その間はアプリのコンテナを止めます。合っていれば確かめるだけ）。合わせられなかったときは、作り直さずに止まり、いまの状態と再実行の方法を表示します（もう一度実行すれば続きから合わせます）。`certs-outbound/` の CA の証明書（`.pem`・`.crt`・`.cer`。`.env` の `OUTBOUND_CA_FILE` が指すファイルは拡張子を問いません）は、アプリが読めるようにほかの人の読む権限を付けます。ボリュームの名前は、既存のコンテナの label のプロジェクト名から決めます（設置場所の名前と違えば警告）。起動のあと、backend・worker のコンテナが見つからない、または 3 つの置き場所に書き込めないときは、直し方を表示して異常終了します。最後に、3 つのコンテナが root 以外で動いているかを確かめます。前の版へ戻す手順は[「前の版へ戻す」](operations.md#前の版へ戻す)
  - 取り直したイメージの作成日時は「システム状態」の「コンテナのイメージ」に表示します。OS や PostgreSQL などのセキュリティ修正を取り込むため、**月に 1 回程度は `setup.sh` を実行してください**
  - 更新では何も聞きません。ポートは `.env` の `HTTP_PORT`・`HTTPS_PORT` をそのまま使います
  - ポートや IP アドレスを聞き直したいときは `bash scripts/setup.sh --reconfigure`。通知のリンク先（`.env` の `PUBLIC_URL`）は、IP アドレスかポートを実際に変えたときだけ扱います（全部 Enter なら触れません）。前の設定から自動で作った値なら新しい値に更新し、手で変えた値は変えずに警告します。自動で設定した値は `/root/netconfig-manager-backup/public-url-auto` に控え、今の値が控えと同じなら、そのホスト（入力したホスト名など）が IP 欄の既定になります（サーバーの IP アドレスが変わったときは、新しい値を入力してください）。控えの無い以前の導入で、手で変えた値と区別できないときは、変えずに警告します
  - 初回に手で入力する `ADMIN_USERNAME`・`ADMIN_PASSWORD` には、空白・`$`・引用符・バックスラッシュ・制御文字は使えません（`.env` で別の値として読まれるため、入力し直しを求めます）
  - `git pull` で `setup.sh` 自身が更新されたときは、新しい内容で自動的に最初からやり直します（2 回実行する必要はありません）
  - ビルドと作り直し（プロキシの引き継ぎ・追加の CA の `build-ca/` への配置・`OS_UPGRADE`・出力の伏せ字・起動にはプロキシを渡さない）は `scripts/lib/compose.sh` にまとめてあり、`import_cert.sh`・`restore.sh` も同じ手順を使います。ビルドや作り直し（`up -d --force-recreate`）が失敗したときは、どこで止まったか・ログの見方・再実行の方法を表示します
  - 最後の「✅ 完了」は、画面の応答と自己診断（worker・スケジューラー）を確かめた印です。backend のコンテナが見つからず自己診断をしなかったときは「⚠ 完了（自己診断は未実施…）」と表示します。証明書（`certs/`）があるのに HTTPS で応答しないとき（証明書を読み込めず HTTP で起動したとき）は警告を出します
  - 入力した IP アドレスは、URL と `.env` に入るので、英数字と `.` `:` `-` だけを受け付けます（`import_cert.sh` も同じ）
- 導入前の環境確認だけを行う場合は `bash scripts/check_env.sh`（調べるポートは `-p HTTP`・`-s HTTPS` の指定、無ければ `.env` の値、無ければ 80・443。`setup.sh` は選んだポートを渡します。`-d`・`-j`・`-f` で渡す機器・踏み台の宛先は、ホスト名・IP アドレスの形（`HOST`・`HOST:PORT`・`[IPv6]:PORT`。IPv6 はゾーンつき `fe80::1%eth0` も可。ホスト名は英数字と `.` `_` `-`）だけを受け付け（形の違うものは、値ではなく「ファイルの何行目」「-d の何個目」で示します）、コマンドの文字列には埋め込まずに接続します。他人が作った一覧のファイルでも、中身がコマンドとして動くことはありません）
- OS ごとの違い:

| 項目 | AlmaLinux / RHEL 10 系 | Ubuntu 24.04 LTS（実機未確認） |
|---|---|---|
| パッケージ | `dnf install -y git podman podman-compose curl`（podman-compose のときは先に `epel-release`） | `apt-get update` のあと `DEBIAN_FRONTEND=noninteractive apt-get install -y git podman podman-compose curl`。コンテナ同士が名前（`db`・`redis`）で引けるよう、`netavark`・`aardvark-dns`・rootless 用の `uidmap` も未導入なら入れます |
| ファイアウォール | firewalld が動いているときだけ（80・443 は service、それ以外は port）。すべてのポートが実行中・永続の両方で許可済みなら何もしません（再読み込みもしない）。足りないときだけ追加して `firewall-cmd --reload` し、そのあと `podman network reload --all` で動いているコンテナの規則を入れ直します | ufw が有効（`ufw status` が `active`）のときだけ `ufw allow <ポート>/tcp`。無効なら何もしません |
| SELinux / AppArmor | SELinux（`getenforce` があるときだけ確認。compose の `:Z` はそのまま） | AppArmor（`aa-status` があれば `collect_logs.sh` に状態と拒否の記録を出します。compose の `:Z` は SELinux が無くても無視されるのでそのまま） |
| 時刻同期 | chronyd | systemd-timesyncd または chrony（`timedatectl` の同期状態で判定） |
| 再起動後の自動起動 | `podman-restart.service` を有効にする（失敗したら止まる） | 同じ。ただし Ubuntu 24.04 のユニットは `restart-policy=always` のコンテナしか起動しないため、`unless-stopped` も起動するドロップインを置きます（下記）。ユニットが無い・有効にできないときは**警告して続けます** |
| gpg の案内（バックアップの暗号化） | `gnupg2` | `gnupg` |
| 定期バックアップ（systemd タイマー） | `/etc/systemd/system/netconfig-backup.{service,timer}` | 同じ（パスの違いはありません） |

## プロキシ環境での導入（`setup.sh`）

直接インターネットへ出られないサーバーでは、`setup.sh` の外へ出るコマンド（git の clone・pull、dnf / apt-get、`podman pull`、コンテナのビルドの中の apt-get・pip・npm・apk）をプロキシに通します。設定はアプリと同じ `.env` の `OUTBOUND_PROXY`・`OUTBOUND_NO_PROXY`・`OUTBOUND_CA_FILE`（意味は[「外部への接続（プロキシ・組織の CA）」](configuration.md#外部への接続プロキシ組織の-ca)）で、`.env` に無い・空のときだけ実行時の環境変数（`https_proxy` → `HTTPS_PROXY` → `http_proxy` → `HTTP_PROXY`、`no_proxy` / `NO_PROXY`）を使います。**設定しなければ、今までどおり直接つなぎます**。

**初回の導入**（`.env` がまだ無い）は環境変数で渡します。渡した値は `.env` を作るときに書き込み、以後の更新とアプリが使います（空の値は書きません）。

```bash
# 認証なし
export https_proxy=http://proxy.example.test:3128
bash setup.sh

# 認証あり: パスワードをコマンドの履歴・プロセスの一覧に残さないよう、画面に出さずに読み込んでから実行する
read -rsp 'プロキシの URL（http://ユーザー:パスワード@ホスト:ポート）: ' https_proxy; echo; export https_proxy
bash setup.sh
unset https_proxy
```

- `.env` は `KEY=値` の形で書きます。`export OUTBOUND_PROXY=…` のように行頭に `export` を付けた行は、podman-compose はコンテナへ渡しますが、`setup.sh` などの検査・読み取り（`^KEY=` で拾う）は読めず、値の形式の検査をすり抜けて食い違うため、`setup.sh`・`import_cert.sh`・`check_env.sh` はキー名を示して止まります（`.env` は書き換えません。`export` を消してください。ここで `export` を使うのは、シェルで環境変数を渡す上の例だけです）
- `sudo https_proxy=http://… bash setup.sh` の形でも動きますが、URL がコマンドの履歴に残り、実行中は `sudo` の引数としてプロセスの一覧（`ps`）から見えます。認証ありのときは上の書き方にしてください（root で動かすなら、`export` したあと `sudo --preserve-env=https_proxy bash setup.sh`）
- プロキシを通さない宛先: `export no_proxy=intranet.example.test,10.0.0.0/8`（`OUTBOUND_NO_PROXY` として保存）。`localhost`・`127.0.0.1`・`::1`・コンテナ名（`db`・`redis`・`backend`・`worker`・`beat`・`frontend`）は書かなくても常に入れます（保存もしません）
  - 書ける項目（アプリと同じ規則。カンマか空白で区切る）: ホスト名（`intranet.example.test`）、ドメイン（`.example.test`。`*.example.test` は `.example.test` とみなす）、IP・CIDR（`10.0.0.0/8`・`2001:db8::/32`・`[::1]`）、`*`（すべて直接）。大文字は小文字に、末尾の `.` は外します
  - 書けない項目: ポートつき（`host.example.test:8080`・`[::1]:80`）、`<local>`、途中の `*`（`10.*`・`*example.test`）、英字以外の文字のドメイン。**環境変数から取り込むときは、これらを除いて保存し、何を除いたかを画面に出します**（そのまま保存すると backend・worker が起動時の検査で止まるため）。`.env` の `OUTBOUND_NO_PROXY` に書けない項目があるときは、どのキーのどの項目かを示して、コンテナを作り直す前に止まります
  - `.example.test` の意味は道具で違います（アプリは「そのドメインと配下」、podman（Go）などは「配下だけ」）。`setup.sh` が各コマンドに渡す `no_proxy` には、`.example.test` に `example.test` も足します。手で設定するときに両方へ効かせたいなら `example.test,.example.test` と 2 つ書いてください
- HTTPS の中身を検査するプロキシ（組織の CA）: CA（PEM）のファイルを `export OUTBOUND_CA_FILE=/root/example-corp-ca.pem` で渡すと、ソースの取得のあとで `certs-outbound/outbound-ca.pem` に写し、`.env` に `OUTBOUND_CA_FILE=outbound-ca.pem` を書きます。パッケージの導入（dnf / apt-get）と `podman pull` は OS の信頼ストアを使うので、**先に OS へ登録してください**（下の「CA を OS に登録する」。git の導入・clone のためにも要ります）
  - CA のファイルが 5MB を超えると止まります（「CA のファイルが大きすぎます（上限 5MB）」。アプリも同じ上限で、超えると起動できないため、コンテナの作り直しの前に止めます）
  - CA のファイルに秘密鍵（`PRIVATE KEY`）が入っていると止まります（証明書だけのファイルにしてください）。各証明書は `openssl x509` で読めるかを確かめます（openssl が無ければ形式だけを確かめ、そのことを表示します）。写すとき（`certs-outbound/`・ビルド用の `build-ca/`・git 用の束）は、`CERTIFICATE` のブロックだけを書き出します
- 形式は `http://[ユーザー:パスワード@]ホスト:ポート` だけです。ユーザー名があるならパスワードも要ります（空のパスワードは `http://ユーザー:@ホスト:ポート` と `:` を付けて書く。アプリと同じ）。ユーザー名・パスワードの記号は URL エンコードで書きます（[「外部への接続」](configuration.md#外部への接続プロキシ組織の-ca)の表）
  - **`.env` の `OUTBOUND_PROXY` が正しくないとき**は、値を表示せずに理由とキーだけを出して止まります（アプリも起動できないため。ソースの更新・ビルド・コンテナの作り直しの前＝今のコンテナが動いているうちに止めます）。アプリより厳しく見るので、行末のコメント（`OUTBOUND_PROXY=http://proxy.example.test:3128 # メモ`）や大文字のスキーム（`HTTP://…`）でも止まります（エラーの文に「行末にコメントを書けません」「http:// は小文字で」の案内を添えます。コメントは別の行に書いてください）
  - **環境変数の値が正しくないとき**（スキームの無い `proxy.example.test:3128`・`https://`・`socks5://`・ユーザー名だけ など。サーバーの `/etc/environment` などにあるもの）は止めません。「環境変数のプロキシ（形式が違うため）は使いません。今までどおり直接つなぎます」と警告して、今までと同じ動きにします（スキームの無い値を `http://` とみなすような読み替えはしません）。その結果つながらなかったときは、失敗の案内でもそのことを示します。使うには `.env` に `OUTBOUND_PROXY=http://…` を書いてください

**更新**では `.env` の値を使います。古い導入で `.env` にキーが無いときに環境変数で渡すと、その値を `.env` の末尾に足します（「.env に保存しました: OUTBOUND_PROXY=http://\*\*\*@proxy.example.test:3128」のように伏せ字で表示。既存の行は書き換えません）。`.env` に空の値（`OUTBOUND_PROXY=`）で書いてあるときは足さず、その回の導入・更新だけ環境変数を使います（アプリは直接つなぐので、アプリにも使うときは `.env` に書いてください）。`.env` に廃止した `VULN_HTTPS_PROXY` が残っていれば、`OUTBOUND_PROXY` へ移すよう 1 行出します。

**どのコマンドに、どう渡すか**

| コマンド | プロキシ | 追加の CA |
|---|---|---|
| git の clone・pull | 環境変数 | OS の信頼ストアと追加の CA を束ねた一時ファイルを `GIT_SSL_CAINFO` で渡す（終了時に消す。OS の設定は変えない） |
| dnf / apt-get・`podman pull` | 環境変数 | OS の信頼ストア（利用者が登録する。未登録なら手順を表示） |
| コンテナのビルド（`podman-compose build`） | `podman build` が既定で RUN の中にだけ渡す（イメージの環境変数・履歴には保存しない） | `setup.sh` がビルドの直前に `backend/build-ca/`・`frontend/build-ca/` へ写し、Dockerfile が apt-get・pip（OS の信頼ストア）・npm（`NODE_EXTRA_CA_CERTS`）・apk（`SSL_CERT_FILE`）に使わせる。backend のイメージには CA が入る（実行時のアプリも使う。証明書は秘密ではない）。frontend のイメージのファイルとしては残さない |
| コンテナの起動（`podman-compose up`） | **渡さない**（podman は既定で、起動したプロセスのプロキシの環境変数をコンテナにも入れるため、外してから起動する。アプリは `.env` の `OUTBOUND_PROXY` だけを使う） | — |

- `sudo` は環境変数を落とすので、値ではなく**名前**で引き継ぎます（`sudo --preserve-env=http_proxy,https_proxy,…`。コマンドラインと sudo のログに値が出ない）。sudo の設定で名前の引き継ぎが許されないとき（`timestamp_timeout=0` などで確かめの `sudo -n` が通らないときも）は、値を自分だけが読める一時ファイル（0600。終了時に消す）に書き、`sudo bash -c '. <ファイル>; …'` で root に読ませます（コマンドラインと sudo のログ（journal・`/var/log/auth.log`・`/var/log/secure`）にはファイルのパスしか出ません）。`sudo env 変数=値` の形は使いません
- `setup.sh` の画面に出すのは `http://***@proxy.example.test:3128` の形だけです。`bash -x setup.sh` で実行しても、値を扱うところでは表示を止めます。`podman-compose build`・`up` の出力（podman-compose 1.0.6 は、実行する `podman run … -e SECRET_KEY=… -e OUTBOUND_PROXY=…` をそのまま表示します）は伏せ字のフィルタに通し、秘密らしい名前のキー（`PASSWORD`・`SECRET`・`KEY`・`TOKEN`・`PROXY` など）の値と `scheme://ユーザー:パスワード@` の形を伏せます（終了コードは podman-compose のもの）
- ただし、アプリ用の `OUTBOUND_PROXY` は、ほかの秘密（`SECRET_KEY`・DB のパスワードなど）と同じくコンテナの環境変数として渡すので、`podman run` の実行中の引数（プロセスの一覧）と `podman inspect` には含まれます（どちらも root だけが見られます）。`env_file` で渡す形への移行は、既存の秘密すべてに及ぶので別の作業にします
- CA がビルドで使われなくなったとき（`OUTBOUND_CA_FILE` を空にした）は、次の `setup.sh` が `build-ca/` の写しを消します（`build-ca/` は README.md だけになり、CA なしと同じビルドになります）

**CA を OS に登録する**（`setup.sh` は OS の信頼の設定を変えません。追加の CA があって OS に登録されていないとき＝CA の証明書が OS の束に含まれていないときは、OS に合わせた手順を表示します。失敗したときにも同じ案内を出します）

```bash
# AlmaLinux / RHEL
sudo cp /opt/netconfig-manager/certs-outbound/outbound-ca.pem /etc/pki/ca-trust/source/anchors/netconfig-outbound-ca.pem
sudo update-ca-trust
# Ubuntu（拡張子は .crt。1 つのファイルに 1 つの証明書にする）
sudo cp /opt/netconfig-manager/certs-outbound/outbound-ca.pem /usr/local/share/ca-certificates/netconfig-outbound-ca.crt
sudo update-ca-certificates
```

`podman pull` だけに使わせるなら、レジストリごとに `/etc/containers/certs.d/<レジストリ>/ca.crt` に置く方法もあります。

**確かめ方**

- `sudo bash scripts/check_env.sh`: 「インターネット接続」に、使うプロキシ（伏せ字）と出どころ、追加の CA が OS に登録済みか、宛先（Docker Hub・PyPI・npm・Debian・GitHub）ごとの結果を出します。失敗は「プロキシに接続できません」「プロキシのホスト名を解決できません」「プロキシの認証に失敗しました（407）」「プロキシが接続を拒否しました（CONNECT に HTTP 403）」「証明書を検証できません」（CA の案内つき）に切り分けます。導入済みのサーバーで流すと、80・443 を使っているのが NetConfig Manager 自身のコンテナだと確かめられたときは `[ OK ] ポート 80 は NetConfig Manager が使っています（導入済み）` と表示します（コンテナを調べるには `sudo` を付けて流してください。調べられないときは今までどおり NG で、「NetConfig Manager 自身の可能性があります」と案内します）
- イメージにプロキシ（認証情報）が残っていないこと（何も出なければよい）:

```bash
for i in $(sudo podman images --format '{{.Repository}}:{{.Tag}}' | grep -E 'backend|worker|beat|frontend'); do
  sudo podman history --no-trunc "$i" | grep -i proxy
  sudo podman inspect "$i" | grep -i proxy
done
# 動いているコンテナに http_proxy などが入っていないこと（アプリ用の OUTBOUND_PROXY は入ります）
for c in $(sudo podman ps -q); do sudo podman inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$c" | grep -iE '^(https?|no)_proxy='; done
```

**限界**

- `setup.sh` だけをダウンロードした初回は、ソースの取得（git の導入と clone）までは環境変数のプロキシを名前で引き継ぐだけです（形式の検査・追加の CA の git への受け渡しは、取得のあと）。HTTPS を検査するプロキシでは、先に OS へ CA を登録してください
- **この版へ初めて更新するとき**は、古い `setup.sh` が `git pull` します。リポジトリの所有者が実行する人と違う（`sudo -u <所有者>` で pull する）と、古い `setup.sh` はプロキシの環境変数を引き継げません。その場合は、`export https_proxy=…` したうえで所有者として `git -C /opt/netconfig-manager pull --ff-only` を実行してから `setup.sh` を実行してください
- プロセスの環境変数（`/proc/<PID>/environ`）は、同じユーザーと root からは見えます（ビルドの RUN の中も同じ）。アプリ用の `OUTBOUND_PROXY` は、DB のパスワードなどと同じく、コンテナの `podman inspect` で root から見えます
- frontend の最終イメージ（nginx）では CA のファイルを消しますが、`COPY` の層（下の層）には残ります（CA の証明書は公開の情報です）
- ビルドへの CA の渡し方（apt-get・pip・npm・apk）と、イメージ・履歴にプロキシが残らないことは、Ubuntu 24.04 と同じ Podman 4.9・podman-compose 1.0.6 と HTTPS を検査するプロキシで確かめています。`setup.sh` 全体の流れは偽のコマンドのテストで確かめており、実機での通しの導入（AlmaLinux 10 の Podman 5・SELinux、Ubuntu 24.04）は未確認です

## Ubuntu 24.04 LTS で使う（実機未確認）

自動セットアップと同じ `bash scripts/setup.sh` で導入・更新できるように作っていますが、**実機での導入は確認していません**。前提と、初めて試すときの確認項目です。

- **Podman は 4.9 系、podman-compose は 1.0 系**（Ubuntu 24.04 のパッケージ）です。RHEL 10 の Podman 5 系・EPEL の podman-compose より古く、`podman-compose up -d --force-recreate`・`down -v`・`build` の動きや、コンテナのラベル（`com.docker.compose.service`）の付き方に差が出る可能性があります。うまく動かないときは `collect_logs.sh` の出力を添えて報告してください
- **ufw**: 有効なときだけ `setup.sh`・`import_cert.sh` が `ufw allow <ポート>/tcp` を実行します。ufw が無効な環境では何もしません（Ubuntu の既定は無効です）。なお `check_env.sh` の ufw の確認は `80/tcp ALLOW` のような個別の規則だけを見るため、複数ポートの規則（`80,443/tcp`）やアプリのプロファイル（`Nginx Full` など）で許可していると「未許可」の警告になることがあります（警告だけで、導入は止まりません。`sudo ufw status` で実際の許可を確かめてください）。有効にするときは、先に SSH を許可（`sudo ufw allow OpenSSH`）してから有効化してください
- **AppArmor**: Podman のコンテナは標準のプロファイル（`containers-default`）で動きます。コンテナが不許可で止まったときは `sudo journalctl -k | grep -i apparmor` を見てください（`collect_logs.sh` は `system/apparmor.txt`・`system/apparmor-denials.txt` に出します）。SELinux の `:Z` は Podman が無視するので、compose の書き換えは要りません
- **rootless は使いません**: 本番の構成（`docker-compose.prod.yml`）は 80・443 番を使うため、`setup.sh` は `sudo podman` で動かします（RHEL と同じ）
- **podman-restart.service**: Ubuntu 24.04 の podman 4.9.3 にはユニットが入っていますが、`ExecStart` が `podman start --all --filter restart-policy=always` だけで、`docker-compose.prod.yml` の `restart: unless-stopped` のコンテナは再起動後に起動しません。`setup.sh` は、ユニットの `ExecStart` に `unless-stopped` が無ければ、ドロップイン `/etc/systemd/system/podman-restart.service.d/10-netconfig-manager.conf` を置いて `daemon-reload` してから有効にします（同じ内容なら書き直しません。失敗は警告して続けます）。手で行う場合は次のとおりです（`/usr/bin/podman` は `systemctl cat podman-restart.service` の `ExecStart` のパスに合わせます）

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/podman start --all --filter restart-policy=always --filter restart-policy=unless-stopped
```

  ユニットそのものが無い版では、次の内容を `/etc/systemd/system/podman-restart.service` に作ってから `sudo systemctl daemon-reload && sudo systemctl enable --now podman-restart.service` を実行します

```ini
[Unit]
Description=Start Podman containers that have restart-policy=always or unless-stopped
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/podman start --all --filter restart-policy=always --filter restart-policy=unless-stopped
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
```

- 手動で導入する場合（`setup.sh` を使わない場合）は、上の「前提条件」の apt-get のあと、`.env` を作って `sudo podman-compose -f docker-compose.prod.yml up -d --build` を実行します

**実機で確認する項目**（Ubuntu でしか確かめられないもの）

1. `bash scripts/check_env.sh` が `OS: Ubuntu 24.04...` を `[ OK ]` にし、NG が無いこと
2. 初回の `bash scripts/setup.sh`: apt-get で git・podman・podman-compose・netavark・aardvark-dns・uidmap が入り、ビルド・起動・起動確認・動作確認（selfcheck）まで通ること
3. コンテナ同士が名前で通信できること（`/api/health` が ok・worker が DB・Redis に届く。`sudo podman info --format '{{.Host.NetworkBackend}}'` が `netavark`）
4. 再起動後に**全コンテナ**（db・redis・backend・worker・beat・frontend）が起動すること（`podman-restart.service`。`unless-stopped` のコンテナはドロップインが無いと起動しないため要注意。`sudo systemctl cat podman-restart.service` にドロップインが出ること）
5. ufw を有効にした状態で、`setup.sh` が 80・443 を開けること（`sudo ufw status`）
6. `netconfig-backup.timer` が登録され、`sudo bash scripts/backup.sh` が成功すること（暗号化を使うなら `gnupg` の導入も）
7. 2 回目の `setup.sh`（更新）が、`.env` を変えずに最後まで通ること
8. `bash scripts/import_cert.sh` と `bash scripts/collect_logs.sh` が最後まで通ること

## 起動（本番）

```bash
docker compose -f docker-compose.prod.yml up -d --build
```

- フロントエンドはビルド済みファイルを nginx で配信し、`/api`（WebSocket含む）を backend へ中継します
- 外部公開されるのは `HTTP_PORT`（既定 80）と `HTTPS_PORT`（既定 443）のみです。backend / DB / Redis はコンテナ内部ネットワークのみ
- HTTPS は下記「HTTPS 化」の手順で有効にしてください（ターミナルの通信に機器の操作内容が流れるため、本番では HTTPS 必須）
- Podman（podman-compose）で手動更新する場合は、イメージ再ビルド後に `podman-compose -f docker-compose.prod.yml up -d --force-recreate` でコンテナを作り直してください（podman-compose は compose ファイルが変わらないと既存コンテナを再作成しません。`setup.sh` は自動で行います）

## HTTPS 化（step-ca などで発行した証明書の取り込み）

発行済みのサーバー証明書・秘密鍵を `scripts/import_cert.sh` で取り込むと、nginx が HTTPS で配信し、HTTP は HTTPS へ転送するようになります。証明書が無いあいだは HTTP のみで動きます。

```bash
bash /opt/netconfig-manager/scripts/import_cert.sh
```

- 既定値は `setup_step-ca.sh` の出力に合わせています（Enter でそのまま採用）
  - 証明書: `~/certs/<COMMON_NAME>.crt`（中間 CA を含むチェーン。短期の `server.crt` は除外。`~` は実行ユーザー＝root のホームを先に探し、`su` した場合は元のユーザーのホームも探す）
  - 秘密鍵: 証明書と同じ名前の `.key`
  - ルート CA: `/etc/step-ca/certs/root_ca.crt`（無ければ `~/.step/certs/root_ca.crt`。`-` で指定なし）
- 取り込む前に、証明書と秘密鍵の組み合わせ・有効期限（期限切れは中止、30日以内は警告）・SAN にサーバーの IP が含まれるか・ルート CA で検証できるかを確認します
- `certs/`（Git 管理外）に `server.crt`・`server.key`（600）・`ca.crt` として配置し、`.env` の `HTTPS_PORT` とファイアウォール（firewalld。Ubuntu は ufw が有効なときだけ）を設定して nginx を再起動します。差し替え前の証明書は `/root/netconfig-manager-backup/certs-<日時>/` に退避します
- HTTPS 対応前の構成で動いている・`HTTPS_PORT` や `PUBLIC_URL` を変えた場合は、コンテナを作り直します。手順は `setup.sh` と同じ（`scripts/lib/compose.sh`: プロキシの環境変数をビルドに引き継ぎ、追加の CA を `build-ca/` に置き、`OS_UPGRADE` を渡す。起動にはプロキシを渡さず、`podman-compose` の出力の秘密は伏せる。DB・コンフィグ履歴は保持）。イメージの取り直し（`podman pull`）だけは行いません（`setup.sh` で行います）。プロキシの設定（`.env` の `OUTBOUND_PROXY` など）は `setup.sh` と同じ読み方で、形式が正しくなければ証明書・`.env` に触れる前に止まります
- 作り直し（ビルド・起動）が失敗したときは、証明書の配置と `.env` の変更は済んでいてコンテナは古いままであることと、ログの見方・再実行の方法（`setup.sh` で作り直す）を表示して止まります
- 証明書を再発行したときも、同じスクリプトをもう一度実行してください
- `PUBLIC_URL` が空か `http://`（手で書いたホスト名を含む）なら、IP 欄のホストの HTTPS の URL にします。すでに `https://` のときは、IP アドレスか `HTTPS_PORT` を実際に変えたときだけ扱い、前の設定から自動で作った値なら更新、手で変えた値は変えずに警告します（控えが無く、実行前に証明書が無かったときは変えません）
- `.env`（`HTTPS_PORT`・`PUBLIC_URL`）を変える前に、`setup.sh` と同じ場所（`/root/netconfig-manager-backup/env-<日時>`。root のみ読める 600）へ控えを取ります。`.env` の `HTTP_PORT`・`HTTPS_PORT`・`PUBLIC_URL` は `setup.sh` と同じ読み方（前後の引用符と CR を除く）で、`HTTP_PORT="80` のように引用符が片方だけの値は不正として、何も変えずに止まります。`scripts/lib/os.sh`（`ncm_env_get`・`ncm_backup_env`）が古いままスクリプトだけ新しい場合も、`.env` に触れる前に止まります
- 証明書が読み込めない状態で起動した場合は、既定では画面に入れなくならないよう HTTP で起動します（nginx のログに理由を出力）。HTTP へ切り替えずに止めるには、下の「HTTPS の必須化」
- HTTP に戻す場合は `certs/server.crt`・`certs/server.key` を削除して frontend コンテナを再起動（`HTTPS_REQUIRED=true` にしているなら、先に `false` に戻して `setup.sh` を実行）

### HTTPS の必須化（`HTTPS_REQUIRED`）

既定（`HTTPS_REQUIRED=false`）では、証明書が無い・壊れている・鍵と合わないとき、frontend（nginx）は**黙って HTTP だけで起動します**（画面に入れなくならないように）。ターミナルの操作内容やログインのパスワードが暗号化されずに流れるので、HTTPS で運用しているなら `true` を勧めます。

- `.env` に `HTTPS_REQUIRED=true` を書いて `setup.sh` を実行します（`setup.sh`・`import_cert.sh` は、HTTPS で動いていて `true` でないときに勧める案内を出します。`.env` は書き換えません）
- `true` のとき、証明書が無い・読めない（`nginx -t` の失敗＝壊れている・鍵と合わない・読み取りの権限が無い）なら、frontend は**エラーの文をログに出して起動に失敗します**（`podman logs` の「HTTPS_REQUIRED=true ですが…」）。証明書を取り込み直すか、一時的に `false` に戻して `setup.sh` を実行します
- `true`・`false` 以外の値は警告して `false` として扱います（大文字・`1`・`yes` は `true`）
- `false` のまま HTTPS で動いていて証明書を読めなくなったときは、`PUBLIC_URL` が `https://` なら「システム状態」の「HTTPS の証明書」が注意になります（「HTTPS で応答がありません」）。**画面に出すだけで、通知はしません**（frontend の再起動と確認が重なったときにも一時的に出るため。証明書の期限の通知は今までどおり）。外部の装置（リバースプロキシ）で HTTPS を終端していて frontend は HTTP だけで動かす構成なら、`.env` の `SYSTEM_CERT_ENDPOINT=` を空にするとこの確認を止められます
- HTTPS で配信しているあいだは HSTS（`Strict-Transport-Security: max-age=86400`）を付けます。一度 HTTPS で開いたブラウザは、その後 1 日はこのホストへ HTTP ではなく HTTPS で接続します（詳しくは[「セキュリティ」の「セキュリティヘッダー」](security.md#セキュリティ)）
  - **HTTPS にした後は HTTP に戻しにくくなります**: HTTP に戻しても、最後に開いてから 1 日のあいだは各ブラウザが HTTPS で接続しようとして開けません。期間が過ぎるのを待つか、ブラウザの設定で消してください（Chrome / Edge: `chrome://net-internals/#hsts`・`edge://net-internals/#hsts` の「Delete domain security policies」にホスト名を入力）
  - 証明書の期限が切れると、HSTS の期間中はブラウザの警告画面で「続行」できません。期限切れの前に再発行して取り込んでください（「システム状態」が期限の 30 日前・7 日前に通知します）
  - **IP アドレスで開いている場合は HSTS は効きません**（ブラウザは IP アドレスに HSTS を記録しないため）。ホスト名で開いたときだけ効きます

**利用者の PC にルート CA を登録**（初回のみ。登録しないとブラウザが証明書の警告を出します）

1. `http://<サーバー>/ca.crt` からルート CA をダウンロード（取り込み時に `ca.crt` を指定した場合のみ配布）
2. スクリプトが表示した SHA256 指紋と一致するか確認
3. Windows: 管理者の PowerShell で `Import-Certificate -FilePath .\netconfig-root-ca.crt -CertStoreLocation Cert:\LocalMachine\Root`（またはファイルをダブルクリック →「証明書のインストール」→ ローカルコンピューター →「信頼されたルート証明機関」）
4. ホスト名（例: `www.example.test`）で開く場合は、DNS か hosts ファイルにサーバーの IP を登録

## RHEL 10 本番設定

（Ubuntu 24.04 LTS の違いは、上の「Ubuntu 24.04 LTS で使う」を参照）

### SELinux 対応

```bash
# Podman でボリュームマウントする場合は :z ラベルを付与
# docker-compose.yml の volumes に追加:
# - ./backend:/app:z
# - config_repo:/app/configs:z
```

### 再起動後の自動起動（systemd）

`setup.sh` は `podman-restart.service` を有効にします（サーバーの再起動後にコンテナを起動する仕組み）。これとは別のサービス（`podman generate systemd` で作るユニットなど）を登録しないでください。同じコンテナを二重に起動するおそれがあります。手で導入した場合は、次の 1 行で有効にします（Ubuntu 24.04 は、上の「Ubuntu 24.04 LTS で使う」のドロップインも必要です）。

```bash
sudo systemctl enable --now podman-restart.service
```

### firewalld ポート開放

```bash
# 本番構成（nginx）は HTTP / HTTPS ポートのみ開放（setup.sh・import_cert.sh が自動で行う）
sudo firewall-cmd --permanent --add-service=http
sudo firewall-cmd --permanent --add-service=https
sudo firewall-cmd --reload
# firewalld の再読み込みで、rootful の Podman がコンテナ用に入れた規則（ポートの公開・マスカレード）が消えるため入れ直す
sudo podman network reload --all
```

`setup.sh`・`import_cert.sh` は、80・443（変えていればその番号）がすでに実行中・永続の両方で許可されていれば何も変えず、再読み込みもしません。足りないポートがあって再読み込みしたときだけ、続けて `podman network reload --all` を実行します（コンテナは再起動しません。失敗しても警告を出して続けます）。これを行わないと、firewalld の再読み込みのあと、同じサーバーで動いているほかのコンテナ（別の compose の監視用コンテナなど）も通信できなくなります。
