# 運用

バックアップ・システム状態の確認・外部の監視システムとの連携・調査用のログ・暗号鍵の入れ替えなど、運用の手順をまとめています。

[README へ戻る](../README.md)

## 目次

- [バックアップと復元](#バックアップと復元)
- [システム状態（止まっていることに気づく）](#システム状態止まっていることに気づく)
- [外部の監視システムから監視する（Prometheus 形式）](#外部の監視システムから監視するprometheus-形式)
- [調査用のログをまとめる（起動しない・動きがおかしいとき）](#調査用のログをまとめる起動しない動きがおかしいとき)
- [暗号鍵の入れ替え](#暗号鍵の入れ替え)
- [管理者がログインできなくなったとき](#管理者がログインできなくなったとき)
- [機器を交換したとき](#機器を交換したとき)
- [前の版へ戻す](#前の版へ戻す)

## バックアップと復元

`setup.sh` が systemd タイマー（`netconfig-backup.timer`）を登録し、毎日 `scripts/backup.sh` でバックアップを取ります。

- **内容**: DB（`pg_dump`）・コンフィグ履歴（機器ごとの Git リポジトリ）・SSH の known_hosts・ターミナルの記録・`.env`・証明書（`certs/`）を1つのファイル `netconfig-backup-<日時>.tar.gz` にまとめます
- **保存先**: `/var/backups/netconfig-manager/`（root だけが読める）。`.env` の `BACKUP_DIR` で変更できます。サーバーの故障に備えて、下の「サーバー外への保管」で**サーバーの外**にも置いてください
- **保存期間**: `BACKUP_KEEP_DAYS`（既定 14 日）より古いものを削除します（最新の1つは必ず残します）
- **実行時刻**: `BACKUP_ON_CALENDAR`（systemd の OnCalendar 形式。既定 `*-*-* 03:15:00`、`off` で無効）。変更後は `setup.sh` を実行すると反映されます
- ターミナルの記録を含めない場合は `BACKUP_TERMINAL_LOGS=false`
- バックアップには `.env`（`DEVICE_ENCRYPTION_KEY`）と証明書の秘密鍵が含まれ、機器のパスワードを復号できます。持ち出すときは取り扱いに注意してください

```bash
sudo bash /opt/netconfig-manager/scripts/backup.sh          # 今すぐ実行
sudo bash /opt/netconfig-manager/scripts/backup.sh --list   # 一覧（コピー先の一覧と最後の結果も表示）
systemctl list-timers netconfig-backup.timer                # 次回の実行
journalctl -u netconfig-backup.service                      # 実行結果
```

**サーバー外への保管**（`.env` に書きます。どれもホストの `backup.sh` だけが読む設定で、コンテナには渡しません）

> **注意: バックアップには `.env`（暗号化キー `DEVICE_ENCRYPTION_KEY`）と証明書の秘密鍵が入っています。** 暗号化しないと、手に入れた人は DB の中の機器のパスワードを復号できます。外部へ置くなら `BACKUP_ENCRYPT_PASSPHRASE_FILE` で**暗号化してください**（暗号化しないで外部へ保管すると「システム状態」で注意を出します）。あわせて、コピー先は root 相当の人だけが読める場所にしてください（コピー先のディレクトリも 700。NFS は `root_squash` と export する相手の制限、SMB は専用のアカウント）。ファイルは root だけが読める（600）ままコピーします。

| 設定 | 既定 | 内容 |
|---|---|---|
| `BACKUP_COPY_DIR` | （空＝コピーしない） | NAS などを**マウントした場所**へ、作ったバックアップをコピーします |
| `BACKUP_COPY_REQUIRE_MOUNT` | `true` | コピー先が `BACKUP_DIR`・`/` と別のディスクでなければコピーしません（マウントが外れていると、マウント先のはずのディレクトリ＝サーバーのディスクへ書いてしまうため）。同じディスクの別の場所へ置くのが意図した構成なら `false` |
| `BACKUP_COPY_KEEP_DAYS` | `BACKUP_KEEP_DAYS` と同じ | コピー先の保存日数（最新の1つは必ず残します。ほかのファイルは消しません） |
| `BACKUP_POST_COMMAND` | （空） | 作成後に実行するコマンド。作ったファイルのパスは `$BACKUP_FILE`。rsync・scp・クラウドへの転送などに使います（root で実行し、1 時間で打ち切ります） |
| `BACKUP_ENCRYPT_PASSPHRASE_FILE` | （空＝暗号化しない） | パスフレーズを書いたファイル。設定すると gpg（AES256）で暗号化した `netconfig-backup-<日時>.tar.gz.gpg` を作ります（平文のアーカイブ＝ `.tar.gz` は作らず、暗号化しながら書きます。まとめる前の作業用のファイルは下の `BACKUP_WORK_DIR`）。ファイルが無い・空ならバックアップを失敗として知らせます（暗号化しないで作ることはしません）。ファイルが root だけが読める形（所有者 root・`600` か `400`）でなければ警告します（バックアップは止めません） |
| `BACKUP_WORK_DIR` | `/var/tmp` | 作業用のディレクトリを作る場所。DB のダンプ・`.env`・証明書の秘密鍵・コンフィグ履歴を、まとめる前に**平文で一時的に**置きます。`BACKUP_DIR` の外に root だけが読める（700）ディレクトリ（`netconfig-backup-work.<PID>.<8 文字>`）を作り、アーカイブができたらすぐ（外部への保管・`BACKUP_POST_COMMAND` より前に）消します。DB のダンプとコンフィグ履歴が入るだけの空きが要ります（`/tmp` が tmpfs の環境で溢れないよう既定は `/var/tmp`）。電源断などで残ったものは、次の実行で消します（以前の版が `BACKUP_DIR` の中に残した `.work-<日時>-<4 文字>` も、1 時間より古ければ消します）。ダンプ・取り出し・アーカイブの作成で失敗したときは、作業場所と保存先の空き（MB）をエラーに添えます |

```bash
# 例1: NFS をマウントしてコピー（/etc/fstab に書いて起動時にマウント）
#   nas.example.local:/volume1/netconfig  /mnt/nas-backup  nfs  defaults,_netdev  0 0
sudo mkdir -p /mnt/nas-backup && sudo chmod 700 /mnt/nas-backup && sudo mount /mnt/nas-backup
#   .env: BACKUP_COPY_DIR=/mnt/nas-backup

# 例2: rsync（SSH 鍵は root の ~/.ssh に用意し、一度手動で接続して known_hosts に登録しておく）
#   .env: BACKUP_POST_COMMAND=rsync -t "$BACKUP_FILE" backup@nas.example.local:/volume1/netconfig/

# 暗号化（パスフレーズのファイルを作り、.env に書く。gpg は AlmaLinux では gnupg2、Ubuntu では gnupg パッケージ）
sudo sh -c 'umask 077; openssl rand -base64 32 > /root/netconfig-backup.pass'
#   .env: BACKUP_ENCRYPT_PASSPHRASE_FILE=/root/netconfig-backup.pass
```

- **パスフレーズのファイルが無いと復元できません。** サーバーが壊れたときに備え、サーバーとバックアップのコピー先とは別の場所（パスワード管理ツール・金庫など）にも中身を保管してください。パスフレーズを変えたら、それ以前のバックアップには古いパスフレーズが要ります

- コピーやコマンドに失敗しても、サーバー内のバックアップは残ります（終了コード 2。systemd の状態は「failed」になります）
- 定期バックアップ（systemd のタイマー）は、`setup.sh` が **root 所有の場所へ写した** `backup.sh`（`/usr/local/libexec/netconfig-manager/backup.sh` と、それが読む `lib/os.sh`。所有者 root・`755` / `644`）を、`Environment="INSTALL_DIR=<設置場所>"` を付けて実行します（リポジトリの所有者が一般ユーザーでも、root で動くのは root 所有の写しです）。写しは `setup.sh` を実行するたびに作り直します（更新で `backup.sh` が変われば反映されます）。手で `sudo bash scripts/backup.sh` を実行する使い方は今までどおり（リポジトリの中のものが動きます）
  - 写す元（リポジトリの中の `scripts/backup.sh`・`scripts/lib/os.sh`）と `setup.sh` 自身を一般ユーザーが書き換えられる（所有者が root でない・グループかほかの人が書き込める）と、その内容が次の `setup.sh` の実行で root の権限で動くため、`setup.sh` がタイマーを登録するときに警告します（止めません）。`setup.sh` が clone した既定の導入（`/opt/netconfig-manager`、root の所有）では出ません。root だけが書き換えられるようにするには `sudo chown -R root:root /opt/netconfig-manager && sudo chmod -R go-w /opt/netconfig-manager`（`setup.sh` の更新はそのまま使えます）
- パスフレーズのファイル（`BACKUP_ENCRYPT_PASSPHRASE_FILE`）が root だけが読める形（所有者が root＝実行者・グループとほかの人の権限なし）でなければ、`backup.sh`・`restore.sh` が警告します（止めません。今までのバックアップが更新を境に止まらないように）。`backup.sh` は結果の報告にも載せ、「システム状態」の「バックアップ」が注意になります（直すと次のバックアップで消えます）
- 外部のバックアップから戻すときは、ファイルをサーバーへコピーして `restore.sh` に渡します（形式は同じです）
- 暗号化したバックアップ（`.gpg`）は `restore.sh` が復号します。パスフレーズは環境変数 `BACKUP_ENCRYPT_PASSPHRASE_FILE`、`.env` の同じ設定の順に探し、どちらも無ければ入力を求めます（別サーバーへの復元では、保管しておいたパスフレーズを入力します）

**結果の確認と通知**: `backup.sh` は結果を backend のコンテナ（`python -m app.tools.backup_report`）に伝えます。画面「システム状態」の「バックアップ」に最後の成功の日時・保存先・サイズ・外部コピーの結果・暗号化の有無を表示し、失敗・外部への保管の失敗・暗号化しないでの外部への保管・`BACKUP_STALE_HOURS`（既定 36 時間）以上成功していないときは「システムの異常」として通知します（下の「システム状態」）。サーバーにも `BACKUP_DIR/last-result.json` に最後の結果を残します（`--list` で表示）。

**復元**（現在のデータはすべてバックアップの時点に置き換わります）

```bash
sudo bash /opt/netconfig-manager/scripts/restore.sh /var/backups/netconfig-manager/netconfig-backup-<日時>.tar.gz
```

- 流れ: ① バックアップを確かめる（ここまでは何も変えません）→ ② 今の `.env` と証明書の控えを `/root/netconfig-manager-backup/`（`env-before-restore-<日時>`・`certs-before-restore-<日時>/`）に取る（取れなければ止まります）→ ③ アプリのコンテナを止める → ④ DB を作り直して流し込む → ⑤ コンフィグ履歴などのボリュームを入れ替え、所有者をアプリの利用者（uid 10001。[「コンテナの権限」](security.md#コンテナの権限)）にそろえる（以前の版のバックアップ＝ root の持ち物も、そろえて戻します） → ⑥ 証明書を戻す → ⑦ 必要なら `.env` を戻す → ⑧ 起動（起動時にマイグレーションが適用されます）
- **確かめること**（どれかに当てはまると、何も変えずに止まります。今の `backup.sh` が作るもの・以前の版が作ったものは、暗号化あり・なしとも今までどおり戻せます）
  - `.gpg` は、パスフレーズで暗号化されていて改ざんが無いこと（gpg の状態の出力 `--status-fd` で確かめます）。**暗号化されていない OpenPGP のデータ**（`gpg --store` で包んだだけのもの）や、暗号化されていない部分を前後に足したものは、復号できても受け付けません
  - 暗号化していないバックアップ（`.tar.gz`）は「暗号化されていないバックアップです」と表示して戻します。ただし、この環境が暗号化を使っている（`BACKUP_ENCRYPT_PASSPHRASE_FILE` がある）ときは注意を出し、`RESTORE_YES=1` では `RESTORE_ALLOW_UNENCRYPTED=1` も付けないと戻しません（外部のコピー先に置かれた偽のファイルを、確かめずに戻さないため）
  - 中身は `backup.sh` が入れるファイル（`manifest.txt`・`db.dump`・`configs.tar`・`ssh.tar`・`terminal-logs.tar`・`env`・`certs.tar`）の普通のファイルだけ（知らない名前は使わずに無視します）。DB のダンプは、DB を消す前に `pg_restore -l` で読めるか確かめます（壊れている・PostgreSQL の版が合わないものを、消す前に見つけます）
  - ホストに展開する書庫（ボリュームの `configs.tar`・`ssh.tar`・`terminal-logs.tar`、証明書の `certs.tar`）は、何かを変える前に最後まで読めること（途中で切れていない）を確かめ、絶対パス・`..` を含む名前やリンク先・書庫の外を指すリンク（ハードリンクは書庫の中の普通のファイルを指すものだけ）・デバイスなどの特殊なファイル・setuid / setgid のファイルがあれば止めます
  - 外側のアーカイブは、展開しながら大きさを数え、上限（作業場所の空きの 9 割。`RESTORE_MAX_BYTES=<バイト>` で指定もできます）を超えたら止めます（今の空き・上限・上げ方を表示します。作業場所とボリュームが同じファイルシステムなら、ボリュームへの展開にも同じくらいの空きが要ります）
  - 証明書は `certs/` の `server.crt`・`server.key`（600）・`ca.crt` だけを戻します（`certs.tar` のほかのもの＝ `certs/README.md` などは使いません）。`server.crt` と `server.key` は、組でそろっていて公開鍵が一致するとき（`import_cert.sh` と同じ確かめ方）だけ置き換えます。片方しかなければ今の証明書のままにします
  - 検査で止まったときに中身を見るには: `tar -tzvf <バックアップ>`（暗号化したものは `gpg -d <ファイル> | tar -tzvf -`）、中の書庫は `tar -xzOf <バックアップ> ./configs.tar | tar -tvf -`
- **`.env`**: `DEVICE_ENCRYPTION_KEY`・`DEVICE_ENCRYPTION_KEY_OLD`（暗号鍵の入れ替えの途中の古い鍵。無いのと空は同じとみなします）がバックアップと違うとき（別サーバーへの復元・暗号鍵を入れ替えた後の復元など）だけ戻します（違う鍵では機器のパスワードを復号できないため。入れ替えの前・途中に取ったバックアップと鍵の関係は「暗号鍵の入れ替え」の「古いバックアップ」）。戻す前に、今の `.env` との違いを**キーの名前だけ**（値は出しません）表示し、扱いを選びます
  - 違いは、コンテナへ渡る値（`podman-compose` が python-dotenv で読む値。`export KEY=…`・空白つき・`KEY = 値`・引用符・行末のコメント・同じキーは後勝ち）と、ホストのスクリプトが読む値（`KEY=` で始まる行）の両方で比べます。書き方を変えただけのキーも見落としません
  - bash では python-dotenv と同じに読めると言い切れない行（`${…}` の展開・引用符の中の `\`・閉じていない引用符＝複数行の値・`=` の無い行・NUL を含む行など）があれば、行の番号とキーの名前（値は出しません）を示し、対話では `yes` で確かめ、`RESTORE_YES=1` では `RESTORE_ENV_ALLOW_UNPARSED=1` を付けないと止まります
  - `all`: `.env` を丸ごとバックアップのものにする（別のサーバーへ移すとき。以前からの動き）。ただし `REDIS_PASSWORD`（Redis の認証）は**今の `.env` の値のまま**にします（Redis は復元の対象ではないため。今の値が無ければ書きません）。最後の作り直しで redis とアプリのコンテナを一緒に作り直すので、両者の値はそろいます
  - `keys`: 今の `.env` のまま、`DEVICE_ENCRYPTION_KEY`・`DEVICE_ENCRYPTION_KEY_OLD`・`SECRET_KEY` だけをバックアップの値にする（ポート・バックアップの設定などは今のまま。バックアップに `DEVICE_ENCRYPTION_KEY_OLD` が無ければ、今の値のまま）
  - 「注意が要るキー」（変わると目立たせ、`RESTORE_YES=1` では `RESTORE_ENV` を付けないと止まります。値は表示しません）:
    - コマンドの実行・データの送り先・暗号化・世代: `BACKUP_*`（`BACKUP_POST_COMMAND` は root でコマンドとして実行される。`BACKUP_KEEP_DAYS`・`BACKUP_COPY_KEEP_DAYS` を 0 にすると次の定期バックアップで世代が消える。`BACKUP_COPY_DIR`・`BACKUP_ENCRYPT_PASSPHRASE_FILE`・`BACKUP_ON_CALENDAR`・`BACKUP_COPY_REQUIRE_MOUNT` なども）・`ENV_BACKUP_KEEP`・`GIT_EXPORT_*`
    - 外への口・接続先: `OUTBOUND_*`・`PUBLIC_URL`・`ALLOWED_ORIGINS`・`HTTP_PORT`・`HTTPS_PORT`・`VULN_ENABLED`・`VULN_SOURCES`
    - 守りを弱める: `SSH_HOST_KEY_POLICY`・`TERMINAL_LOG_ENCRYPT`・`TERMINAL_LOG_TEXT`・`LOGIN_*`・`IDLE_TIMEOUT_MIN`（無操作でのログアウト）・`HTTPS_REQUIRED`（HTTPS の必須化。証明書も戻すため、今の値を保つ扱いにはしていません）・`USER_INACTIVE_DAYS`（`0` にすると使われていないアカウントの注意が消える）・`SYSTEM_*`（監視・通知）・`ADMIN_*`
    - 守りを弱める（通知のメール）: `MAIL_VERIFY_RECIPIENTS`（`false` にすると、通知のメールの宛先を本人が確かめずに送る）
    - できることを広げる: `API_TOKEN*`（`API_TOKENS_ENABLED`・`API_TOKEN_MAX_DAYS`）・`COMMAND_RUN_ENABLED`
    - 記録を消す: `*_RETENTION_DAYS`・`PING_HISTORY_DAYS`
    - podman・podman-compose の動き: `PODMAN_*`・`COMPOSE_*`
    - 心当たりのない値なら `keys` を選んでください（`keys` では、これらのキーは今の `.env` のまま）
  - 対話では `all` / `keys` を入力して選びます。自動で実行する（`RESTORE_YES=1`）ときは、注意が要るキーが変わらなければ以前と同じく丸ごと戻し、変わるなら `RESTORE_ENV=all` か `RESTORE_ENV=keys` を付けないと止まります。`DEVICE_ENCRYPTION_KEY_OLD` だけが違うとき（入れ替えの途中に取ったバックアップなど）も、`RESTORE_YES=1` だけなら丸ごと（`all`）戻ります
  - 復元では、Redis に残っている `rotate_key` の最後の結果も消します（戻す前のデータを数えたものなので）
  - DB ユーザーのパスワードは、これから使う `.env` の `POSTGRES_PASSWORD` に合わせます。`.env` を変えたときはコンテナを作り直します（`setup.sh` と同じく、プロキシの環境変数を渡さず、出力の秘密は伏せます）
- 最後は、`.env` を変えたかどうかにかかわらず、いつもコンテナを作り直して起動します（`up -d --force-recreate`。前の復元が起動の途中で止まっていても、もう一度の復元で直ります）
- **途中で失敗したとき**（③ 以降）: どの段階で止まったか、いまの状態（アプリは止まったまま・DB は空か途中・`.env` は変えたか）、控えの場所と、止まった段階に合った戻し方を表示します
  - アプリを止めただけ: 何も変わっていないので、`up -d --force-recreate`（または `setup.sh`）で起動すれば元どおり
  - DB・ボリュームを変えた後: 起動せずに、もう一度同じバックアップか、別のバックアップで復元する（`.env` はまだ元のまま）
  - DB のパスワード・`.env` を合わせた後（起動の失敗）: `setup.sh` か `up -d --force-recreate` で作り直す。復元の前の `.env` の控えに戻すのは、DB も別のバックアップで戻すときだけ（今の DB の鍵と DB のパスワードは今の `.env` に合っているため）
- 環境変数: `RESTORE_YES=1`（確認を省く）・`RESTORE_ENV=all|keys`・`RESTORE_ALLOW_UNENCRYPTED=1`・`RESTORE_ENV_ALLOW_UNPARSED=1`・`RESTORE_MAX_BYTES`・`RESTORE_WORK_DIR`（展開する作業用のディレクトリの場所。既定 `/var/tmp`。root だけが読める 700 で作り、終わったら消します。バックアップを展開した大きさの空きが要ります）
- **別サーバーへ移す・災害で作り直したサーバーへ戻す場合**: 新しいサーバーで `setup.sh` を実行して起動したあと、バックアップファイルをコピーして `restore.sh` を実行し、`.env` の扱いで `all` を選びます（違いの一覧で、移したくない設定が無いか確かめてください）。自動で行うなら `sudo RESTORE_YES=1 RESTORE_ENV=all BACKUP_ENCRYPT_PASSPHRASE_FILE=/root/netconfig-backup.pass bash scripts/restore.sh <ファイル>`
  - `all` では `.env` が元のサーバーのものに丸ごと置き換わります: 新しいサーバーの `setup.sh` が作った値（DB のパスワード・鍵）は元のサーバーのものになり（DB のパスワードは合わせ直します）、新しい `.env` に無かったキー（`BACKUP_POST_COMMAND`・`BACKUP_COPY_DIR`・`OUTBOUND_PROXY` など）が入り、`PUBLIC_URL`・ポートも元のサーバーの値になります。IP アドレスやホスト名が変わったなら、復元のあと `PUBLIC_URL` などを直して `setup.sh` を実行してください
- 新しいバージョンで取ったバックアップを古いバージョンに戻すことはできません（先に `setup.sh` で更新してください）

## システム状態（止まっていることに気づく）

API が応答していても、worker やスケジューラーが止まっているとコンフィグ収集は動きません。収集の失敗の通知は「収集して失敗した」ときにしか飛ばないため、**動いていないこと自体**を検出して知らせます。

### 画面（メニュー「管理」の「システム状態」。管理者のみ）

| 項目 | 見ているもの | 異常のとき |
|---|---|---|
| データベース・Redis | 接続できるか | 画面・収集が動かない |
| worker | 指示に応答するか | 収集・通知・コンプライアンスチェックが実行されない |
| スケジューラー（beat） | 毎分の定期実行（heartbeat）が届いているか | スケジュール収集が始まらない |
| スケジュール | 有効な件数・最後に実行した時刻 | （表示のみ） |
| 収集の状況 | `SYSTEM_STALE_DAYS`（既定 7 日）以上収集できていない有効な機器 | 注意として機器名を表示 |
| メール送信 | メール送信を有効にしたときだけ。設定の不足と、最後の送信の結果。失敗で異常 | メールの通知が届かない |
| 通信の設定の注意 | メールサーバーの「暗号化なしのパスワード」「証明書を検証しないパスワード・OAuth 2.0」（メール送信を有効にしたときだけ）と、外部 Git の `http://`、初期管理者がまだ `.env` の `ADMIN_PASSWORD` のままであること、backend のコンテナが root で動いていること（本番は uid 10001。[「コンテナの権限」](security.md#コンテナの権限)。開発用の構成でも出ます）。あれば注意（送信・push は止めず、通知もしません）。「宛先のドメインの制限なし」「Redis の認証なし（`REDIS_PASSWORD`）」「変更済みの初期管理者の `ADMIN_PASSWORD` が残っている」は害が小さいので、正常のまま文だけ出します | パスワード・トークンの盗み見、社外への送信 |
| ディスクの空き | コンフィグ履歴・ターミナルの記録の保存先（15% 未満で注意、5% 未満で異常） | 収集結果を保存できなくなる |
| HTTPS の証明書 | 期限（30 日以内で注意、7 日以内で異常）。`PUBLIC_URL` が `https://` なのに HTTPS で応答が無ければ注意（証明書を読み込めず HTTP で動いている可能性。[「HTTPS の必須化」](setup.md#https-の必須化https_required)。この注意は通知しません） | 画面を開けなくなる・暗号化されずに流れる |
| バックアップ | `scripts/backup.sh` の最後の結果（最後の成功の日時・保存先・サイズ・外部コピーの結果）。失敗で異常、外部への保管の失敗・`BACKUP_STALE_HOURS`（既定 36 時間）以上成功していない・暗号化のパスフレーズのファイルを root 以外が読める（`backup.sh` が確かめて伝える）ときは注意 | サーバーが壊れたときに戻せない・バックアップを復号される |
| 外部 Git への push | 設定したとき（`GIT_EXPORT_URL`）だけ。最後の push の結果。失敗で異常（「今すぐ push」で再実行） | GitLab / Gitea のコンフィグが古いまま |
| コンテナのイメージ | `setup.sh` が伝えた PostgreSQL・Redis・ビルドの土台のイメージの作成日時。`IMAGE_STALE_DAYS`（既定 60 日、0 で確認しない）より古い・取り直せなかったときは注意 | セキュリティ修正が入っていない |
| 外部への接続 | プロキシ（ホスト:ポートと認証の有無だけ）・プロキシを通さない宛先・追加の CA の件数と期限・最後の「接続を確かめる」の結果。CA の期限切れ・30 日以内、確認の失敗は注意（通知はしません）。何も設定していなければ「—」（直接） | Webhook・メールの OAuth・脆弱性情報の取得が外へ出られない |
| 暗号鍵の入れ替え | `DEVICE_ENCRYPTION_KEY_OLD`（古い鍵）が設定されているか。設定されている間は注意（「暗号鍵の入れ替えの途中です」）。古い鍵のままの件数は数え直さず（全部を復号するので重い）、**今の鍵の組み合わせで**最後に実行した `rotate_key` の結果（件数と日時）を出します（前の入れ替え・古い鍵を設定する前の結果は使わず「まだ確認していません」）。0 件でも「外す前に、もう一度 rotate_key で確かめてください」に留めます（外してよいと言い切るのは `rotate_key` だけ）。通知はしません | 古い鍵を外せない（漏れた疑いのある鍵で読めるデータが残る） |
| 脆弱性情報の取得 | `VULN_ENABLED=true` のときだけ。情報源ごとの最後の成功・失敗の理由。失敗している情報源があるか、3 日以上取得できていないときは注意（通知はしません） | 脆弱性・サポート終了日が古いまま |
| 使われていないアカウント | 有効なアカウントのうち、最後のログイン（無ければ作成）から `USER_INACTIVE_DAYS`（既定 90 日、0 で確認しない）を過ぎたものの件数。あれば注意（通知はしません） | 使われていないアカウントが残っている |

注意・異常があるときは、管理者のメニュー「管理」の「システム状態」に印（黄・赤）が付きます（「管理」を閉じているときは「管理」の見出しに付きます）。

**表示する項目の選択**: 「再確認」の横の「項目」メニューに全項目の状態を一覧で表示します。項目を選ぶとその詳細を表示し、＋ で画面に大きく（カードで）表示、− で画面から外します。

- 選んだ内容はブラウザに保存します（ユーザーごと。別のブラウザ・PC では最初はすべて表示）。「すべて表示」で元に戻ります
- 画面から外した項目も監視・通知は続け、「要確認 ○ 件」にも数えます。外した項目が注意・異常になったときは画面の上に知らせ、押すと画面に戻します

### 通知

通知設定の「通知する内容」で **システムの異常**（既定で有効）を選んだ通知先（Discord / Slack / Teams / メール）へ送ります。機器に結び付かないため、対象の機器グループに関係なく届きます。

- worker・スケジューラー・Redis の停止は、`SYSTEM_ALERT_AFTER_MIN` 分（既定 10 分）続いたときに通知します（更新・再起動中の一時的な停止では通知しません）
- 長期間収集できていない機器・ディスク・証明書は、見つけたとき（機器は増えたとき、ほかは悪化したとき）に通知します
- 同じ異常を繰り返し通知することはなく、復旧したときにもう一度通知します。発生と復旧はアクティビティ（システム）にも残ります
- 確認は API のコンテナ（backend）が行うため、worker・スケジューラーが止まっていても通知できます。backend 自体やサーバーが止まった場合は通知できません（外部からの死活監視には `/api/health`、数値の監視には下の「外部の監視システムから監視する（Prometheus 形式）」を使ってください）
- 収集しない機器が警告に出る場合は、その機器を「無効」にするか、`SYSTEM_STALE_DAYS=0` で確認を止めます。通知全体を止めるには `SYSTEM_WATCHDOG_ENABLED=false`
- バックアップは、失敗するたびに（続けて失敗しても毎回）通知します。結果の記録が一度も無い環境（バックアップを使っていない・開発環境）では確認しません。ただし `setup.sh` でタイマーを登録したのに `BACKUP_STALE_HOURS` を過ぎても結果が届かないときは注意にします。`BACKUP_ON_CALENDAR` を週 1 回などにした場合は `BACKUP_STALE_HOURS` を間隔より長く（例: 192）し、確認しない場合は 0 にします

### 更新後の自動確認

`scripts/setup.sh` は、起動確認のあとに `python -m app.tools.selfcheck` を backend のコンテナで実行します（そのあと、backend・worker・beat が root 以外＝ uid 10001 で動いているかも `podman exec <コンテナ> id -u` で確かめ、違えば警告します。止めはしません）。タスクを登録して worker が実行するか、スケジューラーからの定期実行が届くかまで確かめ、失敗した場合は worker・beat のログを表示して異常終了します（更新直後に「収集が動かない」状態に気づけます）。手動で確かめるときは `sudo podman exec <backend のコンテナ> python -m app.tools.selfcheck`。

## 外部の監視システムから監視する（Prometheus 形式）

Prometheus・Grafana・Zabbix などの外部の監視システムが、このアプリの状態（機器の数・収集の失敗・違反・システム状態の各項目など）を定期的に取りに来られるように、**Prometheus の text 形式**で出力します（`GET /api/metrics`）。**既定は無効**です。画面「システム状態」と同じ集計を、取りやすい形で出すもので、通知（システムの異常）の代わりではありません。

### 有効にする

1. 専用のトークンを作ります（24 文字以上のランダムな値）。ログイン用のトークン・利用者の API トークンとは**別の値**です

   ```bash
   openssl rand -hex 32
   ```

2. `.env` に書いて、`setup.sh` でコンテナを作り直します

   ```
   METRICS_ENABLED=true
   METRICS_TOKEN=<上で作った値>
   ```

3. 監視システムから `Authorization: Bearer <METRICS_TOKEN の値>` を付けて `https://netconfig.example.com/api/metrics` を取りに来る設定にします（nginx は `/api/` を backend へ中継するので、nginx の設定の変更は要りません）

| 設定（`.env`） | 既定 | 意味 |
|---|---|---|
| `METRICS_ENABLED` | `false` | `true` で `/api/metrics` を有効にする。無効のときは 404 |
| `METRICS_TOKEN` | （空） | 監視システムが `Authorization: Bearer` で渡す専用の値。24 文字以上にします。`METRICS_ENABLED=true` なのに未設定・24 文字より短いときは、起動はできますが、起動時に警告を出し、`/api/metrics` は 503 を返します（短い値は受け付けません。無効のままなら検査しません） |

- **認証**: 値は定数時間で比べます。ログインの JWT・利用者の API トークンでは使えません（401）。逆に、このトークンでほかの API は呼べません。誤り・無しは 401。トークンの値はログ・システム状態・エラーの応答に出さず、`collect_logs.sh` の調査用ログでも伏せます（`.env` の `METRICS_TOKEN` は、キー名の末尾が `TOKEN` のため）
- **認証の失敗に回数の制限・遅延は付けていません**。値は 24 文字以上のランダムな文字列で、総当たりは現実的でないためです（`openssl rand -hex 32` なら 256 ビット）。短い・推測しやすい値にしないでください
- 値が漏れたときは、`.env` の `METRICS_TOKEN` を作り直して `setup.sh` を実行します。出る内容は全体の数だけで、機器名・IP・コンフィグの中身は含みません
- 外へ公開しない運用では、監視システムのある範囲からだけ `/api/metrics` に届くよう、前段のファイアウォール・プロキシで絞ってください

### Prometheus の設定の例

```yaml
scrape_configs:
  - job_name: netconfig
    scheme: https
    metrics_path: /api/metrics
    scrape_interval: 60s
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/netconfig-metrics.token   # 値だけを書いたファイル（600）
    tls_config:
      ca_file: /etc/prometheus/netconfig-ca.crt                   # 自前の CA の証明書のとき
    static_configs:
      - targets: ["netconfig.example.com"]
```

Zabbix では、「HTTP エージェント」のアイテム（URL `https://netconfig.example.com/api/metrics`・ヘッダー `Authorization: Bearer <値>`）で本文を取り、「依存アイテム」の前処理「Prometheus パターン」（Zabbix 4.2 以降）で値を取り出せます。

**そのまま取り込める設定の例**（Zabbix 7.0 のテンプレート、Prometheus の `scrape_configs` とアラートのルール）と手順は、[docs/monitoring/](monitoring/README.md) にあります。Zabbix・Prometheus の実機での取り込みは確かめていない例なので、README の「確認していないこと」を先に読んでください。

### 出る項目（機器ごとの値は出しません）

機器名・IP などの機器ごとの系列は出さず、全体の数だけです（系列の数が機器の数で増えず、機器名が外へ出ません）。名前は `netconfig_` で始まる gauge です。

| 名前 | 意味 |
|---|---|
| `netconfig_up` | アプリが応答している（常に 1）。DB・Redis に届かなくても 200 で返します |
| `netconfig_info{version}` | バージョン（値は常に 1） |
| `netconfig_component_status{component}` | システム状態の項目ごとの状態（`db`・`redis`・`worker`・`beat`・`collect`・`disk`・`cert`・`backup` など。項目が増えると自動で増えます）。0=正常、1=注意、2=異常、-1=確認できない・対象外。「アプリは生きているが DB が落ちている」は `netconfig_up 1` かつ `component_status{component="db"} 2` で見分けられます |
| `netconfig_devices{state}` | 機器の数（`all`=全体、`active`=有効、`inactive`=無効） |
| `netconfig_collect_last_success_age_seconds` | 全機器のうち最も新しい、収集の成功からの経過秒 |
| `netconfig_collect_failing_devices` | 直近の収集に失敗している有効な機器の数 |
| `netconfig_collect_never_devices` | 一度も収集していない有効な機器の数 |
| `netconfig_collect_stale_devices` | `SYSTEM_STALE_DAYS` 日以上収集できていない有効な機器の数（0 で確認しない設定のときは出しません） |
| `netconfig_compliance_violations` / `netconfig_compliance_violating_devices` | コンプライアンス違反の件数（有効なルール）・違反のある機器の数 |
| `netconfig_baseline_drift_devices` | 基準の世代からずれている機器の数 |
| `netconfig_startup_unsaved_devices` | 保存し忘れ（startup と running の不一致）の機器の数（`STARTUP_CHECK_ENABLED=false` のときは出しません） |
| `netconfig_changes_unreviewed` / `netconfig_changes_unexpected` | 未確認の変更の数（`CHANGE_REVIEW_DAYS` 日以内）・「想定外」を付けた変更の数 |
| `netconfig_ping_monitor_targets` / `netconfig_ping_monitor_down` | Ping の常時監視の対象の数・応答なしの数（Redis に届かないときは後者を出しません） |
| `netconfig_maintenance_windows_active` | いま実施中のメンテナンス時間帯の数 |
| `netconfig_backup_last_success_age_seconds` | 最後に成功したバックアップからの経過秒（記録があるとき） |
| `netconfig_disk_free_ratio` | 保存先のディスクの空きの割合（0〜1。複数あるときは最も少ないもの） |
| `netconfig_cert_days_left` | HTTPS の証明書の期限までの日数（確認できるとき。切れていれば負の数） |

- 値の数え方はダッシュボード・システム状態と同じです（収集の失敗・未収集・違反・保存し忘れは、ダッシュボードと同じ関数 `services/overview.py` で数え、テストで突き合わせています）。DB に届かないときは DB の集計の項目（機器の数・収集・違反など）を出さず、届かない項目だけが欠けます
- 監視システムが 15〜60 秒ごとに取りに来ても重くならないよう、集計した結果を **15 秒だけ**覚えます。同時に来た要求は 1 回の集計を待ちます（集計が 20 秒を超えたら `netconfig_up` だけを返します）
- 例（Prometheus のアラート）: `netconfig_component_status{component="worker"} >= 2`（worker 停止）、`netconfig_collect_failing_devices > 0`、`netconfig_backup_last_success_age_seconds > 129600`

## 調査用のログをまとめる（起動しない・動きがおかしいとき）

エラーで起動しない、収集が動かない、画面が開かないなどのときに、原因を調べるための情報を 1 つのファイルにまとめます。コンテナが止まっていても、Podman が動いていなくても、集められるものだけを集めて最後まで進みます。

```bash
bash /opt/netconfig-manager/scripts/collect_logs.sh
```

`/var/tmp/netconfig-logs/netconfig-logs-<日時>.tar.gz` ができ、大きさと、集められなかったものを表示します。

| オプション | 意味 |
|---|---|
| `--days 7` | さかのぼる日数（既定 3 日） |
| `--lines 20000` | コンテナごとのログの行数の上限（既定 5000 行。新しいものから） |
| `--full` | 行数の上限なし（期間の指定は有効。大きくなることがあります） |
| `--out /tmp` | 保存先（既定 `/var/tmp/netconfig-logs`） |
| `--keep 5` | 保存先に残す数（既定 5。古いものから消します） |

- **集めるもの**: アプリの版と Git の状態、OS・Podman の版、ディスク・メモリの空き、コンテナの一覧と状態（終了コード・再起動の回数・メモリ不足で止まったか）、コンテナごとのログ、設定（`.env`。秘密の値は伏せます）、起動確認（`/api/health`・自己診断）、DB のマイグレーションの版、アプリが記録した直近の警告・エラー、systemd の状態とログ、ファイアウォール、待ち受けポート、SELinux の拒否（Ubuntu は AppArmor の状態と拒否）、メモリ不足（OOM）の記録、証明書の期限、最後のバックアップの結果
- **集めないもの**: 機器のコンフィグ、DB の中身、ターミナルの記録、`.env` の秘密の値、証明書の秘密鍵
- **大きさを抑える工夫**: ログは期間（既定 3 日）と行数（コンテナごとに 5000 行）で絞り、テキストを gzip（最高の圧縮率）でまとめます。通常は数百 KB〜数 MB です。50 MB を超えたときは、絞り込みを案内します
- **伏せるもの**: `.env` のパスワード・暗号化キー・トークン・Webhook の URL・接続先 URL、ログの中の Webhook の URL・URL に埋め込んだパスワード・`password=` などの値・トークンらしい文字列
  - プロキシ: `.env` の `OUTBOUND_PROXY`（と廃止した `VULN_HTTPS_PROXY`）は、認証情報だけを伏せて host:port は残します（`http://***@proxy.example.test:3128`。認証なしならそのまま。起動時のログ・「システム状態」の表示と同じで、切り分けに使えます）。`OUTBOUND_NO_PROXY` は件数だけ、`OUTBOUND_CA_FILE`（ファイル名）はそのまま。ログの中の `http_proxy=`・`https_proxy=` の認証情報も伏せます。`certs-outbound/` の CA の subject・発行者・期限は `app/outbound-ca-*.txt` に入れます
- **注意**: 機器名・IP アドレス・ユーザー名は含まれます。外部へ渡す前に、展開して中身を確かめてください（`tar -xzf <ファイル> -C /tmp`。中身はテキストです）。ファイルは実行した人だけが読める権限（600）で作ります（自分だけが読める作業用のディレクトリでまとめてから、600 のまま保存先へ置きます。保存先で一度ほかの人が読める権限になることはありません）
- **まず見る場所**: `summary.txt`（概要と集められなかったもの）→ `containers/*.state.txt`（止まった理由）→ `containers/*.log`

## 暗号鍵の入れ替え

`.env` の 2 つの鍵を入れ替える手順です。**鍵が漏れた疑いがあるとき**（`.env`・暗号化していないバックアップを持ち出された、サーバーの管理者が替わった、など）や、組織の決まりで定期的に替えるときに行います。

| 鍵 | 使い道 | 入れ替えると |
|---|---|---|
| `DEVICE_ENCRYPTION_KEY` | 保存する秘密の暗号化（下の「対象」） | 古い鍵で暗号化したデータは、古い鍵が無いと読めない。`DEVICE_ENCRYPTION_KEY_OLD` に古い鍵を書いている間は両方で読め、`rotate_key` で今の鍵に暗号化し直す |
| `SECRET_KEY` | ログインのトークン（JWT）と、2 段階認証の途中の印（5 分）の署名だけ | 全員がログアウトする（ログインし直せばよい）。保存しているデータには使っていないので、使えなくなるものは無い |

**対象**（`DEVICE_ENCRYPTION_KEY` で暗号化しているもの。`rotate_key` はすべてを扱います）

- DB の列（値は `enc:` ＋ Fernet のトークン）: 機器・踏み台・認証情報プロファイルのパスワード・SSH 秘密鍵・鍵のパスフレーズ・enable のパスワード、機器の startup の差分（保存し忘れの検出）、SNMP のコミュニティ・v3 の鍵、コマンド実行の出力、通知先の Webhook（Discord / Slack / Teams）、2 段階認証の秘密（設定中のものを含む）、メールサーバーのパスワード・OAuth 2.0 のシークレット・サービスアカウントの鍵・更新用トークン。`rotate_key` は暗号化の型（`EncryptedString`・`EncryptedText`）の列を探して扱うので、列が増えても対象になります
- ファイル: ターミナルの記録（`terminal_logs` ボリュームの `*.cast.enc`・`*.txt.enc`。1 行ずつ暗号化）
- 対象外（鍵と関係が無い）: API トークン・2 段階認証の予備コード（ハッシュで保存）、Redis の値、バックアップの暗号化（gpg のパスフレーズ）、`.env` の `GIT_EXPORT_TOKEN` など（平文の設定）

### `DEVICE_ENCRYPTION_KEY` の手順

アプリは止めずに行えます（入れ替えの間、アプリは今の鍵と古い鍵の両方で読み、新しく書くものは今の鍵で暗号化します）。

1. **バックアップを取る**: `sudo bash /opt/netconfig-manager/scripts/backup.sh`（今の鍵の `.env` ごと残ります）
2. **新しい鍵を作る**（表示された値を、サーバーの外にも控える）
   ```bash
   head -c 32 /dev/urandom | base64 | tr '+/' '-_'     # 44 文字（英数字と - _、最後が =）。setup.sh が最初に作るものと同じ形
   ```
3. **`.env` を書き換える**: 今の `DEVICE_ENCRYPTION_KEY` の値を `DEVICE_ENCRYPTION_KEY_OLD` に移し、`DEVICE_ENCRYPTION_KEY` に新しい鍵を書く
   ```bash
   DEVICE_ENCRYPTION_KEY=<新しい鍵>
   DEVICE_ENCRYPTION_KEY_OLD=<今までの鍵>
   ```
   前の入れ替えが終わっていないうちに、もう一度入れ替えるなら、カンマ区切りで並べます（`<今までの鍵>,<その前の鍵>`）
4. **反映する**: `bash scripts/setup.sh`（コンテナを作り直す）。システム状態の「暗号鍵の入れ替え」が注意になります
5. **確認してから、暗号化し直す**（コンテナ名は `podman ps` で確認）
   ```bash
   sudo podman exec netconfig-manager_backend_1 python -m app.tools.rotate_key           # 確認だけ（対象ごとの件数。データは変えない）
   sudo podman exec netconfig-manager_backend_1 python -m app.tools.rotate_key --apply   # 今の鍵で暗号化し直す
   ```
   - **ターミナルを開いている人がいないときに実行してください**（4. の `setup.sh` の直後なら、開いていたターミナルは切れています）。開いていても記録は欠けません: `--apply` は、終わっていない（監査ログのターミナルのセッションに終了の記録が無い）・始まってから 24 時間以内のセッションの記録（`.cast.enc` と `.txt.enc`）を置き換えずに飛ばし、「記録中のターミナルが ○ 件あるので飛ばしました」と表示します。そのファイルは古い鍵のままとして数え（古い鍵を外してよいとは表示しません）、ターミナルが終わってからの次の実行で処理します。異常終了で終了の記録が無いまま 24 時間を過ぎたセッションは、終わったものとして処理します
   - セッションの記録が監査ログに無いファイル（孤立した記録）は、1 分以内に書かれたもの、置き換えの直前に確かめて読んだときから変わっていた（大きさ・更新時刻・inode）ものだけを飛ばします。確認だけの実行は、記録中のものも含めて全部を数えます
   - 今の鍵のものは飛ばすので、何度実行してもかまいません。途中で止まっても、もう一度実行すれば続きから処理します（DB は主キーの順に 20 行ごとに確定、ファイルは一時ファイルに書いてから置き換えるので、止まっても元のファイルが残ります）
   - ファイルは、読める行のトークンだけを差し替えます（改行・CR・読めない行はそのまま）
   - 実行中にアプリが同じ行を書き換えたときは上書きせず、その値で数え直します（古い鍵のままなら次の実行で処理）。飛ばしたものがあったときは、終わったらもう一度 `--apply` を実行します
   - **どの鍵でも復号できないもの**は消さず・止めずに、件数と場所（行の ID・ファイルの相対パス）を表示して、終了コード 2 で終わります（別の鍵で暗号化された古いデータ・壊れた記録など。元の鍵が見つからなければ、その機器の認証情報などを登録し直します）
   - `--apply` は同時に 2 つ動きません（Redis のロック。強制終了したときは 10 分ほどで外れます）。鍵・復号した中身は表示しません。`--apply` の実行と件数はアクティビティ（システム）に残ります。確認だけの実行はデータを書き換えず、確認した結果（件数・日時・鍵の組み合わせの印）だけを残します（システム状態の「暗号鍵の入れ替え」に出します）
   - 終了コード: 0 = 正常 / 1 = 実行できない（ロック・Redis・DB のエラー） / 2 = 復号できない・書き換えに失敗したものがある
6. **古い鍵を外す**: `rotate_key` が最後に「古い鍵のままのデータはありません。.env から DEVICE_ENCRYPTION_KEY_OLD を外して…」と表示したら（古い鍵のままのものが 0 件で、飛ばしたもの・失敗したものも無いときだけ表示します）、`.env` の `DEVICE_ENCRYPTION_KEY_OLD` を空にして `setup.sh` で反映します。システム状態の注意が消えます
7. **古いバックアップの扱い**: 入れ替えより前（と途中）に取ったバックアップには、古い鍵と、古い鍵で暗号化したデータが入っています
   - `restore.sh` で戻すと、`.env` の鍵（`DEVICE_ENCRYPTION_KEY`・`DEVICE_ENCRYPTION_KEY_OLD`）が今と違うので、`.env` の扱い（`all` / `keys`）を聞かれます。どちらを選んでも、鍵はバックアップのもの（古い鍵）に戻り、データは読めます。**鍵だけ今のもののまま戻すと読めません**（`.env` を手で書き換えないでください）
   - 戻したあとは、入れ替え前の状態です。もう一度この手順（1. から）で入れ替えてください
   - 漏れた疑いで入れ替えたときは、古い鍵で読めるバックアップも漏れたものと同じです。サーバー外へ置いたコピーを含めて、保管の期限（`BACKUP_KEEP_DAYS`）を待たずに消すかどうかを決めてください

**やってはいけないこと**: 古い鍵を先に消す（`DEVICE_ENCRYPTION_KEY` を新しい鍵に書き換えるだけで `DEVICE_ENCRYPTION_KEY_OLD` に移さない、`rotate_key` が 0 件と言う前に `DEVICE_ENCRYPTION_KEY_OLD` を外す）。古い鍵のデータが読めなくなります（ログインできない 2 段階認証の利用者・接続できない機器が出ます）。そうなったら、控え（`/root/netconfig-manager-backup/` の `.env`・バックアップ）から古い鍵を `DEVICE_ENCRYPTION_KEY_OLD` に書き戻して `setup.sh` を実行すれば、読めるようになります

- `DEVICE_ENCRYPTION_KEY_OLD` に不正な形の鍵を書くと、起動時に「DEVICE_ENCRYPTION_KEY_OLD の ○ 番目の鍵が不正です」で止まります（値は表示しません）。今の鍵と同じ値は、警告をログに出して使いません

### `SECRET_KEY` の手順

1. 新しい値を作る: `python3 -c "import secrets; print(secrets.token_urlsafe(48))"`（32 文字以上）
2. `.env` の `SECRET_KEY` を書き換えて、`bash scripts/setup.sh` で反映する
3. **全員がログアウトします**（ログイン中のトークン・2 段階認証の途中の印が使えなくなる。コンテナを作り直すので、ターミナル・Ping監視の接続も切れます）。利用の少ない時間に行ってください

- 古い値で読める必要のあるデータは無いので、`DEVICE_ENCRYPTION_KEY_OLD` のような移行の期間はありません
- 使えなくならないもの: API トークン・2 段階認証（認証アプリの登録と予備コード）・パスワード（どれも `SECRET_KEY` を使わずに保存しています）
- 両方を入れ替えるときは、`.env` を一度に書き換えて `setup.sh` を 1 回実行してかまいません（`DEVICE_ENCRYPTION_KEY` の 3. と、`SECRET_KEY` の 2. を同時に）

## 管理者がログインできなくなったとき

管理者がだれもログインできない（初期管理者のパスワードを忘れた・2 段階認証の端末を失った・管理者をすべて無効にした・ログインの制限で止まっている）ときに、**サーバーに入れる人**が `reset_admin` で管理者のアカウントを戻す手順です。ほかの管理者がログインできるなら、その人が「ユーザー管理」でリセットしてください（この道具は使いません）。

1. **管理者の一覧を見る**（何も変えません。コンテナ名は `podman ps` で確認）
   ```bash
   sudo podman exec <backend のコンテナ> python -m app.tools.reset_admin
   ```
   利用者名・有効か・2 段階認証の有無・パスワードの変更待ちか・最終ログイン・ログインの制限の有無と、接続元ごとのログインの制限（残り時間）を表示します
2. **パスワードを設定し直す**（`-it` を付ける。実行の前に、対象と行うことを表示して確認を求めます）
   ```bash
   sudo podman exec -it <backend のコンテナ> python -m app.tools.reset_admin --user admin
   sudo podman exec -it <backend のコンテナ> python -m app.tools.reset_admin --user admin --reset-mfa   # 2 段階認証の端末を失った
   sudo podman exec -it <backend のコンテナ> python -m app.tools.reset_admin --user admin --enable      # 無効にしてしまった
   ```
   - 新しいパスワードは道具が乱数で作り（24 文字）、**1 回だけ表示**します。すぐにログインしてください。**次のログインで変更を求められます**
   - 自分で決めたパスワードにするときは `--stdin`（端末なら 2 回入力。アプリのパスワードの決まり＝10 文字以上・72 バイト以内を確かめます）。パスワードを引数に書く方法はありません（シェルの履歴・プロセスの一覧に残るため）
   - 行うこと: パスワードの設定し直し・次のログインでの変更の要求、既存のログインの無効化（トークンの世代を上げる）、API トークンの全失効、その利用者のログインの制限（すべての接続元の分）の解除、監査ログ（「管理者のパスワードの設定し直し（サーバー上のコマンド）」）への記録。2 段階認証の解除（予備コードも消す）・有効化は、`--reset-mfa`・`--enable` を付けたときだけ
   - 「システムの通知」を受け取る通知先があれば、「管理者のパスワードがサーバー上のコマンドでリセットされました」を送ります（心当たりの無い通知は、サーバーへの侵入を疑ってください）
   - 開いているターミナル・Ping 監視の接続は、この道具からは切れません（アプリの別のプロセスが持っているため）。道具は、記録の上で終わっていないターミナルの数を表示します（backend が落ちた場合は、終わっていても数に入ります。Ping 監視は数えません）。乗っ取りの疑いがあるときは、下の「乗っ取りの疑いがあるとき」の手順を行ってください
3. **ログインの制限だけを外す**（パスワードは変えない）
   ```bash
   sudo podman exec -it <backend のコンテナ> python -m app.tools.reset_admin --user admin --unlock
   ```
   - 外すのは「ユーザー名 × 接続元」の制限（その利用者の分。すべての接続元）だけです。**接続元ごとの制限**（ユーザー名を変えながらの試行で止まったもの）は外しません。同じ接続元の総当たりを止めているものなので、一覧に出る残り時間（`LOGIN_LOCK_MIN` 分）が過ぎるのを待つか、別の接続元からログインしてください
   - Redis に届かないときは何もせずに止まります（Redis が止まっている間は、アプリは制限せずにログインを通します）

- **管理者が 1 人もいないとき**（全員を降格・削除した）: `--user <既存の利用者> --promote` で既存の利用者を管理者にできます（有効な管理者が 1 人もいないときだけ。新しい利用者は作りません）。無効な管理者がいるだけなら、`--enable` で有効に戻してください
- 管理者でない利用者は対象にできません（管理者が「ユーザー管理」でリセットします）
- 標準入力が端末でなく `--yes` も無いときは、何もせずに止まります（スクリプトから使うときは、内容を確かめたうえで `--yes`）
- 監査ログの「だれが」は「サーバー上のコマンド」、詳細に実行した OS の利用者名とホスト名が残ります（コンテナの中なので、利用者はコンテナの利用者＝uid 10001、ホストはコンテナの ID です。サーバーのだれが実行したかは、サーバーの `sudo` の記録で確かめてください）。パスワードは残しません。監査ログを書けなかったときは、変更もしません
- 終了コード: 0 = 正常 / 1 = 中止した（確認で止めた・確認できない） / 2 = 対象が無い・検査で弾いた / 3 = DB・Redis に届かない
- 権限の考え方は [セキュリティ](security.md) の「初期管理者のパスワード（控え方と、失ったとき）」

### 乗っ取りの疑いがあるとき

パスワードを忘れたのではなく、**ほかのだれかが管理者のアカウントを使っていた疑い**があるとき（身に覚えの無いパスワードの変更・2 段階認証の設定で入れなくなった、など）は、パスワードを戻しただけでは次のものが残ります。

- 攻撃者が開いたままのターミナル・Ping 監視（WebSocket は接続の初めにしか認証しないので、backend を再起動するまで切れません）
- 実行中・待ち行列のコマンドの一括実行、攻撃者が作ったスケジュール
- 攻撃者が作った利用者・管理者に変えた利用者、変えられた通知先（通知を止められている・外へ送られている）
- ほかの利用者の API トークン（`reset_admin` が失効させるのは、対象の利用者の分だけです）

手順（コンテナ名は `podman ps` で確認）:

1. **パスワードを戻すときに `--reset-mfa` も付ける**（攻撃者が自分の認証アプリを登録していた場合に備えます）
   ```bash
   sudo podman exec -it <backend のコンテナ> python -m app.tools.reset_admin --user admin --reset-mfa
   ```
2. **backend と worker を再起動する**（開いたままのターミナル・Ping 監視と、実行中のコマンドの一括実行が切れます）
   ```bash
   sudo podman restart <backend のコンテナ> <worker のコンテナ>
   ```
   待ち行列に残っていた実行は、再起動のあとに動くことがあります。次の 3. で確かめてください
3. **監査ログで、その利用者の操作を確かめる**（画面の「監査ログ」で利用者・操作の種類で絞る）。とくに次の操作を見て、身に覚えの無いものは元に戻します
   - 利用者: `user.create`・`user.update`（ロールの変更・有効化・パスワードのリセット）・`user.delete`・`user.mfa_reset`・`user_group.update`
   - 自分のアカウント: `auth.password_change`・`auth.mfa_enable`・`auth.mfa_disable`
   - API トークン: `api_token.create`（ほかの利用者の分も。不要なものは「ユーザー管理」の「トークンを失効」で失効させる）
   - スケジュール: `schedule.create`・`schedule.update`
   - コマンドの実行: `command.run`・`command.export`・`config.export`・`config.download`
   - 通知・メール: `notify.update`・`mail.update`
   - 機器・認証情報: `device.update`・`credential_profile.update`・`jump_host.update`
4. **機器の認証情報を入れ替える**: 管理者はターミナル・コマンドの実行・コンフィグの取得で機器に入れます。攻撃者が機器の設定を変えた・ログインのアカウントを足した可能性もあるので、機器側のパスワード・鍵を入れ替え、アプリの機器・踏み台・認証情報プロファイルの登録を更新します。サーバーそのものに入られた疑いがあるときは、`.env` の鍵も入れ替えます（上の「暗号鍵の入れ替え」）

## 機器を交換したとき

機器を交換した（または機器の SSH の鍵を作り直した）あと、収集・ターミナルが「ホスト鍵が登録済みのものと一致しません（機器の入れ替え、または中間者攻撃の可能性）」で失敗するときの手順です。サーバーの known_hosts を直接直す必要はありません。

1. 交換・鍵の作り直しをしたことを確かめます（理由が分からないまま鍵が変わったときは、中間者を疑い、削除しないでください）
2. 管理者でログインし、メニュー「管理」の「SSH ホスト鍵」を開き、機器名・IP アドレスで絞り込みます（踏み台の先の機器は「踏み台「…」経由の記録」の行です）
3. 行の「削除」を押し、確認のダイアログでホスト・種類・フィンガープリントを確かめて削除します。削除は監査ログ（「SSH ホスト鍵の削除」。削除した人・ホスト・フィンガープリント）に残り、画面には消した行（名前・種類・フィンガープリント）を出します
   - **種類は「このホストのすべての種類」（既定）のままにします**。接続では、記録済みの種類の鍵を優先して取り決めるため、1 種類だけ消しても、残った種類の古い鍵と比べて失敗し続けます
   - **踏み台の先の機器**: 踏み台ごとの記録（`jump-<ID>/…`）が無いと、以前の版の記録（踏み台の区別なし。`[ホスト]:ポート`）と比べます。ダイアログの「以前の版の記録も削除する」（既定でオン）のまま削除してください。その記録を、同じアドレスへ直接つなぐ機器・踏み台そのもの、または**別の踏み台を経由し、自分の踏み台ごとの記録をまだ持たない機器**（引き継ぎ前。消すと次の接続で検証なしに新しい鍵を受け入れてしまうため）が頼っているときは消さずに残し、その旨を表示します（応答の `legacy_kept_for`・監査ログにも残します。無効の機器には「（無効）」を付けます）（残っている間は、踏み台経由の接続もその古い鍵と比べるので、直接つなぐ機器も交換したのでなければ、その機器の記録との関係を確かめてください）。一覧では、以前の版の記録に「（踏み台「…」経由・以前の版の記録の引き継ぎ元）」として、その記録と比べる機器（自分の踏み台ごとの記録をまだ持たないもの）も表示します
   - 同じホストの別の書き方（`[ホスト]:22` など）とハッシュ化された行（`|1|…`）も一緒に消えます。`@revoked`・`@cert-authority` の行は対象外で、そのまま残します
4. 次の接続で鍵を登録し直します
   - `SSH_HOST_KEY_POLICY=tofu`（既定）: 収集（またはターミナル）で接続すると、機器が示す新しい鍵を登録します。アクティビティ・監査ログの「SSH ホスト鍵の新規登録（TOFU）」の指紋を、機器側の鍵の指紋（`show crypto key mypubkey rsa`・`ssh-keygen -lf` など）と照らし合わせてください
   - `strict`: 削除しただけでは、次の接続は「未登録のホスト鍵」で失敗します。機器の新しい鍵を `ssh_data` ボリュームの `known_hosts` に書き足してから接続します（書き方は[「セキュリティ」の「SSHホスト鍵」](security.md#セキュリティ)。ファイルの所有者は uid 10001。[「コンテナの権限」](security.md#コンテナの権限)）

画面の削除は、収集・ターミナルの追記と同じロックの中でファイルを読み直し、一時ファイルに書いてから置き換えます。同時に動いている収集が書き足した行は失われません。変えない行（コメント・読めない行・UTF-8 でない行を含む）は、改行の書き方も含めて元のバイト列のまま残します。ただし、UTF-8 として読めない行が 1 行でもあると、接続の処理（paramiko）はファイル全体を読めず、すべての機器への SSH 接続が失敗します。画面に警告（行数）を出すので、該当の行をサーバーで直してください（画面からは直せません）。

- **権限・所有者**: ファイルの権限（モード）は保ちます。所有者は、アプリの利用者（uid 10001）の持ち物なら変わりません。ほかの利用者（root など）の持ち物のファイルは、置き換えでアプリの利用者の持ち物になります
- **シンボリックリンク**: `known_hosts` をシンボリックリンクにしていると、置き換えでリンクそのものが通常のファイルに変わります（リンク先のファイルは書き換えません）。リンクにしないでください
- **一時ファイル**: 書き換えの途中でプロセスが強制終了されると、同じディレクトリに `.known_hosts.*.tmp` が残ることがあります（`known_hosts` 本体は元のままです）。消してかまいません

## 前の版へ戻す

更新のあとに問題が出て、前の版へ戻すときの手順です。**`setup.sh` は毎回 `git pull` するので、前のコミットを取り出した状態（detached HEAD）では「ソースを更新できませんでした」で止まります**。戻すときは、ビルドと作り直しを手で行います（`.env` はそのまま使います。書き換えないでください）。

1. 更新の前に取ったバックアップがあることを確かめます: `sudo bash /opt/netconfig-manager/scripts/backup.sh --list`
2. 戻す先のコミットを決めます: `git -C /opt/netconfig-manager log --oneline -10`
3. **v1.73.0 より前（backend・worker・beat が root で動く版）へ戻すときだけ**、先にボリュームの所有者を root に戻します。root で動く Git は、ほかの利用者（uid 10001）の持ち物のリポジトリを「dubious ownership」として扱わず、収集したコンフィグの保存・外部 Git への書き出しだけでなく、履歴・差分の表示（`log`・`diff`・`rev-list`）も失敗するためです（ファイルとしては読めても、Git はこの所有者の確認で止まります）。ボリュームの名前（下の `netconfig-manager_$v`）は、設置場所が `/opt/netconfig-manager` でないとき・`COMPOSE_PROJECT_NAME` などを使っているときは違います。`sudo podman volume ls` で `…_config_repo`・`…_ssh_data`・`…_terminal_logs` の名前を確かめて読み替えてください

   ```bash
   cd /opt/netconfig-manager
   sudo podman-compose -f docker-compose.prod.yml stop backend worker beat
   for v in config_repo ssh_data terminal_logs; do
     mp=$(sudo podman volume inspect -f '{{.Mountpoint}}' netconfig-manager_$v) && sudo chown -R -h 0:0 "$mp"
   done
   ```

4. 前のコミットを取り出して、ビルドし、作り直します（リポジトリの所有者が一般ユーザーなら、`git` はその人で実行します。プロキシが要る環境では、ビルドの前に `export https_proxy=…` して `sudo --preserve-env=http_proxy,https_proxy podman-compose …` とします）

   ```bash
   cd /opt/netconfig-manager
   git checkout <コミット>
   sudo podman-compose -f docker-compose.prod.yml build
   sudo podman-compose -f docker-compose.prod.yml up -d --force-recreate
   ```

5. 画面の「システム状態」と、`sudo podman exec <backend のコンテナ> id -u`（root で動く版なら `0`）で確かめます
6. 直ったら最新に戻ります: `git checkout master` してから `bash scripts/setup.sh`（所有者をまた uid 10001 に合わせます）

- v1.73.0 には DB の変更が無いので、v1.72.0 へ戻すときに DB はそのまま使えます。DB の変更（マイグレーション）を含む版をまたいで戻すときは、CHANGELOG のその版の「更新時の注意」を確かめてください（戻せないときは、更新の前のバックアップを、戻した版の `restore.sh` で戻します）
- v1.73.0 以降で取ったバックアップ（ボリュームの中身は uid 10001 の持ち物）を、それより前の版の `restore.sh` で戻したときも、手順 3 の `chown` で root に戻してください
