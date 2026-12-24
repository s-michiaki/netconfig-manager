import re
from typing import Literal
from urllib.parse import urlsplit, urlunsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_WEAK_SECRETS = {"change-me-in-production", "changeme", "secret", "your_jwt_secret_key_here"}
# REDIS_PASSWORD に使える文字（URL の userinfo にそのまま書ける、予約されていない文字だけ）
_REDIS_PASSWORD_RE = re.compile(r"[A-Za-z0-9._~-]+")
# syslog の facility の名前 → 番号（RFC 5424 の表 1）
_SYSLOG_FACILITIES = {
    "kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5, "lpr": 6, "news": 7, "uucp": 8, "cron": 9,
    "authpriv": 10, "ftp": 11, **{f"local{i}": 16 + i for i in range(8)},
}


def redis_url_with_password(url: str, password: str) -> str:
    """REDIS_URL に REDIS_PASSWORD を入れる（redis://:パスワード@ホスト…）。

    パスワードが空・URL に既に認証情報（@ の前）がある・redis:// / rediss:// でないときは、URL をそのまま返す
    """
    if not password:
        return url
    parts = urlsplit(url)
    if parts.scheme not in ("redis", "rediss") or "@" in parts.netloc:
        return url
    return urlunsplit(parts._replace(netloc=f":{password}@{parts.netloc}"))


def split_keys(value: str) -> list[str]:
    """カンマ区切りの鍵の一覧（前後の空白・空の項目・重複を除き、書いた順）"""
    out: list[str] = []
    for k in (value or "").split(","):
        k = k.strip()
        if k and k not in out:
            out.append(k)
    return out


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", extra="ignore",
        hide_input_in_errors=True,  # 不正な値（鍵・認証情報つき URL）をエラーに出さない
    )

    DATABASE_URL: str = "postgresql+asyncpg://netconfig:changeme@localhost:5432/netconfig"
    REDIS_URL: str = "redis://localhost:6379/0"
    GIT_REPO_PATH: str = "/app/configs"
    MFA_ISSUER: str = "NetConfig Manager"  # 認証アプリに表示する名前（2 段階認証）
    # コンフィグ履歴を外部の Git サーバー（GitLab / Gitea など）へ push する（GIT_EXPORT_URL が空なら無効）
    GIT_EXPORT_URL: str = ""  # 例: https://gitlab.example.local/net/configs.git / git@gitea.local:net/configs.git
    GIT_EXPORT_BRANCH: str = Field(default="main", pattern=r"^[A-Za-z0-9._/-]{1,100}$")
    GIT_EXPORT_USERNAME: str = ""  # HTTPS のユーザー名（GitLab のトークンなら oauth2 など。空なら oauth2）
    GIT_EXPORT_TOKEN: str = ""  # HTTPS のパスワード・アクセストークン（URL には書かない）
    GIT_EXPORT_SSH_KEY: str = ""  # SSH のときの秘密鍵のパス（コンテナの中のパス）
    GIT_EXPORT_KNOWN_HOSTS: str = "/data/ssh/git_known_hosts"  # SSH の相手のホスト鍵（初回に記録）
    GIT_EXPORT_CA_FILE: str = ""  # 社内の CA で発行した証明書の Git サーバーなら、その CA 証明書のパス
    GIT_EXPORT_AUTHOR: str = "NetConfig Manager <netconfig@system.local>"
    GIT_EXPORT_PATH: str = ""  # 書き出し用のリポジトリの場所（空なら GIT_REPO_PATH/_export）
    GIT_EXPORT_DELAY_SEC: int = Field(default=60, ge=0, le=3600)  # 収集で変わってから push するまで（まとめるため）
    GIT_EXPORT_TIMEOUT: int = Field(default=120, ge=10, le=1800)  # push の上限（秒）
    # コンフィグ履歴の容量（services/config_history.py）。大きさ（.git を含む合計）が WARN_MB を超えたら「システム状態」で注意
    # （0 で無効。1 MB は 1024 × 1024 バイト）。GC_ENABLED=false で、週 1 回の git gc を止める
    CONFIG_HISTORY_WARN_MB: int = Field(default=0, ge=0)
    CONFIG_HISTORY_GC_ENABLED: bool = True
    TIMEZONE: str = "Asia/Tokyo"
    # 変更の確認（未確認の変更の一覧・ダッシュボードの「未確認の変更」で数える期間。日数）
    CHANGE_REVIEW_DAYS: int = Field(default=30, ge=1, le=365)

    # worker・beat の起動時に、backend が DB のマイグレーションを適用し終えるのを待つ上限（秒。app/tools/wait_for_db.py）。
    # 過ぎたら警告を出してそのまま起動する。0 で待たない
    STARTUP_DB_WAIT_SEC: int = Field(default=180, ge=0, le=3600)

    # --- 認証 ---
    # 必須。デフォルト値は持たせない（未設定・弱い値なら起動時にエラー）
    SECRET_KEY: str
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480
    # 無操作でログアウトするまでの時間（分。services/idle.py）。0 で無効。ログインからの期限（上）とは別に効く。
    # 画面は切れる 1 分前に予告するので、1 は使えない（0 か 2 以上）
    IDLE_TIMEOUT_MIN: int = Field(default=30, le=1440)
    # ユーザーが1人もいないときに作成する初期管理者
    ADMIN_USERNAME: str = "admin"
    # 未設定の場合はランダムなパスワードを生成し、起動ログに一度だけ出力する
    ADMIN_PASSWORD: str | None = None
    # 初期管理者に、最初のログインでのパスワードの変更を求める（users.must_change_password）。テスト（backend・画面）だけが
    # false にする。本番の compose はこの値を渡さないので、.env に書いても変わらない
    ADMIN_MUST_CHANGE_PASSWORD: bool = True
    # Redis の認証（REDIS_PASSWORD）。空なら認証なし（今までどおり）。設定すると redis のコンテナが --requirepass で起動し、
    # アプリは REDIS_URL に認証情報を入れて接続する（redis_url）。URL にそのまま入れるので、使える文字は英数字と - . _ ~ だけ
    REDIS_PASSWORD: str = ""

    # --- 機器パスワードの暗号化（Fernetキー）---
    DEVICE_ENCRYPTION_KEY: str
    # 入れ替える前の鍵（複数ならカンマ区切り）。復号だけに使う（今の鍵 → 古い鍵の順に試す。暗号化は常に今の鍵）。
    # 入れ替えの手順は docs/operations.md の「暗号鍵の入れ替え」。app.tools.rotate_key で今の鍵に暗号化し直したら外す
    DEVICE_ENCRYPTION_KEY_OLD: str = ""

    # カンマ区切り。フロントを同一オリジン（Viteプロキシ / nginx）で配信する場合は空でよい
    ALLOWED_ORIGINS: str = "http://localhost:3000,http://localhost:5173"

    # --- SSH ---
    SSH_TIMEOUT: int = 30
    SSH_AUTH_TIMEOUT: int = 20
    # 機器の応答待ち時間（秒）の既定値。ログイン後のプロンプト待ち・コマンド実行の待ちに使う。
    # 機器ごとに上書き可能（デバイス設定の「応答待ち時間」）
    SSH_READ_TIMEOUT: int = Field(default=120, ge=10, le=600)
    SSH_KNOWN_HOSTS: str = "/data/ssh/known_hosts"
    # tofu  : 初回接続時にホスト鍵を記録し、以後は一致を検証（鍵が変わったら接続拒否）
    # strict: known_hosts に無いホストへの接続を拒否
    SSH_HOST_KEY_POLICY: Literal["tofu", "strict"] = "tofu"

    # --- 監査ログ ---
    # ターミナルの画面出力の記録先（asciicast v2 形式。1セッション1ファイル）
    TERMINAL_LOG_PATH: str = "/data/terminal-logs"
    # 1セッションの記録の上限（バイト）。超えた分は記録しない（ディスクの圧迫を防ぐ）
    TERMINAL_LOG_MAX_BYTES: int = Field(default=20 * 1024 * 1024, ge=1024)
    # 記録を DEVICE_ENCRYPTION_KEY で暗号化して保存する（.cast.enc）。false で従来どおり平文（.cast）
    TERMINAL_LOG_ENCRYPT: bool = True
    # ターミナルの記録を、読める形のテキスト（色や制御文字を除いたもの）でも保存する。監査ログで読む・検索する・渡すため
    TERMINAL_LOG_TEXT: bool = True
    # システムの状態の確認と異常の通知（services/system.py）
    SYSTEM_WATCHDOG_ENABLED: bool = True  # API のプロセスで定期的に確認し、異常を通知する
    SYSTEM_CHECK_INTERVAL_SEC: int = Field(default=60, ge=10)
    # 収集失敗の通知をまとめる時間（秒）。最初の失敗からこの時間に起きた失敗を、通知先ごとに 1 通にまとめる。
    # 0 なら機器ごとにすぐ通知する（これまでの動き）
    NOTIFY_FAILURE_BATCH_SEC: int = Field(default=60, ge=0, le=3600)
    SYSTEM_ALERT_AFTER_MIN: int = Field(default=10, ge=0)  # worker・スケジューラー・Redis の停止がこの分数続いたら通知
    SYSTEM_STALE_DAYS: int = Field(default=7, ge=0)  # この日数以上収集できていない有効な機器を警告（0 で確認しない）
    # 外部の監視システム向けの出力 GET /api/metrics（Prometheus 形式）。既定は無効。有効にするときは専用のトークンも設定する
    METRICS_ENABLED: bool = False
    METRICS_TOKEN: str = ""  # Authorization: Bearer で渡す専用の値（ログイン用・利用者の API トークンとは別。24 文字以上）
    SYSTEM_CERT_ENDPOINT: str = "frontend:443"  # 期限を確認する HTTPS の接続先（空で確認しない）
    # バックアップ（scripts/backup.sh）の最後の成功からこの時間を過ぎたら警告（0 で確認しない。BACKUP_* のほかの値は
    # ホストの backup.sh だけが .env から読むので、ここには無い）
    BACKUP_STALE_HOURS: int = Field(default=36, ge=0)
    # ログインの失敗回数の制限（services/login_limit.py。0 で制限しない）
    LOGIN_MAX_FAILURES: int = 5  # 同じユーザー名・同じ接続元からの失敗の上限
    LOGIN_MAX_FAILURES_PER_IP: int = 20  # 同じ接続元からの失敗の上限（ユーザー名を問わない）
    LOGIN_FAILURE_WINDOW_MIN: int = 10  # 失敗を数える期間（分）
    LOGIN_LOCK_MIN: int = 15  # 上限に達したときにログインを止める時間（分。数える期間の残りのほうが長ければ、その終わりまで）
    # API トークン（app/services/api_tokens.py）。false にすると、発行も、発行済みのトークンでの API の利用もできない
    API_TOKENS_ENABLED: bool = True
    # API の一覧（/docs）と OpenAPI のスキーマ（/openapi.json）を backend で出すか。既定は出さない（ログインなしで見られるため）。
    # 開発のときだけ true にする（本番の nginx は /docs を中継しない）。本番で一覧を見るには python -m app.tools.api_list
    DOCS_ENABLED: bool = False
    API_TOKEN_MAX_DAYS: int = Field(default=365, ge=1, le=365)  # 発行するときに選べる期限の上限（日）
    # コンプライアンスの正規表現の照合にかけられる時間（1回の評価＝ルール × 機器 あたりの合計秒数。ReDoS 対策）
    COMPLIANCE_REGEX_TIMEOUT: float = 2.0
    COMPLIANCE_CHECK_CONCURRENCY: int = Field(default=2, ge=1, le=16)  # 同時に照合するスレッドの数（プロセスごと）
    # 収集時に無視する行（services/ignore_rules.py）の正規表現にかけられる時間（秒）。
    # 1 ルールあたり（全行の合計）と全ルールの合計。超えたらその回は保存せず、収集の失敗（再試行あり）にする
    IGNORE_RULE_TIMEOUT: float = Field(default=1.0, gt=0, le=30)
    IGNORE_TOTAL_TIMEOUT: float = Field(default=5.0, gt=0, le=120)
    # 保持日数（0 なら削除しない）。毎日1回、古いものを削除する
    AUDIT_LOG_RETENTION_DAYS: int = Field(default=365, ge=0)
    TERMINAL_LOG_RETENTION_DAYS: int = Field(default=180, ge=0)
    # --- 監査ログの外部転送（syslog）と改ざん検知（services/audit_chain.py。既定はどちらも無効） ---
    # 転送先の syslog サーバー（ホスト名か IP。空なら転送しない）。送るのは worker（API のリクエストの中では送らない）。
    # プロキシは使わない（直接つなぐ）。TLS には対応していない（UDP・TCP の平文）
    AUDIT_SYSLOG_HOST: str = ""
    AUDIT_SYSLOG_PORT: int = Field(default=514, ge=1, le=65535)
    AUDIT_SYSLOG_PROTOCOL: Literal["udp", "tcp"] = "udp"
    AUDIT_SYSLOG_FACILITY: str = "local6"  # kern〜local7 の名前（services/audit_chain.py の FACILITIES）
    # 監査ログのハッシュの連鎖（改ざん検知）。syslog の転送を有効にしたときも、送る順番を決めるために計算する
    AUDIT_HASH_CHAIN: bool = False
    # アクティビティログ（収集の結果など）の保持日数。スケジュール収集の「変更なし」で件数が増えやすいため短め
    ACTIVITY_LOG_RETENTION_DAYS: int = Field(default=90, ge=0)
    # 収集ログ（収集のたびの成功・失敗）の保持日数。既定の 0 は消さない。機器ごとの最後の成功・最後の失敗は、過ぎても残す
    COLLECT_LOG_RETENTION_DAYS: int = Field(default=0, ge=0)
    # 収集で変更が無かったときも記録するか（False なら変更あり・失敗などだけ記録）
    ACTIVITY_LOG_UNCHANGED: bool = True

    # --- 定期レポート（services/report.py）。週次は月曜・月次は 1 日に、この時刻（TIMEZONE）以降の最初の判定で送る ---
    REPORT_HOUR: int = Field(default=8, ge=0, le=23)

    # --- コマンド実行（表示コマンドの一括実行。services/command_run.py） ---
    COMMAND_RUN_ENABLED: bool = True
    COMMAND_RUN_MAX_DEVICES: int = Field(default=100, ge=1, le=1000)  # 1 回の実行で対象にできる機器の数
    COMMAND_RUN_CONCURRENCY: int = Field(default=10, ge=1, le=100)  # 1 回の実行の中で同時に接続する機器の数
    # すべての実行を合わせて、同時に機器へ接続するコマンド実行の数（worker の枠）。worker の並列数（compose の -c 4）より
    # 小さくし、Ping 監視・スケジュールの収集・通知が動ける枠を残す（既定 2 で、残り 2）。超えた分は空くまで待つ
    COMMAND_RUN_WORKER_SLOTS: int = Field(default=2, ge=1, le=100)
    COMMAND_RUN_MAX_OUTPUT: int = Field(default=200_000, ge=1000, le=5_000_000)  # 1 コマンドの出力の上限（文字数）
    COMMAND_RUN_MAX_RUN_OUTPUT: int = Field(default=20_000_000, ge=10_000, le=500_000_000)  # 1 回の実行の出力の合計（文字）
    # 終わっていない実行（待機中・実行中）の数の上限。1 人あたりと全体。超えたら新しい実行を 429 で断る
    COMMAND_RUN_MAX_ACTIVE_PER_USER: int = Field(default=2, ge=1, le=100)
    COMMAND_RUN_MAX_ACTIVE: int = Field(default=5, ge=1, le=1000)
    COMMAND_RUN_RETENTION_DAYS: int = Field(default=30, ge=1, le=365)  # 実行結果（出力）を残す日数

    # --- Ping監視 ---
    PING_TIMEOUT: float = Field(default=1.0, gt=0, le=10)  # 1回の PING の応答待ち（秒）
    PING_MAX_TARGETS: int = Field(default=300, ge=1, le=5000)  # 1画面で同時に監視できる数（常時監視の対象の上限も同じ）
    # 常時監視（画面を開いていなくても worker が PING し、結果を残して応答なしを通知する）
    PING_MONITOR_INTERVAL_SEC: int = Field(default=60, ge=10, le=3600)  # PING する間隔
    PING_ALERT_AFTER: int = Field(default=3, ge=1, le=60)  # この回数続けて応答が無ければ「応答なし」として通知
    PING_HISTORY_DAYS: int = Field(default=14, ge=1, le=365)  # 結果を残す日数
    # コンフィグ検索の同時実行数（スレッドプールをログインなどのために残す）
    SEARCH_MAX_PER_USER: int = Field(default=2, ge=1, le=20)  # ユーザーごと
    SEARCH_MAX_CONCURRENT: int = Field(default=4, ge=1, le=30)  # 全体
    # コンフィグのまとめて保存（ZIP）の同時実行数（全体。1 人あたりは 1 件）と、展開後の合計の大きさの上限（MB）
    CONFIG_EXPORT_MAX_CONCURRENT: int = Field(default=2, ge=1, le=10)
    CONFIG_EXPORT_MAX_MB: int = Field(default=500, ge=1, le=10240)
    # コンテナのイメージがこの日数より前に作られたものなら「システム状態」で注意（setup.sh で取り直していない。0 で確認しない）
    IMAGE_STALE_DAYS: int = Field(default=60, ge=0, le=3650)
    # 有効なアカウントが、最後のログイン（無ければ作成）からこの日数を過ぎたら「未使用」の印を出す
    # （ユーザー管理・システム状態。0 で出さない）
    USER_INACTIVE_DAYS: int = Field(default=90, ge=0, le=3650)

    # --- モニタリング（試験導入中。既定は無効） ---
    # FW ルールのヒット数（PAN-OS・FortiGate を SSH で取得）とインタフェースの帯域（SNMP）
    # 機器台帳の自動取得（収集のついでに show version などを実行して、モデル・シリアル番号・OS バージョンを読み取る）
    INVENTORY_ENABLED: bool = True
    INVENTORY_TIMEOUT: int = Field(default=30, ge=5, le=600)  # 台帳用コマンドの応答待ち（秒）。機器の応答待ち時間が短ければそちら
    # 保存し忘れの検出（収集のついでに show startup-config を実行し、running-config と比べる。対象の機種だけ）
    STARTUP_CHECK_ENABLED: bool = True
    # show startup-config の応答待ち（秒）。機器の応答待ち時間が短ければそちら
    STARTUP_CHECK_TIMEOUT: int = Field(default=30, ge=5, le=600)
    MONITORING_ENABLED: bool = False
    MONITOR_INTERVAL_SEC: int = Field(default=300, ge=60, le=3600)  # 帯域を取得する間隔
    MONITOR_RETENTION_DAYS: int = Field(default=30, ge=1, le=400)  # 帯域の記録を残す日数
    MONITOR_FW_INTERVAL_MIN: int = Field(default=60, ge=10, le=1440)  # FW ルールのヒット数を取得する間隔
    MONITOR_UP_ONLY: bool = True  # 稼働中（up）のインタフェースだけ記録する（DB の増え方を抑える）
    MONITOR_PANOS_VSYS: str = "vsys1"  # PAN-OS のヒット数を取得する vsys
    SNMP_TIMEOUT: float = Field(default=3.0, gt=0, le=30)
    SNMP_RETRIES: int = Field(default=1, ge=0, le=5)

    # --- 脆弱性（CVE）とサポート終了日（EOL）の管理（services/vuln_*.py。既定は無効） ---
    # 有効にすると、毎日 1 回、外部（Palo Alto・Fortinet・CISA・endoflife.date）から製品単位の情報を取得して機器の OS バージョンと
    # 照合する。機器名・IP・バージョンは外部へ送らない（取得する URL に含めない）。無効のあいだは外部へ一切つながない
    VULN_ENABLED: bool = False
    VULN_FETCH_HOUR: int = Field(default=4, ge=0, le=23)  # 毎日この時刻（TIMEZONE）以降の最初の判定で取得する
    # 使う情報源（カンマ区切り）。paloalto=Palo Alto の勧告 / fortinet=Fortinet の勧告（FortiOS）/
    # kev=CISA の悪用確認済み一覧 / eol=endoflife.date のサポート終了日
    VULN_SOURCES: str = "paloalto,fortinet,kev,eol"

    # --- 外部への接続（インターネットへの HTTP(S)。app/core/outbound.py） ---
    # 対象: Discord・Slack・Teams の Webhook、メールの OAuth 2.0 のトークンの取得、脆弱性情報の取得。
    # 外部 Git（https://）は git に環境変数で渡す（services/git_export.py）。SMTP・SSH・踏み台・DB・Redis は通さない
    # プロキシ（http://[ユーザー:パスワード@]ホスト:ポート。http:// だけ。空なら直接つなぐ）。
    # ユーザー名・パスワードの記号は URL エンコードで書く（@ → %40 など）。環境変数の HTTPS_PROXY などは見ない
    OUTBOUND_PROXY: str = ""
    # プロキシを通さない宛先（カンマ区切り。ホスト名・ドメイン（後方一致）・IP・CIDR。* はすべて直接）。
    # localhost・ループバック・コンテナ名（db・redis など）は書かなくても常に直接つなぐ
    OUTBOUND_NO_PROXY: str = ""
    # 追加で信頼する CA 証明書（PEM。HTTPS の中身を検査するプロキシの CA など）。ホストの certs-outbound/ に置いた
    # ファイルの名前（コンテナの中では OUTBOUND_CA_DIR の下）か、コンテナの中の絶対パス。空なら追加しない
    OUTBOUND_CA_FILE: str = ""

    # --- 通知 ---
    # 利用者がブラウザで開く URL（例: https://netconfig.example.local）。通知に画面へのリンクを付けるのに使う。空ならリンクなし
    PUBLIC_URL: str = ""
    # 通知のメールの宛先を、本人が確かめてから使う（#30）。オペレーター・閲覧者が登録・変更したアドレスには確認のメールを送り、
    # 確認が済むまで通知・テスト送信・定期レポートを送らない（services/mail_verify.py）。false で以前と同じ（確認なしで送る）
    MAIL_VERIFY_RECIPIENTS: bool = True

    @field_validator("ADMIN_PASSWORD", mode="before")
    @classmethod
    def _empty_to_none(cls, v):
        # docker-compose で ${ADMIN_PASSWORD:-} のように空文字が渡された場合は未設定扱い
        return v or None

    @field_validator("REDIS_PASSWORD")
    @classmethod
    def _check_redis_password(cls, v: str) -> str:
        # 値はエラーに出さない（hide_input_in_errors。文にも入れない）
        if v and not _REDIS_PASSWORD_RE.fullmatch(v):
            raise ValueError("REDIS_PASSWORD に使える文字は英数字と - . _ ~ だけです（URL に入れるため）。"
                             "setup.sh が作る値は英数字だけです")
        return v

    @property
    def redis_url(self) -> str:
        """アプリが使う Redis の URL（REDIS_PASSWORD があり、REDIS_URL に認証情報が無ければ入れる）。

        ログ・画面・エラーの文には出さないこと（パスワードを含む）
        """
        return redis_url_with_password(self.REDIS_URL, self.REDIS_PASSWORD)

    @field_validator("AUDIT_SYSLOG_HOST")
    @classmethod
    def _check_syslog_host(cls, v: str) -> str:
        v = v.strip()
        # ホスト名・IPv4・IPv6（角かっこなし）だけ。ポートは AUDIT_SYSLOG_PORT に書く
        if v and not re.fullmatch(r"[A-Za-z0-9._:-]{1,253}", v):
            raise ValueError("AUDIT_SYSLOG_HOST はホスト名か IP アドレスだけを書いてください（ポートは AUDIT_SYSLOG_PORT）")
        return v

    @field_validator("AUDIT_SYSLOG_FACILITY")
    @classmethod
    def _check_syslog_facility(cls, v: str) -> str:
        v = v.strip().lower()
        if v not in _SYSLOG_FACILITIES:
            raise ValueError("AUDIT_SYSLOG_FACILITY は kern・user・mail・daemon・auth・syslog・lpr・news・uucp・cron・"
                             "authpriv・ftp・local0〜local7 のどれかにしてください")
        return v

    @field_validator("TIMEZONE")
    @classmethod
    def _check_timezone(cls, v: str) -> str:
        # 書き間違い（Asia/Tokio など）を、使う所（スケジュール・メンテナンスの時間帯など）で初めて例外にせず、起動時に止める。
        # 空は既定の Asia/Tokyo（compose の ${TIMEZONE:-Asia/Tokyo} と同じ扱い）
        v = v.strip() or "Asia/Tokyo"
        try:
            ZoneInfo(v)
        except (ZoneInfoNotFoundError, ValueError) as e:
            raise ValueError("TIMEZONE はタイムゾーンの名前（IANA の名前。例 Asia/Tokyo・UTC）にしてください。"
                             "この名前のタイムゾーンはありません") from e
        return v

    @field_validator("IDLE_TIMEOUT_MIN")
    @classmethod
    def _check_idle_timeout(cls, v: int) -> int:
        if v < 0 or v == 1:
            raise ValueError("IDLE_TIMEOUT_MIN は 0（無効）か、2 以上の分数にしてください（切れる 1 分前に予告するため）")
        return v

    @field_validator("METRICS_TOKEN")
    @classmethod
    def _strip_metrics_token(cls, v: str) -> str:
        return v.strip()

    @field_validator("SECRET_KEY")
    @classmethod
    def _check_secret_key(cls, v: str) -> str:
        if v in _WEAK_SECRETS or len(v) < 32:
            raise ValueError(
                "SECRET_KEY は32文字以上のランダムな値を設定してください "
                "(例: python -c \"import secrets; print(secrets.token_urlsafe(48))\")"
            )
        return v

    @field_validator("DEVICE_ENCRYPTION_KEY")
    @classmethod
    def _check_fernet_key(cls, v: str) -> str:
        from cryptography.fernet import Fernet

        try:
            Fernet(v.encode())
        except Exception as e:  # noqa: BLE001
            raise ValueError(
                "DEVICE_ENCRYPTION_KEY が不正です "
                "(例: python -c \"from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())\")"
            ) from e
        return v

    @field_validator("DEVICE_ENCRYPTION_KEY_OLD")
    @classmethod
    def _check_old_fernet_keys(cls, v: str) -> str:
        """形だけを確かめる（鍵の値はエラーに出さない。何番目かだけを示す）。今の鍵と同じものは app.core.crypto が外す"""
        from cryptography.fernet import Fernet

        for i, k in enumerate(split_keys(v), 1):
            try:
                Fernet(k.encode())
            except Exception as e:  # noqa: BLE001
                raise ValueError(
                    f"DEVICE_ENCRYPTION_KEY_OLD の {i} 番目の鍵が不正です（Fernet の鍵をカンマ区切りで書きます。"
                    "入れ替える前の DEVICE_ENCRYPTION_KEY の値をそのまま書いてください）"
                ) from e
        return v.strip()

    @property
    def device_old_keys(self) -> list[str]:
        """DEVICE_ENCRYPTION_KEY_OLD の鍵（空・重複を除いた順）。今の鍵と同じものも含む（外すのは crypto 側）"""
        return split_keys(self.DEVICE_ENCRYPTION_KEY_OLD)

    @field_validator("OUTBOUND_PROXY")
    @classmethod
    def _check_outbound_proxy(cls, v: str) -> str:
        from app.core import outbound  # 遅く読む（outbound は settings を読む）

        v = v.strip()
        outbound.parse_proxy(v)  # 不正なら ValueError（値・認証情報は文に入れない）
        return v

    @field_validator("OUTBOUND_NO_PROXY")
    @classmethod
    def _check_outbound_no_proxy(cls, v: str) -> str:
        from app.core import outbound

        outbound.parse_no_proxy(v)  # 不正な項目があれば ValueError
        return v.strip()

    @field_validator("OUTBOUND_CA_FILE")
    @classmethod
    def _check_outbound_ca(cls, v: str) -> str:
        from app.core import outbound

        v = v.strip()
        if v:
            outbound.load_ca_file(outbound.resolve_ca_path(v))  # 読めない・PEM でない・証明書が無い → ValueError
        return v

    @property
    def vuln_sources(self) -> list[str]:
        return [x.strip().lower() for x in self.VULN_SOURCES.split(",") if x.strip()]

    @property
    def cors_origins(self) -> list[str]:
        return [o.strip() for o in self.ALLOWED_ORIGINS.split(",") if o.strip()]


settings = Settings()
