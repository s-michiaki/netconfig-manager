"""ロールベースアクセス制御（RBAC）

ロールと権限の対応はこのファイルだけで定義する。割り当てを変えたい場合は ROLE_PERMISSIONS を編集する。
フロントエンドは /api/auth/me が返す permissions を見てボタン等の表示を切り替える。
"""

from enum import Enum


class Role(str, Enum):
    ADMIN = "admin"  # すべての操作（ユーザー・機器・スケジュールの管理を含む）
    OPERATOR = "operator"  # 閲覧（パスワードを伏せない） + コンフィグ収集 + SSHターミナル + 構成図の編集 + 変更へのコメント
    VIEWER = "viewer"  # 閲覧のみ（コンフィグのログインのパスワード・ハッシュは伏せて見せる）


class Perm(str, Enum):
    DEVICE_READ = "device:read"
    DEVICE_WRITE = "device:write"  # 機器の登録・編集・削除（認証情報を扱うため admin のみ）
    CONFIG_READ = "config:read"  # 履歴・差分・コンフィグ内容の閲覧
    # コンフィグ中のログインのパスワード・そのハッシュを伏せずに見る。持たない人（閲覧者）には、本文・差分・検索結果・
    # 違反箇所などを返すときに伏せる（services/config_redact.py）。この権限だけで呼べる API は無い（CONFIG_READ と組で使う）
    CONFIG_READ_SECRET = "config:read_secret"
    CONFIG_COMMENT = "config:comment"  # 世代へのコメント（作業内容のメモ）の追加・編集・削除。閲覧は CONFIG_READ
    CONFIG_REVIEW = "config:review"  # 変更（世代）の確認（確認済み・想定外）を付ける・戻す。閲覧は CONFIG_READ
    CONFIG_IGNORE = "config:ignore"  # 収集時に無視する行（正規表現）の設定。管理者のみ（機器の出力に当てる正規表現のため）
    COLLECT = "collect:run"  # 収集の実行・タスク状態の確認
    TERMINAL = "terminal:use"  # SSHターミナル（機器を直接操作できる）
    SCHEDULE_READ = "schedule:read"
    SCHEDULE_WRITE = "schedule:write"
    USER_ADMIN = "user:admin"  # ユーザー管理
    TOPOLOGY_READ = "topology:read"  # 構成図の閲覧
    TOPOLOGY_WRITE = "topology:write"  # 構成図の作成・編集・削除（認証情報は扱わないので operator も可）
    COMPLIANCE_READ = "compliance:read"  # コンプライアンスチェックの結果・ルールの閲覧
    COMPLIANCE_WRITE = "compliance:write"  # ルールの作成・編集・削除、再検査
    AUDIT_READ = "audit:read"  # 監査ログ（操作履歴・ターミナルの記録）の閲覧。admin のみ
    PING_USE = "ping:use"  # Ping監視の利用（登録済みの機器・追加済みのIPへの PING）
    PING_WRITE = "ping:write"  # Ping監視の対象IPの追加・変更・削除
    ACTIVITY_READ = "activity:read"  # アクティビティログ（収集の結果・違反の発生など）の閲覧
    NOTIFY_SELF = "notify:self"  # 自分の通知設定（コンフィグ変更の通知先・対象）の編集
    SYSTEM_READ = "system:read"  # システムの状態（worker・スケジューラーの稼働など）の閲覧。admin のみ
    MONITOR_READ = "monitor:read"  # モニタリング（FW ルールのヒット数・帯域）の閲覧
    # 表示コマンド（show / display など。設定を変えないもの）の一括実行と、その結果の閲覧。
    # 出力に設定の中身（show running-config など）が含まれるため、コンフィグの閲覧（CONFIG_READ）を持つロールだけに付ける
    COMMAND_RUN = "command:run"
    # ファームウェアの脆弱性（CVE）とサポート終了日の閲覧。機器と OS バージョンは閲覧者も見られるので、全ロール
    VULN_READ = "vuln:read"
    # 脆弱性の「確認済み」（メモ付き）・サポート終了日の手入力。オペレーター以上（外部からの取得の実行は管理者＝SYSTEM_READ）
    VULN_WRITE = "vuln:write"
    # メンテナンス時間帯（計画作業中の通知の抑止）の閲覧。全ロール
    MAINTENANCE_READ = "maintenance:read"
    # メンテナンス時間帯の登録・変更・削除・有効／無効。計画作業をする人が自分で登録できるよう、オペレーター以上
    MAINTENANCE_WRITE = "maintenance:write"
    # SSH ホスト鍵（known_hosts）の一覧・削除。中間者対策の要なので管理者のみ。
    # API トークンでは使えない（ログインのセッションだけ）
    HOSTKEY_ADMIN = "hostkey:admin"


_VIEWER = {
    Perm.DEVICE_READ, Perm.CONFIG_READ, Perm.SCHEDULE_READ, Perm.TOPOLOGY_READ, Perm.COMPLIANCE_READ, Perm.PING_USE,
    Perm.NOTIFY_SELF, Perm.ACTIVITY_READ, Perm.MONITOR_READ, Perm.VULN_READ, Perm.MAINTENANCE_READ,
}
_OPERATOR = _VIEWER | {
    Perm.CONFIG_READ_SECRET,  # コンフィグのパスワードを伏せずに見る（閲覧者には付けない）
    Perm.COLLECT, Perm.TERMINAL, Perm.TOPOLOGY_WRITE, Perm.COMPLIANCE_WRITE, Perm.PING_WRITE, Perm.CONFIG_COMMENT,
    Perm.CONFIG_REVIEW, Perm.COMMAND_RUN, Perm.VULN_WRITE, Perm.MAINTENANCE_WRITE,
}
_ADMIN = set(Perm)

ROLE_PERMISSIONS: dict[Role, frozenset[Perm]] = {
    Role.VIEWER: frozenset(_VIEWER),
    Role.OPERATOR: frozenset(_OPERATOR),
    Role.ADMIN: frozenset(_ADMIN),
}

ROLE_LABELS = {Role.ADMIN: "管理者", Role.OPERATOR: "オペレーター", Role.VIEWER: "閲覧者"}

# API トークンの範囲「read」で使える権限（副作用の無い閲覧だけ）。実際に使えるのは、これと発行した人のロールの権限の重なり。
# COLLECT・COMMAND_RUN・NOTIFY_SELF など、機器への接続や設定の変更を伴うものは入れない。
# CONFIG_READ_SECRET は入れる（オペレーター・管理者の閲覧だけのトークンは今までどおり全文、閲覧者のトークンは伏せ字）
READ_ONLY_PERMS: frozenset[Perm] = frozenset({
    Perm.DEVICE_READ, Perm.CONFIG_READ, Perm.CONFIG_READ_SECRET, Perm.SCHEDULE_READ, Perm.TOPOLOGY_READ, Perm.COMPLIANCE_READ,
    Perm.AUDIT_READ, Perm.PING_USE, Perm.ACTIVITY_READ, Perm.SYSTEM_READ, Perm.MONITOR_READ,
    Perm.VULN_READ, Perm.MAINTENANCE_READ,
})

# API トークンの範囲（scope）
TOKEN_SCOPE_READ = "read"
TOKEN_SCOPE_FULL = "full"


def permissions_for(role: str) -> frozenset[Perm]:
    try:
        return ROLE_PERMISSIONS[Role(role)]
    except ValueError:
        return frozenset()  # 未知のロールは何もできない


def has_permission(role: str, perm: Perm) -> bool:
    return perm in permissions_for(role)


def token_permissions(role: str, scope: str | None) -> frozenset[Perm]:
    """API トークン経由のときに使える権限。scope が None ならログイン（セッション）としてロールの権限そのまま。

    判定のたびにいまのロールから計算する（ロールを下げれば、トークンで使える権限もすぐに下がる）。
    未知の scope は何もできない
    """
    perms = permissions_for(role)
    if scope is None or scope == TOKEN_SCOPE_FULL:
        return perms
    if scope == TOKEN_SCOPE_READ:
        return perms & READ_ONLY_PERMS
    return frozenset()
