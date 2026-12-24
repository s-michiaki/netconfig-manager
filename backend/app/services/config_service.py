"""
コンフィグ収集サービス
Netmiko でSSH接続してコンフィグを取得し、GitPython で世代管理を行う

Gitリポジトリは機器ごとに GIT_REPO_PATH/<device_id>/ に作成する。
（以前は機器名で作っていたが、名前変更で履歴が切れる・パス操作の危険があるため device_id に変更）
"""
import difflib
import hashlib
import logging
import re
import socket
import time
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from io import BytesIO
from itertools import islice
from pathlib import Path
from typing import Any

import git
from celery.exceptions import SoftTimeLimitExceeded
from gitdb import IStream
from netmiko import (
    ConnectHandler,
    NetmikoAuthenticationException,
    NetmikoTimeoutException,
    ReadTimeout,
)
from paramiko import BadHostKeyException

from app.core.config import settings
from app.core.ssh_hostkeys import HostKeyPolicy, UnknownHostKeyError, describe_ssh_error
from app.core.ssh_jump import JumpHostError, JumpHostInfo, connect_jump, open_tunnel
from app.core.ssh_keys import PrivateKeyError, load_private_key
from app.services import inventory

logger = logging.getLogger(__name__)

CONFIG_FILENAME = "running-config.txt"
COMMIT_HASH_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
DEVICE_ID_RE = re.compile(r"^[0-9a-fA-F-]{36}$")

# 取得のたびに変わる行（タイムスタンプ等）。これらを除外しないと毎回差分が出てコミットが増え続ける
_CISCO_IOS_IGNORE = [
    r"^Building configuration\.\.\.",
    r"^Current configuration\s*:\s*\d+ bytes",
    r"^! Last configuration change at ",
    r"^! NVRAM config last updated at ",
    r"^! No configuration change since last restart",
    r"^ntp clock-period \d+",
]


@dataclass(frozen=True)
class PlatformSpec:
    label: str  # 画面に表示する名前
    vendor: str  # 画面でまとめて表示するメーカー名
    commands: list[str] = field(default_factory=list)
    supports_enable: bool = False
    # Enable パスワードが未設定でも特権モードに入る（ログイン直後は一般モードで、取得コマンドに特権が必要な機種）
    auto_enable: bool = False
    ignore_patterns: list[str] = field(default_factory=list)
    # 取得前に実行する設定コマンド（出力は保存しない）
    prep_commands: list[str] = field(default_factory=list)
    # 設定モードに入って実行するコマンド（PAN-OS の "configure" → "show" など）
    config_mode_commands: list[str] = field(default_factory=list)
    # 応答の遅い機器。True ならログイン後のプロンプト待ちなどにも応答待ち時間を適用する
    slow_device: bool = False
    # 取得のたびに値が変わる部分の置き換え（パターン, 置換後）。行単位の除外では足りないもの
    # （FortiOS の暗号化パスワードのように、行は残して値だけ伏せたいもの）に使う
    replace_patterns: list[tuple[str, str]] = field(default_factory=list)
    # 構成図での既定のアイコン（switch / l3switch / router / firewall / wireless）
    icon: str = "switch"
    # 機器登録画面に表示する注意事項
    note: str | None = None
    # Netmiko の device_type（省略時はプラットフォームのキーと同じ）
    driver: str | None = None
    # 保存済みの設定（startup-config）を表示するコマンド。running との不一致（保存し忘れ）の検出に使う。None なら対象外
    startup_command: str | None = None

    @property
    def device_type(self) -> str:
        return self.driver or ""


def _spec(label: str, vendor: str, commands: list[str], **kw) -> PlatformSpec:
    return PlatformSpec(label=label, vendor=vendor, commands=commands, **kw)


# FASTPATH 系（Ubiquiti EdgeSwitch・NETGEAR・Broadcom ICOS・Dell PowerConnect）の running-config の先頭にある、
# 稼働時間・現在時刻の行
_FASTPATH_IGNORE = [
    r"^!Current Configuration:",
    r"^!System Up ?Time",
    r"^!Up Time",
    r"^!Current SNTP Synchronized Time",
]
# 先頭に出る「曜日 月 日 時刻」の行（IOS-XR など）
_TIMESTAMP_LINE = r"^(Mon|Tue|Wed|Thu|Fri|Sat|Sun) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +\d+ \d{2}:\d{2}:\d{2}"

_STARTUP_CMD = "show startup-config"  # 保存し忘れの検出の対象（Cisco IOS / IOS-XE / NX-OS・Arista EOS・AlliedWare Plus）

_FW_NOTE_ENABLE = "特権モードのパスワードが必要な場合は Enable パスワードを設定してください"

PLATFORMS: dict[str, PlatformSpec] = {
    # ---------------------------------------------------------------- Cisco
    "cisco_ios": _spec("Cisco IOS", "Cisco", ["show running-config"], supports_enable=True,
                       ignore_patterns=_CISCO_IOS_IGNORE, startup_command=_STARTUP_CMD),
    "cisco_xe": _spec("Cisco IOS-XE", "Cisco", ["show running-config"], supports_enable=True,
                      ignore_patterns=_CISCO_IOS_IGNORE, startup_command=_STARTUP_CMD),
    "cisco_nxos": _spec(
        "Cisco NX-OS", "Cisco", ["show running-config"], startup_command=_STARTUP_CMD,
        ignore_patterns=[r"^!Time: ", r"^!Running configuration last done at: ", r"^!Command: show running-config"],
        icon="l3switch",
    ),
    "cisco_xr": _spec(
        "Cisco IOS-XR", "Cisco", ["show running-config"],
        ignore_patterns=[r"^Building configuration\.\.\.", r"^!! Last configuration change at ", _TIMESTAMP_LINE],
        icon="router",
    ),
    "cisco_asa": _spec(
        "Cisco ASA", "Cisco", ["show running-config"], supports_enable=True,
        ignore_patterns=[r"^: Saved", r"^: Written by ", r"^Cryptochecksum:"],
        icon="firewall", note=_FW_NOTE_ENABLE,
    ),
    "cisco_s300": _spec("Cisco Small Business（Sx300 / Sx350 など）", "Cisco", ["show running-config"],
                        supports_enable=True),
    "cisco_s200": _spec("Cisco Small Business（Sx200 など）", "Cisco", ["show running-config"], supports_enable=True),
    "cisco_wlc": _spec("Cisco WLC（AireOS）", "Cisco", ["show run-config commands"], icon="wireless"),
    "cisco_viptela": _spec("Cisco SD-WAN（Viptela）", "Cisco", ["show running-config"], icon="router"),
    # ---------------------------------------------------------------- Juniper
    "juniper_junos": _spec("Juniper JunOS", "Juniper", ["show configuration | display set"],
                           ignore_patterns=[r"^## Last (commit|changed): "], icon="router"),
    "juniper_screenos": _spec("Juniper ScreenOS", "Juniper", ["get config"], icon="firewall"),
    # ---------------------------------------------------------------- Arista
    "arista_eos": _spec("Arista EOS", "Arista", ["show running-config"], supports_enable=True,
                        startup_command=_STARTUP_CMD,
                        ignore_patterns=[r"^! Command: show running-config"]),
    # ---------------------------------------------------------------- Fortinet
    # show は既定値以外の設定だけを出す（full-configuration は既定値も含み膨大になる）。
    # Netmiko はページング無効化のため、収集中だけ config system console の output を standard にし、
    # 終了時に元に戻す（そのため収集用アカウントにはシステム設定の書き込み権限が必要）
    "fortinet": _spec(
        "Fortinet FortiGate（FortiOS）", "Fortinet", ["show"],
        ignore_patterns=[r"^#conf_file_ver="],
        replace_patterns=[
            # 可逆暗号化された値（ENC xxx）は取得のたびに変わる。管理者パスワードのハッシュ（SH2 / PB2）は変わらないので残す
            (r"^(\s*set \S+ ENC) (?!SH2|PB2)\S+$", r"\1 <暗号化された値（取得のたびに変わるため省略）>"),
            # 秘密鍵も取得のたびに暗号化し直される（複数行）
            (r'^(\s*set private-key ")[^"]*(")', r"\1<秘密鍵（取得のたびに変わるため省略）>\2"),
        ],
        icon="firewall",
        note="収集用の管理者アカウントにはシステム設定の書き込み権限が必要です（ページング無効化のため、"
             "収集中だけ config system console の output を standard にし、終了時に戻します。"
             "常に standard にしておけば設定は変わりません）。暗号化されたパスワード等の値は取得のたびに変わるため、"
             "差分の対象から外しています",
    ),
    # ---------------------------------------------------------------- Palo Alto
    # 差分を見やすくするため set 形式で出力させ、設定モードの show で全体を取得
    "paloalto_panos": PlatformSpec(
        label="Palo Alto PAN-OS", vendor="Palo Alto Networks",
        prep_commands=["set cli config-output-format set"],
        config_mode_commands=["show"],
        ignore_patterns=[r"^\[edit\]$", r"^Entering configuration mode$"],
        # ログイン後プロンプトが出るまで数十秒かかることがある（Netmiko 既定の待ちは 20 秒固定）
        slow_device=True,
        icon="firewall",
    ),
    # ---------------------------------------------------------------- Allied Telesis
    "allied_telesis_awplus": _spec(
        "Allied Telesis AlliedWare Plus", "Allied Telesis", ["show running-config"], supports_enable=True,
        auto_enable=True, startup_command=_STARTUP_CMD,
        note="AlliedWare Plus（x シリーズ・AR シリーズ・GS900 / SH シリーズなど）に対応。"
             "ログイン後に自動で enable します（パスワードを設定している場合は Enable パスワード欄に入力）。"
             "旧 CentreCOM（AlliedWare、Manager > のプロンプト）には未対応です",
    ),
    # ---------------------------------------------------------------- 国内メーカー
    "yamaha": _spec(
        "Yamaha RTX / NVR / SWX", "Yamaha", ["show config"], supports_enable=True,
        ignore_patterns=[r"^# Reporting Date: "],
        icon="router",
        note="show config は管理者モードが必要な機種があるため、Enable パスワード欄に administrator のパスワードを"
             "設定してください。console character が sjis の場合、日本語の部分は正しく取得できません",
    ),
    "apresia_aeos": _spec("APRESIA AEOS", "APRESIA Systems", ["show running-config"], supports_enable=True),
    # ---------------------------------------------------------------- HPE / Aruba
    "hp_comware": _spec("HPE Comware", "HPE / Aruba", ["display current-configuration"]),
    "hp_procurve": _spec("HPE ProCurve", "HPE / Aruba", ["show running-config"], supports_enable=True,
                         ignore_patterns=[r"^Running configuration:"]),
    "aruba_osswitch": _spec("Aruba OS-Switch", "HPE / Aruba", ["show running-config"], supports_enable=True,
                            ignore_patterns=[r"^Running configuration:"]),
    "aruba_aoscx": _spec("Aruba AOS-CX", "HPE / Aruba", ["show running-config"]),
    "aruba_os": _spec("Aruba OS（コントローラー）", "HPE / Aruba", ["show running-config"], supports_enable=True,
                      ignore_patterns=[r"^Building Configuration\.\.\."], icon="wireless"),
    # ---------------------------------------------------------------- Huawei
    "huawei": _spec("Huawei VRP", "Huawei", ["display current-configuration"],
                    ignore_patterns=[r"^!Last configuration was (updated|saved) at "]),
    "huawei_vrpv8": _spec("Huawei VRP V8", "Huawei", ["display current-configuration"],
                          ignore_patterns=[r"^!Last configuration was (updated|saved) at "], icon="router"),
    # ---------------------------------------------------------------- Dell
    "dell_os10": _spec("Dell OS10", "Dell", ["show running-configuration"],
                       ignore_patterns=[r"^! Version ", r"^! Last configuration change at "]),
    "dell_os9": _spec("Dell OS9（Force10）", "Dell", ["show running-config"], supports_enable=True,
                      ignore_patterns=[r"^Current Configuration \.\.\.", r"^! Version ",
                                       r"^! Last configuration change at ", r"^! Startup-config last updated at "]),
    "dell_os6": _spec("Dell OS6 / PowerConnect", "Dell", ["show running-config"], supports_enable=True,
                      ignore_patterns=_FASTPATH_IGNORE),
    # ---------------------------------------------------------------- Extreme / Avaya / Brocade / Ruckus
    "extreme_exos": _spec("Extreme EXOS", "Extreme / Brocade / Ruckus", ["show configuration"]),
    "extreme_vsp": _spec(
        "Extreme VOSS（VSP）", "Extreme / Brocade / Ruckus", ["show running-config"], supports_enable=True,
        ignore_patterns=[r"(?i)^#\s*(mon|tue|wed|thu|fri|sat|sun)\s+\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}"],
    ),
    "extreme_ers": _spec("Extreme ERS（Avaya）", "Extreme / Brocade / Ruckus", ["show running-config"],
                         supports_enable=True),
    "extreme_slx": _spec("Extreme SLX", "Extreme / Brocade / Ruckus", ["show running-config"]),
    "extreme_nos": _spec("Extreme NOS（Brocade VDX）", "Extreme / Brocade / Ruckus", ["show running-config"]),
    "extreme_netiron": _spec("Extreme NetIron（Brocade MLX）", "Extreme / Brocade / Ruckus", ["show running-config"],
                             supports_enable=True, ignore_patterns=[r"^Current configuration:"], icon="router"),
    "ruckus_fastiron": _spec("Ruckus / Brocade FastIron（ICX）", "Extreme / Brocade / Ruckus",
                             ["show running-config"], supports_enable=True,
                             ignore_patterns=[r"^Current configuration:"]),
    # ---------------------------------------------------------------- ルーター・その他
    "mikrotik_routeros": _spec("MikroTik RouterOS", "MikroTik", ["/export"],
                               ignore_patterns=[r"^# .* by RouterOS "], icon="router"),
    "vyos": _spec("VyOS", "VyOS", ["show configuration commands"], icon="router"),
    "ubiquiti_edgerouter": _spec("Ubiquiti EdgeRouter", "Ubiquiti", ["show configuration commands"], icon="router"),
    "ubiquiti_edgeswitch": _spec("Ubiquiti EdgeSwitch", "Ubiquiti", ["show running-config"], supports_enable=True,
                                 ignore_patterns=_FASTPATH_IGNORE),
    "nokia_sros": _spec("Nokia SR OS", "Nokia", ["admin show configuration"],
                        ignore_patterns=[r"^# (Generated|Finished) "], icon="router"),
    "checkpoint_gaia": _spec("Check Point Gaia", "Check Point", ["show configuration"],
                             ignore_patterns=[r"^# Exported by \S+ on "], icon="firewall"),
    "hillstone_stoneos": _spec("Hillstone StoneOS", "Hillstone", ["show configuration"], icon="firewall"),
    "alcatel_aos": _spec("Alcatel-Lucent OmniSwitch（AOS）", "Alcatel-Lucent", ["show configuration snapshot"]),
    "a10": _spec("A10 ACOS", "A10 Networks", ["show running-config"], supports_enable=True,
                 ignore_patterns=[r"^!Configuration last (updated|saved) at "], icon="server"),
    "netscaler": _spec("Citrix NetScaler（ADC）", "Citrix", ["show ns runningConfig"],
                       ignore_patterns=[r"^# Last modified "], icon="server"),
    "mellanox_mlnxos": _spec("NVIDIA / Mellanox Onyx", "NVIDIA / Mellanox", ["show running-config"],
                             supports_enable=True, ignore_patterns=[r"^## Generated at "]),
    "ruijie_os": _spec("Ruijie", "その他", ["show running-config"], supports_enable=True,
                       ignore_patterns=[r"^Building configuration\.\.\.", r"^Current configuration\s*:\s*\d+ bytes"]),
    "zte_zxros": _spec("ZTE ZXROS", "その他", ["show running-config"], supports_enable=True,
                       ignore_patterns=[r"^Building configuration\.\.\."]),
    "tplink_jetstream": _spec("TP-Link JetStream", "その他", ["show running-config"], supports_enable=True),
    "netgear_prosafe": _spec("NETGEAR ProSAFE", "その他", ["show running-config"], supports_enable=True,
                             ignore_patterns=_FASTPATH_IGNORE),
    "broadcom_icos": _spec("Broadcom ICOS", "その他", ["show running-config"], supports_enable=True,
                           ignore_patterns=_FASTPATH_IGNORE),
    "dlink_ds": _spec("D-Link DGS / DES", "その他", ["show config current_config"]),
    "zyxel_os": _spec("Zyxel", "その他", ["show running-config"]),
    "ipinfusion_ocnos": _spec("IP Infusion OcNOS", "その他", ["show running-config"], supports_enable=True,
                              ignore_patterns=[r"^!Last configuration change at "]),
    "centec_os": _spec("Centec", "その他", ["show running-config"], supports_enable=True),
    "fiberstore_fsos": _spec("FS（FiberStore）", "その他", ["show running-config"], supports_enable=True),
    "eltex": _spec("Eltex", "その他", ["show running-config"]),
}
# Netmiko の device_type を埋める（driver 省略時はキーと同じ）
PLATFORMS = {k: (v if v.driver else replace(v, driver=k)) for k, v in PLATFORMS.items()}

SUPPORTED_PLATFORMS = tuple(PLATFORMS.keys())

# ページャー表示（ページング無効化に失敗したときに出る）
#   Cisco / Arista / NX-OS / FortiOS / AW+: --More--   Huawei / Comware: ---- More ----
#   JunOS: ---(more 45%)---   PAN-OS（less）: lines 1-40   Yamaha: ---つづく---   MikroTik: -- [Q quit|...
PAGER_RE = re.compile(
    r"(?im)(?:^|\s)-{2,}\s*\(?\s*(?:more|つづく)(?:\s+\d+%)?\s*\)?\s*-{2,}|^lines \d+-\d+|-- \[Q quit\|"
)


class PagingNotDisabledError(Exception):
    """ページング（--More--）が無効化されておらず、出力が途中で止まった"""

    def __init__(self, command: str):
        self.command = command
        super().__init__(command)


def _send(conn, command: str, read_timeout: int) -> str:
    """プロンプトに加えてページャー表示も待ち、ページャーが出たら応答待ちを待たずに即エラーにする
    （そのままだとプロンプトが出ないまま応答待ち時間いっぱい待ってタイムアウトする）"""
    prompt = conn.find_prompt()
    # send_command はフラグを渡せないため、ページャー部分はスコープ付きフラグ (?im:...) で埋め込む
    pattern = rf"{re.escape(prompt.strip())}|(?im:{PAGER_RE.pattern.removeprefix('(?im)')})"
    output = conn.send_command(command, expect_string=pattern, read_timeout=read_timeout)
    if PAGER_RE.search(output):
        raise PagingNotDisabledError(command)
    return output


@dataclass
class DeviceConnectionInfo:
    """ORMオブジェクトをセッション外に持ち出さないための接続情報"""

    id: str
    name: str
    hostname: str
    platform: str
    port: int
    username: str
    password: str | None
    enable_secret: str | None
    jump: JumpHostInfo | None = None  # 踏み台経由の場合のみ
    private_key: str | None = None  # SSH 鍵認証（パスワードと併用可）
    key_passphrase: str | None = None
    read_timeout: int | None = None  # 応答待ち時間（秒）。None なら既定値


def effective_read_timeout(device: DeviceConnectionInfo) -> int:
    return device.read_timeout or settings.SSH_READ_TIMEOUT


@dataclass
class CollectResult:
    success: bool
    commit_hash: str | None = None
    added: int = 0
    removed: int = 0
    error: str | None = None
    retryable: bool = False
    first: bool = False  # 初めての取得（変更ではないので通知しない）
    inventory: dict | None = None  # 機器台帳（モデル・シリアル番号など）。読み取れなかった・対象外なら None
    # 適用できずに飛ばした「無視する行」のルール（ignore_rules.Skipped。理由付き）。1 件でもあれば保存しない
    ignore_skipped: list = field(default_factory=list)
    ignore_dropped: tuple[int, int] | None = None  # 無視する行で消した行数と、消す前の行数（警告に使う）
    # 保存し忘れの検出（startup_check.StartupCheck）。収集に成功したときだけ入る（state が None なら対象外・無効）
    startup: Any = None
    unsaved_notify: tuple[int, int] | None = None  # 保存し忘れに変わったとき（追加, 削除の行数）。worker が通知に使う

    def as_dict(self) -> dict:
        return {
            "success": self.success,
            "commit_hash": self.commit_hash,
            "added": self.added,
            "removed": self.removed,
            "error": self.error,
        }


# ---------------------------------------------------------------- Git helpers


def repo_path(device_id: str) -> Path:
    if not DEVICE_ID_RE.match(device_id):
        raise ValueError("invalid device id")
    return Path(settings.GIT_REPO_PATH) / device_id


STALE_LOCK_SEC = 600  # これより古い .git の中のロックファイルは、書いているプロセスが居ない残りとみなす
LOCK_GLOBS = ("index.lock", "config.lock", "HEAD.lock", "packed-refs.lock", "gc.pid.lock", "shallow.lock",
              "objects/info/commit-graph.lock", "refs/**/*.lock", "logs/**/*.lock")


def _gc_alive(gitdir: Path) -> bool:
    """gc.pid（「PID ホスト名」）の gc が、同じホストで生きているか（/proc/<pid> があり、git のプロセスである）

    PID だけで見ると、止めた gc の番号がほかのプロセスに使い回されたときに「生きている」と取り違え、
    残ったロックファイルをいつまでも片付けられない。プロセスの名前（comm）が git で始まることも確かめる。
    """
    try:
        parts = (gitdir / "gc.pid").read_text(encoding="utf-8", errors="replace").split()
        if len(parts) < 2 or parts[1] != socket.gethostname():
            return False
        comm = Path("/proc", str(int(parts[0])), "comm").read_text(encoding="utf-8", errors="replace").strip()
        return comm.startswith("git")
    except (OSError, ValueError):
        return False


def clean_locks(path: Path, force: bool = False) -> list[str]:
    """.git の中のロックファイル・gc.pid の残りを消す。消した相対パスを返す

    収集のロック（netconfig:collect:<機器ID>）を持って呼ぶこと（そのリポジトリに書いているプロセスが居ない前提）。
    force=False: STALE_LOCK_SEC より古いものだけ。force=True: 古さを問わず（自分が止めた gc の残り）。
    .git がシンボリックリンクなら何もしない（リンクの先のロックを消さない）
    """
    gitdir = path / ".git"
    if gitdir.is_symlink() or not gitdir.is_dir():
        return []
    if _gc_alive(gitdir):  # 動いている git gc のロックは、force でも消さない
        return []
    now = time.time()
    removed = []
    cands: list[Path] = []
    for pat in (*LOCK_GLOBS, "gc.pid"):
        cands += list(gitdir.glob(pat))
    for f in cands:
        try:
            if not f.is_file() or f.is_symlink():
                continue
            if force or now - f.stat().st_mtime > STALE_LOCK_SEC:
                f.unlink()
                removed.append(str(f.relative_to(gitdir)))
        except OSError:
            continue
    return removed


def _open_repo(device_id: str) -> git.Repo | None:
    path = repo_path(device_id)
    if not (path / ".git").exists():
        return None
    return git.Repo(path)


def _get_or_init_repo(device_id: str) -> tuple[git.Repo, Path]:
    path = repo_path(device_id)
    path.mkdir(parents=True, exist_ok=True)
    if (path / ".git").exists():
        repo = git.Repo(path)
    else:
        repo = git.Repo.init(path)
    # 設定済みなら書かない（毎回 .git/config.lock を作らない）。違うときだけ書く
    try:
        rd = repo.config_reader("repository")
        same = (rd.get_value("user", "name", None) == "NetConfig System"
                and rd.get_value("user", "email", None) == "netconfig@system.local")
    except Exception:  # noqa: BLE001 - 読めなければ書き直す
        same = False
    if not same:
        with repo.config_writer() as cw:
            cw.set_value("user", "name", "NetConfig System")
            cw.set_value("user", "email", "netconfig@system.local")
    return repo, path / CONFIG_FILENAME


def migrate_legacy_repo(device_id: str, device_name: str) -> bool:
    """機器名ディレクトリで作られた旧リポジトリを device_id ディレクトリへ移動する"""
    base = Path(settings.GIT_REPO_PATH)
    if not device_name or Path(device_name).name != device_name or device_name in (".", ".."):
        return False
    legacy = base / device_name
    if device_name == "_export":  # 外部 Git への書き出し用のリポジトリ（services/git_export.py）
        return False
    new = repo_path(device_id)
    if (legacy / ".git").exists() and not new.exists():
        legacy.rename(new)
        logger.info("Gitリポジトリを移行しました: %s -> %s", legacy, new)
        return True
    return False


def normalize_config(
    text: str, platform: str, extra_ignore: list[str] | None = None, skipped: list | None = None,
    stats: dict | None = None,
) -> str:
    """保存前の整形。機種ごとの置換・除外のあと、画面で設定した無視する行（extra_ignore）を取り除く

    extra_ignore の正規表現は時間切れ付きで当てる（services/ignore_rules.py）。適用できずに飛ばしたものは
    skipped に理由付きで積む。stats を渡すと、無視する行で消した行数（dropped）と消す前の行数（before）を入れる
    """
    spec = PLATFORMS.get(platform)
    patterns = [re.compile(p) for p in (spec.ignore_patterns if spec else [])]
    text = text.replace("\r\n", "\n")
    for pat, repl in (spec.replace_patterns if spec else []):
        text = re.sub(pat, repl, text, flags=re.M)
    lines = [
        line.rstrip()
        for line in text.replace("\r\n", "\n").split("\n")
        if not any(p.match(line) for p in patterns)
    ]
    if extra_ignore:
        from app.services.ignore_rules import drop_lines  # compliance → config_service の循環 import を避ける
        def count(xs: list[str]) -> int:  # 空行は数えない（割合が空行の数で薄まらないように）
            return sum(1 for x in xs if x.strip())
        before = count(lines)
        lines = drop_lines(lines, extra_ignore, skipped)
        if stats is not None:
            stats.update(before=before, dropped=before - count(lines))
    return "\n".join(lines).strip("\n") + "\n"


def count_changes(old: str, new: str) -> tuple[int, int]:
    """unified diff ベースで追加・削除行数を数える（重複行も正しく数える）"""
    added = removed = 0
    # 飛ばす見出し（--- / +++）は先頭の 2 行だけ（「--」「++」で始まる行の削除・追加も「---」「+++」で始まるため）
    for line in islice(difflib.unified_diff(old.splitlines(), new.splitlines(), lineterm="", n=0), 2, None):
        if line.startswith("+"):
            added += 1
        elif line.startswith("-"):
            removed += 1
    return added, removed


def blob_sha(data: bytes) -> str:
    """git の blob のハッシュ（中身を読み出さずに HEAD・index と比べる）"""
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def _ensure_blob(repo: git.Repo, data: bytes) -> None:
    """data の blob が読めることを確かめ、壊れている・無いときは書き直す。書き直しても読めなければ OSError

    git は、同じハッシュのファイルがあると（壊れていても）書き直さないため、壊れたファイルをどけてから書く
    """
    sha = blob_sha(data)

    def readable() -> bool:
        with git.Repo(repo.working_tree_dir) as fresh:  # 開いたままの git のプロセスが覚えている結果を使わない
            try:
                return fresh.odb.stream(bytes.fromhex(sha)).read() == data
            except Exception:  # noqa: BLE001 - 壊れ方によって例外の種類が違う
                return False

    if readable():
        return
    logger.warning("コンフィグ履歴の壊れたオブジェクトを書き直します: %s %s", repo.working_tree_dir, sha)
    f = Path(repo.git_dir, "objects", sha[:2], sha[2:])
    aside = f.with_name(f"tmp_obj_{sha[2:]}")  # 書けなかったら戻す。残っても git が片付ける名前
    had = f.exists()
    if had:
        f.replace(aside)
    try:
        repo.odb.store(IStream("blob", len(data), BytesIO(data)))
        if not readable():
            raise OSError("コンフィグ履歴の壊れたオブジェクトを書き直せませんでした")
    except Exception:
        if had:
            aside.replace(f)
        raise
    aside.unlink(missing_ok=True)


def _head_blob(repo: git.Repo) -> git.Blob | None:
    """最新の世代（HEAD）のコンフィグの blob（中身はまだ読まない）。まだ世代が無ければ None"""
    if not repo.head.is_valid():
        return None
    try:
        return repo.head.commit.tree[CONFIG_FILENAME]
    except KeyError:
        return None


def save_config(device_id: str, config_text: str, triggered_by: str) -> CollectResult:
    # 収集のロックを持って呼ばれる（collect_config_sync ← worker.collect_device_config のみ）。強制終了された収集・gc が
    # 残した古いロックファイルが、次の整理まで収集の保存を失敗させ続けないよう、書き込みの前に片付ける（新しいものは消さない）
    try:
        gone = clean_locks(repo_path(device_id))
        if gone:
            logger.warning("コンフィグ履歴の古いロックファイルを消しました device=%s: %s", device_id, gone)
    except Exception:  # noqa: BLE001 - 掃除の失敗で収集を止めない
        logger.warning("コンフィグ履歴のロックファイルを確かめられませんでした device=%s", device_id, exc_info=True)
    repo, config_file = _get_or_init_repo(device_id)
    # 比べる相手は作業ファイルではなく HEAD（前回、書いたあとコミットの前に失敗していると、作業ファイルだけが新しい）
    data = config_text.encode("utf-8")
    head = _head_blob(repo)
    if head is not None and head.hexsha == blob_sha(data):
        _ensure_blob(repo, data)
        # 検索・コンプライアンスの検査は作業ファイルを読むので、HEAD と違っていれば書き直す
        if not config_file.exists() or config_file.read_bytes() != data:
            config_file.write_bytes(data)
        return CollectResult(success=True)

    current = ""
    if head is not None:
        try:
            current = head.data_stream.read().decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001 - 壊れたオブジェクトの読み取りは、壊れ方によって例外の種類が違う
            # 中身だけが読めない（ディスクの障害など）。収集を失敗させ続けず、今の世代の続きに新しい世代を保存する。
            # 変更行数は、ふだんは HEAD と同じ内容の作業ファイルと比べて数える
            logger.warning("最新の世代の中身を読めないため、新しい世代を保存します device=%s commit=%s", device_id,
                           repo.head.commit.hexsha, exc_info=True)
            if config_file.exists():
                current = config_file.read_bytes().decode("utf-8", errors="replace")
    added, removed = count_changes(current, config_text)
    config_file.write_text(config_text, encoding="utf-8")
    repo.index.add([CONFIG_FILENAME])
    _ensure_blob(repo, data)  # 以前の世代と同じ内容に戻ったとき、その世代の壊れたファイルを使い回さない
    ts = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    commit = repo.index.commit(f"Collect ({triggered_by}) {ts}  +{added} -{removed}")
    return CollectResult(success=True, commit_hash=commit.hexsha, added=added, removed=removed, first=head is None)


# ---------------------------------------------------------------- Collect


def _gather_inventory(conn, device: DeviceConnectionInfo, read_timeout: int) -> dict | None:
    """コンフィグの取得後に、同じセッションで機器台帳を読み取る。失敗しても収集は失敗にしない"""
    if not settings.INVENTORY_ENABLED or not inventory.supported(device.platform):
        return None
    timeout = min(read_timeout, settings.INVENTORY_TIMEOUT)
    try:
        return inventory.gather(device.platform, lambda cmd: _send(conn, cmd, timeout))
    except Exception as e:  # noqa: BLE001 - 台帳は付加情報。コンフィグは取得済みなので収集は成功として扱う
        logger.warning("機器台帳を取得できませんでした: %s (%s: %s)", device.name, type(e).__name__, e)
        return None


def _gather_startup(conn, device: DeviceConnectionInfo, spec: PlatformSpec, read_timeout: int) -> str | None:
    """コンフィグの取得後に、同じセッションで startup-config を読み取る（保存し忘れの検出用）。

    対象外の機種・無効のときは何も送らない。失敗しても収集は失敗にしない（None を返し、状態は unknown になる）
    """
    if not settings.STARTUP_CHECK_ENABLED or not spec.startup_command:
        return None
    timeout = min(read_timeout, settings.STARTUP_CHECK_TIMEOUT)
    try:
        return _send(conn, spec.startup_command, timeout)
    except Exception as e:  # noqa: BLE001 - startup は付加情報。running は取得済みなので収集は成功として扱う
        logger.warning("startup-config を取得できませんでした: %s (%s: %s)", device.name, type(e).__name__, e)
        return None


def fetch_config(device: DeviceConnectionInfo) -> tuple[str, dict | None, str | None]:
    """機器に接続してコンフィグを取得する（生の出力。normalize_config の前）。

    あわせて機器台帳と startup-config（対象の機種だけ）も同じ接続で読み取る。どちらも読めなければ None
    """
    def work(conn, spec: PlatformSpec, read_timeout: int) -> tuple[str, dict | None, str | None]:
        output = []
        for cmd in spec.commands:
            output.append(_send(conn, cmd, read_timeout))
        if spec.config_mode_commands:
            conn.config_mode()
            try:
                for cmd in spec.config_mode_commands:
                    output.append(_send(conn, cmd, read_timeout))
            finally:
                conn.exit_config_mode()
        facts = _gather_inventory(conn, device, read_timeout)
        # startup は最後に読む（読めずに応答が乱れても、コンフィグと台帳には影響しない）
        return "\n".join(output), facts, _gather_startup(conn, device, spec, read_timeout)

    return _with_session(device, work)


def run_commands(device: DeviceConnectionInfo, commands: list[str]) -> list[str]:
    """機器に接続して運用コマンドを実行し、それぞれの出力を返す（モニタリングのヒット数取得など）

    収集用の準備コマンド（prep_commands）は実行しない
    """
    return _with_session(device, lambda conn, spec, rt: [_send(conn, c, rt) for c in commands], prep=False)


def _with_session(device: DeviceConnectionInfo, work, prep: bool = True):
    """接続（踏み台・鍵認証・ホスト鍵検証・enable）してから work(conn, spec, read_timeout) を実行し、必ず切断する"""
    spec = PLATFORMS.get(device.platform)
    if spec is None:
        raise ValueError(f"未対応のプラットフォームです: {device.platform}")

    read_timeout = effective_read_timeout(device)
    params = {
        "device_type": spec.device_type,
        "host": device.hostname,
        "port": device.port,
        "username": device.username,
        "password": device.password or "",
        "conn_timeout": settings.SSH_TIMEOUT,  # TCP 接続
        "banner_timeout": settings.SSH_TIMEOUT,  # SSH バナー受信
        "auth_timeout": settings.SSH_AUTH_TIMEOUT,
        # 踏み台経由の機器は known_hosts を Netmiko に読ませず、HostKeyPolicy.prepare で踏み台ごとの記録だけを入れる
        "alt_host_keys": not device.jump,
        "alt_key_file": settings.SSH_KNOWN_HOSTS,
        "auto_connect": False,
    }
    if spec.slow_device or device.read_timeout:
        # Netmiko はログイン直後のプロンプト待ちなどを 10〜20 秒固定で待つため、応答の遅い機器では
        # タイムアウトする。すべての読み取り待ちを応答待ち時間で上書きし、高速モードも無効にする
        # （待ち時間は上限であり、応答が来ればすぐ次へ進む）
        params["read_timeout_override"] = read_timeout
        params["fast_cli"] = False
    if device.enable_secret:
        params["secret"] = device.enable_secret
    if device.private_key:
        # 鍵とパスワードの両方がある場合、Paramiko は鍵 → パスワードの順に試す
        params["pkey"] = load_private_key(device.private_key, device.key_passphrase)
        params["allow_agent"] = False

    jump_client = None
    if device.jump:
        # 踏み台へ接続し、機器宛てのチャネルを Netmiko のソケットとして使う
        jump_client = connect_jump(device.jump)
        try:
            params["sock"] = open_tunnel(jump_client, device.jump.name, device.hostname, device.port)
        except Exception:
            jump_client.close()
            raise

    conn = ConnectHandler(**params)
    # Netmiko 既定の AutoAddPolicy を known_hosts 検証ポリシーに差し替えてから接続する
    policy = HostKeyPolicy(device.jump.scope if device.jump else None,
                           {"target": "device", "device_id": device.id, "device_name": device.name,
                            "via": device.jump.name if device.jump else None})
    conn.key_policy = policy
    if device.jump:
        build = conn._build_ssh_client

        def _build_with_jump_keys():  # SSHClient を作った直後（接続の前）に、比べる鍵を入れる
            client = build()
            policy.prepare(client, device.hostname, device.port)
            return client

        conn._build_ssh_client = _build_with_jump_keys
    if device.private_key and device.platform.startswith("paloalto"):
        # PAN-OS ドライバは use_keys=False だとキーボード対話認証（パスワード）専用のクライアントを使い、
        # 鍵を無視する。生成時に use_keys=True を渡すと鍵ファイルの存在を要求されるため（秘密鍵は
        # ディスクに書き出さない）、生成後に切り替えて標準の SSHClient（pkey を使う）にする
        conn.use_keys = True
    try:
        conn._open()
        if getattr(conn, "remote_conn_pre", None) is not None:
            policy.after_connect(conn.remote_conn_pre)
        if spec.supports_enable and (device.enable_secret or spec.auto_enable):
            conn.enable()
        if prep:
            for cmd in spec.prep_commands:
                _send(conn, cmd, read_timeout)
        return work(conn, spec, read_timeout)
    finally:
        try:
            conn.disconnect()
        except Exception:  # noqa: BLE001 - 切断失敗は無視してよい
            pass
        if jump_client is not None:
            jump_client.close()


def _host_key_error(e: BaseException) -> BaseException | None:
    """Netmiko は Paramiko のホスト鍵エラーを NetmikoTimeoutException で包むため、原因を辿る"""
    seen = set()
    while e is not None and id(e) not in seen:
        if isinstance(e, (BadHostKeyException, UnknownHostKeyError)):
            return e
        seen.add(id(e))
        e = e.__cause__ or e.__context__
    return None


def describe_failure(e: BaseException, device: DeviceConnectionInfo) -> tuple[str, bool]:
    """接続・コマンド実行の失敗を、画面に出す説明と「再試行で直る見込みがあるか」にする"""
    if isinstance(e, SoftTimeLimitExceeded):
        # worker のタスクの時間の上限（worker.py の soft_time_limit）。同じ処理をやり直しても長さは変わらない
        return "処理の時間の上限を超えたため中断しました（応答待ち時間・コマンドの数を見直してください）", False
    if isinstance(e, JumpHostError):
        return str(e), e.retryable
    if isinstance(e, PrivateKeyError):
        return f"機器の秘密鍵: {e}", False
    if isinstance(e, PagingNotDisabledError):
        # 権限不足などでページング無効化コマンドが効いていない。リトライしても解決しない
        return (f"「{e.command}」の出力が --More-- 等で止まりました。ページングを無効化できていません"
                "（ログインユーザーの権限で terminal length 0 / screen-length 等が実行できるか確認してください）"), False
    if isinstance(e, NetmikoAuthenticationException):
        return "認証失敗" + ("（機器）" if device.jump else ""), False
    hk = _host_key_error(e)
    if hk is not None:
        # 鍵不一致・未登録はリトライしても解決しない
        return describe_ssh_error(hk), False
    if isinstance(e, ReadTimeout):
        spec = PLATFORMS.get(device.platform)
        if device.read_timeout or (spec and spec.slow_device):
            return (f"機器の応答待ちがタイムアウトしました（{effective_read_timeout(device)}秒）。"
                    "応答が遅い機器の場合はデバイス設定の「応答待ち時間」を延ばしてください"), True
        return ("機器の応答待ちがタイムアウトしました。"
                "応答が遅い機器の場合はデバイス設定の「応答待ち時間」を指定してください"), True
    if isinstance(e, NetmikoTimeoutException):
        return "タイムアウトまたは接続不可", True
    if isinstance(e, ValueError):
        return str(e), False
    logger.exception("機器の操作に失敗: %s", device.name)
    return describe_ssh_error(e), True


# コンフィグの代わりに返ってきた、機器のエラー文の形（権限不足・Enable なし・コマンドの認可の失敗など）。行の先頭にだけ当てる
_ERROR_OUTPUT_RE = re.compile(
    r"%|error:|(error:?\s*)?(command )?authorization failed|(error:?\s*)?(invalid (input|command)|"
    r"(unknown|unrecognized|incomplete|ambiguous) command|permission denied|access denied|"
    r"insufficient privilege|invalid syntax|command fail(ed)?\b|unknown action|bad command name|"
    r"((this command is|you are) )?not authorized|cannot execute command)",
    re.IGNORECASE,
)
MIN_CONFIG_LINES = 5  # 行数がこれより少なく、かつエラー文の形のときだけ失敗にする（短いだけのコンフィグは保存する）


def error_output(config_text: str) -> str | None:
    """整形後のコンフィグが機器のエラー文なら、その 1 行を返す。コンフィグなら None"""
    lines = [ln.strip() for ln in config_text.splitlines() if ln.strip()]
    if len(lines) >= MIN_CONFIG_LINES:
        return None
    # Cisco は、エラー文の前に、誤りの位置を示す「^」だけの行を出す
    first = next((ln for ln in lines if ln != "^"), "")
    return first if _ERROR_OUTPUT_RE.match(first) else None


def _check_startup(device: DeviceConnectionInfo, raw: str, startup_raw: str | None, extra_ignore: list[str] | None):
    """running と startup を比べる。対象外・無効なら state=None。比べられなくても収集は失敗にしない"""
    from app.services import startup_check  # startup_check → config_service の循環 import を避ける
    if not startup_check.enabled_for(device.platform):
        return startup_check.StartupCheck(None)
    return startup_check.compare(raw, startup_raw, device.platform, extra_ignore)


def collect_config_sync(
    device: DeviceConnectionInfo, triggered_by: str = "manual", extra_ignore: list[str] | None = None,
) -> CollectResult:
    """同期的にコンフィグを収集する（Celeryワーカーから呼び出す）

    extra_ignore: 画面で設定した「無視する行」の正規表現（機種のもの＋機器のもの）
    """
    try:
        raw, facts, startup_raw = fetch_config(device)
    except Exception as e:  # noqa: BLE001
        msg, retryable = describe_failure(e, device)
        return CollectResult(success=False, error=msg, retryable=retryable)

    skipped: list = []
    stats: dict = {}
    config_text = normalize_config(raw, device.platform, extra_ignore, skipped, stats)
    if skipped:
        # 飛ばしたルールがあるまま保存すると、消える回と消えない回が混ざって偽の変更になる。保存せずに失敗にする。
        # 再試行するのは、やり直して直りうるもの（時間切れ・重さを確かめられなかった。機器や worker の負荷で一時的に
        # 起きることもある）があるときだけ。正規表現そのものが不正・重すぎるものは、やり直しても同じなので再試行しない
        from app.services.ignore_rules import SKIP_TIMEOUT, SKIP_UNAVAILABLE, skipped_message
        retryable = any(sk.reason in (SKIP_TIMEOUT, SKIP_UNAVAILABLE) for sk in skipped)
        return CollectResult(success=False, error=skipped_message(skipped), retryable=retryable, ignore_skipped=skipped)
    if not config_text.strip():
        return CollectResult(success=False, error="取得したコンフィグが空でした")
    if refused := error_output(config_text):
        # 保存すると、全行を削除した変更として世代・通知・検査に出る。やり直しても同じなので再試行しない
        return CollectResult(success=False, error=(
            f"機器がコンフィグの表示を受け付けなかったため、保存しませんでした（機器の応答: {refused[:100]}）。"
            "ログインユーザーの権限（コマンドの認可）と、Enable パスワードの設定を確認してください"))

    try:
        result = save_config(device.id, config_text, triggered_by)
        result.inventory = facts
        if stats.get("dropped"):
            result.ignore_dropped = (stats["dropped"], stats["before"])
    except Exception as e:  # noqa: BLE001
        logger.exception("Gitへの保存に失敗: %s", device.name)
        return CollectResult(success=False, error=f"保存に失敗しました: {type(e).__name__}")
    # 保存し忘れの検出は付加情報。失敗しても「保存に失敗」にせず、状態を不明にする
    try:
        result.startup = _check_startup(device, raw, startup_raw, extra_ignore)
    except Exception as e:  # noqa: BLE001
        logger.warning("保存し忘れの検出に失敗しました: %s (%s: %s)", device.name, type(e).__name__, e)
        from app.services import startup_check
        result.startup = startup_check.StartupCheck(startup_check.UNKNOWN, reason="検出に失敗しました")
    return result


# ---------------------------------------------------------------- Read


def get_config_history(device_id: str, limit: int = 50) -> list[dict]:
    repo = _open_repo(device_id)
    if repo is None:
        return []
    try:
        commits = list(repo.iter_commits(max_count=limit))
    except (ValueError, git.GitCommandError):  # コミットが1件も無いリポジトリ
        return []
    return [
        {
            "hash": c.hexsha[:8],
            "full_hash": c.hexsha,
            "message": c.message.strip(),
            # タイムゾーン付きで返す（ブラウザ側でローカル時刻に正しく変換される）
            "date": datetime.fromtimestamp(c.committed_date, tz=UTC).isoformat(),
            "author": c.author.name,
            "is_first": not c.parents,  # 最初の世代（初回の収集）。変更の確認の対象外
        }
        for c in commits
    ]


def _check_hash(h: str) -> None:
    # "--output=..." 等をgitのオプションとして解釈させないため、16進文字列のみ許可
    if not COMMIT_HASH_RE.match(h):
        raise ValueError("invalid commit hash")


def get_config_diff(device_id: str, hash_a: str, hash_b: str) -> str | None:
    """差分を返す。リポジトリやコミットが無い場合は None"""
    _check_hash(hash_a)
    _check_hash(hash_b)
    repo = _open_repo(device_id)
    if repo is None:
        return None
    try:
        return repo.git.diff(hash_a, hash_b, "--", CONFIG_FILENAME)
    except git.GitCommandError:
        return None


def get_config_content(device_id: str, commit_hash: str) -> str | None:
    """指定コミット時点のコンフィグ。存在しない場合は None（空ファイルは "" を返す）"""
    _check_hash(commit_hash)
    repo = _open_repo(device_id)
    if repo is None:
        return None
    try:
        blob = repo.commit(commit_hash).tree[CONFIG_FILENAME]
    except (KeyError, ValueError, git.BadName, git.GitCommandError):
        return None
    return blob.data_stream.read().decode("utf-8", errors="replace")


def get_config_version(device_id: str, commit_hash: str | None = None) -> dict | None:
    """指定した世代（省略時は最新）のコンフィグと世代の情報。リポジトリ・世代が無い場合は None"""
    if commit_hash is not None:
        _check_hash(commit_hash)
    repo = _open_repo(device_id)
    if repo is None:
        return None
    try:
        commit = repo.commit(commit_hash) if commit_hash else repo.head.commit
        blob = commit.tree[CONFIG_FILENAME]
    except (KeyError, ValueError, AttributeError, git.BadName, git.BadObject, git.GitCommandError):
        return None
    return {
        "hash": commit.hexsha[:8],
        "full_hash": commit.hexsha,
        "date": datetime.fromtimestamp(commit.committed_date, tz=UTC).isoformat(),
        "content": blob.data_stream.read().decode("utf-8", errors="replace"),
    }


def head_commit_hash(device_id: str) -> str | None:
    """最新の世代（HEAD）の 40 桁のハッシュ。本文は読まない。リポジトリ・世代が無ければ None"""
    repo = _open_repo(device_id)
    if repo is None:
        return None
    try:
        return repo.head.commit.hexsha
    except (ValueError, AttributeError, git.BadName, git.BadObject, git.GitCommandError):
        return None


_COLLECT_MESSAGE_RE = re.compile(r"^Collect \((.*)\) \S+ +\+(\d+) -(\d+)$")  # save_config のコミットメッセージ


def head_commit_record(device_id: str) -> dict | None:
    """最新の世代（HEAD）の、世代の行（config_snapshots）に入れる値。読めない・収集のコミットでなければ None

    コミットのあと DB への保存に失敗して行が無いときに、次の収集で補うのに使う
    """
    repo = _open_repo(device_id)
    if repo is None:
        return None
    try:
        commit = repo.head.commit
        m = _COLLECT_MESSAGE_RE.match(commit.message.strip())
        first, date = not commit.parents, commit.committed_date
    except (ValueError, AttributeError, git.BadName, git.BadObject, git.GitCommandError):
        return None
    if m is None:
        return None
    return {"commit_hash": commit.hexsha, "triggered_by": m[1], "added": int(m[2]), "removed": int(m[3]), "first": first,
            "collected_at": datetime.fromtimestamp(date, tz=UTC).replace(tzinfo=None)}


def resolve_commit_info(device_id: str, commit_hash: str) -> tuple[str, bool] | None:
    """短縮ハッシュを完全な 40 桁にし、最初の世代（親のコミットが無い）かどうかも返す。その機器の世代でなければ None

    コンフィグの本文は読まない（一括で多数の世代を調べるため）
    """
    _check_hash(commit_hash)
    repo = _open_repo(device_id)
    if repo is None:
        return None
    try:
        commit = repo.commit(commit_hash)
        return commit.hexsha, not commit.parents
    except (ValueError, AttributeError, git.BadName, git.BadObject, git.GitCommandError):
        return None


# 機器 ID → 最初のコミット（初回の収集）のハッシュ。最初のコミットは変わらないのでプロセス内に覚える
_FIRST_COMMITS: dict[str, str] = {}
_FIRST_COMMITS_MAX = 5000


def peek_first_commit(device_id: str) -> str | None:
    """覚えている最初のコミット。Git は読まない"""
    return _FIRST_COMMITS.get(device_id)


def first_commit_hash(device_id: str) -> str | None:
    """機器の最初のコミット（親の無いコミット）のハッシュ。リポジトリ・コミットが無ければ None（その場合は覚えない）"""
    cached = _FIRST_COMMITS.get(device_id)
    if cached:
        return cached
    repo = _open_repo(device_id)
    if repo is None:
        return None
    try:
        roots = repo.git.rev_list("--max-parents=0", "HEAD").split()
    except (ValueError, git.GitCommandError):  # コミットが 1 件も無いリポジトリ
        return None
    if not roots:
        return None
    if len(_FIRST_COMMITS) >= _FIRST_COMMITS_MAX:
        _FIRST_COMMITS.pop(next(iter(_FIRST_COMMITS)))
    _FIRST_COMMITS[device_id] = roots[-1]  # 新しい順に並ぶので、最後が最も古い
    return roots[-1]


def has_config(device_id: str) -> bool:
    """1 世代でもコンフィグを保存しているか"""
    return bool(get_config_history(device_id, 1))


MAX_COMPARE_LINES = 50_000  # 比較できるコンフィグの行数（片方あたり）
MAX_DIFF_LINES = 20_000  # 返す差分の行数（超えた分は切り捨てて truncated を付ける）


def _diff_label(label: str) -> str:
    # 差分の見出し行が崩れないよう、改行・タブは空白にする（difflib はタブを日時の区切りに使う）
    return re.sub(r"[\r\n\t]+", " ", label)


def compare_texts(text_a: str, text_b: str, label_a: str, label_b: str) -> tuple[str, bool]:
    """2 つのコンフィグの差分（unified diff）と、行数の上限で切り捨てたかを返す。別の機器どうしの比較に使う"""
    lines = difflib.unified_diff(
        text_a.splitlines(), text_b.splitlines(), fromfile=_diff_label(label_a), tofile=_diff_label(label_b), lineterm=""
    )
    out: list[str] = []
    for line in lines:
        if len(out) >= MAX_DIFF_LINES:
            return "\n".join(out), True
        out.append(line)
    return "\n".join(out), False


def resolve_commit(device_id: str, commit_hash: str) -> str | None:
    """短縮ハッシュを完全な 40 桁にする。その機器の世代でなければ None"""
    version = get_config_version(device_id, commit_hash)
    return version["full_hash"] if version else None
