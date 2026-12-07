"""SSH ホスト鍵（known_hosts）の管理 API（管理者のみ。API トークンでは使えない）

機器を交換したときなど、記録済みの鍵と一致しなくなった機器の行を、サーバーでファイルを直さずに消せるようにする。
- 一覧: known_hosts の各行（名前ごと）。ホスト・ポート・鍵の種類・指紋（SHA256）・対応する機器 / 踏み台の名前。
  鍵の本文は返さない。
  ハッシュ化された行は種類と指紋だけ。読めない行は飛ばして件数（skipped）だけ返す
- 削除: ホスト・ポート（踏み台ごとの記録なら踏み台の ID）・鍵の種類（省略時は全種類）を指定して消す。監査ログに指紋を残す。
  踏み台ごとの記録を消すときは、使われていなければ同じホストの以前の版の記録（踏み台の区別なし）も消す（legacy）。
  paramiko は記録済みの種類を優先して鍵を取り決めるので、機器の交換では全種類を消す（1 種類だけでは直らない）
  消すと、次の接続で tofu なら新しい鍵を登録し直す。strict では次の接続が「未登録」で失敗する（別に登録が要る）
ファイルの読み書きは core/ssh_hostkeys.py（追記と同じロック。一時ファイルへの置き換え）。DB は変えない
"""
import logging
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, StringConstraints
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require
from app.core import ssh_hostkeys
from app.core.config import settings
from app.core.database import get_db
from app.core.permissions import Perm
from app.models.device import Device, JumpHost
from app.services.audit import Audit, get_audit

logger = logging.getLogger(__name__)
router = APIRouter(dependencies=[Depends(require(Perm.HOSTKEY_ADMIN))])

# 空白・制御文字と、known_hosts の名前の書き方に使う記号（, # | [ ] /）は受け付けない
_HOST_RE = r"^[^\s,#|\[\]/\x00-\x1f\x7f-\x9f]+$"
Host = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=256, pattern=_HOST_RE)]
KeyType = Annotated[str, StringConstraints(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9@._+-]+$")]
JumpId = Annotated[str, StringConstraints(min_length=1, max_length=36, pattern=r"^[^\s/]+$")]


def _next_connection_note(policy: str) -> str:
    if policy == "strict":
        return ("strict のため、次の接続は「未登録のホスト鍵」で失敗します。"
                "機器の新しい鍵を known_hosts に登録してから接続してください")
    return "次の接続で、機器が示す新しい鍵をそのまま登録します（TOFU）。登録した指紋はアクティビティ・監査ログで確かめてください"


class Target(BaseModel):
    type: str  # device / jump_host
    id: str
    name: str
    # 以前の版の記録（踏み台の区別なし）を、踏み台経由で使っている機器（踏み台ごとの記録が無いとき、この記録と比べる）
    legacy: bool = False
    jump_id: str | None = None  # 踏み台経由の機器なら、その踏み台
    jump_name: str | None = None
    active: bool = True  # 機器の有効・無効（踏み台は常に True）


class Entry(BaseModel):
    line: int  # ファイルの何行目か（同じ行に名前が複数あれば同じ番号）
    pos: int  # 行の中の何番目の名前か（line と組で一意）
    name: str | None  # 記録の名前（ハッシュ化された行は None）
    hashed: bool
    jump_id: str | None  # 踏み台ごとの記録なら、その踏み台の ID
    jump_name: str | None  # その踏み台の名前（踏み台が削除済みなら None）
    host: str | None
    port: int | None
    key_type: str
    fingerprint: str
    targets: list[Target]  # ホスト・ポート（と踏み台）が一致する登録機器・踏み台
    target_name: str | None  # targets の名前を「・」でつないだもの（引き継ぎ元はそれと分かる表記。無ければ None）


class EntryList(BaseModel):
    items: list[Entry]
    skipped: int  # 読めずに飛ばした行の数
    markers: int  # @cert-authority・@revoked の行の数（表示・削除の対象外。そのまま残す）
    # UTF-8 として読めない行の数。1 行でもあると paramiko はファイル全体を読めず、すべての SSH 接続が失敗する
    non_utf8: int
    policy: str  # SSH_HOST_KEY_POLICY（tofu / strict）
    note: str  # 削除したあとの次の接続がどうなるか


class Removed(BaseModel):
    name: str | None
    hashed: bool
    legacy: bool  # 踏み台ごとの記録と一緒に消した、以前の版の記録
    key_type: str
    fingerprint: str


class RemoveResult(BaseModel):
    removed: list[Removed]
    # 以前の版の記録を、直接つなぐ機器・踏み台そのものが使っているため消さなかったときの、その名前
    legacy_kept_for: list[str]
    policy: str
    message: str


def _printable(v: str | None) -> str | None:
    return None if v is None else v.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def _label(t: Target) -> str:
    if t.legacy:
        return f"{t.name}（踏み台「{t.jump_name or '削除済み'}」経由・以前の版の記録の引き継ぎ元）"
    return t.name


def _kept_label(t: Target) -> str:
    """以前の版の記録を残した理由の利用者の表記"""
    label = f"{t.name}（踏み台「{t.jump_name or '削除済み'}」経由・引き継ぎ前）" if t.legacy else t.name
    return label + ("（無効）" if not t.active else "")


def _has_scoped(items: list[dict], jump_id: str, host: str, port: int) -> bool:
    """その踏み台ごとの記録（ハッシュ化されたものを含む）が known_hosts にあるか"""
    return any((not e["hashed"] and (e["jump_id"], e["host"], e["port"]) == (jump_id, host, port))
               or (e["hashed"] and ssh_hostkeys.hashed_name_matches(e["hashed_name"], host, port, jump_id))
               for e in items)


async def _targets(db: AsyncSession, items: list[dict]) -> tuple[dict[str, str], dict[tuple, list[Target]]]:
    """(踏み台の ID → 名前, (踏み台の ID or None, ホスト, ポート) → 一致する機器・踏み台の一覧)

    以前の版の記録（区別なし）には、自分の踏み台ごとの記録をまだ持たない踏み台経由の機器も legacy=True で結び付ける
    （その機器はこの記録と比べる。ssh_hostkeys.HostKeyPolicy.prepare）。自分の記録を持つ機器はもう比べないので付けない
    """
    jumps = (await db.execute(select(JumpHost.id, JumpHost.name, JumpHost.hostname, JumpHost.port))).all()
    devices = (await db.execute(select(Device.id, Device.name, Device.hostname, Device.port, Device.jump_host_id,
                                       Device.is_active).order_by(Device.name))).all()
    jump_names = {j.id: j.name for j in jumps}
    by_key: dict[tuple, list[Target]] = {}
    legacy: list[tuple] = []
    for d in devices:
        port = d.port or 22
        t = Target(type="device", id=d.id, name=d.name, jump_id=d.jump_host_id, jump_name=jump_names.get(d.jump_host_id or ""),
                   active=d.is_active is not False)
        # 踏み台を使う機器は踏み台ごとの記録、使わない機器は区別なしの記録に対応する
        by_key.setdefault((d.jump_host_id, d.hostname, port), []).append(t)
        if d.jump_host_id and not _has_scoped(items, d.jump_host_id, d.hostname, port):
            legacy.append(((None, d.hostname, port), t.model_copy(update={"legacy": True})))
    for j in jumps:
        # 踏み台そのものは直接つなぐので、区別なしの記録
        by_key.setdefault((None, j.hostname, j.port or 22), []).append(Target(type="jump_host", id=j.id, name=j.name))
    for key, t in legacy:  # 直接の利用者のあとに並べる
        by_key.setdefault(key, []).append(t)
    return jump_names, by_key


@router.get("/", response_model=EntryList)
async def list_hostkeys(db: AsyncSession = Depends(get_db)):
    listing = await run_in_threadpool(ssh_hostkeys.list_entries)
    jump_names, by_key = await _targets(db, listing.items)
    out = []
    for e in listing.items:
        targets = [] if e["hashed"] else by_key.get((e["jump_id"], e["host"], e["port"]), [])
        # UTF-8 でない名前（読み込みで代わりの文字にした部分）は、表示用に置き換え文字にする（JSON にできないため）
        e = {**e, **{k: _printable(e[k]) for k in ("name", "host", "jump_id")}}
        out.append(Entry(**e, jump_name=jump_names.get(e["jump_id"] or ""), targets=targets,
                         target_name="・".join(_label(t) for t in targets) or None))
    policy = settings.SSH_HOST_KEY_POLICY
    return EntryList(items=out, skipped=listing.skipped, markers=listing.markers, non_utf8=listing.non_utf8, policy=policy,
                     note=_next_connection_note(policy))


@router.delete("/", response_model=RemoveResult)
async def delete_hostkeys(
    host: Host,
    port: Annotated[int, Query(ge=1, le=65535)] = 22,
    key_type: KeyType | None = None,
    jump_id: JumpId | None = None,
    legacy: bool = True,
    db: AsyncSession = Depends(get_db),
    audit: Audit = Depends(get_audit),
):
    """ホスト・ポート（踏み台ごとの記録なら jump_id）・鍵の種類（省略時は全種類）の行を消す。

    legacy（既定 true。jump_id があるときだけ）: 同じホスト・ポートの以前の版の記録（踏み台の区別なし）も消す。
    踏み台ごとの記録を消しても、以前の版の記録が残っていると次の接続はそれと比べる（古い鍵のまま）ため。
    ただし、その記録に頼る利用者がほかにいれば消さず、legacy_kept_for に名前を返す。頼る利用者は、直接つなぐ機器・
    踏み台そのものと、別の踏み台を経由し、自分の踏み台ごとの記録をまだ持たない機器（引き継ぎ前。消すと次の接続で
    検証なしに新しい鍵を受け入れてしまう）
    """
    items = (await run_in_threadpool(ssh_hostkeys.list_entries)).items
    jump_names, by_key = await _targets(db, items)
    kept: list[str] = []
    if jump_id and legacy:
        users = [_kept_label(t) for t in by_key.get((None, host, port), []) if not t.legacy or t.jump_id != jump_id]
        if users:
            exists = any((key_type is None or e["key_type"] == key_type)
                         and ((not e["hashed"] and (e["jump_id"], e["host"], e["port"]) == (None, host, port))
                              or (e["hashed"] and ssh_hostkeys.hashed_name_matches(e["hashed_name"], host, port)))
                         for e in items)
            if exists:
                kept = users  # 以前の版の記録があり、ほかの利用者が頼っている
            legacy = False
    removed = await run_in_threadpool(ssh_hostkeys.remove_entries, host, port, key_type, jump_id, bool(jump_id and legacy))
    if not removed:
        raise HTTPException(status_code=404, detail="該当する SSH ホスト鍵の記録がありません")
    targets = by_key.get((jump_id, host, port), [])
    policy = settings.SSH_HOST_KEY_POLICY
    name = ssh_hostkeys.host_key_name(host, port)
    first = targets[0] if targets else None
    gone = [{"name": r["name"] or "（ハッシュ化された行）", "key_type": r["key_type"], "fingerprint": r["fingerprint"],
             **({"legacy": True} if r["legacy"] else {})} for r in removed]
    audit("ssh.hostkey_deleted", target_type=first.type if first else "hostkey", target_id=first.id if first else None,
          target_name=(first.name if first else name)[:200],
          detail={"host": host, "port": port, "jump_id": jump_id, "jump_name": jump_names.get(jump_id or ""),
                  "key_type": key_type or "（すべての種類）", "policy": policy, "removed": gone,
                  **({"legacy_kept_for": kept} if kept else {})})
    username = audit.user.username  # commit に失敗した（rollback された）あとに ORM の属性を読まないよう、先に取る
    try:
        await db.commit()
    except Exception:
        # ファイルはもう書き換えてある。監査ログが残らないので、アプリのログに残す
        logger.error("SSH ホスト鍵の削除の監査ログを保存できませんでした: 利用者=%s ホスト=%s ポート=%s 踏み台=%s 削除=%s",
                     username, host, port, jump_id, gone, exc_info=True)
        raise
    message = f"{len(removed)} 件の記録を削除しました。"
    if kept:
        message += (f"以前の版の記録（{name}）は {'・'.join(kept)} が使っているため残しました。"
                    "残っている間は、自分の踏み台ごとの記録が無い踏み台経由の接続もその記録と比べます。")
    if key_type:
        message += "ほかの種類の鍵が残っている間は、鍵が変わった機器には接続できません。"
    return RemoveResult(removed=[Removed(**r) for r in removed], legacy_kept_for=kept, policy=policy,
                        message=message + _next_connection_note(policy))
