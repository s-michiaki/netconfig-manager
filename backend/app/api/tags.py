"""設定からの参照だけで残っているタグの管理（管理者のみ。12/14 のレビュー）

タグの一覧・名前の変更・まとめての付け外しは api/devices.py（/api/devices/tags）。ここは、どの機器にも付いていないが、
メンテナンス時間帯・スケジュール・通知設定の対象として参照されているタグの、参照元の確認と削除だけを置く。
- 参照元はほかの利用者の通知設定を含むので、管理者（USER_ADMIN）だけが見られる（種類ごとの件数だけ。だれの設定かは返さない）
- 削除すると、参照している設定の対象から外れる（その設定のほかの対象はそのまま）。監査ログ device.tag_delete
- ログインのセッションからだけ（API トークンでは使えない。token_policy の一覧に無い）
"""
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require, require_session
from app.core.database import get_db
from app.core.permissions import Perm
from app.services import device_tags
from app.services.audit import Audit, get_audit

router = APIRouter(dependencies=[Depends(require(Perm.USER_ADMIN)), Depends(require_session)])


class TagRefs(BaseModel):
    maintenance: int = 0  # メンテナンス時間帯
    schedule: int = 0  # スケジュール
    notification: int = 0  # 通知設定（利用者・ユーザーグループ）


class UnattachedTag(BaseModel):
    id: str
    name: str
    refs: TagRefs


@router.get("/unattached", response_model=list[UnattachedTag])
async def list_unattached(db: AsyncSession = Depends(get_db)):
    """どの機器にも付いていないが、設定から参照されているタグと、参照元の種類ごとの件数（名前の順）"""
    return await device_tags.unattached_tags(db)


@router.delete("/{tag_id}", status_code=status.HTTP_200_OK)
async def delete_unattached(tag_id: str, db: AsyncSession = Depends(get_db), audit: Audit = Depends(get_audit)):
    """設定からの参照だけで残っているタグを消す（参照している設定の対象から外す）。機器に付いているタグは 409"""
    await device_tags.lock_tag_writes(db)
    try:
        result = await device_tags.delete_unattached_tag(db, tag_id)
    except device_tags.TagNotFound as e:
        await db.rollback()
        raise HTTPException(status_code=404, detail="タグが見つかりません") from e
    except device_tags.TagInUse as e:
        await db.rollback()
        raise HTTPException(status_code=409, detail="機器に付いているタグは消せません（機器から外すと自動で消えます）") from e
    audit("device.tag_delete", target_type="tag", target_id=tag_id, target_name=result["name"], detail=result["refs"])
    await db.commit()
    return {"ok": True, "name": result["name"], "refs": result["refs"]}
