"""外部の監視システム向けの出力（Prometheus 形式）: GET /api/metrics

- 既定は無効（METRICS_ENABLED=false → 404）。有効なときは専用のトークン METRICS_TOKEN を Authorization: Bearer で渡す
  （ログイン用の JWT・利用者の API トークンでは使えない。このルーターにはログインの確認 get_current_user を付けない）
- トークンが未設定なら 503。誤り・無しは 401。比較は定数時間。値はログ・応答に出さない
- 認証の失敗に回数の制限・遅延は付けない（値は 24 文字以上のランダムな文字列で、総当たりは現実的でないため）
"""
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import get_db
from app.services import metrics

router = APIRouter()


def authenticate(request: Request) -> None:
    if not settings.METRICS_ENABLED:
        raise HTTPException(status_code=404, detail="Not Found")
    problem = metrics.token_problem()  # 未設定・短すぎるときは 503（値は出さない）
    if problem:
        raise HTTPException(status_code=503, detail=problem)
    if not metrics.token_matches(request.headers.get("authorization")):
        raise HTTPException(status_code=401, detail="トークンが正しくありません", headers={"WWW-Authenticate": "Bearer"})


@router.get("", dependencies=[Depends(authenticate)])
async def get_metrics(request: Request, db: AsyncSession = Depends(get_db)):
    text = await metrics.get_text(db, request.app.version)
    return Response(content=text, media_type=metrics.CONTENT_TYPE, headers={"Cache-Control": "no-store"})
