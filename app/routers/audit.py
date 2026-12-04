from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db
from app.models import AuditLog, User
from app.security import get_csrf, require_admin
from app.templating import templates

router = APIRouter()


@router.get("/audit")
async def audit_page(
    request: Request,
    user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    rows = (
        await db.execute(
            select(AuditLog, User.email)
            .outerjoin(User, AuditLog.user_id == User.id)
            .order_by(AuditLog.created_at.desc())
            .limit(100)
        )
    ).all()
    return templates.TemplateResponse(
        request=request,
        name="audit.html",
        context={
            "user": user,
            "csrf": get_csrf(request),
            "active": "audit",
            "rows": rows,
        },
    )
