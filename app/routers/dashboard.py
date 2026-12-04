from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db
from app.models import Finding, Scan, User
from app.security import get_csrf, require_user
from app.templating import templates

router = APIRouter()

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


@router.get("/")
async def dashboard(
    request: Request,
    user: User = Depends(require_user),
    db: AsyncSession = Depends(get_db),
):
    total_count = await db.scalar(select(func.count()).select_from(Finding)) or 0
    open_count = (
        await db.scalar(
            select(func.count())
            .select_from(Finding)
            .where(Finding.status.in_(["open", "acknowledged"]))
        )
        or 0
    )
    critical_high = (
        await db.scalar(
            select(func.count())
            .select_from(Finding)
            .where(
                Finding.severity.in_(["critical", "high"]),
                Finding.status.notin_(["resolved", "false_positive"]),
            )
        )
        or 0
    )
    resolved_count = (
        await db.scalar(
            select(func.count()).select_from(Finding).where(Finding.status == "resolved")
        )
        or 0
    )
    severity_rows = (
        await db.execute(select(Finding.severity, func.count()).group_by(Finding.severity))
    ).all()
    severity_counts = {severity: count for severity, count in severity_rows}
    severity_max = max(severity_counts.values(), default=1) or 1
    recent = (await db.scalars(select(Finding).order_by(Finding.last_seen.desc()).limit(8))).all()
    latest_scan = await db.scalar(select(Scan).order_by(Scan.started_at.desc()).limit(1))

    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "user": user,
            "csrf": get_csrf(request),
            "active": "dashboard",
            "total_count": total_count,
            "open_count": open_count,
            "critical_high": critical_high,
            "resolved_count": resolved_count,
            "severity_counts": severity_counts,
            "severity_order": SEVERITY_ORDER,
            "severity_max": severity_max,
            "recent": recent,
            "latest_scan": latest_scan,
        },
    )
