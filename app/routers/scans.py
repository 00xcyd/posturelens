from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db
from app.models import Account, AuditLog, Scan, User
from app.security import get_csrf, require_admin, require_user, verify_csrf
from app.services.scans import run_scan
from app.templating import templates

router = APIRouter()


@router.get("/scans")
async def scans_page(
    request: Request,
    user: User = Depends(require_user),
    db: AsyncSession = Depends(get_db),
):
    scans = (await db.scalars(select(Scan).order_by(Scan.started_at.desc()).limit(25))).all()
    demo_account = await db.scalar(select(Account).where(Account.mode == "demo"))
    return templates.TemplateResponse(
        request=request,
        name="scans.html",
        context={
            "user": user,
            "csrf": get_csrf(request),
            "active": "scans",
            "scans": scans,
            "demo_account": demo_account,
        },
    )


@router.post("/scans/demo")
async def run_demo_scan(
    request: Request,
    fixed: str = Form("0"),
    csrf: str = Form(...),
    user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    verify_csrf(request, csrf)
    account = await db.scalar(select(Account).where(Account.mode == "demo"))
    if not account:
        raise HTTPException(status_code=400, detail="Demo account is not configured")

    scan = await run_scan(db, account, fixed=(fixed == "1"))
    db.add(
        AuditLog(
            user_id=user.id,
            action="scan.demo",
            entity="scan",
            entity_id=str(scan.id),
            detail=f"Demo scan completed with {scan.finding_count} findings",
        )
    )
    await db.commit()
    return RedirectResponse("/scans", status_code=303)
