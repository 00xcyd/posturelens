from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db
from app.models import AuditLog, Finding, User
from app.security import get_csrf, require_admin, require_user, verify_csrf
from app.templating import templates

router = APIRouter()

SEVERITIES = ["critical", "high", "medium", "low", "info"]
STATUSES = ["open", "acknowledged", "resolved", "false_positive"]


@router.get("/findings")
async def list_findings(
    request: Request,
    severity: str | None = Query(None),
    status: str | None = Query(None),
    q: str | None = Query(None),
    user: User = Depends(require_user),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(Finding).order_by(Finding.last_seen.desc())
    if severity in SEVERITIES:
        stmt = stmt.where(Finding.severity == severity)
    else:
        severity = None
    if status in STATUSES:
        stmt = stmt.where(Finding.status == status)
    else:
        status = None
    if q:
        pattern = f"%{q.strip()}%"
        stmt = stmt.where(or_(Finding.title.ilike(pattern), Finding.resource.ilike(pattern)))

    findings = (await db.scalars(stmt)).all()
    return templates.TemplateResponse(
        request=request,
        name="findings.html",
        context={
            "user": user,
            "csrf": get_csrf(request),
            "active": "findings",
            "findings": findings,
            "severities": SEVERITIES,
            "statuses": STATUSES,
            "severity_filter": severity,
            "status_filter": status,
            "query": q or "",
        },
    )


@router.get("/findings/{finding_id}")
async def finding_detail(
    request: Request,
    finding_id: int,
    user: User = Depends(require_user),
    db: AsyncSession = Depends(get_db),
):
    finding = await db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    return templates.TemplateResponse(
        request=request,
        name="finding_detail.html",
        context={
            "user": user,
            "csrf": get_csrf(request),
            "active": "findings",
            "finding": finding,
            "statuses": STATUSES,
        },
    )


@router.post("/findings/{finding_id}/status")
async def update_finding_status(
    request: Request,
    finding_id: int,
    new_status: str = Form(...),
    csrf: str = Form(...),
    user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    verify_csrf(request, csrf)
    if new_status not in STATUSES:
        raise HTTPException(status_code=400, detail="Invalid status")

    finding = await db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    previous = finding.status
    finding.status = new_status
    finding.resolved_at = datetime.now(UTC) if new_status == "resolved" else None
    db.add(
        AuditLog(
            user_id=user.id,
            action="finding.status",
            entity="finding",
            entity_id=str(finding.id),
            detail=f"{previous} -> {new_status}",
        )
    )
    await db.commit()
    return RedirectResponse(f"/findings/{finding_id}", status_code=303)
