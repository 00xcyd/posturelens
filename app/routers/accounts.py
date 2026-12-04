import re
import secrets

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db
from app.models import Account, AuditLog, User
from app.security import get_csrf, require_admin, verify_csrf
from app.templating import templates

router = APIRouter()

ACCOUNT_ID_RE = re.compile(r"^\d{12}$")
ROLE_ARN_RE = re.compile(r"^arn:aws:iam::\d{12}:role/.+")


@router.get("/accounts")
async def accounts_page(
    request: Request,
    user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    accounts = (await db.scalars(select(Account).order_by(Account.created_at.desc()))).all()
    return templates.TemplateResponse(
        request=request,
        name="accounts.html",
        context={
            "user": user,
            "csrf": get_csrf(request),
            "active": "accounts",
            "accounts": accounts,
        },
    )


@router.post("/accounts")
async def add_account(
    request: Request,
    name: str = Form(...),
    aws_account_id: str = Form(...),
    role_arn: str = Form(...),
    external_id: str = Form(""),
    csrf: str = Form(...),
    user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    verify_csrf(request, csrf)

    name = name.strip()
    aws_account_id = aws_account_id.strip()
    role_arn = role_arn.strip()
    external_id = external_id.strip() or secrets.token_urlsafe(24)

    if not name or not ACCOUNT_ID_RE.match(aws_account_id) or not ROLE_ARN_RE.match(role_arn):
        raise HTTPException(
            status_code=400,
            detail="Provide a name, a 12-digit account ID, and a valid IAM role ARN",
        )
    if len(external_id) < 8:
        raise HTTPException(status_code=400, detail="External ID must be at least 8 characters")

    account = Account(
        name=name,
        aws_account_id=aws_account_id,
        role_arn=role_arn,
        external_id=external_id,
        mode="aws",
    )
    db.add(account)
    await db.commit()
    await db.refresh(account)
    db.add(
        AuditLog(
            user_id=user.id,
            action="account.create",
            entity="account",
            entity_id=str(account.id),
            detail=f"Connected AWS account {aws_account_id}",
        )
    )
    await db.commit()
    return RedirectResponse("/accounts", status_code=303)
