import secrets

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db
from app.models import AuditLog, User
from app.security import get_csrf, verify_csrf, verify_password
from app.templating import templates

router = APIRouter()


@router.get("/login")
async def login_page(request: Request):
    if request.session.get("user_id"):
        return RedirectResponse("/", status_code=303)
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"user": None, "csrf": get_csrf(request), "error": None},
    )


@router.post("/login")
async def login(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    csrf: str = Form(...),
    db: AsyncSession = Depends(get_db),
):
    verify_csrf(request, csrf)
    user = await db.scalar(select(User).where(User.email == email.lower().strip()))
    if not user or not verify_password(user.password_hash, password):
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={
                "user": None,
                "csrf": get_csrf(request),
                "error": "Invalid email or password.",
            },
            status_code=401,
        )

    request.session.clear()
    request.session["user_id"] = user.id
    request.session["csrf"] = secrets.token_urlsafe(32)
    db.add(
        AuditLog(
            user_id=user.id,
            action="login",
            entity="user",
            entity_id=str(user.id),
            detail="Signed in",
        )
    )
    await db.commit()
    return RedirectResponse("/", status_code=303)


@router.post("/logout")
async def logout(
    request: Request,
    csrf: str = Form(...),
    db: AsyncSession = Depends(get_db),
):
    verify_csrf(request, csrf)
    user_id = request.session.get("user_id")
    if user_id:
        db.add(
            AuditLog(
                user_id=user_id,
                action="logout",
                entity="user",
                entity_id=str(user_id),
                detail="Signed out",
            )
        )
        await db.commit()
    request.session.clear()
    return RedirectResponse("/login", status_code=303)
