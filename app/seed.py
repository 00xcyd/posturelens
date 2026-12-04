import logging

from sqlalchemy import select

from app.config import get_settings
from app.db import SessionLocal
from app.models import Account, Scan, User
from app.security import hash_password
from app.services.scans import run_scan

logger = logging.getLogger(__name__)


async def seed() -> None:
    settings = get_settings()

    if settings.admin_password == "change-me":
        logger.warning("ADMIN_PASSWORD is the default value; change it before exposing the app.")

    async with SessionLocal() as db:
        user = await db.scalar(select(User).where(User.email == settings.admin_email.lower()))
        if not user:
            user = User(
                email=settings.admin_email.lower(),
                password_hash=hash_password(settings.admin_password),
                role="admin",
            )
            db.add(user)
            await db.commit()
            await db.refresh(user)

        account = await db.scalar(select(Account).where(Account.mode == "demo"))
        if not account:
            account = Account(
                name="Demo AWS Account",
                aws_account_id="123456789012",
                mode="demo",
            )
            db.add(account)
            await db.commit()
            await db.refresh(account)

        latest_scan = await db.scalar(select(Scan).where(Scan.account_id == account.id).limit(1))
        if not latest_scan:
            await run_scan(db, account, fixed=False)
