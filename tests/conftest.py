import re

import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db import Base, get_db
from app.main import app
from app.models import User
from app.security import hash_password


@pytest_asyncio.fixture
async def test_engine(tmp_path):
    db_path = tmp_path / "test.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    await engine.dispose()


@pytest_asyncio.fixture
async def session_factory(test_engine):
    return async_sessionmaker(test_engine, class_=AsyncSession, expire_on_commit=False)


@pytest_asyncio.fixture
async def client(session_factory):
    async def override_get_db():
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def admin_user(session_factory):
    async with session_factory() as session:
        user = User(
            email="admin@example.com",
            password_hash=hash_password("test-password"),
            role="admin",
        )
        session.add(user)
        await session.commit()
        await session.refresh(user)
        return user


async def csrf_token(client: AsyncClient, path: str = "/login") -> str:
    response = await client.get(path)
    match = re.search(r'name="csrf" value="([^"]+)"', response.text)
    assert match, "CSRF token not found"
    return match.group(1)
