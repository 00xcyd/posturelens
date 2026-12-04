from tests.conftest import csrf_token


async def test_login_and_dashboard(client, admin_user):
    token = await csrf_token(client)
    response = await client.post(
        "/login",
        data={
            "email": "admin@example.com",
            "password": "test-password",
            "csrf": token,
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/"

    dashboard = await client.get("/")
    assert dashboard.status_code == 200
    assert "Security posture" in dashboard.text


async def test_login_rejects_wrong_password(client, admin_user):
    token = await csrf_token(client)
    response = await client.post(
        "/login",
        data={
            "email": "admin@example.com",
            "password": "wrong",
            "csrf": token,
        },
        follow_redirects=False,
    )
    assert response.status_code == 401
    assert "Invalid email or password" in response.text


async def test_login_rejects_bad_csrf(client, admin_user):
    response = await client.post(
        "/login",
        data={
            "email": "admin@example.com",
            "password": "test-password",
            "csrf": "not-the-token",
        },
        follow_redirects=False,
    )
    assert response.status_code == 400
