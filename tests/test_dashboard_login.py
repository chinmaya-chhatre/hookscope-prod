import pytest
from fastapi.testclient import TestClient

from hookscope.dashboard_session import COOKIE_NAME, DashboardSessions
from hookscope.main import create_app
from hookscope.store import EventStore

ORIGIN = "https://hookscope.test"
ADMIN = "admin-form-password"
VIEWER = "reader-form-password"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("HOOKSCOPE_DASHBOARD_READ_PASSWORD", VIEWER)
    app = create_app(store=EventStore(str(tmp_path / "login.db")), secrets={}, admin_password=ADMIN)
    with TestClient(app, base_url=ORIGIN, follow_redirects=False) as client:
        yield client


def sign_in(client, password):
    return client.post("/login", data={"password": password}, headers={"Origin": ORIGIN})


def test_browser_sign_in_and_admin_session(client):
    browser = {"Accept": "text/html"}
    landing = client.get("/", headers=browser)
    assert landing.status_code == 303
    assert landing.headers["location"] == "/login"
    form = client.get("/login")
    assert form.status_code == 200
    assert 'autocomplete="current-password"' in form.text
    assert form.headers["cache-control"] == "no-store"

    response = sign_in(client, ADMIN)
    assert response.status_code == 303
    assert response.headers["location"] == "/"
    header = response.headers["set-cookie"].lower()
    for attribute in ("httponly", "secure", "samesite=lax", "path=/"):
        assert attribute in header
    assert ADMIN not in response.headers["set-cookie"]
    assert '<form class="sendtest-form"' in client.get("/", headers=browser).text

    assert client.post("/hooks/generic", content=b"{}").status_code == 202
    assert client.post("/api/purge", json={"keep_last": 0}).status_code == 403
    denied = client.post("/api/purge", json={"keep_last": 0}, headers={"Origin": "https://other.test"})
    assert denied.status_code == 403
    assert len(client.get("/api/events").json()) == 1
    allowed = client.post("/api/purge", json={"keep_last": 0}, headers={"Origin": ORIGIN})
    assert allowed.status_code == 200
    assert client.get("/api/events").json() == []


def test_viewer_session_and_explicit_credentials(client):
    assert sign_in(client, VIEWER).status_code == 303
    dashboard = client.get("/")
    assert dashboard.status_code == 200
    assert "Read-only access" in dashboard.text
    assert client.get("/api/events", headers={"Authorization": "Bearer invalid"}).status_code == 401
    assert client.post("/api/purge", json={"keep_last": 0}, headers={"Origin": ORIGIN}).status_code == 403
    assert client.post(
        "/api/purge", json={"keep_last": 0}, headers={"Authorization": f"Bearer {ADMIN}"}
    ).status_code == 200


def test_login_rejects_incorrect_and_cross_origin_requests(client):
    denied = client.post("/login", data={"password": ADMIN}, headers={"Origin": "https://other.test"})
    assert denied.status_code == 403
    assert "set-cookie" not in denied.headers
    incorrect = sign_in(client, "incorrect-password")
    assert incorrect.status_code == 401
    assert "Incorrect password" in incorrect.text
    assert "set-cookie" not in incorrect.headers
    assert client.get("/api/events").status_code == 401


def test_rejected_cookie_does_not_authenticate(client):
    assert sign_in(client, ADMIN).status_code == 303
    cookie = client.cookies.get(COOKIE_NAME)
    assert client.get("/api/events", headers={"Cookie": f"{COOKIE_NAME}={cookie}x"}).status_code == 401


def test_configured_signing_key_survives_restart_but_password_rotation_invalidates_sessions():
    original = DashboardSessions("test-signing-key", ADMIN, VIEWER)
    cookie = original.issue("admin")
    assert DashboardSessions("test-signing-key", ADMIN, VIEWER).role(cookie) == "admin"
    assert DashboardSessions("test-signing-key", "new-admin-password", VIEWER).role(cookie) is None
