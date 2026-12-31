import base64

import httpx
import pytest
from fastapi.testclient import TestClient

from hookscope.auth import is_authorized, is_public, password_from_env
from hookscope.main import create_app
from hookscope.retention import RetentionPolicy
from hookscope.rules import ForwardRule
from hookscope.store import EventStore
from tests.test_replay import Recorder

PASSWORD = "correct horse battery"


def _basic(user: str, password: str) -> dict:
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


@pytest.fixture
def client(tmp_path):
    store = EventStore(str(tmp_path / "auth.db"))
    return TestClient(create_app(store=store, secrets={}, admin_password=PASSWORD))


PROTECTED = [
    ("GET", "/"),
    ("GET", "/metrics"),
    ("GET", "/api/events"),
    ("GET", "/api/events/1"),
    ("POST", "/api/events/1/replay"),
    ("POST", "/api/purge"),
    ("POST", "/api/events/1/transform-preview"),
]


@pytest.mark.parametrize(("method", "path"), PROTECTED)
def test_protected_endpoints_require_credentials(client, method, path):
    resp = client.request(method, path, json={})
    assert resp.status_code == 401
    assert resp.headers["www-authenticate"].startswith("Basic realm=")


def test_webhooks_and_health_stay_public(client):
    assert client.get("/healthz").status_code == 200
    resp = client.post("/hooks/generic", content=b"{}")
    assert resp.status_code == 202


def test_basic_credentials_ignore_the_username(client):
    for user in ("admin", "", "anyone"):
        assert client.get("/api/events", headers=_basic(user, PASSWORD)).status_code == 200
    assert client.get("/").status_code == 401
    assert client.get("/", headers=_basic("admin", PASSWORD)).status_code == 200
    assert client.get("/metrics", headers=_basic("admin", PASSWORD)).status_code == 200


def test_bearer_token_works_for_scripts(client):
    assert client.get("/api/events", headers={"Authorization": f"Bearer {PASSWORD}"}).status_code == 200
    assert client.get("/api/events", headers={"Authorization": "bearer wrong"}).status_code == 401


def test_wrong_or_malformed_credentials_are_rejected(client):
    bad = [
        _basic("admin", "wrong"),
        _basic("admin", PASSWORD + "x"),
        {"Authorization": "Basic !!!not-base64!!!"},
        {"Authorization": "Basic " + base64.b64encode(PASSWORD.encode()).decode()},  # no "user:"
        {"Authorization": "Digest abc"},
        {"Authorization": "Basic"},
    ]
    for headers in bad:
        assert client.get("/api/events", headers=headers).status_code == 401, headers


def test_password_may_contain_colons(tmp_path):
    store = EventStore(str(tmp_path / "colon.db"))
    app = create_app(store=store, secrets={}, admin_password="a:b:c")
    assert TestClient(app).get("/api/events", headers=_basic("u", "a:b:c")).status_code == 200


def test_open_by_default(tmp_path):
    store = EventStore(str(tmp_path / "open.db"))
    assert TestClient(create_app(store=store, secrets={})).get("/api/events").status_code == 200


def test_password_is_read_from_the_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("HOOKSCOPE_ADMIN_PASSWORD", "from-env-secret")
    app = create_app(store=EventStore(str(tmp_path / "env.db")), secrets={})
    client = TestClient(app)
    assert client.get("/api/events").status_code == 401
    assert client.get("/api/events", headers=_basic("u", "from-env-secret")).status_code == 200


def test_blank_password_means_disabled(tmp_path, monkeypatch):
    monkeypatch.setenv("HOOKSCOPE_ADMIN_PASSWORD", "   ")
    app = create_app(store=EventStore(str(tmp_path / "blank.db")), secrets={})
    assert TestClient(app).get("/api/events").status_code == 200
    assert password_from_env({"HOOKSCOPE_ADMIN_PASSWORD": ""}) is None


def test_public_path_matching_is_exact():
    assert is_public("/healthz") and is_public("/hooks/stripe")
    # Lookalikes must not slip through.
    for path in ("/healthz/", "/healthzz", "/hooks", "/hooksx/stripe", "/api/hooks/stripe", "//hooks/x"):
        assert not is_public(path), path


def test_is_authorized_unit():
    assert is_authorized(None, "pw") is False
    assert is_authorized("Bearer pw", "pw") is True
    assert is_authorized("Bearer  pw  ", "pw") is True


def test_forwarding_and_purging_still_run_behind_the_password(tmp_path):
    # Webhooks pass through the auth middleware, and their forwards and the retention purge run
    # as background tasks after the response; neither may be lost when a password is set.
    recorder = Recorder()
    store = EventStore(str(tmp_path / "bg.db"))
    for _ in range(3):
        store.add("generic", {}, "{}", "valid", "")
    app = create_app(
        store=store,
        secrets={},
        admin_password=PASSWORD,
        http_client=httpx.Client(transport=httpx.MockTransport(recorder)),
        rules=[ForwardRule("other", "http://other.test/")],
        retention=RetentionPolicy(max_events=1, interval_seconds=0),
    )

    resp = TestClient(app).post("/hooks/generic", content=b"{}")

    assert resp.status_code == 202
    assert len(recorder.requests) == 1
    assert store.count() == 1


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
def test_api_docs_need_the_password(client, path):
    assert client.get(path).status_code == 401
    assert client.get(path, headers=_basic("me", "wrong")).status_code == 401
    assert client.get(path, headers=_basic("me", PASSWORD)).status_code == 200


def _bearer(value: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {value}"}


@pytest.mark.parametrize(
    ("scope", "replay_status", "purge_status"),
    [("read", 403, 403), ("replay", 200, 403), ("admin", 200, 200)],
)
def test_api_token_scope_controls_replay_and_purge(tmp_path, scope, replay_status, purge_status):
    store = EventStore(str(tmp_path / "scopes.db"))
    event_id = store.add("generic", {}, "{}", "valid", "")
    _, token = store.create_api_token(scope=scope)
    recorder = Recorder()
    with httpx.Client(transport=httpx.MockTransport(recorder)) as outbound:
        app = create_app(store=store, secrets={}, admin_password=PASSWORD, http_client=outbound)
        with TestClient(app, headers=_bearer(token)) as client:
            assert client.get(f"/api/events/{event_id}").status_code == 200
            assert client.get("/metrics").status_code == 200
            assert client.get("/api/rules").status_code == (200 if scope == "admin" else 403)
            assert client.get("/").status_code == 403
            assert client.get("/openapi.json").status_code == 403
            replay = client.post(
                f"/api/events/{event_id}/replay", json={"target_url": "https://example.test/target"}
            )
            assert replay.status_code == replay_status
            assert len(recorder.requests) == (1 if replay_status == 200 else 0)
            resend = client.post(f"/api/events/{event_id}/forwards/missing/resend")
            assert resend.status_code == (403 if scope == "read" else 404)
            purge = client.post("/api/purge", json={"keep_last": 0})
            assert purge.status_code == purge_status
            assert store.count() == (0 if purge_status == 200 else 1)


@pytest.mark.parametrize("password", ["", PASSWORD])
def test_unknown_and_revoked_api_tokens_do_not_fall_back(tmp_path, password):
    store = EventStore(str(tmp_path / "revoked.db"))
    token_id, token = store.create_api_token()
    with TestClient(create_app(store=store, secrets={}, admin_password=password)) as client:
        assert client.get("/api/events", headers=_bearer(token)).status_code == 200
        assert client.get("/api/events", headers=_bearer("hs_unknown")).status_code == 401
        assert store.revoke_api_token(token_id)
        assert client.get("/api/events", headers=_bearer(token)).status_code == 401
        assert client.get("/healthz", headers=_bearer(token)).status_code == 200


def test_password_with_token_prefix_still_grants_admin_access(tmp_path):
    store = EventStore(str(tmp_path / "prefix.db"))
    password = "hs_admin_password"
    with TestClient(create_app(store=store, secrets={}, admin_password=password)) as client:
        assert client.get("/", headers=_bearer(password)).status_code == 200


def test_dashboard_viewer_can_inspect_events_without_admin_controls(tmp_path, monkeypatch):
    monkeypatch.setenv("HOOKSCOPE_DASHBOARD_READ_PASSWORD", "viewer-only")
    store = EventStore(str(tmp_path / "viewer.db"))
    event_id = store.add("generic", {}, '{"message": "example payload"}', "valid", "")
    viewer = _basic("viewer", "viewer-only")
    app = create_app(store=store, secrets={}, admin_password=PASSWORD)

    with TestClient(app) as client:
        for path in ("/", f"/events/{event_id}"):
            response = client.get(path, headers=viewer)
            assert response.status_code == 200
            assert "Read-only access" in response.text
            assert "example payload" in response.text
            assert "Copy as curl" in response.text
            assert '<form class="replay"' not in response.text
            assert '<form class="preview"' not in response.text
            assert '<form class="sendtest-form"' not in response.text
            assert 'href="/rules"' not in response.text

        assert client.get(f"/api/events/{event_id}/curl", headers=viewer).status_code == 200
        assert client.get("/rules", headers=viewer).status_code == 403
        assert client.get("/", headers=_basic("admin", "wrong")).status_code == 401
        assert '<form class="replay"' in client.get("/", headers=_basic("admin", PASSWORD)).text
        assert client.get("/api/events", headers=_bearer("viewer-only")).status_code == 200


def test_dashboard_viewer_cannot_replay_or_purge(tmp_path, monkeypatch):
    monkeypatch.setenv("HOOKSCOPE_DASHBOARD_READ_PASSWORD", "viewer-only")
    store = EventStore(str(tmp_path / "viewer-writes.db"))
    event_id = store.add("generic", {}, "{}", "valid", "")
    recorder = Recorder()
    with httpx.Client(transport=httpx.MockTransport(recorder)) as outbound:
        app = create_app(store=store, secrets={}, admin_password=PASSWORD, http_client=outbound)
        with TestClient(app, headers=_basic("viewer", "viewer-only")) as client:
            for path, payload in (
                (f"/api/events/{event_id}/replay", {"target_url": "https://example.test/target"}),
                (f"/api/events/{event_id}/forwards/missing/resend", {}),
                ("/api/purge", {"keep_last": 0}),
                ("/api/rules", {}),
            ):
                response = client.post(path, json=payload)
                assert response.status_code == 403
    assert recorder.requests == []
    assert store.count() == 1


@pytest.mark.parametrize("admin_password", ["", "viewer-only"])
def test_dashboard_viewer_requires_separate_admin_password(tmp_path, monkeypatch, admin_password):
    monkeypatch.setenv("HOOKSCOPE_DASHBOARD_READ_PASSWORD", "viewer-only")
    store = EventStore(str(tmp_path / "viewer-settings.db"))
    with pytest.raises(ValueError, match="requires a different admin password"):
        create_app(store=store, secrets={}, admin_password=admin_password)
