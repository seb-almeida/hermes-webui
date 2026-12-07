"""Westy fork: attribute WebUI sessions to the authenticated creator.

Covers the OIDC identity capture (auth session + ``/api/auth/status``), the
``Session.created_by`` persistence, and the state.db stamping bridge
(``api.state_sync.sync_session_identity``).
"""
import io
import json
import urllib.parse
from collections import OrderedDict
from types import SimpleNamespace

import pytest

from api import state_sync
from tests._agent_state_store import expected_store_is_storage_interface, open_agent_store


class FakeHeaders(dict):
    def get(self, key, default=None):
        return super().get(key, default)


class RouteFakeHandler:
    def __init__(self):
        self.headers = FakeHeaders({"Host": "localhost:8787"})
        self.request = SimpleNamespace()
        self.wfile = io.BytesIO()
        self.status = None
        self.sent_headers = []

    def send_response(self, status):
        self.status = status

    def send_header(self, key, value):
        self.sent_headers.append((key, value))

    def end_headers(self):
        pass

    def json_body(self):
        return json.loads(self.wfile.getvalue().decode("utf-8"))

    def header_values(self, name):
        needle = name.lower()
        return [value for key, value in self.sent_headers if key.lower() == needle]


# ── OIDC identity capture ───────────────────────────────────────────────────


def test_oidc_callback_records_identity_on_the_auth_session(monkeypatch):
    import api.auth as auth
    import api.routes as routes

    captured = {}

    monkeypatch.setattr(
        "api.auth_oidc.complete_authorization_code_flow",
        lambda *_args: {
            "next_path": "/chat/1",
            "subject": "sub-1",
            "email": "ariel@westy.com.br",
        },
    )
    monkeypatch.setattr(
        auth,
        "create_session",
        lambda **kwargs: captured.update(kwargs) or "session-token.signature",
    )

    handler = RouteFakeHandler()
    routes.handle_get(
        handler,
        SimpleNamespace(path="/api/auth/oidc/callback", query="state=state-token&code=code-token"),
    )

    assert handler.status == 302
    assert captured == {"auth_type": "oidc", "username": "ariel@westy.com.br"}
    cookie_headers = handler.header_values("Set-Cookie")
    assert len(cookie_headers) == 1
    assert auth.COOKIE_NAME in cookie_headers[0]


def test_oidc_callback_falls_back_to_subject_without_email(monkeypatch):
    import api.auth as auth
    import api.routes as routes

    captured = {}

    monkeypatch.setattr(
        "api.auth_oidc.complete_authorization_code_flow",
        lambda *_args: {"next_path": "/", "subject": "sub-only", "email": ""},
    )
    monkeypatch.setattr(
        auth, "create_session", lambda **kwargs: captured.update(kwargs) or "tok.sig"
    )

    handler = RouteFakeHandler()
    routes.handle_get(
        handler,
        SimpleNamespace(path="/api/auth/oidc/callback", query="state=s&code=c"),
    )

    assert captured == {"auth_type": "oidc", "username": "sub-only"}


def test_auth_status_reports_the_oidc_user(monkeypatch):
    import api.auth as auth
    import api.passkeys as passkeys
    import api.routes as routes

    monkeypatch.setattr(auth, "is_auth_enabled", lambda: True)
    monkeypatch.setattr(auth, "is_oidc_auth_enabled", lambda: True)
    monkeypatch.setattr(auth, "_passkey_feature_flag_enabled", lambda: False)
    monkeypatch.setattr(auth, "get_password_hash", lambda: None)
    monkeypatch.setattr(
        auth,
        "ensure_trusted_auth_session",
        lambda _handler: {
            "auth_type": "oidc",
            "username": "ariel@westy.com.br",
            "bound_profile": None,
        },
    )
    monkeypatch.setattr(passkeys, "registered_credentials", lambda: [])

    handler = RouteFakeHandler()
    routes.handle_get(handler, SimpleNamespace(path="/api/auth/status", query=""))

    assert handler.status == 200
    payload = handler.json_body()
    assert payload["auth_type"] == "oidc"
    assert payload["user"] == "ariel@westy.com.br"


# ── Session.created_by persistence ──────────────────────────────────────────


@pytest.fixture
def session_store(tmp_path, monkeypatch):
    import api.models as models

    session_dir = tmp_path / "sessions"
    session_dir.mkdir()
    monkeypatch.setattr(models, "SESSION_DIR", session_dir)
    monkeypatch.setattr(models, "SESSIONS", OrderedDict())
    return models


def test_new_session_records_created_by(session_store, tmp_path, monkeypatch):
    models = session_store
    monkeypatch.setattr(models, "get_last_workspace", lambda profile=None: str(tmp_path))
    s = models.new_session(workspace=str(tmp_path), created_by="lg@westy.com.br")
    assert s.created_by == "lg@westy.com.br"
    assert s.compact()["created_by"] == "lg@westy.com.br"


def test_created_by_round_trips_through_the_sidecar(session_store, tmp_path):
    models = session_store
    s = models.Session(workspace=str(tmp_path), created_by="ariel@westy.com.br")
    s.save(touch_updated_at=False, skip_index=True)
    loaded = models.Session.load(s.session_id)
    assert loaded is not None
    assert loaded.created_by == "ariel@westy.com.br"
    assert loaded.compact()["created_by"] == "ariel@westy.com.br"


def test_sessions_without_a_creator_keep_created_by_none(session_store, tmp_path):
    models = session_store
    s = models.Session(workspace=str(tmp_path))
    s.save(touch_updated_at=False, skip_index=True)
    loaded = models.Session.load(s.session_id)
    assert loaded is not None
    assert loaded.created_by is None


# ── state.db identity stamping ──────────────────────────────────────────────


class _RecordingSessionDB:
    """A store-API db that records ``ensure_session`` kwargs.

    ``reject_identity`` mimics an older Agent verb whose signature does not
    accept identity kwargs (TypeError at call time).
    """

    def __init__(self, reject_identity=False):
        self.calls = []
        self.closed = False
        self.reject_identity = reject_identity

    def ensure_session(self, session_id, source="unknown", model=None,
                       user_id=None, display_name=None, origin=None):
        if self.reject_identity and (user_id is not None or display_name is not None):
            raise TypeError("ensure_session() got an unexpected keyword argument 'user_id'")
        self.calls.append({
            "session_id": session_id, "source": source, "model": model,
            "user_id": user_id, "display_name": display_name, "origin": origin,
        })

    def close(self):
        self.closed = True


def test_sync_session_identity_passes_identity_to_the_store(monkeypatch):
    db = _RecordingSessionDB()
    monkeypatch.setattr(state_sync, "_get_state_db", lambda profile=None: db)

    state_sync.sync_session_identity("sid-1", user="ariel@westy.com.br", profile="default")

    assert db.calls == [{
        "session_id": "sid-1", "source": "webui", "model": None,
        "user_id": "ariel@westy.com.br",
        "display_name": "ariel@westy.com.br",
        "origin": {
            "platform": "webui", "chat_id": None, "chat_name": None,
            "chat_type": "dm", "user_id": "ariel@westy.com.br",
            "user_name": "ariel@westy.com.br", "thread_id": None,
        },
    }]
    assert db.closed


def test_sync_session_identity_is_a_noop_without_a_user(monkeypatch):
    opened = []

    def _record_open(profile=None):
        opened.append(profile)
        return None

    monkeypatch.setattr(state_sync, "_get_state_db", _record_open)

    state_sync.sync_session_identity("sid-1", user=None, profile="default")
    state_sync.sync_session_identity("sid-1", user="   ", profile="default")
    state_sync.sync_session_identity("", user="ariel@westy.com.br", profile="default")

    assert opened == []


def test_sync_session_identity_falls_back_on_legacy_verbs(monkeypatch):
    db = _RecordingSessionDB(reject_identity=True)
    monkeypatch.setattr(state_sync, "_get_state_db", lambda profile=None: db)

    state_sync.sync_session_identity("sid-1", user="lg@westy.com.br", profile="default")

    # The identity call is rejected; the plain call still creates the row.
    assert db.calls == [{
        "session_id": "sid-1", "source": "webui", "model": None,
        "user_id": None, "display_name": None, "origin": None,
    }]


@pytest.mark.requires_agent_modules
def test_sync_session_identity_stamps_the_row_on_the_installed_agent(tmp_path, monkeypatch):
    db_path = tmp_path / "state.db"
    # Skips without an Agent store API; fails loudly when one is installed but
    # cannot open (same contract as the cwd/title bridge tests).
    probe = open_agent_store(db_path)
    probe.close()

    monkeypatch.setattr(
        state_sync, "_get_state_db",
        lambda profile=None: state_sync._open_state_db(db_path),
    )

    state_sync.sync_session_identity("sid-stamp", user="ariel@westy.com.br", profile="default")

    import sqlite3

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute("SELECT * FROM sessions WHERE id = ?", ("sid-stamp",)).fetchone()
    finally:
        conn.close()
    assert row is not None
    if expected_store_is_storage_interface():
        assert row["user_id"] == "ariel@westy.com.br"
        assert row["display_name"] == "ariel@westy.com.br"
        assert json.loads(row["origin_json"])["user_id"] == "ariel@westy.com.br"
    else:
        # Legacy SessionDB verb: row exists; identity kwargs are unsupported.
        assert row["user_id"] is None


# ── OIDC hosted-domain parameter ────────────────────────────────────────────


def test_oidc_authorize_sends_the_hd_parameter_when_configured(monkeypatch):
    import api.auth_oidc as auth_oidc

    monkeypatch.setenv("HERMES_WEBUI_OIDC_ISSUER", "https://idp.example")
    monkeypatch.setenv("HERMES_WEBUI_OIDC_CLIENT_ID", "webui-client")
    monkeypatch.setenv("HERMES_WEBUI_OIDC_ALLOW_CLAIM", "hd")
    monkeypatch.setenv("HERMES_WEBUI_OIDC_ALLOW_VALUES", "westy.com.br")
    monkeypatch.setenv("HERMES_WEBUI_OIDC_HD", "westy.com.br")
    monkeypatch.setattr(
        auth_oidc,
        "_get_discovery_document",
        lambda issuer: {
            "issuer": issuer,
            "authorization_endpoint": "https://idp.example/authorize",
        },
    )

    url = auth_oidc.build_authorization_redirect("http://localhost:8787")

    params = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
    assert params["hd"] == ["westy.com.br"]
    assert params["redirect_uri"] == [
        "http://localhost:8787/api/auth/oidc/callback"
    ]
    assert params["response_type"] == ["code"]


def test_oidc_authorize_omits_hd_when_not_configured(monkeypatch):
    import api.auth_oidc as auth_oidc

    monkeypatch.setenv("HERMES_WEBUI_OIDC_ISSUER", "https://idp.example")
    monkeypatch.setenv("HERMES_WEBUI_OIDC_CLIENT_ID", "webui-client")
    monkeypatch.setenv("HERMES_WEBUI_OIDC_ALLOW_CLAIM", "email")
    monkeypatch.setenv("HERMES_WEBUI_OIDC_ALLOW_VALUES", "seb.almeida@westy.com.br")
    monkeypatch.delenv("HERMES_WEBUI_OIDC_HD", raising=False)
    monkeypatch.setattr(
        auth_oidc,
        "_get_discovery_document",
        lambda issuer: {
            "issuer": issuer,
            "authorization_endpoint": "https://idp.example/authorize",
        },
    )

    url = auth_oidc.build_authorization_redirect("http://localhost:8787")

    params = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
    assert "hd" not in params
