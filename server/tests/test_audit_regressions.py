"""Regression tests for the server findings of the codebase audit.

Each test pins one confirmed defect so it cannot quietly return: socket
lifetime after a sign-out, token rotation bookkeeping, frame validation, log
hygiene, input bounds, and the headers on an unhandled error.
"""

from __future__ import annotations

import base64
import json
import logging

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import update
from sqlalchemy.orm import Session, sessionmaker
from starlette.websockets import WebSocketDisconnect

from app.headers import SECURITY_HEADERS
from app.main import create_app
from app.models import SessionToken, SignedPrekey, User
from app.rate_limit import TokenBucketLimiter

from .conftest import FakeClock
from .helpers import Account, auth, login, register, register_and_login

SECURITY_LOGGER = "meridian_edge.security"
ENVELOPE = base64.b64encode(b"opaque-envelope").decode()


def _open_ws(client: TestClient, token: str):  # type: ignore[no-untyped-def]
    ws = client.websocket_connect("/v1/ws")
    session = ws.__enter__()
    session.send_text(json.dumps({"type": "auth", "token": token}))
    rotated: str = session.receive_json()["token"]
    return ws, session, rotated


# ----- WebSocket token rotation (H15) -----------------------------------------


def test_ws_rotation_keeps_the_login_age(client: TestClient, clock: FakeClock) -> None:
    _, token = register_and_login(client)
    clock.advance(120.0)
    with client.websocket_connect("/v1/ws") as ws:
        ws.send_text(json.dumps({"type": "auth", "token": token}))
        rotated = ws.receive_json()["token"]
        sessions = client.get("/v1/sessions", headers=auth(rotated)).json()["sessions"]
    assert len(sessions) == 1
    # Before the fix the successor row carried created_at=0.0, an age of decades.
    assert 120 <= sessions[0]["age_seconds"] < 3600


# ----- sockets end with the session that opened them (H17) -------------------


def test_logout_all_closes_the_other_devices_socket(client: TestClient) -> None:
    account = Account()
    register(client, account)
    other = login(client, account)
    keep = login(client, account)
    ctx, ws, _ = _open_ws(client, other)
    try:
        assert client.post("/v1/logout/all", headers=auth(keep)).json() == {"revoked": 1}
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
        assert exc.value.code == 4401
    finally:
        ctx.__exit__(None, None, None)


def test_logout_all_spares_the_callers_own_socket(client: TestClient) -> None:
    _, token = register_and_login(client)
    with client.websocket_connect("/v1/ws") as ws:
        ws.send_text(json.dumps({"type": "auth", "token": token}))
        rotated = ws.receive_json()["token"]
        assert client.post("/v1/logout/all", headers=auth(rotated)).json() == {"revoked": 0}
        ws.send_text(json.dumps({"type": "ping"}))
        assert ws.receive_json() == {"type": "pong"}


def test_logout_closes_the_socket_its_token_opened(client: TestClient) -> None:
    _, token = register_and_login(client)
    ctx, ws, rotated = _open_ws(client, token)
    try:
        assert client.post("/v1/logout", headers=auth(rotated)).status_code == 204
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
        assert exc.value.code == 4401
    finally:
        ctx.__exit__(None, None, None)


def test_a_revoked_socket_cannot_ack(client: TestClient, app: FastAPI) -> None:
    # A socket the hub cannot reach (one held by another worker process) is
    # caught by the per-frame liveness check instead: revoke its token row
    # behind the hub's back and the next frame, an ack, must not delete.
    alice, token_a = register_and_login(client)
    bob, token_b = register_and_login(client)
    client.post(
        "/v1/messages", json={"recipient_uid": bob.uid, "envelope": ENVELOPE}, headers=auth(token_a)
    )
    ctx, ws, _ = _open_ws(client, token_b)
    try:
        pushed = ws.receive_json()
        maker: sessionmaker[Session] = app.state.sessionmaker
        with maker() as db:
            bob_id = db.query(User).filter(User.uid == bob.uid).one().id
            db.execute(
                update(SessionToken).where(SessionToken.user_id == bob_id).values(revoked=True)
            )
            db.commit()
        ws.send_text(json.dumps({"type": "ack", "ids": [pushed["id"]]}))
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
        assert exc.value.code == 4401
    finally:
        ctx.__exit__(None, None, None)
    # The queued message survived for the legitimate device.
    fresh = login(client, bob)
    assert len(client.get("/v1/messages", headers=auth(fresh)).json()["messages"]) == 1


# ----- frame validation (H18) -------------------------------------------------


def test_binary_auth_frame_is_refused_cleanly(client: TestClient) -> None:
    with pytest.raises(WebSocketDisconnect) as exc, client.websocket_connect("/v1/ws") as ws:
        ws.send_bytes(b"\x00\x01")
        ws.receive_json()
    assert exc.value.code == 4401


def test_binary_frame_after_auth_is_a_protocol_error(client: TestClient) -> None:
    _, token = register_and_login(client)
    with pytest.raises(WebSocketDisconnect) as exc, client.websocket_connect("/v1/ws") as ws:
        ws.send_text(json.dumps({"type": "auth", "token": token}))
        ws.receive_json()
        ws.send_bytes(b"\x00\x01")
        ws.receive_json()
    assert exc.value.code == 4400


def test_frame_cap_counts_utf8_bytes_not_characters(client: TestClient) -> None:
    _, token = register_and_login(client)
    # 20,000 four-byte code points: 80 KB on the wire, well under 64 Ki chars.
    oversized = json.dumps({"type": "ping", "pad": "\U0001f600" * 20_000}, ensure_ascii=False)
    with pytest.raises(WebSocketDisconnect) as exc, client.websocket_connect("/v1/ws") as ws:
        ws.send_text(json.dumps({"type": "auth", "token": token}))
        ws.receive_json()
        ws.send_text(oversized)
        ws.receive_json()
    assert exc.value.code == 4400


def test_ws_ack_ignores_booleans_and_out_of_range_ids(client: TestClient) -> None:
    alice, token_a = register_and_login(client)
    bob, token_b = register_and_login(client)
    client.post(
        "/v1/messages", json={"recipient_uid": bob.uid, "envelope": ENVELOPE}, headers=auth(token_a)
    )
    with client.websocket_connect("/v1/ws") as ws:
        ws.send_text(json.dumps({"type": "auth", "token": token_b}))
        rotated = ws.receive_json()["token"]
        ws.receive_json()  # the pushed message
        ws.send_text(json.dumps({"type": "ack", "ids": [True, 10**30, -5]}))
        ws.send_text(json.dumps({"type": "ping"}))
        assert ws.receive_json() == {"type": "pong"}
        assert len(client.get("/v1/messages", headers=auth(rotated)).json()["messages"]) == 1


# ----- log hygiene (H16) and WS events --------------------------------------------


def test_bundle_auth_failure_logs_the_route_not_the_uid(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    victim, _ = register_and_login(client)
    with caplog.at_level(logging.WARNING, logger=SECURITY_LOGGER):
        client.get(f"/v1/bundles/{victim.uid}", headers=auth("f" * 64))
    assert "endpoint=/v1/bundles/{uid}" in caplog.text
    assert victim.uid not in caplog.text


def test_a_crafted_path_cannot_inject_log_fields(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger=SECURITY_LOGGER):
        client.get("/v1/bundles/x%20reason=forged%0Aevil", headers=auth("f" * 64))
    lines = [r.getMessage() for r in caplog.records if r.name == SECURITY_LOGGER]
    assert lines
    assert all("forged" not in line and "\n" not in line for line in lines)


def test_ws_auth_failure_is_a_security_event(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    with (
        caplog.at_level(logging.WARNING, logger=SECURITY_LOGGER),
        pytest.raises(WebSocketDisconnect),
        client.websocket_connect("/v1/ws") as ws,
    ):
        ws.send_text(json.dumps({"type": "auth", "token": "f" * 64}))
        ws.receive_json()
    assert "security_event=auth_failure endpoint=/v1/ws" in caplog.text


# ----- input bounds (H22, ack ids) -----------------------------------------------


def test_empty_envelope_is_refused(client: TestClient) -> None:
    alice, token_a = register_and_login(client)
    bob, _ = register_and_login(client)
    res = client.post(
        "/v1/messages", json={"recipient_uid": bob.uid, "envelope": ""}, headers=auth(token_a)
    )
    assert res.status_code == 400


@pytest.mark.parametrize("ids", [[True], [10**30], [0], [-1]])
def test_rest_ack_rejects_non_ids(client: TestClient, ids: list[object]) -> None:
    _, token = register_and_login(client)
    res = client.post("/v1/messages/ack", json={"ids": ids}, headers=auth(token))
    assert res.status_code == 400


# ----- unhandled errors keep the security headers (H23) ---------------------------


def test_unhandled_500_carries_the_security_headers(clock: FakeClock) -> None:
    app = create_app("sqlite://", clock=clock)

    @app.get("/v1/boom")
    def boom() -> None:
        raise RuntimeError("boom")

    with TestClient(app, raise_server_exceptions=False) as client:
        res = client.get("/v1/boom")
    assert res.status_code == 500
    assert res.json() == {"error": "internal_error"}
    for name, value in SECURITY_HEADERS.items():
        assert res.headers.get(name) == value


# ----- signed-prekey selection tie-break (H24) ------------------------------------


def test_newest_spk_wins_a_timestamp_tie(client: TestClient, app: FastAPI) -> None:
    target, _ = register_and_login(client)
    _, token = register_and_login(client)
    maker: sessionmaker[Session] = app.state.sessionmaker
    older = bytes([1]) * 1184
    newer = bytes([2]) * 1184
    with maker() as db:
        user_id = db.query(User).filter(User.uid == target.uid).one().id
        db.add(SignedPrekey(user_id=user_id, pub=older, sig=b"s" * 3309, uploaded_at=5.0))
        db.add(SignedPrekey(user_id=user_id, pub=newer, sig=b"s" * 3309, uploaded_at=5.0))
        db.commit()
    body = client.get(f"/v1/bundles/{target.uid}?opk=0", headers=auth(token)).json()
    assert base64.b64decode(body["spk_pub"]) == newer


# ----- session listing and bulk sign-out agree ----------------------------------


def test_logout_all_does_not_count_idle_expired_sessions(
    client: TestClient, clock: FakeClock
) -> None:
    account = Account()
    register(client, account)
    login(client, account)  # goes idle-expired below
    clock.advance(1000.0)
    keep = login(client, account)
    assert len(client.get("/v1/sessions", headers=auth(keep)).json()["sessions"]) == 1
    assert client.post("/v1/logout/all", headers=auth(keep)).json() == {"revoked": 0}


# ----- limiter memory stays bounded ------------------------------------------------


def test_rate_limiter_prunes_refilled_buckets(monkeypatch: pytest.MonkeyPatch) -> None:
    from app import rate_limit

    monkeypatch.setattr(rate_limit, "_PRUNE_THRESHOLD", 4)
    now = [0.0]
    limiter = TokenBucketLimiter(2, 1.0, clock=lambda: now[0])
    for key in ("a", "b", "c", "d"):
        assert limiter.allow(key)
    now[0] = 10.0  # every bucket has long since refilled
    assert limiter.allow("e")
    assert set(limiter._buckets) == {"e"}
