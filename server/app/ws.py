"""WebSocket delivery.

Order of operations is the security property: origin check before accept,
authentication before the socket is attached to any queue, session-token
rotation on every connect. Frames over 64 KiB close the connection.
Ack handling matches the REST path: delete own rows only.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import functools
import json
from collections.abc import Callable
from typing import Any, cast

import anyio.from_thread
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy import CursorResult, delete, select, update
from sqlalchemy.orm import Session, sessionmaker
from starlette.websockets import WebSocketDisconnected, WebSocketState

from .auth import authenticate_token
from .constants import (
    ACK_MAX_IDS,
    MESSAGE_TTL_SECONDS,
    WS_AUTH_TIMEOUT_SECONDS,
    WS_FRAME_RATE_CAPACITY,
    WS_FRAME_RATE_WINDOW_SECONDS,
    WS_MAX_FRAME_BYTES,
)
from .models import QueuedMessage, SessionToken
from .security import hash_token, new_session_token
from .security_log import record_security_event

router = APIRouter()

# Close codes (4000-4999 = application-defined).
WS_CLOSE_BAD_ORIGIN = 4403
WS_CLOSE_AUTH_FAILED = 4401
WS_CLOSE_PROTOCOL = 4400
WS_CLOSE_RATE_LIMITED = 4429
WS_CLOSE_IDLE = 4408

# Largest queue id an ack may name. Ids are a 32-bit INTEGER primary key on
# Postgres, and anything past it would only reach the driver as an overflow.
_MAX_MESSAGE_ID = 2**31 - 1


class _FrameBudget:
    """Per-connection token bucket for inbound frames. Deliberately
    not the shared TokenBucketLimiter: that keys on strings in a dict that
    outlives the connection, which would leak one entry per socket ever
    opened over the server's lifetime."""

    def __init__(self, clock: Callable[[], float]) -> None:
        self._clock = clock
        self._tokens = float(WS_FRAME_RATE_CAPACITY)
        self._rate = WS_FRAME_RATE_CAPACITY / WS_FRAME_RATE_WINDOW_SECONDS
        self._updated = clock()

    def allow(self) -> bool:
        now = self._clock()
        elapsed = max(0.0, now - self._updated)
        self._tokens = min(WS_FRAME_RATE_CAPACITY, self._tokens + elapsed * self._rate)
        self._updated = now
        if self._tokens >= 1.0:
            self._tokens -= 1.0
            return True
        return False


class WsHub:
    """Live connections per user id, each tagged with the id of the session
    token it authenticated as, so a sign-out can find the sockets it ended.
    Lives on the event loop; handlers running in the threadpool reach it
    through close_sessions_from_thread."""

    def __init__(self) -> None:
        self._connections: dict[int, dict[WebSocket, int]] = {}

    def register(self, user_id: int, ws: WebSocket, token_id: int) -> None:
        self._connections.setdefault(user_id, {})[ws] = token_id

    def unregister(self, user_id: int, ws: WebSocket) -> None:
        conns = self._connections.get(user_id)
        if conns is not None:
            conns.pop(ws, None)
            if not conns:
                del self._connections[user_id]

    async def push(self, user_id: int, payload: dict[str, object]) -> None:
        for ws in list(self._connections.get(user_id, {})):
            try:
                await ws.send_json(payload)
            except Exception:
                self.unregister(user_id, ws)

    async def close_sessions(
        self, user_id: int, *, only: int | None = None, keep: int | None = None
    ) -> None:
        """Close a user's live sockets with the auth-failed code.

        Args:
            user_id (int): Account whose sockets are closed.
            only (int | None, optional): Close only the socket bound to this
                session token id. Defaults to None (every socket).
            keep (int | None, optional): Spare the socket bound to this session
                token id. Defaults to None (spare none).
        """
        for ws, token_id in list(self._connections.get(user_id, {}).items()):
            if (only is not None and token_id != only) or (keep is not None and token_id == keep):
                continue
            self.unregister(user_id, ws)
            await _close(ws, WS_CLOSE_AUTH_FAILED)


def close_sessions_from_thread(
    hub: WsHub, user_id: int, *, only: int | None = None, keep: int | None = None
) -> None:
    """Close live sockets from a synchronous route running in the threadpool.

    A revoked session must not keep its socket: the heartbeat ping means it
    would never idle out, so it would go on receiving pushes and acking (that
    is, deleting) queued messages long after the sign-out that ended it.

    Args:
        hub (WsHub): The app's socket registry.
        user_id (int): Account whose sockets are closed.
        only (int | None, optional): See WsHub.close_sessions. Defaults to None.
        keep (int | None, optional): See WsHub.close_sessions. Defaults to None.
    """
    anyio.from_thread.run(functools.partial(hub.close_sessions, user_id, only=only, keep=keep))


async def _close(websocket: WebSocket, code: int) -> None:
    """Close a socket unless something already did; a second close would raise."""
    if websocket.application_state != WebSocketState.CONNECTED:
        return
    with contextlib.suppress(WebSocketDisconnect, WebSocketDisconnected):
        await websocket.close(code=code)


async def _receive_text(websocket: WebSocket) -> str | None:
    """Next frame as text, or None for a binary frame (never valid here).

    Raises:
        WebSocketDisconnect: If the client went away.
    """
    message = await websocket.receive()
    if message["type"] == "websocket.disconnect":
        raise WebSocketDisconnect(message.get("code", 1000), message.get("reason"))
    text = message.get("text")
    return text if isinstance(text, str) else None


def _client_ip(websocket: WebSocket) -> str:
    client = websocket.client
    return client.host if client is not None else "unknown"


def _session_live(maker: sessionmaker[Session], token_id: int) -> bool:
    """True while the socket's session token still exists and is unrevoked.

    Checked on every inbound frame, so a sign-out handled by another worker
    process (which cannot reach this one's hub) still ends the socket on its
    next heartbeat at the latest, and never lets it ack first.
    """
    with maker() as db:
        row = db.get(SessionToken, token_id)
        return row is not None and not row.revoked


def _parse_frame(raw: str) -> dict[str, Any] | None:
    # The cap is in bytes: a code point can take four of them in UTF-8, so
    # counting characters would admit frames up to four times the limit.
    if len(raw) > WS_MAX_FRAME_BYTES or len(raw.encode("utf-8")) > WS_MAX_FRAME_BYTES:
        return None
    try:
        parsed: Any = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(parsed, dict):
        return None
    return parsed


@router.websocket("/v1/ws")
async def ws_endpoint(websocket: WebSocket) -> None:
    # Accept first so the rejection is a proper close frame with an
    # application code (a pre-accept close surfaces as an opaque HTTP 403).
    # Nothing is attached to any queue until origin AND auth both pass.
    await websocket.accept()
    idle_timeout: float = websocket.app.state.ws_idle_timeout_seconds
    allowed_origins: list[str] | None = websocket.app.state.allowed_origins
    if allowed_origins is not None:
        origin = websocket.headers.get("origin", "")
        if origin not in allowed_origins:
            record_security_event(
                "origin_rejected", endpoint="/v1/ws", client_ip=_client_ip(websocket)
            )
            await _close(websocket, WS_CLOSE_BAD_ORIGIN)
            return
    maker: sessionmaker[Session] = websocket.app.state.sessionmaker
    clock = websocket.app.state.clock

    try:
        raw = await asyncio.wait_for(_receive_text(websocket), timeout=WS_AUTH_TIMEOUT_SECONDS)
    except (TimeoutError, WebSocketDisconnect):
        await _close(websocket, WS_CLOSE_AUTH_FAILED)
        return
    frame = None if raw is None else _parse_frame(raw)
    token = frame.get("token") if frame is not None and frame.get("type") == "auth" else None
    if not isinstance(token, str):
        await _close(websocket, WS_CLOSE_AUTH_FAILED)
        return

    now: float = clock()
    with maker() as db:
        row = authenticate_token(db, token, now)
        retired = (
            None
            if row is None
            else cast(
                "CursorResult[Any]",
                db.execute(
                    update(SessionToken)
                    .where(SessionToken.id == row.id, SessionToken.revoked.is_(False))
                    .values(revoked=True)
                ),
            )
        )
        if row is None or retired is None or retired.rowcount != 1:
            # Unknown, revoked or expired - or retired a moment ago by a racing
            # connect or a sign-out. Only the connect whose conditional UPDATE
            # flips `revoked` may mint the successor, so one token can never
            # fork into two live sessions or outlive its own logout.
            db.commit()
            record_security_event(
                "auth_failure",
                endpoint="/v1/ws",
                client_ip=_client_ip(websocket),
                reason="invalid_token",
            )
            await _close(websocket, WS_CLOSE_AUTH_FAILED)
            return
        user_id = row.user_id
        # Token rotation on every WS connect: the presented token is retired
        # and a fresh one is issued over the socket. It continues the same
        # login, so it keeps that login's age (rows predating the column read
        # 0.0, and fall back to now).
        rotated = new_session_token()
        successor = SessionToken(
            token_hash=hash_token(rotated),
            user_id=user_id,
            created_at=row.created_at or now,
            last_used=now,
        )
        db.add(successor)
        db.flush()
        token_id = successor.id
        db.commit()

    hub = websocket.app.state.ws_hub
    budget = _FrameBudget(clock)
    try:
        await websocket.send_json({"type": "token", "token": rotated})
        hub.register(user_id, websocket, token_id)
        await _push_pending(websocket, maker, user_id, clock())
        while True:
            try:
                raw = await asyncio.wait_for(_receive_text(websocket), timeout=idle_timeout)
            except TimeoutError:
                await _close(websocket, WS_CLOSE_IDLE)
                return
            if not budget.allow():
                record_security_event(
                    "rate_limit_exceeded", endpoint="/v1/ws", client_ip=_client_ip(websocket)
                )
                await _close(websocket, WS_CLOSE_RATE_LIMITED)
                return
            if not _session_live(maker, token_id):
                await _close(websocket, WS_CLOSE_AUTH_FAILED)
                return
            frame = None if raw is None else _parse_frame(raw)
            if frame is None:
                await _close(websocket, WS_CLOSE_PROTOCOL)
                return
            kind = frame.get("type")
            if kind == "ping":
                await websocket.send_json({"type": "pong"})
            elif kind == "ack":
                ids = frame.get("ids")
                if isinstance(ids, list) and 0 < len(ids) <= ACK_MAX_IDS:
                    # bool is an int subclass, so `true` would otherwise ack id 1.
                    int_ids = [
                        i
                        for i in ids
                        if isinstance(i, int)
                        and not isinstance(i, bool)
                        and 1 <= i <= _MAX_MESSAGE_ID
                    ]
                    if int_ids:
                        with maker() as db:
                            db.execute(
                                delete(QueuedMessage).where(
                                    QueuedMessage.id.in_(int_ids),
                                    QueuedMessage.recipient_user_id == user_id,
                                )
                            )
                            db.commit()
    except (WebSocketDisconnect, WebSocketDisconnected):
        pass
    finally:
        hub.unregister(user_id, websocket)


async def _push_pending(
    websocket: WebSocket,
    maker: sessionmaker[Session],
    user_id: int,
    now: float,
) -> None:
    with maker() as db:
        db.execute(
            delete(QueuedMessage).where(
                QueuedMessage.recipient_user_id == user_id,
                QueuedMessage.created_at < now - MESSAGE_TTL_SECONDS,
            )
        )
        db.commit()
        rows = (
            db.execute(
                select(QueuedMessage)
                .where(QueuedMessage.recipient_user_id == user_id)
                .order_by(QueuedMessage.id)
            )
            .scalars()
            .all()
        )
        pending = [(row.id, base64.b64encode(row.envelope).decode()) for row in rows]
    for message_id, envelope in pending:
        await websocket.send_json({"type": "message", "id": message_id, "envelope": envelope})
