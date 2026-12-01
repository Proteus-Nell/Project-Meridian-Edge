"""Request-scoped helpers shared by every route: the database session, the
names the security log may record (route template, peer address), and the one
way a route spends a rate-limit token."""

from __future__ import annotations

from collections.abc import Iterator

from fastapi import HTTPException, Request
from sqlalchemy.orm import Session, sessionmaker
from starlette.requests import HTTPConnection

from .rate_limit import TokenBucketLimiter
from .security_log import record_security_event


def get_session(request: Request) -> Iterator[Session]:
    maker: sessionmaker[Session] = request.app.state.sessionmaker
    with maker() as session:
        yield session


def route_template(request: Request) -> str:
    """Name the endpoint by its route template, never by the concrete URL.

    The concrete path interpolates path parameters - a target UID on
    /v1/bundles/{uid} - and arrives percent-decoded, so logging it would both
    record an account identifier and let a caller write its own text into the
    log line.
    """
    path = getattr(request.scope.get("route"), "path", None)
    return path if isinstance(path, str) else "unknown"


def client_ip(conn: HTTPConnection) -> str:
    """The connection's peer address, for rate-limit keys and the security log.

    Always the socket peer, never a request header: behind the proxy, uvicorn's
    --proxy-headers has already resolved it from the trusted forwarder only
    (FORWARDED_ALLOW_IPS), so a client cannot name its own address here.
    Works for HTTP requests and WebSockets alike.
    """
    client = conn.client
    return client.host if client is not None else "unknown"


def enforce_rate_limit(request: Request, limiter: TokenBucketLimiter, key: str) -> None:
    """Spend one token for `key`, or log the trip and refuse with the uniform 429.

    The key may be an account UID (per-account limits); the log line never
    carries it - only the route template and the peer address.

    Raises:
        HTTPException: 429 rate_limited when the bucket for `key` is empty.
    """
    if not limiter.allow(key):
        record_security_event(
            "rate_limit_exceeded", endpoint=route_template(request), client_ip=client_ip(request)
        )
        raise HTTPException(status_code=429, detail="rate_limited")
