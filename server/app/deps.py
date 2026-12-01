from __future__ import annotations

from collections.abc import Iterator

from fastapi import Request
from sqlalchemy.orm import Session, sessionmaker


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
