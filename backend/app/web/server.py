"""
The API and the dashboard.

    POST /api/login                       {"name", "password"} -> session cookie
    POST /api/logout
    GET  /api/me
    GET  /api/overview                    last 24 hours, rules, detector health
    GET  /api/incidents                   ?severity= &review= &rule= &ip= &sort= &offset=
    GET  /api/incidents/{id}              the incident and its alerts (?offset=)
    POST /api/incidents/{id}/review       {"verdict": "real" | "false" | null, "note"}
    WS   /api/live                        changed incidents as they happen

Everything except the login needs a session. The texts in an alert were
written by an attacker, so this page is a target: the content security policy
allows no inline scripts, and the dashboard only ever inserts them as text.
"""

import asyncio
import contextlib
import time
from collections import deque
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, WebSocket
from fastapi.encoders import jsonable_encoder
from fastapi.staticfiles import StaticFiles
from psycopg import OperationalError
from pydantic import BaseModel, Field
from starlette.responses import JSONResponse

from app.storage import queries, users
from app.storage.database import create_pool, migrate
from app.web.live import LiveUpdates

COOKIE = "session"
STATIC = Path(__file__).parent / "static"
_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; "
                               "img-src 'self'; connect-src 'self'; base-uri 'none'; "
                               "form-action 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}
_LOGIN_TRIES, _LOGIN_SECONDS = 10, 300
_SESSION_CHECK_SECONDS = 60


class Login(BaseModel):
    name: str = Field(max_length=100)
    password: str = Field(max_length=1000)


class Review(BaseModel):
    verdict: Literal["real", "false"] | None
    note: str = Field("", max_length=2000)


class LoginLimit:
    """At most 10 failed logins in 5 minutes from one address."""

    def __init__(self) -> None:
        self._failures: dict[str, deque[float]] = {}

    def blocked(self, address: str) -> bool:
        now = time.monotonic()
        for key in list(self._failures):
            times = self._failures[key]
            while times and now - times[0] > _LOGIN_SECONDS:
                times.popleft()
            if not times:
                del self._failures[key]
        return len(self._failures.get(address, ())) >= _LOGIN_TRIES

    def failed(self, address: str) -> None:
        self._failures.setdefault(address, deque()).append(time.monotonic())


def _same_origin(headers, scheme_host: str) -> bool:
    """Browsers name the page a request comes from. Another site's page may not use ours."""
    origin = headers.get("origin")
    return origin is None or urlsplit(origin).netloc == scheme_host


def create_app(database_url: str) -> FastAPI:
    pool = create_pool(database_url)
    live = LiveUpdates(database_url, lambda ids: queries.incidents_by_id(pool, ids))
    limit = LoginLimit()

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        async with pool:
            await migrate(pool)
            listener = asyncio.create_task(live.run())
            try:
                yield
            finally:
                listener.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await listener

    # No /docs page: it would load scripts from another site.
    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.live = live

    @app.middleware("http")
    async def protect(request: Request, call_next):
        if request.method not in ("GET", "HEAD") and not _same_origin(
                request.headers, request.headers.get("host", "")):
            response: Response = JSONResponse({"detail": "wrong origin"}, 403)
        else:
            response = await call_next(request)
        response.headers.update(_HEADERS)
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(OperationalError)
    async def no_database(request: Request, exc: OperationalError) -> JSONResponse:
        return JSONResponse({"detail": "the database can't be reached"}, 503)

    async def current_user(request: Request) -> str:
        user = await users.user_of(pool, request.cookies.get(COOKIE))
        if user is None:
            raise HTTPException(401, "please log in")
        return user

    User = Annotated[str, Depends(current_user)]
    Offset = Annotated[int, Query(ge=0, le=100_000)]

    @app.get("/api/health")
    async def health() -> dict:
        """For whoever restarts us. Needs no login and says nothing but yes."""
        async with pool.connection() as conn:
            await conn.execute("SELECT 1")
        return {"ok": True}

    @app.post("/api/login")
    async def login(body: Login, request: Request, response: Response) -> dict:
        address = request.client.host if request.client else ""
        if limit.blocked(address):
            raise HTTPException(429, "too many failed logins, try again in a few minutes")
        token = await users.log_in(pool, body.name, body.password)
        if token is None:
            limit.failed(address)
            raise HTTPException(401, "wrong name or password")
        response.set_cookie(COOKIE, token, httponly=True, samesite="strict",
                            secure=request.url.scheme == "https",
                            max_age=int(users.SESSION_LIFETIME.total_seconds()))
        return {"name": body.name}

    @app.post("/api/logout")
    async def logout(request: Request, response: Response) -> dict:
        if token := request.cookies.get(COOKIE):
            await users.log_out(pool, token)
        response.delete_cookie(COOKIE)
        return {}

    @app.get("/api/me")
    async def me(user: User) -> dict:
        return {"name": user}

    @app.get("/api/overview")
    async def overview(user: User) -> dict:
        return await queries.overview(pool)

    @app.get("/api/incidents")
    async def incidents(user: User,
                        severity: Literal["LOW", "MEDIUM", "HIGH"] | None = None,
                        review: Literal["open", "real", "false"] | None = None,
                        rule: Annotated[str | None, Query(pattern=r"^[A-Z0-9_]{1,40}$")] = None,
                        ip: Annotated[str | None, Query(pattern=r"^[^\x00]{1,64}$")] = None,
                        sort: Literal["recent", "severity"] = "recent",
                        offset: Offset = 0) -> dict:
        return await queries.list_incidents(pool, severity=severity, review=review, rule=rule,
                                            ip=ip, sort=sort, offset=offset)

    IncidentId = Annotated[str, Depends(_incident_id)]

    @app.get("/api/incidents/{incident_id}")
    async def incident(user: User, incident_id: IncidentId, offset: Offset = 0) -> dict:
        found = await queries.incidents_by_id(pool, [incident_id])
        if not found:
            raise HTTPException(404, "no such incident")
        return found[0] | {"alerts": await queries.incident_alerts(pool, incident_id, offset)}

    @app.post("/api/incidents/{incident_id}/review")
    async def review(user: User, incident_id: IncidentId, body: Review) -> dict:
        changed = await queries.review_incident(pool, incident_id, body.verdict, body.note, user)
        if changed is None:
            raise HTTPException(404, "no such incident")
        return changed

    @app.websocket("/api/live")
    async def live_updates(socket: WebSocket) -> None:
        # SameSite cookies don't cover every browser's WebSockets, so check the origin too.
        token = socket.cookies.get(COOKIE)
        if (not _same_origin(socket.headers, socket.headers.get("host", ""))
                or await users.user_of(pool, token) is None):
            await socket.close(4401)
            return
        await socket.accept()
        async with live.subscribe() as queue:
            sender = asyncio.create_task(_send(socket, queue, token))
            with contextlib.suppress(Exception):
                while (await socket.receive())["type"] != "websocket.disconnect":
                    pass                        # the browser has nothing to say
            sender.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await sender

    async def _send(socket: WebSocket, queue: asyncio.Queue[dict], token: str | None) -> None:
        checked = time.monotonic()
        while True:
            message = None
            with contextlib.suppress(TimeoutError):
                message = await asyncio.wait_for(queue.get(), _SESSION_CHECK_SECONDS)
            if time.monotonic() - checked >= _SESSION_CHECK_SECONDS:
                if await users.user_of(pool, token) is None:    # logged out or expired
                    await socket.close(4401)
                    return
                checked = time.monotonic()
            if message is not None:
                await socket.send_json(jsonable_encoder(message))

    app.mount("/", StaticFiles(directory=STATIC, html=True))
    return app


def _incident_id(incident_id: str) -> str:
    if not incident_id.isalnum() or len(incident_id) > 64:
        raise HTTPException(404, "no such incident")
    return incident_id

