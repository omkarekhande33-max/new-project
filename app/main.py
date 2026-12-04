"""COOKIES CTF FastAPI Application Entrypoint."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from app.config import settings
from app.db import db_session, init_db, utc_now_iso
from app.routers import admin, auth, challenges, devices, events, pages, support, teams
from app.seed import seed_demo_data

STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    if settings.environment != "production":
        seed_demo_data()
    yield


app = FastAPI(
    title="COOKIES CTF Platform",
    version="1.0.0",
    description="Team-based CTF competition platform with wave engine, HMAC team flags, WebAuthn device enrollment, and audited scoring.",
    lifespan=lifespan,
)


class SecurityHeadersMiddleware:
    """Pure ASGI middleware to attach hardened HTTP response headers."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                headers.extend(
                    [
                        (b"x-content-type-options", b"nosniff"),
                        (b"x-frame-options", b"DENY"),
                        (b"referrer-policy", b"strict-origin-when-cross-origin"),
                        (b"permissions-policy", b"geolocation=(), microphone=(), camera=()"),
                        (
                            b"content-security-policy",
                            b"default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                            b"font-src 'self' https://fonts.gstatic.com data:; "
                            b"script-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                            b"frame-ancestors 'none'; base-uri 'self';",
                        ),
                    ]
                )
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_with_headers)


app.add_middleware(SecurityHeadersMiddleware)


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

app.include_router(auth.router)
app.include_router(teams.router)
app.include_router(events.router)
app.include_router(challenges.router)
app.include_router(devices.router)
app.include_router(support.router)
app.include_router(admin.router)
app.include_router(pages.router)


@app.get("/health", tags=["health"])
def health_check() -> JSONResponse:
    with db_session() as conn:
        conn.execute("SELECT 1").fetchone()
    return JSONResponse(
        {
            "status": "ok",
            "service": "cookies-ctf",
            "environment": settings.environment,
            "server_time_utc": utc_now_iso(),
        }
    )
