"""FastAPI dependencies for authentication, CSRF, team context, and RBAC."""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from typing import Any

from fastapi import Depends, HTTPException, Request, status

from app.audit import record_security_event
from app.db import db_session, parse_iso, utc_now
from app.security import hash_token

SESSION_COOKIE_NAME = "cookies_ctf_session"


@dataclass
class AuthContext:
    user_id: int
    email: str
    username: str
    display_name: str
    status: str
    mfa_enabled: bool
    mfa_verified: bool
    session_id: int
    csrf_token: str
    roles: set[str]
    team_id: int | None
    team_name: str | None
    team_role: str | None
    team_status: str | None
    approved_device_count: int


def _load_auth_context(conn: Any, raw_token: str) -> AuthContext | None:
    session_hash = hash_token(raw_token)
    row = conn.execute(
        """
        SELECT
            s.id AS session_id,
            s.user_id,
            s.csrf_token,
            s.mfa_verified,
            s.expires_at,
            s.revoked_at,
            s.last_seen_at,
            u.email,
            u.username,
            u.display_name,
            u.status AS user_status,
            u.mfa_enabled,
            (
                SELECT COUNT(*)
                FROM device_enrollments d
                WHERE d.user_id = u.id AND d.status = 'approved'
            ) AS approved_device_count
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.session_hash = ?
        """,
        (session_hash,),
    ).fetchone()

    if row is None:
        return None
    if row["revoked_at"] is not None:
        return None
    now = utc_now()
    if parse_iso(row["expires_at"]) <= now:
        return None

    # Throttle last_seen_at writes to once every 60s to avoid remote DB write RTT on every page view
    last_seen = parse_iso(row["last_seen_at"])
    if (now - last_seen).total_seconds() >= 60:
        conn.execute(
            "UPDATE sessions SET last_seen_at = ? WHERE id = ?",
            (now.isoformat(timespec="seconds"), row["session_id"]),
        )

    roles_rows = conn.execute(
        "SELECT role FROM admin_roles WHERE user_id = ?",
        (row["user_id"],),
    ).fetchall()
    roles = {r["role"] for r in roles_rows}

    team_row = conn.execute(
        """
        SELECT t.id AS team_id, t.name AS team_name, tm.role AS team_role, t.status AS team_status
        FROM team_members tm
        JOIN teams t ON t.id = tm.team_id
        JOIN events e ON e.id = t.event_id
        WHERE tm.user_id = ?
        ORDER BY e.id DESC
        LIMIT 1
        """,
        (row["user_id"],),
    ).fetchone()

    return AuthContext(
        user_id=row["user_id"],
        email=row["email"],
        username=row["username"],
        display_name=row["display_name"],
        status=row["user_status"],
        mfa_enabled=bool(row["mfa_enabled"]),
        mfa_verified=bool(row["mfa_verified"]),
        session_id=row["session_id"],
        csrf_token=row["csrf_token"],
        roles=roles,
        team_id=team_row["team_id"] if team_row else None,
        team_name=team_row["team_name"] if team_row else None,
        team_role=team_row["team_role"] if team_row else None,
        team_status=team_row["team_status"] if team_row else None,
        approved_device_count=int(row["approved_device_count"] or 0),
    )


def get_optional_auth(request: Request) -> AuthContext | None:
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            raw_token = auth_header[7:].strip()
    if not raw_token:
        return None
    with db_session() as conn:
        return _load_auth_context(conn, raw_token)


def require_auth_allow_suspended(request: Request) -> AuthContext:
    ctx = get_optional_auth(request)
    if ctx is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    return ctx


def require_auth(request: Request) -> AuthContext:
    ctx = require_auth_allow_suspended(request)
    if ctx.status != "active":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is suspended.",
        )
    return ctx


def _check_csrf(request: Request, ctx: AuthContext) -> AuthContext:
    """Enforce CSRF validation for cookie-authenticated state-changing requests."""
    used_cookie = SESSION_COOKIE_NAME in request.cookies
    used_bearer = request.headers.get("Authorization", "").startswith("Bearer ")
    if used_cookie and not used_bearer:
        header_token = request.headers.get("X-CSRF-Token", "")
        if not header_token or not hmac.compare_digest(header_token, ctx.csrf_token):
            with db_session() as conn:
                record_security_event(
                    conn,
                    event_type="csrf_validation_failed",
                    severity="medium",
                    user_id=ctx.user_id,
                    team_id=ctx.team_id,
                    metadata={"path": request.url.path},
                )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid or missing CSRF token.",
            )
    return ctx


def verify_csrf(request: Request, ctx: AuthContext = Depends(require_auth)) -> AuthContext:
    return _check_csrf(request, ctx)


def verify_csrf_allow_suspended(
    request: Request, ctx: AuthContext = Depends(require_auth_allow_suspended)
) -> AuthContext:
    return _check_csrf(request, ctx)


def require_admin_roles(*allowed_roles: str):
    """Require one of the allowed admin roles (or super_admin) plus MFA verification if enabled."""

    def _checker(request: Request, ctx: AuthContext = Depends(require_auth)) -> AuthContext:
        if not ctx.roles:
            with db_session() as conn:
                record_security_event(
                    conn,
                    event_type="unauthorized_admin_access",
                    severity="high",
                    user_id=ctx.user_id,
                    team_id=ctx.team_id,
                    metadata={"path": request.url.path},
                )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin access required.")

        if "super_admin" not in ctx.roles and not (ctx.roles & set(allowed_roles)):
            with db_session() as conn:
                record_security_event(
                    conn,
                    event_type="insufficient_admin_role",
                    severity="medium",
                    user_id=ctx.user_id,
                    team_id=ctx.team_id,
                    metadata={"path": request.url.path, "required": list(allowed_roles)},
                )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient administrative privileges.",
            )

        if ctx.mfa_enabled and not ctx.mfa_verified:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admin MFA verification required for this session.",
            )
        return ctx

    return _checker
