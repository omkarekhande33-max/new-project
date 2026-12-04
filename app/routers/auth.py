"""Authentication, session lifecycle, and TOTP MFA routes."""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status

from app.audit import record_audit_log, record_security_event
from app.config import settings
from app.db import db_session, inserted_id, parse_iso, utc_now, utc_now_iso
from app.dependencies import (
    AuthContext,
    SESSION_COOKIE_NAME,
    require_auth,
    verify_csrf,
    verify_csrf_allow_suspended,
)
from app.schemas import (
    ChangePasswordRequest,
    LoginRequest,
    MfaVerifyRequest,
    PasswordResetConfirmRequest,
    RegisterRequest,
)
from app.security import (
    decrypt_secret,
    encrypt_secret,
    generate_opaque_token,
    generate_totp_secret,
    hash_password,
    hash_token,
    rate_limiter,
    totp_uri,
    verify_password,
    verify_totp,
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


def _client_key(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, request: Request) -> dict[str, object]:
    if not payload.accept_rules:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You must accept the event rules and privacy notice.",
        )

    allowed, retry_after = rate_limiter.check_and_record(
        f"register:{_client_key(request)}", max_requests=10, window_seconds=300
    )
    if not allowed:
        with db_session() as conn:
            record_security_event(
                conn,
                event_type="register_rate_limited",
                severity="medium",
                metadata={"retry_after": retry_after},
            )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many registration attempts. Please try again later.",
        )

    now_iso = utc_now_iso()
    pw_hash = hash_password(payload.password)

    with db_session(immediate=True) as conn:
        event_row = conn.execute(
            "SELECT id, registration_open FROM events ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if event_row and not event_row["registration_open"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Registration is currently closed.",
            )

        dup = conn.execute(
            "SELECT id FROM users WHERE LOWER(email) = LOWER(?) OR LOWER(username) = LOWER(?)",
            (payload.email, payload.username),
        ).fetchone()
        if dup:
            # Generic failure message to prevent account enumeration.
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Registration could not be completed with the provided details.",
            )

        cur = conn.execute(
            """
            INSERT INTO users (email, username, display_name, password_hash, status, mfa_enabled, created_at)
            VALUES (?, ?, ?, ?, 'active', FALSE, ?)
            """,
            (payload.email, payload.username, payload.display_name, pw_hash, now_iso),
        )
        user_id = inserted_id(cur)
        record_audit_log(
            conn,
            actor_id=user_id,
            action="user_registered",
            target_type="user",
            target_id=user_id,
            reason="Self registration",
        )

    return {
        "user_id": user_id,
        "username": payload.username,
        "display_name": payload.display_name,
        "message": "Account registered. Please log in.",
    }


@router.post("/login")
def login(payload: LoginRequest, request: Request, response: Response) -> dict[str, object]:
    client_ip = _client_key(request)
    allowed, retry_after = rate_limiter.check_and_record(
        f"login:{client_ip}", max_requests=15, window_seconds=300
    )
    if not allowed:
        with db_session() as conn:
            record_security_event(
                conn,
                event_type="login_rate_limited",
                severity="high",
                metadata={"retry_after": retry_after},
            )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Please wait before retrying.",
        )

    with db_session(immediate=True) as conn:
        user = conn.execute(
            """
            SELECT id, email, username, display_name, password_hash, status, mfa_enabled, mfa_secret_enc
            FROM users
            WHERE LOWER(email) = LOWER(?)
            """,
            (payload.email,),
        ).fetchone()

        if user is None or not verify_password(payload.password, user["password_hash"]):
            record_security_event(
                conn,
                event_type="login_failed",
                severity="low",
                user_id=user["id"] if user else None,
                metadata={"reason": "invalid_credentials"},
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password.",
            )

        roles_rows = conn.execute(
            "SELECT role FROM admin_roles WHERE user_id = ?",
            (user["id"],),
        ).fetchall()
        roles = [r["role"] for r in roles_rows]

        if user["status"] != "active":
            record_security_event(
                conn,
                event_type="suspended_account_login_attempt",
                severity="medium",
                user_id=user["id"],
            )
            if roles:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Account is suspended or inactive. Contact organizers.",
                )

        mfa_verified = True
        if bool(user["mfa_enabled"]):
            if not payload.totp_code:
                mfa_verified = False
            else:
                secret = decrypt_secret(user["mfa_secret_enc"])
                if not verify_totp(secret, payload.totp_code):
                    record_security_event(
                        conn,
                        event_type="mfa_failed",
                        severity="medium",
                        user_id=user["id"],
                    )
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Invalid MFA verification code.",
                    )

        now = utc_now()
        now_iso = now.isoformat(timespec="seconds")
        expires_iso = (now + timedelta(hours=settings.session_ttl_hours)).isoformat(timespec="seconds")

        if settings.enforce_single_session:
            conn.execute(
                """
                UPDATE sessions
                SET revoked_at = ?
                WHERE user_id = ? AND revoked_at IS NULL
                """,
                (now_iso, user["id"]),
            )

        raw_session = generate_opaque_token(32)
        csrf_token = generate_opaque_token(24)
        ua = request.headers.get("User-Agent", "")[:180]
        conn.execute(
            """
            INSERT INTO sessions (
                user_id, session_hash, csrf_token, mfa_verified,
                user_agent_summary, created_at, expires_at, last_seen_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user["id"],
                hash_token(raw_session),
                csrf_token,
                mfa_verified,
                ua,
                now_iso,
                expires_iso,
                now_iso,
            ),
        )

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_session,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )

    return {
        "user": {
            "id": user["id"],
            "email": user["email"],
            "username": user["username"],
            "display_name": user["display_name"],
            "status": user["status"],
            "roles": roles,
            "mfa_enabled": bool(user["mfa_enabled"]),
            "mfa_verified": mfa_verified,
        },
        "csrf_token": csrf_token,
        "session_token": raw_session,
        "mfa_required": bool(user["mfa_enabled"]) and not mfa_verified,
    }


@router.post("/logout")
def logout(response: Response, ctx: AuthContext = Depends(verify_csrf_allow_suspended)) -> dict[str, str]:
    with db_session(immediate=True) as conn:
        conn.execute(
            "UPDATE sessions SET revoked_at = ? WHERE id = ?",
            (utc_now_iso(), ctx.session_id),
        )
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return {"message": "Logged out."}


@router.get("/me")
def me(ctx: AuthContext = Depends(require_auth)) -> dict[str, object]:
    return {
        "user_id": ctx.user_id,
        "email": ctx.email,
        "username": ctx.username,
        "display_name": ctx.display_name,
        "roles": sorted(ctx.roles),
        "mfa_enabled": ctx.mfa_enabled,
        "mfa_verified": ctx.mfa_verified,
        "team": {
            "id": ctx.team_id,
            "name": ctx.team_name,
            "role": ctx.team_role,
            "status": ctx.team_status,
        }
        if ctx.team_id
        else None,
        "approved_device_count": ctx.approved_device_count,
        "csrf_token": ctx.csrf_token,
    }


@router.post("/mfa/setup")
def mfa_setup(ctx: AuthContext = Depends(verify_csrf)) -> dict[str, str]:
    """Generate a new TOTP secret for enrollment (confirmed via /mfa/enable)."""
    secret = generate_totp_secret()
    enc = encrypt_secret(secret)
    with db_session(immediate=True) as conn:
        conn.execute(
            "UPDATE users SET mfa_secret_enc = ? WHERE id = ?",
            (enc, ctx.user_id),
        )
    return {
        "secret": secret,
        "otpauth_uri": totp_uri(secret, ctx.email),
        "message": "Scan or enter this secret in your authenticator app, then verify with a 6-digit code.",
    }


@router.post("/mfa/enable")
def mfa_enable(payload: MfaVerifyRequest, ctx: AuthContext = Depends(verify_csrf)) -> dict[str, object]:
    with db_session(immediate=True) as conn:
        row = conn.execute(
            "SELECT mfa_secret_enc FROM users WHERE id = ?",
            (ctx.user_id,),
        ).fetchone()
        if not row or not row["mfa_secret_enc"]:
            raise HTTPException(status_code=400, detail="Run MFA setup first.")
        secret = decrypt_secret(row["mfa_secret_enc"])
        if not verify_totp(secret, payload.code):
            raise HTTPException(status_code=400, detail="Invalid verification code.")

        conn.execute("UPDATE users SET mfa_enabled = TRUE WHERE id = ?", (ctx.user_id,))
        conn.execute("UPDATE sessions SET mfa_verified = TRUE WHERE id = ?", (ctx.session_id,))
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="mfa_enabled",
            target_type="user",
            target_id=ctx.user_id,
            reason="User enrolled TOTP MFA",
        )
    return {"mfa_enabled": True, "mfa_verified": True}


@router.post("/mfa/verify")
def mfa_verify(payload: MfaVerifyRequest, ctx: AuthContext = Depends(verify_csrf)) -> dict[str, object]:
    with db_session(immediate=True) as conn:
        row = conn.execute(
            "SELECT mfa_enabled, mfa_secret_enc FROM users WHERE id = ?",
            (ctx.user_id,),
        ).fetchone()
        if not row or not row["mfa_enabled"] or not row["mfa_secret_enc"]:
            raise HTTPException(status_code=400, detail="MFA is not enabled on this account.")
        secret = decrypt_secret(row["mfa_secret_enc"])
        if not verify_totp(secret, payload.code):
            record_security_event(
                conn,
                event_type="mfa_stepup_failed",
                severity="medium",
                user_id=ctx.user_id,
            )
            raise HTTPException(status_code=401, detail="Invalid MFA code.")
        conn.execute("UPDATE sessions SET mfa_verified = TRUE WHERE id = ?", (ctx.session_id,))
    return {"mfa_verified": True}


@router.post("/change-password")
def change_password(
    payload: ChangePasswordRequest,
    ctx: AuthContext = Depends(verify_csrf),
) -> dict[str, str]:
    with db_session(immediate=True) as conn:
        user = conn.execute(
            "SELECT password_hash FROM users WHERE id = ?",
            (ctx.user_id,),
        ).fetchone()
        if user is None or not verify_password(payload.current_password, user["password_hash"]):
            raise HTTPException(status_code=400, detail="Current password is incorrect.")

        new_hash = hash_password(payload.new_password)
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, ctx.user_id))
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="password_changed",
            target_type="user",
            target_id=ctx.user_id,
            reason="User updated password",
        )
    return {"message": "Password updated successfully."}


@router.post("/reset-password")
def confirm_password_reset(
    payload: PasswordResetConfirmRequest,
    request: Request,
) -> dict[str, str]:
    allowed, _ = rate_limiter.check_and_record(
        f"pwreset:{_client_key(request)}", max_requests=10, window_seconds=300
    )
    if not allowed:
        raise HTTPException(status_code=429, detail="Too many reset attempts. Wait before retrying.")

    token_hash = hash_token(payload.reset_token)
    now = utc_now()
    now_iso = now.isoformat(timespec="seconds")

    with db_session(immediate=True) as conn:
        rec = conn.execute(
            "SELECT id, user_id, expires_at, used_at FROM password_resets WHERE token_hash = ?",
            (token_hash,),
        ).fetchone()
        if rec is None or rec["used_at"] is not None or parse_iso(rec["expires_at"]) <= now:
            raise HTTPException(status_code=400, detail="Invalid or expired recovery token.")

        new_hash = hash_password(payload.new_password)
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, rec["user_id"]))
        conn.execute("UPDATE password_resets SET used_at = ? WHERE id = ?", (now_iso, rec["id"]))
        conn.execute(
            "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            (now_iso, rec["user_id"]),
        )
        record_audit_log(
            conn,
            actor_id=rec["user_id"],
            action="password_reset_completed",
            target_type="user",
            target_id=rec["user_id"],
            reason="Completed password recovery with single-use token",
        )
    return {"message": "Password reset complete. You may now sign in with your new password."}
