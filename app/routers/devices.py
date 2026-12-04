"""Participant device enrollment (WebAuthn/passkey) and session visibility routes."""

from __future__ import annotations

import base64
import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, status

from app.audit import record_audit_log, record_security_event
from app.config import settings
from app.db import db_session, fetch_scalar, inserted_id, parse_iso, utc_now, utc_now_iso
from app.dependencies import AuthContext, require_auth, verify_csrf
from app.schemas import DeviceChallengeRequest, DeviceEnrollRequest, DeviceResetRequest

router = APIRouter(prefix="/api/v1/devices", tags=["devices"])


@router.get("")
def list_my_devices(ctx: AuthContext = Depends(require_auth)) -> dict[str, object]:
    with db_session() as conn:
        devices = conn.execute(
            """
            SELECT id, label, attestation_type, status, approved_at, revoked_at, reset_reason, created_at
            FROM device_enrollments
            WHERE user_id = ?
            ORDER BY id DESC
            """,
            (ctx.user_id,),
        ).fetchall()
        sessions = conn.execute(
            """
            SELECT id, user_agent_summary, mfa_verified, created_at, expires_at, last_seen_at, revoked_at
            FROM sessions
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 10
            """,
            (ctx.user_id,),
        ).fetchall()

    return {
        "devices": [dict(d) for d in devices],
        "sessions": [
            {**dict(s), "is_current": s["id"] == ctx.session_id} for s in sessions
        ],
        "byod_notice": (
            "WebAuthn/passkey enrollment supports venue supervision and audit trails. "
            "Device credentials are not treated as standalone proof of physical presence."
        ),
    }


@router.post("/challenge")
def issue_webauthn_challenge(
    payload: DeviceChallengeRequest,
    ctx: AuthContext = Depends(verify_csrf),
) -> dict[str, object]:
    raw_challenge = secrets.token_bytes(32)
    challenge_b64 = base64.urlsafe_b64encode(raw_challenge).decode("ascii").rstrip("=")
    now = utc_now()
    expires_at = (now + timedelta(minutes=5)).isoformat(timespec="seconds")

    with db_session(immediate=True) as conn:
        conn.execute(
            """
            INSERT INTO webauthn_challenges (user_id, challenge_b64, purpose, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (ctx.user_id, challenge_b64, payload.purpose, expires_at, now.isoformat(timespec="seconds")),
        )

    user_id_b64 = base64.urlsafe_b64encode(str(ctx.user_id).encode("utf-8")).decode("ascii").rstrip("=")
    return {
        "challenge_b64": challenge_b64,
        "rp": {"id": settings.webauthn_rp_id, "name": settings.webauthn_rp_name},
        "user": {
            "id": user_id_b64,
            "name": ctx.email,
            "displayName": ctx.display_name,
        },
        "expires_at": expires_at,
    }


@router.post("/enroll", status_code=status.HTTP_201_CREATED)
def enroll_device(
    payload: DeviceEnrollRequest,
    ctx: AuthContext = Depends(verify_csrf),
) -> dict[str, object]:
    now = utc_now()
    now_iso = now.isoformat(timespec="seconds")

    with db_session(immediate=True) as conn:
        ch_row = conn.execute(
            """
            SELECT id, expires_at, used_at
            FROM webauthn_challenges
            WHERE user_id = ? AND challenge_b64 = ? AND purpose = 'register'
            """,
            (ctx.user_id, payload.challenge_b64),
        ).fetchone()
        if ch_row is None or ch_row["used_at"] is not None or parse_iso(ch_row["expires_at"]) <= now:
            raise HTTPException(status_code=400, detail="Invalid or expired WebAuthn challenge.")

        dup_cred = conn.execute(
            "SELECT id FROM device_enrollments WHERE credential_ref = ?",
            (payload.credential_id,),
        ).fetchone()
        if dup_cred:
            raise HTTPException(status_code=409, detail="This device credential is already enrolled.")

        existing_active = fetch_scalar(
            conn,
            """
            SELECT COUNT(*) AS cnt FROM device_enrollments
            WHERE user_id = ? AND status IN ('approved', 'pending')
            """,
            (ctx.user_id,),
        )

        # First device for participant starts as pending if organizer approval is preferred,
        # or auto-approved on initial enrollment while subsequent/reset devices require organizer approval.
        initial_status = "approved" if existing_active == 0 else "pending"
        approved_at = now_iso if initial_status == "approved" else None

        conn.execute(
            "UPDATE webauthn_challenges SET used_at = ? WHERE id = ?",
            (now_iso, ch_row["id"]),
        )
        cur = conn.execute(
            """
            INSERT INTO device_enrollments (
                user_id, label, credential_ref, public_key_b64, attestation_type,
                status, approved_at, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ctx.user_id,
                payload.label,
                payload.credential_id,
                payload.public_key_b64,
                payload.attestation_type,
                initial_status,
                approved_at,
                now_iso,
            ),
        )
        device_id = inserted_id(cur)

        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="device_enrolled",
            target_type="device",
            target_id=device_id,
            reason=f"Initial enrollment ({initial_status})",
            metadata={"attestation_type": payload.attestation_type, "label": payload.label},
        )
        if initial_status == "pending":
            record_security_event(
                conn,
                event_type="additional_device_enrollment_pending",
                severity="medium",
                user_id=ctx.user_id,
                team_id=ctx.team_id,
                metadata={"device_id": device_id},
            )

    return {
        "device_id": device_id,
        "status": initial_status,
        "message": (
            "Device enrolled and active."
            if initial_status == "approved"
            else "Additional device submitted; organizer approval is required."
        ),
    }


@router.post("/{device_id}/request-reset")
def request_device_reset(
    device_id: int,
    payload: DeviceResetRequest,
    ctx: AuthContext = Depends(verify_csrf),
) -> dict[str, str]:
    with db_session(immediate=True) as conn:
        dev = conn.execute(
            "SELECT id, status FROM device_enrollments WHERE id = ? AND user_id = ?",
            (device_id, ctx.user_id),
        ).fetchone()
        if dev is None:
            raise HTTPException(status_code=404, detail="Device enrollment not found.")

        conn.execute(
            "UPDATE device_enrollments SET status = 'reset_requested', reset_reason = ? WHERE id = ?",
            (payload.reason, device_id),
        )
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="device_reset_requested",
            target_type="device",
            target_id=device_id,
            reason=payload.reason,
        )
        record_security_event(
            conn,
            event_type="device_reset_requested",
            severity="low",
            user_id=ctx.user_id,
            team_id=ctx.team_id,
            metadata={"device_id": device_id, "reason": payload.reason},
        )
    return {"message": "Device reset request submitted for organizer review."}


@router.delete("/{device_id}")
def delete_or_revoke_device(device_id: int, ctx: AuthContext = Depends(verify_csrf)) -> dict[str, str]:
    with db_session(immediate=True) as conn:
        dev = conn.execute(
            "SELECT id, status FROM device_enrollments WHERE id = ? AND user_id = ?",
            (device_id, ctx.user_id),
        ).fetchone()
        if dev is None:
            raise HTTPException(status_code=404, detail="Device not found.")
        if dev["status"] == "approved":
            raise HTTPException(
                status_code=403,
                detail="Approved competition devices require organizer approval to reset or revoke.",
            )
        conn.execute("DELETE FROM device_enrollments WHERE id = ?", (device_id,))
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="pending_device_removed",
            target_type="device",
            target_id=device_id,
            reason="Participant removed unapproved device",
        )
    return {"message": "Device removed."}
