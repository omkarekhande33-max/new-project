"""Participant Help & Support desk routes."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, status

from app.audit import record_audit_log
from app.db import db_session, inserted_id, parse_iso, utc_now, utc_now_iso
from app.dependencies import AuthContext, require_auth, verify_csrf
from app.schemas import SupportMessageCreateRequest
from app.services.live_sync import publish_live_update

router = APIRouter(prefix="/api/v1/support", tags=["support"])

SUPPORT_RETENTION_MINUTES = 10


def purge_expired_support_messages(conn: Any) -> int:
    """Delete support message history older than 10 minutes."""
    cutoff_dt = utc_now() - timedelta(minutes=SUPPORT_RETENTION_MINUTES)
    rows = conn.execute("SELECT id, created_at FROM support_messages").fetchall()
    expired_ids: list[int] = []
    for row in rows:
        try:
            if parse_iso(row["created_at"]) <= cutoff_dt:
                expired_ids.append(int(row["id"]))
        except Exception:
            continue
    for msg_id in expired_ids:
        conn.execute("DELETE FROM support_messages WHERE id = ?", (msg_id,))
    return len(expired_ids)


@router.get("/messages")
def list_my_support_messages(ctx: AuthContext = Depends(require_auth)) -> dict[str, object]:
    with db_session(immediate=True) as conn:
        purge_expired_support_messages(conn)
        rows = conn.execute(
            """
            SELECT sm.*, u.username AS replier_username
            FROM support_messages sm
            LEFT JOIN users u ON u.id = sm.replied_by
            WHERE sm.user_id = ?
            ORDER BY sm.id DESC
            LIMIT 50
            """,
            (ctx.user_id,),
        ).fetchall()
    return {"messages": [dict(r) for r in rows]}


@router.post("/messages", status_code=status.HTTP_201_CREATED)
def create_support_message(
    payload: SupportMessageCreateRequest,
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_auth),
) -> dict[str, object]:
    now_iso = utc_now_iso()
    subject = payload.subject.strip()
    message = payload.message.strip()
    with db_session(immediate=True) as conn:
        purge_expired_support_messages(conn)
        cur = conn.execute(
            """
            INSERT INTO support_messages (user_id, team_id, category, subject, message, status, created_at)
            VALUES (?, ?, ?, ?, ?, 'open', ?)
            """,
            (ctx.user_id, ctx.team_id, payload.category, subject, message, now_iso),
        )
        msg_id = inserted_id(cur)
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="support_message_created",
            target_type="support_message",
            target_id=msg_id,
            reason=subject,
            metadata={"category": payload.category},
        )
    publish_live_update(
        "support_ticket",
        message=f"@{ctx.username}: {subject}",
    )
    return {
        "id": msg_id,
        "status": "open",
        "created_at": now_iso,
        "message": "Your question has been sent to the organizers.",
    }
