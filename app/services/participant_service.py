"""Admin-registered verified participant management helpers."""

from __future__ import annotations

import re
from typing import Any

from app.audit import record_audit_log
from app.db import inserted_id, utc_now_iso
from app.security import hash_password


class ParticipantError(Exception):
    """Domain error with explicit HTTP status code and user-facing detail."""

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def list_verified_participants(conn: Any, search_query: str = "") -> list[dict[str, Any]]:
    """List registered non-admin participant accounts."""
    like = f"%{search_query.strip()}%"
    rows = conn.execute(
        """
        SELECT u.id, u.email, u.username, u.display_name, u.status, u.mfa_enabled, u.created_at,
               t.name AS team_name, tm.role AS team_role
        FROM users u
        LEFT JOIN team_members tm ON tm.user_id = u.id
        LEFT JOIN teams t ON t.id = tm.team_id
        WHERE NOT EXISTS (SELECT 1 FROM admin_roles ar WHERE ar.user_id = u.id)
          AND (u.email LIKE ? OR u.username LIKE ? OR u.display_name LIKE ?)
        ORDER BY u.id DESC
        LIMIT 300
        """,
        (like, like, like),
    ).fetchall()
    return [dict(r) for r in rows]


def _derive_identity(
    conn: Any,
    *,
    email: str,
    username: str | None,
    display_name: str | None,
) -> tuple[str, str]:
    local = email.split("@", 1)[0].strip()
    resolved_display = display_name.strip() if display_name and display_name.strip() else (local[:64] if len(local) >= 2 else f"Player {local}")

    if username and username.strip():
        resolved_username = username.strip()
        dup_u = conn.execute(
            "SELECT id FROM users WHERE LOWER(username) = LOWER(?)",
            (resolved_username,),
        ).fetchone()
        if dup_u is not None:
            raise ParticipantError(409, "Username is already taken.")
        return resolved_username, resolved_display

    base = re.sub(r"[^a-zA-Z0-9_-]", "_", local).strip("_-")
    if len(base) < 3:
        base = f"{base or 'player'}_ctf"
    base = base[:26]
    candidate = base
    suffix = 2
    while conn.execute("SELECT 1 FROM users WHERE LOWER(username) = LOWER(?)", (candidate,)).fetchone() is not None:
        candidate = f"{base[:22]}_{suffix}"
        suffix += 1
    return candidate, resolved_display


def register_verified_participant(
    conn: Any,
    *,
    email: str,
    password: str,
    actor_id: int,
    username: str | None = None,
    display_name: str | None = None,
) -> dict[str, Any]:
    """Create a participant account with a verified email and initial password."""
    clean_email = email.strip().lower()
    dup_email = conn.execute(
        "SELECT id FROM users WHERE LOWER(email) = LOWER(?)",
        (clean_email,),
    ).fetchone()
    if dup_email is not None:
        raise ParticipantError(409, "This email is already registered.")

    resolved_username, resolved_display = _derive_identity(
        conn, email=clean_email, username=username, display_name=display_name
    )
    now_iso = utc_now_iso()
    pw_hash = hash_password(password)
    cur = conn.execute(
        """
        INSERT INTO users (email, username, display_name, password_hash, status, mfa_enabled, created_at)
        VALUES (?, ?, ?, ?, 'active', FALSE, ?)
        """,
        (clean_email, resolved_username, resolved_display, pw_hash, now_iso),
    )
    user_id = inserted_id(cur)
    record_audit_log(
        conn,
        actor_id=actor_id,
        action="verified_participant_registered",
        target_type="user",
        target_id=user_id,
        reason="Registered via Enter Verified Mail",
        metadata={"email": clean_email, "username": resolved_username},
    )
    return {
        "id": user_id,
        "email": clean_email,
        "username": resolved_username,
        "display_name": resolved_display,
        "created_at": now_iso,
    }


def remove_verified_participant(
    conn: Any,
    *,
    user_id: int,
    actor_id: int,
    reason: str,
) -> dict[str, Any]:
    """Remove a non-admin, non-captain participant account cleanly."""
    user = conn.execute("SELECT id, email, username FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        raise ParticipantError(404, "Participant not found.")

    has_admin = conn.execute("SELECT 1 FROM admin_roles WHERE user_id = ?", (user_id,)).fetchone()
    if has_admin is not None:
        raise ParticipantError(400, "Cannot remove an organizer or admin account from this page.")

    captain_team = conn.execute(
        "SELECT id, name FROM teams WHERE captain_user_id = ?",
        (user_id,),
    ).fetchone()
    if captain_team is not None:
        raise ParticipantError(
            400,
            f"Participant is captain of team '{captain_team['name']}'. Delete or transfer that team first.",
        )

    conn.execute("UPDATE score_events SET actor_id = NULL WHERE actor_id = ?", (user_id,))
    conn.execute("UPDATE audit_logs SET actor_id = NULL WHERE actor_id = ?", (user_id,))
    conn.execute("UPDATE security_events SET user_id = NULL WHERE user_id = ?", (user_id,))
    conn.execute("UPDATE device_enrollments SET approved_by = NULL WHERE approved_by = ?", (user_id,))
    conn.execute("UPDATE password_resets SET created_by = NULL WHERE created_by = ?", (user_id,))
    conn.execute("UPDATE announcements SET created_by = NULL WHERE created_by = ?", (user_id,))
    conn.execute("UPDATE team_invites SET used_by = NULL WHERE used_by = ?", (user_id,))
    conn.execute("DELETE FROM team_invites WHERE created_by = ?", (user_id,))
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))

    record_audit_log(
        conn,
        actor_id=actor_id,
        action="verified_participant_removed",
        target_type="user",
        target_id=user_id,
        reason=reason,
        metadata={"email": user["email"], "username": user["username"]},
    )
    return {"id": int(user["id"]), "email": user["email"], "username": user["username"]}
