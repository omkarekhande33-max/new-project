"""Admin console APIs with least-privilege RBAC and mandatory audit trails."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import secrets
from datetime import timedelta
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from fastapi.responses import StreamingResponse

from app.audit import record_audit_log
from app.config import settings
from app.db import db_session, fetch_scalar, inserted_id, is_postgres, utc_now, utc_now_iso
from app.dependencies import AuthContext, require_admin_roles, verify_csrf
from app.schemas import (
    AdminAccountStatusRequest,
    AdminAnnouncementRequest,
    AdminChallengeCreateRequest,
    AdminChallengeUpdateRequest,
    AdminDeviceDecisionRequest,
    AdminEventUpdateRequest,
    AdminIssueResetRequest,
    AdminRoleUpdateRequest,
    AdminScoreAdjustRequest,
    AdminSelectFinalistsRequest,
    AdminSupportReplyRequest,
    AdminTeamCaptainTransferRequest,
    AdminTeamFinalistToggleRequest,
    AdminVerifiedParticipantCreateRequest,
    AdminVerifiedParticipantPasswordRequest,
    AdminWaveCreateRequest,
    AdminWaveUpdateRequest,
)
from app.security import compute_flag_digest, generate_opaque_token, hash_password, hash_token
from app.routers.support import purge_expired_support_messages
from app.services.email_service import send_participant_credentials_email
from app.services.flag_service import allocate_flags_for_all_teams, allocate_team_flag
from app.services.live_sync import publish_live_update
from app.services.participant_service import (
    ParticipantError,
    list_verified_participants,
    register_verified_participant,
    remove_verified_participant,
)
from app.services.scoring_service import apply_score_adjustment, get_leaderboard, normalize_challenge_hints
from app.services.team_service import delete_team_record, list_teams_with_details

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])


@router.get("/overview")
def admin_overview(
    ctx: AuthContext = Depends(
        require_admin_roles(
            "event_manager", "challenge_manager", "security_admin", "score_manager"
        )
    ),
) -> dict[str, object]:
    with db_session() as conn:
        event = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 1").fetchone()
        counts = {
            "users": fetch_scalar(conn, "SELECT COUNT(*) FROM users"),
            "teams": fetch_scalar(conn, "SELECT COUNT(*) FROM teams"),
            "challenges": fetch_scalar(conn, "SELECT COUNT(*) FROM challenges"),
            "published_challenges": fetch_scalar(
                conn, "SELECT COUNT(*) FROM challenges WHERE status = 'published'"
            ),
            "solves": fetch_scalar(conn, "SELECT COUNT(*) FROM solves"),
            "submissions": fetch_scalar(conn, "SELECT COUNT(*) FROM submissions"),
            "open_security_events": fetch_scalar(
                conn, "SELECT COUNT(*) FROM security_events WHERE resolved = FALSE"
            ),
            "pending_devices": fetch_scalar(
                conn,
                "SELECT COUNT(*) FROM device_enrollments WHERE status IN ('pending', 'reset_requested')",
            ),
            "active_sessions": fetch_scalar(
                conn, "SELECT COUNT(*) FROM sessions WHERE revoked_at IS NULL"
            ),
        }
    return {
        "server_time_utc": utc_now_iso(),
        "actor_roles": sorted(ctx.roles),
        "event": dict(event) if event else None,
        "counts": counts,
    }


@router.patch("/events/{event_id}")
def update_event(
    event_id: int,
    payload: AdminEventUpdateRequest,
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("event_manager")),
) -> dict[str, object]:
    with db_session(immediate=True) as conn:
        ev = conn.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
        if ev is None:
            raise HTTPException(status_code=404, detail="Event not found.")

        updates: dict[str, Any] = {}
        for field in (
            "status",
            "max_team_size",
            "max_teams",
            "freeze_at",
            "tie_break_rule",
            "rules_markdown",
        ):
            val = getattr(payload, field)
            if val is not None:
                updates[field] = val
        if payload.registration_open is not None:
            updates["registration_open"] = payload.registration_open
        if payload.scoreboard_frozen is not None:
            updates["scoreboard_frozen"] = payload.scoreboard_frozen
            if payload.scoreboard_frozen and not payload.freeze_at:
                if not ev["scoreboard_frozen"] or not ev["freeze_at"]:
                    updates["freeze_at"] = utc_now_iso()
            elif not payload.scoreboard_frozen and payload.freeze_at is None:
                updates["freeze_at"] = None

        if updates:
            set_clause = ", ".join(f"{k} = ?" for k in updates)
            conn.execute(
                f"UPDATE events SET {set_clause} WHERE id = ?",
                [*updates.values(), event_id],
            )
            record_audit_log(
                conn,
                actor_id=ctx.user_id,
                action="event_updated",
                target_type="event",
                target_id=event_id,
                reason=payload.reason,
                metadata=updates,
            )

        updated = conn.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
    publish_live_update("event", message="Event configuration updated.")
    return {"event": dict(updated) if updated else None}


@router.post("/announcements", status_code=status.HTTP_201_CREATED)
def create_announcement(
    payload: AdminAnnouncementRequest,
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("event_manager")),
) -> dict[str, object]:
    now_iso = utc_now_iso()
    with db_session(immediate=True) as conn:
        cur = conn.execute(
            """
            INSERT INTO announcements (event_id, title, body, severity, created_by, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (payload.event_id, payload.title, payload.body, payload.severity, ctx.user_id, now_iso),
        )
        ann_id = inserted_id(cur)
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="announcement_published",
            target_type="announcement",
            target_id=ann_id,
            reason=payload.title,
        )
    publish_live_update("announcements", message=f"New announcement: {payload.title}")
    return {"id": ann_id, "created_at": now_iso}


@router.delete("/announcements/{announcement_id}")
def delete_announcement(
    announcement_id: int,
    reason: str = "Removed by Event Manager",
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("event_manager")),
) -> dict[str, str]:
    with db_session(immediate=True) as conn:
        row = conn.execute(
            "SELECT id, title FROM announcements WHERE id = ?",
            (announcement_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Announcement not found.")
        conn.execute("DELETE FROM announcements WHERE id = ?", (announcement_id,))
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="announcement_deleted",
            target_type="announcement",
            target_id=announcement_id,
            reason=reason,
            metadata={"title": row["title"]},
        )
    publish_live_update("announcements", message="Announcements updated.")
    return {"message": "Announcement deleted successfully."}


@router.get("/waves")
def list_waves_admin(
    ctx: AuthContext = Depends(require_admin_roles("event_manager", "challenge_manager")),
) -> dict[str, object]:
    with db_session() as conn:
        rows = conn.execute("SELECT * FROM waves ORDER BY event_id DESC, sequence ASC").fetchall()
    return {"waves": [dict(r) for r in rows]}


@router.post("/waves", status_code=status.HTTP_201_CREATED)
def create_wave(
    payload: AdminWaveCreateRequest,
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("event_manager")),
) -> dict[str, object]:
    with db_session(immediate=True) as conn:
        cur = conn.execute(
            """
            INSERT INTO waves (event_id, sequence, name, stage, opens_at, closes_at, mode, description)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                payload.event_id,
                payload.sequence,
                payload.name,
                payload.stage,
                payload.opens_at,
                payload.closes_at,
                payload.mode,
                payload.description,
            ),
        )
        wave_id = inserted_id(cur)
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="wave_created",
            target_type="wave",
            target_id=wave_id,
            reason=payload.name,
        )
    publish_live_update("waves", message=f"Wave added: {payload.name}")
    return {"id": wave_id}


@router.patch("/waves/{wave_id}")
def update_wave(
    wave_id: int,
    payload: AdminWaveUpdateRequest,
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("event_manager")),
) -> dict[str, object]:
    with db_session(immediate=True) as conn:
        w = conn.execute("SELECT * FROM waves WHERE id = ?", (wave_id,)).fetchone()
        if w is None:
            raise HTTPException(status_code=404, detail="Wave not found.")
        updates = {
            k: getattr(payload, k)
            for k in ("name", "opens_at", "closes_at", "mode", "description")
            if getattr(payload, k) is not None
        }
        if updates:
            set_clause = ", ".join(f"{k} = ?" for k in updates)
            conn.execute(f"UPDATE waves SET {set_clause} WHERE id = ?", [*updates.values(), wave_id])
            record_audit_log(
                conn,
                actor_id=ctx.user_id,
                action="wave_updated",
                target_type="wave",
                target_id=wave_id,
                reason=payload.reason,
                metadata=updates,
            )
        updated = conn.execute("SELECT * FROM waves WHERE id = ?", (wave_id,)).fetchone()
    publish_live_update("waves", message="Competition wave schedule updated.")
    return {"wave": dict(updated) if updated else None}


@router.get("/challenges")
def list_challenges_admin(
    ctx: AuthContext = Depends(require_admin_roles("challenge_manager", "event_manager")),
) -> dict[str, object]:
    with db_session() as conn:
        rows = conn.execute(
            """
            SELECT c.id, c.wave_id, w.name AS wave_name, c.slug, c.title, c.category,
                   c.difficulty, c.points, c.sort_order, c.flag_mode, c.status, c.version,
                   c.author_name, c.reviewer_name, c.deployment_status, c.updated_at,
                   (SELECT COUNT(*) FROM team_flags tf WHERE tf.challenge_id = c.id) AS allocated_flag_count,
                   (SELECT COUNT(*) FROM solves s WHERE s.challenge_id = c.id) AS solve_count
            FROM challenges c
            JOIN waves w ON w.id = c.wave_id
            ORDER BY w.sequence ASC, c.sort_order ASC, c.id ASC
            """
        ).fetchall()
    return {"challenges": [dict(r) for r in rows]}


@router.get("/challenges/{challenge_id}")
def get_challenge_admin(
    challenge_id: int,
    ctx: AuthContext = Depends(require_admin_roles("challenge_manager", "event_manager")),
) -> dict[str, object]:
    with db_session() as conn:
        ch = conn.execute("SELECT * FROM challenges WHERE id = ?", (challenge_id,)).fetchone()
        if ch is None:
            raise HTTPException(status_code=404, detail="Challenge not found.")
        files = conn.execute(
            "SELECT id, filename, checksum, size_bytes, created_at FROM challenge_files WHERE challenge_id = ? ORDER BY id ASC",
            (challenge_id,),
        ).fetchall()
    ch_dict = dict(ch)
    ch_dict.pop("shared_flag_digest", None)
    ch_dict["hints"] = normalize_challenge_hints(ch_dict.get("hints_json"))
    return {"challenge": ch_dict, "files": [dict(f) for f in files]}


@router.post("/challenges", status_code=status.HTTP_201_CREATED)
def create_challenge(
    payload: AdminChallengeCreateRequest,
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("challenge_manager")),
) -> dict[str, object]:
    if payload.flag_mode == "shared" and not payload.shared_flag:
        raise HTTPException(status_code=400, detail="shared_flag is required when flag_mode is 'shared'.")

    shared_digest = compute_flag_digest(payload.shared_flag) if payload.shared_flag else None
    now_iso = utc_now_iso()

    with db_session(immediate=True) as conn:
        wave = conn.execute("SELECT id, event_id FROM waves WHERE id = ?", (payload.wave_id,)).fetchone()
        if wave is None:
            raise HTTPException(status_code=404, detail="Wave not found.")
        existing_slug = conn.execute("SELECT id FROM challenges WHERE slug = ?", (payload.slug,)).fetchone()
        if existing_slug is not None:
            raise HTTPException(status_code=409, detail="A challenge with this slug already exists.")
        cur = conn.execute(
            """
            INSERT INTO challenges (
                wave_id, slug, title, category, difficulty, points, sort_order,
                statement, service_url, flag_mode, shared_flag_digest, hints_json,
                official_writeup, expected_solve_path, author_name, reviewer_name,
                status, version, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
            """,
            (
                payload.wave_id,
                payload.slug,
                payload.title,
                payload.category,
                payload.difficulty,
                payload.points,
                payload.sort_order,
                payload.statement,
                payload.service_url,
                payload.flag_mode,
                shared_digest,
                json.dumps(normalize_challenge_hints(payload.hints)),
                payload.official_writeup,
                payload.expected_solve_path,
                payload.author_name,
                payload.reviewer_name,
                payload.status,
                now_iso,
                now_iso,
            ),
        )
        challenge_id = inserted_id(cur)
        if payload.status in {"approved", "published"} and payload.flag_mode == "team_specific":
            allocate_flags_for_all_teams(
                conn,
                event_id=wave["event_id"],
                challenge_id=challenge_id,
                challenge_slug=payload.slug,
            )
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="challenge_created",
            target_type="challenge",
            target_id=challenge_id,
            reason=f"Created challenge {payload.slug} ({payload.status})",
        )
    publish_live_update("challenges", message=f"Challenge updated: {payload.title}")
    return {"id": challenge_id, "status": payload.status}


@router.patch("/challenges/{challenge_id}")
def update_challenge(
    challenge_id: int,
    payload: AdminChallengeUpdateRequest,
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("challenge_manager")),
) -> dict[str, object]:
    with db_session(immediate=True) as conn:
        ch = conn.execute(
            """
            SELECT c.*, w.event_id
            FROM challenges c
            JOIN waves w ON w.id = c.wave_id
            WHERE c.id = ?
            """,
            (challenge_id,),
        ).fetchone()
        if ch is None:
            raise HTTPException(status_code=404, detail="Challenge not found.")

        updates: dict[str, Any] = {}
        for field in (
            "title",
            "category",
            "difficulty",
            "points",
            "sort_order",
            "statement",
            "service_url",
            "official_writeup",
            "expected_solve_path",
            "author_name",
            "reviewer_name",
            "deployment_status",
            "status",
        ):
            val = getattr(payload, field)
            if val is not None:
                updates[field] = val
        if payload.hints is not None:
            updates["hints_json"] = json.dumps(normalize_challenge_hints(payload.hints))
        updates["version"] = int(ch["version"]) + 1
        updates["updated_at"] = utc_now_iso()

        set_clause = ", ".join(f"{k} = ?" for k in updates)
        conn.execute(
            f"UPDATE challenges SET {set_clause} WHERE id = ?",
            [*updates.values(), challenge_id],
        )

        # When approved or published, automatically allocate team-specific flags for existing teams
        newly_provisioned: list[dict[str, Any]] = []
        if payload.status in {"approved", "published"} and ch["flag_mode"] == "team_specific":
            newly_provisioned = allocate_flags_for_all_teams(
                conn,
                event_id=ch["event_id"],
                challenge_id=challenge_id,
                challenge_slug=ch["slug"],
            )

        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="challenge_updated",
            target_type="challenge",
            target_id=challenge_id,
            reason=payload.reason,
            metadata={"status": payload.status or ch["status"], "version": updates["version"]},
        )

    publish_live_update("challenges", message="Challenge details updated.")
    return {
        "challenge_id": challenge_id,
        "version": updates["version"],
        "newly_provisioned_team_flags": len(newly_provisioned),
    }


@router.post("/challenges/{challenge_id}/allocate-flags")
def allocate_challenge_flags(
    challenge_id: int,
    rotate_team_id: int | None = None,
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("challenge_manager")),
) -> dict[str, object]:
    """Allocate (or rotate for one team) team-specific flags.

    Plaintext flags are returned ONCE in this privileged provisioning response so
    challenge artifacts/services can be built; only HMAC digests are saved in DB.
    """
    with db_session(immediate=True) as conn:
        ch = conn.execute(
            """
            SELECT c.id, c.slug, c.flag_mode, w.event_id
            FROM challenges c
            JOIN waves w ON w.id = c.wave_id
            WHERE c.id = ?
            """,
            (challenge_id,),
        ).fetchone()
        if ch is None:
            raise HTTPException(status_code=404, detail="Challenge not found.")
        if ch["flag_mode"] != "team_specific":
            raise HTTPException(status_code=400, detail="Challenge does not use team_specific flags.")

        if rotate_team_id is not None:
            raw_flag, _ = allocate_team_flag(
                conn,
                team_id=rotate_team_id,
                challenge_id=challenge_id,
                challenge_slug=ch["slug"],
                rotate=True,
            )
            provisioned: list[dict[str, Any]] = [{"team_id": rotate_team_id, "flag": raw_flag}]
        else:
            provisioned = allocate_flags_for_all_teams(
                conn,
                event_id=ch["event_id"],
                challenge_id=challenge_id,
                challenge_slug=ch["slug"],
            )

        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="team_flags_provisioned",
            target_type="challenge",
            target_id=challenge_id,
            reason="Authorized flag allocation/rotation",
            metadata={"count": len(provisioned), "rotated_team_id": rotate_team_id},
        )
    return {"challenge_id": challenge_id, "provisioned": provisioned}


@router.post("/challenges/{challenge_id}/files", status_code=status.HTTP_201_CREATED)
async def upload_challenge_file(
    challenge_id: int,
    file: UploadFile = File(...),
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("challenge_manager")),
) -> dict[str, object]:
    safe_name = Path(file.filename or "artifact.bin").name
    content = await file.read()
    if len(content) > 25 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Artifact exceeds 25 MB limit.")

    checksum = hashlib.sha256(content).hexdigest()
    object_key = f"ch_{challenge_id}_{secrets.token_hex(12)}_{safe_name}"
    dest = settings.storage_dir / object_key
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(content)

    with db_session(immediate=True) as conn:
        ch = conn.execute("SELECT id FROM challenges WHERE id = ?", (challenge_id,)).fetchone()
        if ch is None:
            dest.unlink(missing_ok=True)
            raise HTTPException(status_code=404, detail="Challenge not found.")
        cur = conn.execute(
            """
            INSERT INTO challenge_files (challenge_id, filename, object_key, checksum, size_bytes, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (challenge_id, safe_name, object_key, checksum, len(content), utc_now_iso()),
        )
        file_id = inserted_id(cur)
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="challenge_file_uploaded",
            target_type="challenge",
            target_id=challenge_id,
            reason=f"Uploaded {safe_name}",
            metadata={"file_id": file_id, "checksum": checksum},
        )
    publish_live_update("challenges", message="Challenge artifacts updated.")
    return {"file_id": file_id, "filename": safe_name, "checksum": checksum, "size_bytes": len(content)}


@router.delete("/challenges/{challenge_id}/files/{file_id}")
def delete_challenge_file(
    challenge_id: int,
    file_id: int,
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("challenge_manager")),
) -> dict[str, str]:
    with db_session(immediate=True) as conn:
        row = conn.execute(
            "SELECT id, filename, object_key FROM challenge_files WHERE id = ? AND challenge_id = ?",
            (file_id, challenge_id),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Artifact not found.")
        conn.execute("DELETE FROM challenge_files WHERE id = ?", (file_id,))
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="challenge_file_deleted",
            target_type="challenge",
            target_id=challenge_id,
            reason=f"Deleted artifact {row['filename']}",
            metadata={"file_id": file_id},
        )
    target = (settings.storage_dir / row["object_key"]).resolve()
    base = settings.storage_dir.resolve()
    if base in target.parents:
        target.unlink(missing_ok=True)
    publish_live_update("challenges", message="Challenge artifacts updated.")
    return {"message": "Artifact deleted successfully."}


@router.delete("/challenges/{challenge_id}")
def delete_challenge(
    challenge_id: int,
    reason: str = "Removed by Challenge Manager",
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("challenge_manager")),
) -> dict[str, str]:
    with db_session(immediate=True) as conn:
        ch = conn.execute(
            "SELECT id, slug, title FROM challenges WHERE id = ?",
            (challenge_id,),
        ).fetchone()
        if ch is None:
            raise HTTPException(status_code=404, detail="Challenge not found.")
        files = conn.execute(
            "SELECT object_key FROM challenge_files WHERE challenge_id = ?",
            (challenge_id,),
        ).fetchall()
        affected_rows = conn.execute(
            """
            SELECT team_id, COALESCE(SUM(delta), 0) AS total_delta
            FROM score_events
            WHERE challenge_id = ?
            GROUP BY team_id
            """,
            (challenge_id,),
        ).fetchall()
        teams_reverted = {int(r["team_id"]): int(r["total_delta"]) for r in affected_rows}
        points_removed_total = sum(teams_reverted.values())

        # Remove all score ledger entries tied to this challenge so every team's score drops cleanly.
        conn.execute("DELETE FROM score_events WHERE challenge_id = ?", (challenge_id,))
        conn.execute("DELETE FROM challenges WHERE id = ?", (challenge_id,))
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="challenge_deleted",
            target_type="challenge",
            target_id=challenge_id,
            reason=reason,
            metadata={
                "slug": ch["slug"],
                "title": ch["title"],
                "teams_affected": len(teams_reverted),
                "points_removed_total": points_removed_total,
            },
        )
    base = settings.storage_dir.resolve()
    for f in files:
        target = (settings.storage_dir / f["object_key"]).resolve()
        if base in target.parents:
            target.unlink(missing_ok=True)
    publish_live_update("challenges", message="Challenge catalog updated.")
    publish_live_update("leaderboard", message="Challenge deleted and team scores updated.")
    return {"message": "Challenge deleted successfully."}


@router.get("/teams")
def admin_list_teams(
    q: str = "",
    ctx: AuthContext = Depends(
        require_admin_roles("event_manager", "security_admin", "score_manager")
    ),
) -> dict[str, object]:
    like = f"%{q.strip()}%"
    with db_session() as conn:
        teams = list_teams_with_details(conn, q)
        users = conn.execute(
            """
            SELECT u.id, u.email, u.username, u.display_name, u.status, u.mfa_enabled, u.created_at,
                   t.name AS team_name
            FROM users u
            LEFT JOIN team_members tm ON tm.user_id = u.id
            LEFT JOIN teams t ON t.id = tm.team_id
            WHERE u.email LIKE ? OR u.username LIKE ? OR u.display_name LIKE ?
            ORDER BY u.id DESC
            LIMIT 200
            """,
            (like, like, like),
        ).fetchall()
    return {"teams": teams, "users": [dict(u) for u in users]}


@router.post("/users/{user_id}/status")
def set_user_status(
    user_id: int,
    payload: AdminAccountStatusRequest,
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("security_admin", "event_manager")),
) -> dict[str, str]:
    if user_id == ctx.user_id and payload.status == "suspended":
        raise HTTPException(status_code=400, detail="You cannot suspend your own account.")
    with db_session(immediate=True) as conn:
        u = conn.execute("SELECT id FROM users WHERE id = ?", (user_id,)).fetchone()
        if u is None:
            raise HTTPException(status_code=404, detail="User not found.")
        conn.execute("UPDATE users SET status = ? WHERE id = ?", (payload.status, user_id))
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="user_status_changed",
            target_type="user",
            target_id=user_id,
            reason=payload.reason,
            metadata={"new_status": payload.status},
        )
    publish_live_update("user_status", message="Account status updated.", target_user_id=user_id)
    if payload.status == "suspended":
        return {"message": "Account suspended successfully."}
    return {"message": "Account restored successfully."}


@router.post("/users/{user_id}/reset-token")
def issue_user_reset_token(
    user_id: int,
    payload: AdminIssueResetRequest,
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("security_admin", "event_manager")),
) -> dict[str, object]:
    raw_token = generate_opaque_token(24)
    token_hash = hash_token(raw_token)
    now = utc_now()
    expires_iso = (now + timedelta(hours=payload.expires_hours)).isoformat(timespec="seconds")

    with db_session(immediate=True) as conn:
        u = conn.execute("SELECT id, username FROM users WHERE id = ?", (user_id,)).fetchone()
        if u is None:
            raise HTTPException(status_code=404, detail="User not found.")
        conn.execute(
            """
            INSERT INTO password_resets (user_id, token_hash, expires_at, created_by, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (user_id, token_hash, expires_iso, ctx.user_id, now.isoformat(timespec="seconds")),
        )
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="password_reset_token_issued",
            target_type="user",
            target_id=user_id,
            reason=payload.reason,
            metadata={"expires_at": expires_iso},
        )
    return {
        "user_id": user_id,
        "username": u["username"],
        "reset_token": raw_token,
        "expires_at": expires_iso,
    }


@router.post("/users/{user_id}/roles")
def update_user_admin_roles(
    user_id: int,
    payload: AdminRoleUpdateRequest,
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("super_admin")),
) -> dict[str, object]:
    now_iso = utc_now_iso()
    unique_roles = sorted(set(payload.roles))
    if user_id == ctx.user_id and "super_admin" not in unique_roles:
        raise HTTPException(status_code=400, detail="Cannot remove your own super_admin role.")

    with db_session(immediate=True) as conn:
        u = conn.execute("SELECT id FROM users WHERE id = ?", (user_id,)).fetchone()
        if u is None:
            raise HTTPException(status_code=404, detail="User not found.")
        conn.execute("DELETE FROM admin_roles WHERE user_id = ?", (user_id,))
        for role in unique_roles:
            conn.execute(
                "INSERT INTO admin_roles (user_id, role, granted_by, created_at) VALUES (?, ?, ?, ?)",
                (user_id, role, ctx.user_id, now_iso),
            )
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="admin_roles_updated",
            target_type="user",
            target_id=user_id,
            reason=payload.reason,
            metadata={"roles": unique_roles},
        )
    return {"user_id": user_id, "roles": unique_roles}


@router.post("/events/{event_id}/select-finalists")
def select_event_finalists(
    event_id: int,
    payload: AdminSelectFinalistsRequest,
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("event_manager")),
) -> dict[str, object]:
    with db_session(immediate=True) as conn:
        ev = conn.execute("SELECT id FROM events WHERE id = ?", (event_id,)).fetchone()
        if ev is None:
            raise HTTPException(status_code=404, detail="Event not found.")
        _, _, board = get_leaderboard(conn, event_id=event_id, include_frozen_updates=True)
        selected_ids = [int(row["team_id"]) for row in board[: payload.top_n]]
        conn.execute("UPDATE teams SET qualified_for_final = FALSE WHERE event_id = ?", (event_id,))
        for tid in selected_ids:
            conn.execute("UPDATE teams SET qualified_for_final = TRUE WHERE id = ?", (tid,))
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="finalists_selected",
            target_type="event",
            target_id=event_id,
            reason=payload.reason,
            metadata={"top_n": payload.top_n, "selected_count": len(selected_ids)},
        )
    publish_live_update("event", message="Finalist qualification updated.")
    return {"selected_count": len(selected_ids), "team_ids": selected_ids}


@router.post("/teams/{team_id}/finalist")
def toggle_team_finalist(
    team_id: int,
    payload: AdminTeamFinalistToggleRequest,
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("event_manager")),
) -> dict[str, object]:
    with db_session(immediate=True) as conn:
        res = conn.execute(
            "UPDATE teams SET qualified_for_final = ? WHERE id = ?",
            (payload.qualified, team_id),
        )
        if res.rowcount == 0:
            raise HTTPException(status_code=404, detail="Team not found.")
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="team_finalist_updated",
            target_type="team",
            target_id=team_id,
            reason=payload.reason,
            metadata={"qualified": payload.qualified},
        )
    publish_live_update("event", message="Finalist status updated.")
    return {"team_id": team_id, "qualified_for_final": payload.qualified}


@router.delete("/teams/{team_id}")
def admin_delete_team(
    team_id: int,
    reason: str = "Deleted by Super Admin",
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("super_admin")),
) -> dict[str, object]:
    clean_reason = reason.strip() if len(reason.strip()) >= 3 else "Deleted by Super Admin"
    with db_session(immediate=True) as conn:
        deleted = delete_team_record(conn, team_id=team_id, actor_id=ctx.user_id, reason=clean_reason)
        if deleted is None:
            raise HTTPException(status_code=404, detail="Team not found.")
    publish_live_update("teams", message="Team deleted by Super Admin.")
    publish_live_update("leaderboard", message="Leaderboard updated after team deletion.")
    return {"message": f"Team '{deleted['name']}' deleted successfully.", "team_id": team_id}


@router.post("/teams/{team_id}/transfer-captain")
def admin_transfer_captain(
    team_id: int,
    payload: AdminTeamCaptainTransferRequest,
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("event_manager", "security_admin")),
) -> dict[str, str]:
    with db_session(immediate=True) as conn:
        member = conn.execute(
            "SELECT user_id FROM team_members WHERE team_id = ? AND user_id = ?",
            (team_id, payload.new_captain_user_id),
        ).fetchone()
        if member is None:
            raise HTTPException(status_code=404, detail="Target user is not a member of this team.")
        conn.execute("UPDATE team_members SET role = 'member' WHERE team_id = ?", (team_id,))
        conn.execute(
            "UPDATE team_members SET role = 'captain' WHERE team_id = ? AND user_id = ?",
            (team_id, payload.new_captain_user_id),
        )
        conn.execute(
            "UPDATE teams SET captain_user_id = ? WHERE id = ?",
            (payload.new_captain_user_id, team_id),
        )
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="team_captain_transferred",
            target_type="team",
            target_id=team_id,
            reason=payload.reason,
            metadata={"new_captain_user_id": payload.new_captain_user_id},
        )
    return {"message": "Team captaincy transferred and audited."}


@router.get("/scores")
def admin_score_audit(
    ctx: AuthContext = Depends(require_admin_roles("score_manager", "event_manager")),
) -> dict[str, object]:
    with db_session() as conn:
        ev = conn.execute("SELECT id FROM events ORDER BY id DESC LIMIT 1").fetchone()
        _, _, live_board = (
            get_leaderboard(conn, event_id=ev["id"], include_frozen_updates=True)
            if ev
            else (False, None, [])
        )
        ledger = conn.execute(
            """
            SELECT se.*, t.name AS team_name, c.title AS challenge_title, u.username AS actor_username
            FROM score_events se
            JOIN teams t ON t.id = se.team_id
            LEFT JOIN challenges c ON c.id = se.challenge_id
            LEFT JOIN users u ON u.id = se.actor_id
            ORDER BY se.id DESC
            LIMIT 100
            """
        ).fetchall()
        solves = conn.execute(
            """
            SELECT s.*, t.name AS team_name, c.title AS challenge_title, u.username
            FROM solves s
            JOIN teams t ON t.id = s.team_id
            JOIN challenges c ON c.id = s.challenge_id
            JOIN users u ON u.id = s.user_id
            ORDER BY s.id DESC
            LIMIT 100
            """
        ).fetchall()
    return {
        "live_leaderboard": live_board,
        "score_ledger": [dict(r) for r in ledger],
        "solves": [dict(r) for r in solves],
    }


@router.post("/scores/adjust", status_code=status.HTTP_201_CREATED)
def admin_adjust_score(
    payload: AdminScoreAdjustRequest,
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("score_manager")),
) -> dict[str, object]:
    with db_session(immediate=True) as conn:
        t = conn.execute("SELECT id FROM teams WHERE id = ?", (payload.team_id,)).fetchone()
        if t is None:
            raise HTTPException(status_code=404, detail="Team not found.")
        se_id = apply_score_adjustment(
            conn,
            actor_id=ctx.user_id,
            team_id=payload.team_id,
            challenge_id=payload.challenge_id,
            delta=payload.delta,
            reason=payload.reason,
        )
    publish_live_update("leaderboard", message="Scoreboard updated.")
    return {"score_event_id": se_id, "message": "Audited score correction recorded."}


@router.get("/security-events")
def admin_security_events(
    ctx: AuthContext = Depends(require_admin_roles("security_admin")),
) -> dict[str, object]:
    with db_session() as conn:
        events = conn.execute(
            """
            SELECT se.*, u.username, t.name AS team_name
            FROM security_events se
            LEFT JOIN users u ON u.id = se.user_id
            LEFT JOIN teams t ON t.id = se.team_id
            ORDER BY se.id DESC
            LIMIT 150
            """
        ).fetchall()
        foreign_flags = [
            dict(r)
            for r in events
            if r["event_type"] == "foreign_flag_submission"
        ]
    return {
        "security_events": [dict(e) for e in events],
        "flag_sharing_alerts": foreign_flags,
    }


@router.post("/security-events/{event_id}/resolve")
def resolve_security_event(
    event_id: int,
    reason: str = "Reviewed by Security Admin",
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("security_admin")),
) -> dict[str, str]:
    with db_session(immediate=True) as conn:
        res = conn.execute(
            "UPDATE security_events SET resolved = TRUE WHERE id = ?",
            (event_id,),
        )
        if res.rowcount == 0:
            raise HTTPException(status_code=404, detail="Security event not found.")
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="security_event_resolved",
            target_type="security_event",
            target_id=event_id,
            reason=reason,
        )
    return {"message": "Security event marked resolved."}


@router.get("/devices")
def admin_list_devices(
    ctx: AuthContext = Depends(require_admin_roles("security_admin")),
) -> dict[str, object]:
    with db_session() as conn:
        devices = conn.execute(
            """
            SELECT d.id, d.user_id, u.username, u.email, d.label, d.attestation_type,
                   d.status, d.reset_reason, d.approved_at, d.revoked_at, d.created_at
            FROM device_enrollments d
            JOIN users u ON u.id = d.user_id
            ORDER BY CASE WHEN d.status IN ('pending', 'reset_requested') THEN 0 ELSE 1 END, d.id DESC
            """
        ).fetchall()
        sessions = conn.execute(
            """
            SELECT s.id, s.user_id, u.username, s.user_agent_summary, s.mfa_verified,
                   s.created_at, s.expires_at, s.last_seen_at
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.revoked_at IS NULL
            ORDER BY s.last_seen_at DESC
            LIMIT 100
            """
        ).fetchall()
    return {"devices": [dict(d) for d in devices], "active_sessions": [dict(s) for s in sessions]}


@router.post("/devices/{device_id}/decision")
def admin_decide_device(
    device_id: int,
    payload: AdminDeviceDecisionRequest,
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("security_admin")),
) -> dict[str, str]:
    now_iso = utc_now_iso()
    with db_session(immediate=True) as conn:
        dev = conn.execute("SELECT id, user_id FROM device_enrollments WHERE id = ?", (device_id,)).fetchone()
        if dev is None:
            raise HTTPException(status_code=404, detail="Device enrollment not found.")

        if payload.decision == "approve":
            conn.execute(
                """
                UPDATE device_enrollments
                SET status = 'approved', approved_by = ?, approved_at = ?, revoked_at = NULL
                WHERE id = ?
                """,
                (ctx.user_id, now_iso, device_id),
            )
        else:
            conn.execute(
                """
                UPDATE device_enrollments
                SET status = 'revoked', revoked_at = ?
                WHERE id = ?
                """,
                (now_iso, device_id),
            )

        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action=f"device_{payload.decision}",
            target_type="device",
            target_id=device_id,
            reason=payload.reason,
            metadata={"target_user_id": dev["user_id"]},
        )
    return {"message": f"Device {payload.decision}d."}


@router.post("/sessions/{session_id}/revoke")
def admin_revoke_session(
    session_id: int,
    reason: str = "Organizer session revocation",
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("security_admin")),
) -> dict[str, str]:
    with db_session(immediate=True) as conn:
        res = conn.execute(
            "UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
            (utc_now_iso(), session_id),
        )
        if res.rowcount == 0:
            raise HTTPException(status_code=404, detail="Active session not found.")
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="session_revoked",
            target_type="session",
            target_id=session_id,
            reason=reason,
        )
    return {"message": "Session revoked."}


@router.get("/audit-logs")
def admin_audit_logs(
    ctx: AuthContext = Depends(
        require_admin_roles("security_admin", "score_manager", "event_manager")
    ),
) -> dict[str, object]:
    with db_session() as conn:
        logs = conn.execute(
            """
            SELECT al.*, u.username AS actor_username
            FROM audit_logs al
            LEFT JOIN users u ON u.id = al.actor_id
            ORDER BY al.id DESC
            LIMIT 200
            """
        ).fetchall()
    return {"audit_logs": [dict(l) for l in logs]}


@router.get("/export/standings.csv")
def export_standings_csv(
    ctx: AuthContext = Depends(require_admin_roles("event_manager", "score_manager")),
) -> StreamingResponse:
    with db_session(immediate=True) as conn:
        ev = conn.execute("SELECT id FROM events ORDER BY id DESC LIMIT 1").fetchone()
        _, _, rows = get_leaderboard(conn, event_id=ev["id"], include_frozen_updates=True) if ev else (False, None, [])
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="standings_exported",
            target_type="event",
            target_id=ev["id"] if ev else 0,
            reason="Authorized staff CSV export",
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["rank", "team_id", "team_name", "score", "solve_count", "last_score_at"])
    for r in rows:
        writer.writerow([r["rank"], r["team_id"], r["team_name"], r["score"], r["solve_count"], r["last_score_at"]])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=cookies_ctf_standings.csv"},
    )


@router.get("/health")
def admin_system_health(
    ctx: AuthContext = Depends(
        require_admin_roles("security_admin", "score_manager", "event_manager")
    ),
) -> dict[str, object]:
    with db_session() as conn:
        db_ok = fetch_scalar(conn, "SELECT 1") == 1
        metrics = {
            "users": fetch_scalar(conn, "SELECT COUNT(*) FROM users"),
            "teams": fetch_scalar(conn, "SELECT COUNT(*) FROM teams"),
            "active_sessions": fetch_scalar(
                conn, "SELECT COUNT(*) FROM sessions WHERE revoked_at IS NULL"
            ),
            "submissions": fetch_scalar(conn, "SELECT COUNT(*) FROM submissions"),
            "solves": fetch_scalar(conn, "SELECT COUNT(*) FROM solves"),
            "open_security_events": fetch_scalar(
                conn, "SELECT COUNT(*) FROM security_events WHERE resolved = FALSE"
            ),
        }
    return {
        "status": "ok" if db_ok and settings.storage_dir.exists() else "degraded",
        "database_engine": "PostgreSQL" if is_postgres() else "SQLite",
        "storage_dir_ready": settings.storage_dir.exists(),
        "environment": settings.environment,
        "server_time_utc": utc_now_iso(),
        "metrics": metrics,
    }


@router.get("/support/messages")
def admin_list_support_messages(
    ctx: AuthContext = Depends(require_admin_roles("event_manager", "challenge_manager", "security_admin")),
) -> dict[str, object]:
    with db_session(immediate=True) as conn:
        purge_expired_support_messages(conn)
        rows = conn.execute(
            """
            SELECT sm.*, u.username, u.display_name, t.name AS team_name, ru.username AS replier_username
            FROM support_messages sm
            JOIN users u ON u.id = sm.user_id
            LEFT JOIN teams t ON t.id = sm.team_id
            LEFT JOIN users ru ON ru.id = sm.replied_by
            ORDER BY CASE WHEN sm.status = 'open' THEN 0 ELSE 1 END, sm.id DESC
            LIMIT 100
            """
        ).fetchall()
    return {"messages": [dict(r) for r in rows]}


@router.post("/support/messages/{msg_id}/reply")
def admin_reply_support_message(
    msg_id: int,
    payload: AdminSupportReplyRequest,
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("event_manager", "challenge_manager", "security_admin")),
) -> dict[str, object]:
    now_iso = utc_now_iso()
    reply_text = payload.reply.strip()
    with db_session(immediate=True) as conn:
        purge_expired_support_messages(conn)
        row = conn.execute(
            "SELECT id, user_id, subject FROM support_messages WHERE id = ?",
            (msg_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Support message not found.")
        conn.execute(
            """
            UPDATE support_messages
            SET admin_reply = ?, replied_by = ?, replied_at = ?, status = ?
            WHERE id = ?
            """,
            (reply_text, ctx.user_id, now_iso, payload.status, msg_id),
        )
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="support_reply_sent",
            target_type="support_message",
            target_id=msg_id,
            reason=row["subject"],
            metadata={"status": payload.status},
        )
    publish_live_update(
        "support_reply",
        message=f"Reply on '{row['subject']}': {reply_text[:110]}",
        target_user_id=int(row["user_id"]),
    )
    return {"message": "Reply sent to participant.", "status": payload.status, "replied_at": now_iso}


@router.get("/verified-emails")
def admin_list_verified_emails(
    q: str = "",
    ctx: AuthContext = Depends(require_admin_roles("event_manager", "security_admin")),
) -> dict[str, object]:
    with db_session() as conn:
        participants = list_verified_participants(conn, q)
    return {"participants": participants}


def _dispatch_participant_email(
    *,
    actor_id: int,
    user_id: int,
    participant_name: str,
    participant_email: str,
    password: str,
) -> dict[str, Any]:
    delivery = send_participant_credentials_email(
        participant_name=participant_name,
        participant_email=participant_email,
        password=password,
    )
    if delivery["status"] in {"sent", "failed"}:
        with db_session(immediate=True) as conn:
            record_audit_log(
                conn,
                actor_id=actor_id,
                action="verified_participant_email_sent" if delivery["sent"] else "verified_participant_email_failed",
                target_type="user",
                target_id=user_id,
                reason=f"Email delivery via {delivery['provider']}: {delivery['status']}",
                metadata={"email": participant_email, "error": delivery["error"]},
            )
    return delivery


@router.post("/verified-emails", status_code=status.HTTP_201_CREATED)
def admin_register_verified_email(
    payload: AdminVerifiedParticipantCreateRequest,
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("event_manager", "security_admin")),
) -> dict[str, object]:
    try:
        with db_session(immediate=True) as conn:
            created = register_verified_participant(
                conn,
                email=payload.email,
                password=payload.password,
                actor_id=ctx.user_id,
                username=payload.username,
                display_name=payload.display_name,
            )
    except ParticipantError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc

    email_sent = False
    email_status = "skipped"
    email_error = ""
    email_preview = ""
    if payload.send_email:
        delivery = _dispatch_participant_email(
            actor_id=ctx.user_id,
            user_id=int(created["id"]),
            participant_name=str(created["display_name"]),
            participant_email=str(created["email"]),
            password=payload.password,
        )
        email_sent = bool(delivery["sent"])
        email_status = str(delivery["status"])
        email_error = str(delivery["error"])
        email_preview = str(delivery["body"])

    if email_sent:
        msg = f"Participant '{created['email']}' registered and credentials email sent."
    elif payload.send_email and email_status == "not_configured":
        msg = f"Participant '{created['email']}' registered. SMTP is not configured on the server yet; copy the credentials email below."
    elif payload.send_email:
        msg = f"Participant '{created['email']}' registered, but sending email failed: {email_error}"
    else:
        msg = f"Participant '{created['email']}' registered successfully."

    publish_live_update("teams", message=f"Verified participant registered: {created['email']}")
    return {
        "user_id": created["id"],
        "email": created["email"],
        "username": created["username"],
        "display_name": created["display_name"],
        "email_sent": email_sent,
        "email_status": email_status,
        "email_error": email_error,
        "email_preview": email_preview,
        "message": msg,
    }


@router.post("/verified-emails/{user_id}/password")
def admin_update_verified_participant_password(
    user_id: int,
    payload: AdminVerifiedParticipantPasswordRequest,
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("event_manager", "security_admin")),
) -> dict[str, object]:
    pw_hash = hash_password(payload.password)
    with db_session(immediate=True) as conn:
        user = conn.execute(
            "SELECT id, email, display_name FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if user is None:
            raise HTTPException(status_code=404, detail="Participant not found.")
        has_admin = conn.execute("SELECT 1 FROM admin_roles WHERE user_id = ?", (user_id,)).fetchone()
        if has_admin is not None:
            raise HTTPException(status_code=400, detail="Cannot change an organizer password from this endpoint.")
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (pw_hash, user_id))
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="verified_participant_password_updated",
            target_type="user",
            target_id=user_id,
            reason=payload.reason,
            metadata={"email": user["email"]},
        )

    email_sent = False
    email_status = "skipped"
    email_error = ""
    email_preview = ""
    if payload.send_email:
        delivery = _dispatch_participant_email(
            actor_id=ctx.user_id,
            user_id=user_id,
            participant_name=str(user["display_name"]),
            participant_email=str(user["email"]),
            password=payload.password,
        )
        email_sent = bool(delivery["sent"])
        email_status = str(delivery["status"])
        email_error = str(delivery["error"])
        email_preview = str(delivery["body"])

    msg = f"Password updated for '{user['email']}'."
    if email_sent:
        msg = f"Password updated and credentials email sent to '{user['email']}'."
    elif payload.send_email and email_status == "not_configured":
        msg = f"Password updated for '{user['email']}'. SMTP is not configured; copy the credentials email below."
    elif payload.send_email:
        msg = f"Password updated for '{user['email']}', but sending email failed: {email_error}"

    return {
        "message": msg,
        "user_id": user_id,
        "email_sent": email_sent,
        "email_status": email_status,
        "email_error": email_error,
        "email_preview": email_preview,
    }


@router.delete("/verified-emails/{user_id}")
def admin_remove_verified_email(
    user_id: int,
    reason: str = "Removed by organizer",
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_admin_roles("event_manager", "security_admin")),
) -> dict[str, object]:
    clean_reason = reason.strip() if len(reason.strip()) >= 3 else "Removed by organizer"
    try:
        with db_session(immediate=True) as conn:
            removed = remove_verified_participant(
                conn,
                user_id=user_id,
                actor_id=ctx.user_id,
                reason=clean_reason,
            )
    except ParticipantError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc

    publish_live_update("teams", message=f"Participant removed: {removed['email']}")
    return {"message": f"Participant '{removed['email']}' removed.", "user_id": user_id}
