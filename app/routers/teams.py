"""Team creation, expiring single-use invitations, membership management."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status

from app.audit import record_audit_log, record_security_event
from app.config import settings
from app.db import db_session, fetch_scalar, inserted_id, parse_iso, utc_now, utc_now_iso
from app.dependencies import AuthContext, require_auth, verify_csrf
from app.schemas import (
    CreateInviteRequest,
    CreateTeamRequest,
    JoinTeamRequest,
    RemoveMemberRequest,
)
from app.security import generate_opaque_token, hash_token, rate_limiter
from app.services.live_sync import publish_live_update
from app.services.team_service import delete_team_record
from app.services.flag_service import allocate_team_flag

router = APIRouter(prefix="/api/v1/teams", tags=["teams"])


def _current_event(conn: Any, event_id: int | None = None) -> Any:
    if event_id is not None:
        row = conn.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
    else:
        row = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 1").fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="No active event found.")
    return row


@router.get("/me")
def get_my_team(ctx: AuthContext = Depends(require_auth)) -> dict[str, object]:
    if ctx.team_id is None:
        return {"team": None}
    with db_session() as conn:
        team = conn.execute(
            "SELECT * FROM teams WHERE id = ?", (ctx.team_id,)
        ).fetchone()
        if team is None:
            return {"team": None}
        members = conn.execute(
            """
            SELECT u.id, u.username, u.display_name, tm.role, tm.joined_at
            FROM team_members tm
            JOIN users u ON u.id = tm.user_id
            WHERE tm.team_id = ?
            ORDER BY CASE WHEN tm.role = 'captain' THEN 0 ELSE 1 END, tm.joined_at ASC
            """,
            (ctx.team_id,),
        ).fetchall()
        invites = []
        if ctx.team_role == "captain":
            invites = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT id, expires_at, used_at, revoked_at, created_at
                    FROM team_invites
                    WHERE team_id = ?
                    ORDER BY id DESC
                    LIMIT 20
                    """,
                    (ctx.team_id,),
                ).fetchall()
            ]
        score_row = conn.execute(
            "SELECT COALESCE(SUM(delta), 0) AS total FROM score_events WHERE team_id = ?",
            (ctx.team_id,),
        ).fetchone()
        solves_rows = conn.execute(
            """
            SELECT s.challenge_id, c.title, c.category, s.points, s.solved_at, u.username AS solved_by
            FROM solves s
            JOIN challenges c ON c.id = s.challenge_id
            JOIN users u ON u.id = s.user_id
            WHERE s.team_id = ?
            ORDER BY s.solved_at DESC
            """,
            (ctx.team_id,),
        ).fetchall()

    return {
        "team": {
            "id": team["id"],
            "name": team["name"],
            "event_id": team["event_id"],
            "captain_user_id": team["captain_user_id"],
            "status": team["status"],
            "qualified_for_final": bool(team["qualified_for_final"]),
            "score": int(score_row["total"]) if score_row else 0,
            "members": [dict(m) for m in members],
            "invites": invites,
            "solves": [dict(s) for s in solves_rows],
        }
    }


@router.post("", status_code=status.HTTP_201_CREATED)
def create_team(payload: CreateTeamRequest, ctx: AuthContext = Depends(verify_csrf)) -> dict[str, object]:
    with db_session(immediate=True) as conn:
        event = _current_event(conn, payload.event_id)
        if not event["registration_open"] and event["status"] not in {"registration", "running"}:
            raise HTTPException(status_code=403, detail="Team creation is currently closed.")

        existing_member = conn.execute(
            "SELECT team_id FROM team_members WHERE event_id = ? AND user_id = ?",
            (event["id"], ctx.user_id),
        ).fetchone()
        if existing_member:
            raise HTTPException(
                status_code=409,
                detail="You already belong to a team in this event.",
            )

        team_count = fetch_scalar(
            conn,
            "SELECT COUNT(*) AS cnt FROM teams WHERE event_id = ?",
            (event["id"],),
        )
        if team_count >= event["max_teams"]:
            raise HTTPException(status_code=403, detail="Maximum team limit reached for this event.")

        dup_name = conn.execute(
            "SELECT id FROM teams WHERE event_id = ? AND LOWER(name) = LOWER(?)",
            (event["id"], payload.name),
        ).fetchone()
        if dup_name:
            raise HTTPException(status_code=409, detail="Team name is already taken.")

        now_iso = utc_now_iso()
        cur = conn.execute(
            """
            INSERT INTO teams (event_id, name, captain_user_id, status, created_at)
            VALUES (?, ?, ?, 'active', ?)
            """,
            (event["id"], payload.name, ctx.user_id, now_iso),
        )
        team_id = inserted_id(cur)
        conn.execute(
            """
            INSERT INTO team_members (team_id, user_id, event_id, role, joined_at)
            VALUES (?, ?, ?, 'captain', ?)
            """,
            (team_id, ctx.user_id, event["id"], now_iso),
        )

        # Allocate team-specific flags for all existing published/approved team_specific challenges
        challenges = conn.execute(
            """
            SELECT c.id, c.slug
            FROM challenges c
            JOIN waves w ON w.id = c.wave_id
            WHERE w.event_id = ? AND c.flag_mode = 'team_specific' AND c.status IN ('approved', 'published')
            """,
            (event["id"],),
        ).fetchall()
        for ch in challenges:
            allocate_team_flag(
                conn,
                team_id=team_id,
                challenge_id=ch["id"],
                challenge_slug=ch["slug"],
            )

        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="team_created",
            target_type="team",
            target_id=team_id,
            reason="Participant created team",
            metadata={"team_name": payload.name},
        )

    return {"team_id": team_id, "name": payload.name, "role": "captain"}


@router.post("/{team_id}/invites", status_code=status.HTTP_201_CREATED)
def create_invite(
    team_id: int,
    payload: CreateInviteRequest,
    ctx: AuthContext = Depends(verify_csrf),
) -> dict[str, object]:
    allowed, _ = rate_limiter.check_and_record(
        f"invite:{ctx.user_id}", max_requests=10, window_seconds=300
    )
    if not allowed:
        raise HTTPException(status_code=429, detail="Invite rate limit reached.")

    if ctx.team_id != team_id or ctx.team_role != "captain":
        raise HTTPException(status_code=403, detail="Only the team captain can create invites.")

    raw_invite = generate_opaque_token(24)
    invite_hash = hash_token(raw_invite)
    now = utc_now()
    expires_at = (now + timedelta(hours=payload.expires_hours)).isoformat(timespec="seconds")

    with db_session(immediate=True) as conn:
        team = conn.execute("SELECT status FROM teams WHERE id = ?", (team_id,)).fetchone()
        if not team or team["status"] != "active":
            raise HTTPException(status_code=403, detail="Team is not active.")
        cur = conn.execute(
            """
            INSERT INTO team_invites (team_id, invite_hash, created_by, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (team_id, invite_hash, ctx.user_id, expires_at, now.isoformat(timespec="seconds")),
        )
        inv_id = inserted_id(cur)
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="team_invite_created",
            target_type="team",
            target_id=team_id,
            reason="Captain generated single-use invite",
            metadata={"invite_id": inv_id, "expires_at": expires_at},
        )

    return {
        "invite_token": raw_invite,
        "expires_at": expires_at,
        "single_use": True,
    }


@router.post("/join")
def join_team(payload: JoinTeamRequest, ctx: AuthContext = Depends(verify_csrf)) -> dict[str, object]:
    invite_hash = hash_token(payload.invite_token)
    now = utc_now()
    now_iso = now.isoformat(timespec="seconds")

    with db_session(immediate=True) as conn:
        inv = conn.execute(
            """
            SELECT ti.*, t.event_id, t.name AS team_name, t.status AS team_status, e.max_team_size
            FROM team_invites ti
            JOIN teams t ON t.id = ti.team_id
            JOIN events e ON e.id = t.event_id
            WHERE ti.invite_hash = ?
            """,
            (invite_hash,),
        ).fetchone()

        if inv is None or inv["revoked_at"] is not None or inv["used_at"] is not None:
            record_security_event(
                conn,
                event_type="invalid_team_invite_attempt",
                severity="low",
                user_id=ctx.user_id,
            )
            raise HTTPException(status_code=400, detail="Invalid, expired, or already used invitation.")

        if parse_iso(inv["expires_at"]) <= now:
            raise HTTPException(status_code=400, detail="Invitation has expired.")

        if inv["team_status"] != "active":
            raise HTTPException(status_code=403, detail="Target team is not active.")

        existing = conn.execute(
            "SELECT team_id FROM team_members WHERE event_id = ? AND user_id = ?",
            (inv["event_id"], ctx.user_id),
        ).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="You already belong to a team in this event.")

        member_count = fetch_scalar(
            conn,
            "SELECT COUNT(*) AS cnt FROM team_members WHERE team_id = ?",
            (inv["team_id"],),
        )
        if member_count >= inv["max_team_size"]:
            raise HTTPException(status_code=403, detail="Team has reached maximum allowed size.")

        conn.execute(
            """
            INSERT INTO team_members (team_id, user_id, event_id, role, joined_at)
            VALUES (?, ?, ?, 'member', ?)
            """,
            (inv["team_id"], ctx.user_id, inv["event_id"], now_iso),
        )
        conn.execute(
            "UPDATE team_invites SET used_at = ?, used_by = ? WHERE id = ?",
            (now_iso, ctx.user_id, inv["id"]),
        )
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="team_joined",
            target_type="team",
            target_id=inv["team_id"],
            reason="Joined via single-use invitation",
            metadata={"invite_id": inv["id"]},
        )

    return {"team_id": inv["team_id"], "team_name": inv["team_name"], "role": "member"}


@router.post("/{team_id}/remove-member")
def remove_member(
    team_id: int,
    payload: RemoveMemberRequest,
    ctx: AuthContext = Depends(verify_csrf),
) -> dict[str, str]:
    if ctx.team_id != team_id or ctx.team_role != "captain":
        raise HTTPException(status_code=403, detail="Only the team captain can remove members.")
    if payload.user_id == ctx.user_id:
        raise HTTPException(status_code=400, detail="Captain cannot remove themselves directly.")

    with db_session(immediate=True) as conn:
        res = conn.execute(
            "DELETE FROM team_members WHERE team_id = ? AND user_id = ? AND role != 'captain'",
            (team_id, payload.user_id),
        )
        if res.rowcount == 0:
            raise HTTPException(status_code=404, detail="Member not found on this team.")
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="team_member_removed",
            target_type="user",
            target_id=payload.user_id,
            reason=payload.reason,
            metadata={"team_id": team_id},
        )
    return {"message": "Member removed."}


@router.post("/{team_id}/leave")
def leave_team(team_id: int, ctx: AuthContext = Depends(verify_csrf)) -> dict[str, str]:
    if ctx.team_id != team_id:
        raise HTTPException(status_code=403, detail="You are not a member of this team.")
    if ctx.team_role == "captain":
        raise HTTPException(
            status_code=400,
            detail="Team captain cannot leave without organizer-assisted transfer.",
        )

    with db_session(immediate=True) as conn:
        conn.execute(
            "DELETE FROM team_members WHERE team_id = ? AND user_id = ?",
            (team_id, ctx.user_id),
        )
        record_audit_log(
            conn,
            actor_id=ctx.user_id,
            action="team_left",
            target_type="team",
            target_id=team_id,
            reason="Participant left team",
        )
    return {"message": "Left team."}


@router.delete("/{team_id}")
def delete_my_team(team_id: int, ctx: AuthContext = Depends(verify_csrf)) -> dict[str, object]:
    if ctx.team_id != team_id:
        raise HTTPException(status_code=403, detail="You are not a member of this team.")
    if ctx.team_role != "captain":
        raise HTTPException(status_code=403, detail="Only the team captain can delete this team.")

    with db_session(immediate=True) as conn:
        deleted = delete_team_record(
            conn,
            team_id=team_id,
            actor_id=ctx.user_id,
            reason="Team deleted by captain",
        )
        if deleted is None:
            raise HTTPException(status_code=404, detail="Team not found.")
    publish_live_update("teams", message="Team deleted by captain.")
    publish_live_update("leaderboard", message="Leaderboard updated after team deletion.")
    return {"message": f"Team '{deleted['name']}' deleted successfully.", "team_id": team_id}
