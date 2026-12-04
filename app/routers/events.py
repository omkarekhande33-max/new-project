"""Public/participant event, wave, announcement, and leaderboard APIs."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse

from app.db import db_session, utc_now_iso
from app.dependencies import AuthContext, get_optional_auth
from app.services.live_sync import get_live_state, subscribe_live_events
from app.services.scoring_service import get_leaderboard
from app.services.wave_engine import get_event_waves

router = APIRouter(prefix="/api/v1", tags=["events"])


@router.get("/events/current")
def get_current_event() -> dict[str, object]:
    with db_session() as conn:
        event = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 1").fetchone()
        if event is None:
            raise HTTPException(status_code=404, detail="No event configured.")
        waves = get_event_waves(conn, event["id"])
        announcements = conn.execute(
            """
            SELECT id, title, body, severity, created_at
            FROM announcements
            WHERE event_id = ?
            ORDER BY id DESC
            LIMIT 10
            """,
            (event["id"],),
        ).fetchall()

    return {
        "server_time_utc": utc_now_iso(),
        "event": {
            "id": event["id"],
            "name": event["name"],
            "slug": event["slug"],
            "description": event["description"],
            "start_at": event["start_at"],
            "end_at": event["end_at"],
            "status": event["status"],
            "registration_open": bool(event["registration_open"]),
            "max_team_size": event["max_team_size"],
            "scoreboard_frozen": bool(event["scoreboard_frozen"]),
            "freeze_at": event["freeze_at"],
            "tie_break_rule": event["tie_break_rule"],
            "rules_version": event["rules_version"],
            "rules_markdown": event["rules_markdown"],
        },
        "waves": [w.__dict__ for w in waves],
        "announcements": [dict(a) for a in announcements],
    }


@router.get("/events/{event_id}")
def get_event_by_id(event_id: int) -> dict[str, object]:
    with db_session() as conn:
        event = conn.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
        if event is None:
            raise HTTPException(status_code=404, detail="Event not found.")
        waves = get_event_waves(conn, event["id"])
    return {
        "server_time_utc": utc_now_iso(),
        "event": dict(event),
        "waves": [w.__dict__ for w in waves],
    }


@router.get("/leaderboard")
def leaderboard(
    event_id: int | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    ctx: AuthContext | None = Depends(get_optional_auth),
) -> dict[str, object]:
    with db_session() as conn:
        if event_id is None:
            ev = conn.execute("SELECT id, tie_break_rule FROM events ORDER BY id DESC LIMIT 1").fetchone()
        else:
            ev = conn.execute("SELECT id, tie_break_rule FROM events WHERE id = ?", (event_id,)).fetchone()
        if ev is None:
            raise HTTPException(status_code=404, detail="Event not found.")

        is_score_admin = bool(
            ctx
            and ctx.roles & {"super_admin", "score_manager", "event_manager"}
            and (not ctx.mfa_enabled or ctx.mfa_verified)
        )
        frozen, freeze_at, rows = get_leaderboard(
            conn, event_id=ev["id"], include_frozen_updates=is_score_admin
        )

    total = len(rows)
    return {
        "event_id": ev["id"],
        "server_time_utc": utc_now_iso(),
        "scoreboard_frozen": frozen,
        "freeze_at": freeze_at,
        "tie_break_rule": ev["tie_break_rule"],
        "total_teams": total,
        "standings": rows[offset : offset + limit],
    }


@router.get("/live/version")
def live_version() -> dict[str, object]:
    return get_live_state()


@router.get("/live/stream")
async def live_stream() -> StreamingResponse:
    return StreamingResponse(
        subscribe_live_events(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
