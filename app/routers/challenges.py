"""Challenge listing, detail, authorized artifact downloads, and flag submission routes."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse

from app.audit import record_audit_log, record_security_event
from app.config import settings
from app.db import DBIntegrityError, db_session, fetch_scalar, utc_now_iso
from app.dependencies import AuthContext, require_auth, verify_csrf
from app.schemas import FlagSubmissionRequest
from app.security import rate_limiter
from app.services.live_sync import publish_live_update
from app.services.scoring_service import (
    DEFAULT_HINT_COST,
    get_effective_challenge_points,
    normalize_challenge_hints,
    process_flag_submission,
)
from app.services.wave_engine import compute_wave_status, evaluate_challenge_access

router = APIRouter(prefix="/api/v1", tags=["challenges"])

HINT_PENALTY_POINTS = DEFAULT_HINT_COST


def _safe_storage_path(object_key: str) -> Path:
    base = settings.storage_dir.resolve()
    target = (base / object_key).resolve()
    if base not in target.parents and target != base:
        raise HTTPException(status_code=403, detail="Invalid artifact path.")
    return target


@router.get("/challenges")
def list_challenges(ctx: AuthContext = Depends(require_auth)) -> dict[str, object]:
    with db_session() as conn:
        event = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 1").fetchone()
        if event is None:
            return {"waves": [], "server_time_utc": utc_now_iso()}

        waves = conn.execute(
            "SELECT * FROM waves WHERE event_id = ? ORDER BY sequence ASC",
            (event["id"],),
        ).fetchall()

        wave_payloads: list[dict[str, object]] = []
        for w in waves:
            w_status, remaining = compute_wave_status(w["opens_at"], w["closes_at"])
            access_map = evaluate_challenge_access(
                conn,
                event_status=event["status"],
                wave=w,
                team_id=ctx.team_id,
            )
            ch_rows = conn.execute(
                """
                SELECT id, slug, title, category, difficulty, points, sort_order, author_name
                FROM challenges
                WHERE wave_id = ? AND status = 'published'
                ORDER BY sort_order ASC, id ASC
                """,
                (w["id"],),
            ).fetchall()

            items = []
            solved_points_by_ch: dict[int, int] = {}
            hint_penalty_by_ch: dict[int, int] = {}
            if ctx.team_id is not None:
                for sr in conn.execute(
                    "SELECT challenge_id, points FROM solves WHERE team_id = ?",
                    (ctx.team_id,),
                ).fetchall():
                    solved_points_by_ch[int(sr["challenge_id"])] = int(sr["points"])
                for hr in conn.execute(
                    "SELECT challenge_id, COALESCE(SUM(cost_points), 0) AS penalty FROM hint_unlocks WHERE team_id = ? GROUP BY challenge_id",
                    (ctx.team_id,),
                ).fetchall():
                    hint_penalty_by_ch[int(hr["challenge_id"])] = int(hr["penalty"])

            for ch in ch_rows:
                acc = access_map.get(ch["id"])
                base_pts = int(ch["points"])
                ch_id = int(ch["id"])
                is_solved = acc.solved if acc else False
                if is_solved and ch_id in solved_points_by_ch:
                    display_pts = solved_points_by_ch[ch_id]
                else:
                    display_pts = max(0, base_pts - hint_penalty_by_ch.get(ch_id, 0))
                items.append(
                    {
                        "id": ch["id"],
                        "slug": ch["slug"],
                        "title": ch["title"] if (acc and acc.unlocked) or w["mode"] == "open" else f"Challenge #{ch['sort_order']} (Locked)",
                        "category": ch["category"],
                        "difficulty": ch["difficulty"],
                        "points": display_pts,
                        "base_points": base_pts,
                        "sort_order": ch["sort_order"],
                        "author_name": ch["author_name"] or "",
                        "unlocked": acc.unlocked if acc else False,
                        "solved": is_solved,
                        "lock_reason": acc.lock_reason if acc else "Locked",
                    }
                )

            wave_payloads.append(
                {
                    "id": w["id"],
                    "sequence": w["sequence"],
                    "name": w["name"],
                    "stage": w["stage"],
                    "mode": w["mode"],
                    "status": w_status,
                    "opens_at": w["opens_at"],
                    "closes_at": w["closes_at"],
                    "seconds_remaining": remaining,
                    "challenges": items,
                }
            )

    return {
        "server_time_utc": utc_now_iso(),
        "event_status": event["status"],
        "waves": wave_payloads,
    }


def _load_unlocked_challenge(conn: Any, *, challenge_id: int, team_id: int | None) -> tuple[Any, Any]:
    row = conn.execute(
        """
        SELECT c.*, w.id AS w_id, w.event_id, w.name AS wave_name, w.mode AS wave_mode,
               w.opens_at, w.closes_at, e.status AS event_status
        FROM challenges c
        JOIN waves w ON w.id = c.wave_id
        JOIN events e ON e.id = w.event_id
        WHERE c.id = ? AND c.status = 'published'
        """,
        (challenge_id,),
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Challenge not found.")

    access_map = evaluate_challenge_access(
        conn,
        event_status=row["event_status"],
        wave={
            "id": row["w_id"],
            "opens_at": row["opens_at"],
            "closes_at": row["closes_at"],
            "mode": row["wave_mode"],
        },
        team_id=team_id,
    )
    acc = access_map.get(challenge_id)
    if acc is None or not acc.unlocked:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=acc.lock_reason if acc and acc.lock_reason else "Challenge is locked.",
        )
    return row, acc


@router.get("/challenges/{challenge_id}")
def get_challenge_detail(challenge_id: int, ctx: AuthContext = Depends(require_auth)) -> dict[str, object]:
    with db_session() as conn:
        row, acc = _load_unlocked_challenge(conn, challenge_id=challenge_id, team_id=ctx.team_id)

        files = conn.execute(
            """
            SELECT id, filename, checksum, size_bytes
            FROM challenge_files
            WHERE challenge_id = ?
            ORDER BY id ASC
            """,
            (challenge_id,),
        ).fetchall()

        solve_count = fetch_scalar(
            conn,
            "SELECT COUNT(*) AS cnt FROM solves WHERE challenge_id = ?",
            (challenge_id,),
        )

        unlocked_indices: set[int] = set()
        if ctx.team_id is not None:
            unlock_rows = conn.execute(
                "SELECT hint_index FROM hint_unlocks WHERE team_id = ? AND challenge_id = ?",
                (ctx.team_id, challenge_id),
            ).fetchall()
            unlocked_indices = {int(r["hint_index"]) for r in unlock_rows}

        hints_list = normalize_challenge_hints(row["hints_json"])
        hints_payload = [
            {
                "index": idx,
                "number": idx + 1,
                "cost": int(h["cost"]),
                "unlocked": idx in unlocked_indices,
                "text": str(h["text"]) if idx in unlocked_indices else None,
            }
            for idx, h in enumerate(hints_list)
        ]

        # Never expose shared_flag_digest, expected_solve_path, official_writeup, or locked hint text.
        base_points = int(row["points"])
        if acc.solved and ctx.team_id is not None:
            solve_row = conn.execute(
                "SELECT points FROM solves WHERE team_id = ? AND challenge_id = ?",
                (ctx.team_id, challenge_id),
            ).fetchone()
            effective_points = int(solve_row["points"]) if solve_row else base_points
            _, hint_penalty = get_effective_challenge_points(
                conn,
                base_points=base_points,
                challenge_id=challenge_id,
                team_id=ctx.team_id,
            )
        else:
            effective_points, hint_penalty = get_effective_challenge_points(
                conn,
                base_points=base_points,
                challenge_id=challenge_id,
                team_id=ctx.team_id,
            )

        raw_service_url = str(row["service_url"] or "")
        service_urls = [u.strip() for u in raw_service_url.replace(",", "\n").splitlines() if u.strip()]

        return {
            "id": row["id"],
            "slug": row["slug"],
            "title": row["title"],
            "category": row["category"],
            "difficulty": row["difficulty"],
            "points": effective_points,
            "base_points": base_points,
            "hint_penalty": hint_penalty,
            "wave_id": row["w_id"],
            "wave_name": row["wave_name"],
            "author_name": row["author_name"] or "",
            "statement": row["statement"],
            "service_url": raw_service_url,
            "service_urls": service_urls,
            "hints": hints_payload,
            "hint_cost": HINT_PENALTY_POINTS,
            "files": [dict(f) for f in files],
            "solved": acc.solved,
            "team_solve_count": solve_count,
            "flag_mode": row["flag_mode"],
        }


@router.post("/challenges/{challenge_id}/hints/{hint_index}/unlock")
def unlock_challenge_hint(
    challenge_id: int,
    hint_index: int,
    _csrf: AuthContext = Depends(verify_csrf),
    ctx: AuthContext = Depends(require_auth),
) -> dict[str, object]:
    if ctx.team_id is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You must belong to an active team before unlocking hints.",
        )

    now_iso = utc_now_iso()
    newly_unlocked = False
    with db_session(immediate=True) as conn:
        row, acc = _load_unlocked_challenge(conn, challenge_id=challenge_id, team_id=ctx.team_id)
        if acc.solved:
            raise HTTPException(status_code=400, detail="Challenge is already solved.")

        hints_list = normalize_challenge_hints(row["hints_json"])
        if hint_index < 0 or hint_index >= len(hints_list):
            raise HTTPException(status_code=404, detail="Hint not found.")

        hint_entry = hints_list[hint_index]
        hint_text = str(hint_entry["text"])
        hint_cost = int(hint_entry["cost"])

        existing = conn.execute(
            "SELECT id FROM hint_unlocks WHERE team_id = ? AND challenge_id = ? AND hint_index = ?",
            (ctx.team_id, challenge_id, hint_index),
        ).fetchone()

        if existing is None:
            try:
                conn.execute(
                    """
                    INSERT INTO hint_unlocks (team_id, challenge_id, hint_index, user_id, cost_points, unlocked_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (ctx.team_id, challenge_id, hint_index, ctx.user_id, hint_cost, now_iso),
                )
                newly_unlocked = True
            except DBIntegrityError:
                newly_unlocked = False

        remaining_points, _ = get_effective_challenge_points(
            conn,
            base_points=int(row["points"]),
            challenge_id=challenge_id,
            team_id=ctx.team_id,
        )

        if newly_unlocked:
            record_audit_log(
                conn,
                actor_id=ctx.user_id,
                action="hint_unlocked",
                target_type="challenge",
                target_id=challenge_id,
                reason=f"Team #{ctx.team_id} unlocked Hint #{hint_index + 1} (-{hint_cost} challenge pts, now {remaining_points} pts)",
                metadata={
                    "team_id": ctx.team_id,
                    "hint_index": hint_index,
                    "cost_points": hint_cost,
                    "challenge_points_remaining": remaining_points,
                },
            )

    if newly_unlocked:
        publish_live_update("challenges", message="Challenge hint unlocked.")

    return {
        "challenge_id": challenge_id,
        "hint_index": hint_index,
        "text": hint_text,
        "points_deducted": hint_cost if newly_unlocked else 0,
        "challenge_points": remaining_points,
        "already_unlocked": not newly_unlocked,
        "message": (
            f"Hint #{hint_index + 1} unlocked (-{hint_cost} pts from this challenge; now worth {remaining_points} pts)."
            if newly_unlocked
            else f"Hint #{hint_index + 1} was already unlocked for your team."
        ),
    }


@router.get("/challenges/{challenge_id}/files/{file_id}")
def download_challenge_file(
    challenge_id: int,
    file_id: int,
    ctx: AuthContext = Depends(require_auth),
) -> FileResponse:
    with db_session() as conn:
        row = conn.execute(
            """
            SELECT cf.id, cf.filename, cf.object_key, c.id AS challenge_id,
                   w.id AS w_id, w.opens_at, w.closes_at, w.mode AS wave_mode,
                   e.status AS event_status
            FROM challenge_files cf
            JOIN challenges c ON c.id = cf.challenge_id
            JOIN waves w ON w.id = c.wave_id
            JOIN events e ON e.id = w.event_id
            WHERE cf.id = ? AND cf.challenge_id = ? AND c.status = 'published'
            """,
            (file_id, challenge_id),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Artifact not found.")

        access_map = evaluate_challenge_access(
            conn,
            event_status=row["event_status"],
            wave={
                "id": row["w_id"],
                "opens_at": row["opens_at"],
                "closes_at": row["closes_at"],
                "mode": row["wave_mode"],
            },
            team_id=ctx.team_id,
        )
        acc = access_map.get(challenge_id)
        if acc is None or not acc.unlocked:
            record_security_event(
                conn,
                event_type="unauthorized_file_download",
                severity="medium",
                user_id=ctx.user_id,
                team_id=ctx.team_id,
                metadata={"challenge_id": challenge_id, "file_id": file_id},
            )
            raise HTTPException(status_code=403, detail="Challenge is locked.")

    file_path = _safe_storage_path(row["object_key"])
    if not file_path.exists():
        raise HTTPException(status_code=404, detail="Stored artifact file is missing.")
    return FileResponse(path=str(file_path), filename=row["filename"], media_type="application/octet-stream")


@router.post("/submissions")
def submit_flag(payload: FlagSubmissionRequest, ctx: AuthContext = Depends(verify_csrf)) -> dict[str, object]:
    if settings.enforce_device_enrollment_for_submit and ctx.approved_device_count == 0:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="An approved enrolled device is required before submitting flags.",
        )

    rate_key = f"submit:team:{ctx.team_id or ctx.user_id}:ch:{payload.challenge_id}"
    allowed, retry_after = rate_limiter.check_and_record(rate_key, max_requests=10, window_seconds=60)
    if not allowed:
        with db_session(immediate=True) as conn:
            if ctx.team_id:
                conn.execute(
                    """
                    INSERT INTO submissions (team_id, user_id, challenge_id, submitted_at, outcome)
                    VALUES (?, ?, ?, ?, 'rate_limited')
                    """,
                    (ctx.team_id, ctx.user_id, payload.challenge_id, utc_now_iso()),
                )
            record_security_event(
                conn,
                event_type="submission_rate_limited",
                severity="medium",
                user_id=ctx.user_id,
                team_id=ctx.team_id,
                metadata={"challenge_id": payload.challenge_id, "retry_after": retry_after},
            )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Submission rate limit exceeded. Wait {retry_after}s.",
        )

    with db_session(immediate=True) as conn:
        result = process_flag_submission(
            conn,
            user_id=ctx.user_id,
            team_id=ctx.team_id,
            challenge_id=payload.challenge_id,
            submitted_flag=payload.flag,
        )

    if result.accepted:
        publish_live_update("leaderboard", message="Leaderboard updated.")

    return {
        "accepted": result.accepted,
        "outcome": result.outcome,
        "message": result.message,
        "points_awarded": result.points_awarded,
    }
