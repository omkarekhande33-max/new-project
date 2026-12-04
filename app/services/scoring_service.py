"""Atomic submission scoring and verified leaderboard service."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import json
from typing import Any

from app.audit import record_audit_log, record_security_event
from app.db import DBIntegrityError, fetch_scalar, inserted_id, utc_now_iso
from app.services.flag_service import verify_flag_for_team
from app.services.wave_engine import evaluate_challenge_access

DEFAULT_HINT_COST = 30


def normalize_challenge_hints(
    hints_raw: object,
    *,
    default_cost: int = DEFAULT_HINT_COST,
) -> list[dict[str, Any]]:
    """Normalize legacy string hints and {text, cost} objects into [{text, cost}, ...]."""
    if hints_raw is None:
        return []
    items = hints_raw if isinstance(hints_raw, list) else json.loads(str(hints_raw or "[]"))
    normalized: list[dict[str, Any]] = []
    for item in items:
        if isinstance(item, str):
            text = item.strip()
            cost = default_cost
        elif isinstance(item, dict):
            text = str(item.get("text", "")).strip()
            raw_cost = item.get("cost", default_cost)
            try:
                cost = max(0, int(raw_cost))
            except (TypeError, ValueError):
                cost = default_cost
        elif hasattr(item, "text"):
            text = str(getattr(item, "text", "")).strip()
            raw_cost = getattr(item, "cost", default_cost)
            try:
                cost = max(0, int(raw_cost))
            except (TypeError, ValueError):
                cost = default_cost
        else:
            continue
        if text:
            normalized.append({"text": text, "cost": cost})
    return normalized


def get_effective_challenge_points(
    conn: Any,
    *,
    base_points: int,
    challenge_id: int,
    team_id: int | None,
) -> tuple[int, int]:
    """Return (effective_points, hint_penalty_total) for a team on a challenge."""
    if team_id is None:
        return base_points, 0
    penalty = fetch_scalar(
        conn,
        "SELECT COALESCE(SUM(cost_points), 0) FROM hint_unlocks WHERE team_id = ? AND challenge_id = ?",
        (team_id, challenge_id),
    )
    effective = max(0, base_points - penalty)
    return effective, penalty


@dataclass
class SubmissionResult:
    accepted: bool
    outcome: str
    message: str
    points_awarded: int = 0


def process_flag_submission(
    conn: Any,
    *,
    user_id: int,
    team_id: int | None,
    challenge_id: int,
    submitted_flag: str,
) -> SubmissionResult:
    """Validate eligibility, wave unlock, and flag digest inside a transaction."""
    if team_id is None:
        return SubmissionResult(
            accepted=False,
            outcome="locked",
            message="You must belong to an active team to submit flags.",
        )

    team_row = conn.execute(
        "SELECT id, event_id, status FROM teams WHERE id = ?",
        (team_id,),
    ).fetchone()
    if team_row is None or team_row["status"] != "active":
        return SubmissionResult(
            accepted=False,
            outcome="locked",
            message="Your team is not active in this event.",
        )

    event_row = conn.execute(
        "SELECT id, status FROM events WHERE id = ?",
        (team_row["event_id"],),
    ).fetchone()
    if event_row is None:
        return SubmissionResult(accepted=False, outcome="locked", message="Event not found.")

    challenge_row = conn.execute(
        """
        SELECT c.*, w.event_id AS wave_event_id, w.id AS w_id, w.opens_at, w.closes_at, w.mode
        FROM challenges c
        JOIN waves w ON w.id = c.wave_id
        WHERE c.id = ? AND c.status = 'published'
        """,
        (challenge_id,),
    ).fetchone()
    if challenge_row is None or challenge_row["wave_event_id"] != event_row["id"]:
        return SubmissionResult(accepted=False, outcome="locked", message="Challenge is unavailable.")

    wave_dict = {
        "id": challenge_row["w_id"],
        "opens_at": challenge_row["opens_at"],
        "closes_at": challenge_row["closes_at"],
        "mode": challenge_row["mode"],
    }
    access_map = evaluate_challenge_access(
        conn,
        event_status=event_row["status"],
        wave=wave_dict,
        team_id=team_id,
    )
    access = access_map.get(challenge_id)
    now_iso = utc_now_iso()

    if access is None or not access.unlocked:
        conn.execute(
            """
            INSERT INTO submissions (team_id, user_id, challenge_id, submitted_at, outcome)
            VALUES (?, ?, ?, ?, 'locked')
            """,
            (team_id, user_id, challenge_id, now_iso),
        )
        return SubmissionResult(
            accepted=False,
            outcome="locked",
            message=access.lock_reason if access and access.lock_reason else "Challenge is locked.",
        )

    if access.solved:
        conn.execute(
            """
            INSERT INTO submissions (team_id, user_id, challenge_id, submitted_at, outcome)
            VALUES (?, ?, ?, ?, 'duplicate')
            """,
            (team_id, user_id, challenge_id, now_iso),
        )
        return SubmissionResult(
            accepted=False,
            outcome="duplicate",
            message="Your team has already solved this challenge.",
        )

    valid, foreign_team_id = verify_flag_for_team(
        conn,
        team_id=team_id,
        challenge_row=challenge_row,
        submitted_flag=submitted_flag,
    )

    if foreign_team_id is not None:
        conn.execute(
            """
            INSERT INTO submissions (team_id, user_id, challenge_id, submitted_at, outcome)
            VALUES (?, ?, ?, ?, 'foreign_flag')
            """,
            (team_id, user_id, challenge_id, now_iso),
        )
        record_security_event(
            conn,
            event_type="foreign_flag_submission",
            severity="high",
            user_id=user_id,
            team_id=team_id,
            metadata={
                "challenge_id": challenge_id,
                "submitting_team_id": team_id,
                "owning_team_id": foreign_team_id,
            },
        )
        # Never reveal to the participant that the flag belongs to another team!
        return SubmissionResult(
            accepted=False,
            outcome="incorrect",
            message="Incorrect flag.",
        )

    if not valid:
        conn.execute(
            """
            INSERT INTO submissions (team_id, user_id, challenge_id, submitted_at, outcome)
            VALUES (?, ?, ?, ?, 'incorrect')
            """,
            (team_id, user_id, challenge_id, now_iso),
        )
        return SubmissionResult(
            accepted=False,
            outcome="incorrect",
            message="Incorrect flag.",
        )

    points, _ = get_effective_challenge_points(
        conn,
        base_points=int(challenge_row["points"]),
        challenge_id=challenge_id,
        team_id=team_id,
    )
    try:
        conn.execute(
            """
            INSERT INTO solves (team_id, challenge_id, user_id, solved_at, points)
            VALUES (?, ?, ?, ?, ?)
            """,
            (team_id, challenge_id, user_id, now_iso, points),
        )
    except DBIntegrityError:
        conn.execute(
            """
            INSERT INTO submissions (team_id, user_id, challenge_id, submitted_at, outcome)
            VALUES (?, ?, ?, ?, 'duplicate')
            """,
            (team_id, user_id, challenge_id, now_iso),
        )
        return SubmissionResult(
            accepted=False,
            outcome="duplicate",
            message="Your team has already solved this challenge.",
        )

    conn.execute(
        """
        INSERT INTO score_events (team_id, challenge_id, delta, reason, actor_id, created_at)
        VALUES (?, ?, ?, 'challenge_solve', ?, ?)
        """,
        (team_id, challenge_id, points, user_id, now_iso),
    )
    conn.execute(
        """
        INSERT INTO submissions (team_id, user_id, challenge_id, submitted_at, outcome)
        VALUES (?, ?, ?, ?, 'accepted')
        """,
        (team_id, user_id, challenge_id, now_iso),
    )
    return SubmissionResult(
        accepted=True,
        outcome="accepted",
        message=f"Correct! +{points} points awarded to your team.",
        points_awarded=points,
    )


def get_leaderboard(
    conn: Any,
    *,
    event_id: int,
    include_frozen_updates: bool = False,
) -> tuple[bool, str | None, list[dict[str, Any]]]:
    """Compute verified leaderboard from score_events and solves.

    Respects scoreboard freeze for participants while allowing Score/Event Admins
    to inspect live unfrozen standings.
    """
    event = conn.execute(
        "SELECT scoreboard_frozen, freeze_at FROM events WHERE id = ?",
        (event_id,),
    ).fetchone()
    if event is None:
        return False, None, []

    frozen = bool(event["scoreboard_frozen"])
    freeze_at = event["freeze_at"]
    apply_freeze = frozen and freeze_at and not include_frozen_updates

    if apply_freeze:
        rows = conn.execute(
            """
            SELECT
                t.id AS team_id,
                t.name AS team_name,
                t.qualified_for_final,
                COALESCE(
                    (SELECT SUM(se.delta) FROM score_events se WHERE se.team_id = t.id AND se.created_at <= ?),
                    0
                ) AS score,
                (SELECT COUNT(*) FROM solves s WHERE s.team_id = t.id AND s.solved_at <= ?) AS solve_count,
                (
                    SELECT MAX(se.created_at)
                    FROM score_events se
                    WHERE se.team_id = t.id AND se.created_at <= ? AND se.delta > 0
                ) AS last_score_at
            FROM teams t
            WHERE t.event_id = ? AND t.status = 'active'
            ORDER BY score DESC,
                     last_score_at ASC NULLS LAST,
                     t.id ASC
            """,
            (freeze_at, freeze_at, freeze_at, event_id),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT
                t.id AS team_id,
                t.name AS team_name,
                t.qualified_for_final,
                COALESCE(
                    (SELECT SUM(se.delta) FROM score_events se WHERE se.team_id = t.id),
                    0
                ) AS score,
                (SELECT COUNT(*) FROM solves s WHERE s.team_id = t.id) AS solve_count,
                (
                    SELECT MAX(se.created_at)
                    FROM score_events se
                    WHERE se.team_id = t.id AND se.delta > 0
                ) AS last_score_at
            FROM teams t
            WHERE t.event_id = ? AND t.status = 'active'
            ORDER BY score DESC,
                     last_score_at ASC NULLS LAST,
                     t.id ASC
            """,
            (event_id,),
        ).fetchall()

    board: list[dict[str, Any]] = []
    for idx, r in enumerate(rows, start=1):
        last_at = r["last_score_at"]
        board.append(
            {
                "rank": idx,
                "team_id": r["team_id"],
                "team_name": r["team_name"],
                "qualified_for_final": bool(r["qualified_for_final"]),
                "score": int(r["score"]),
                "solve_count": int(r["solve_count"]),
                "last_score_at": last_at.isoformat(timespec="seconds") if isinstance(last_at, datetime) else last_at,
            }
        )
    freeze_str = freeze_at.isoformat(timespec="seconds") if isinstance(freeze_at, datetime) else freeze_at
    return frozen, freeze_str, board


def apply_score_adjustment(
    conn: Any,
    *,
    actor_id: int,
    team_id: int,
    challenge_id: int | None,
    delta: int,
    reason: str,
) -> int:
    """Create an audited manual score ledger event."""
    now_iso = utc_now_iso()
    cur = conn.execute(
        """
        INSERT INTO score_events (team_id, challenge_id, delta, reason, actor_id, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (team_id, challenge_id, delta, f"admin_adjustment: {reason}", actor_id, now_iso),
    )
    se_id = inserted_id(cur)
    record_audit_log(
        conn,
        actor_id=actor_id,
        action="score_adjustment",
        target_type="team",
        target_id=team_id,
        reason=reason,
        metadata={"delta": delta, "challenge_id": challenge_id, "score_event_id": se_id},
    )
    return se_id
