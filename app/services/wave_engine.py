"""Server-time wave and challenge unlock engine.

Wave timing and sequential progression are determined strictly by server UTC time
and verified solve records, never by client-supplied timestamps.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Mapping

from app.db import parse_iso, utc_now


@dataclass
class WaveState:
    wave_id: int
    sequence: int
    name: str
    stage: str
    mode: str
    opens_at: str
    closes_at: str
    status: str  # upcoming | open | closed
    seconds_remaining: int
    description: str


@dataclass
class ChallengeAccess:
    challenge_id: int
    unlocked: bool
    solved: bool
    lock_reason: str | None


def _iso_str(val: str | datetime) -> str:
    return val.isoformat(timespec="seconds") if isinstance(val, datetime) else val


def compute_wave_status(opens_at: str | datetime, closes_at: str | datetime, now: datetime | None = None) -> tuple[str, int]:
    current = now or utc_now()
    open_dt = parse_iso(opens_at)
    close_dt = parse_iso(closes_at)
    if current < open_dt:
        return "upcoming", max(0, int((open_dt - current).total_seconds()))
    if current >= close_dt:
        return "closed", 0
    return "open", max(0, int((close_dt - current).total_seconds()))


def get_event_waves(conn: Any, event_id: int, now: datetime | None = None) -> list[WaveState]:
    rows = conn.execute(
        """
        SELECT id, sequence, name, stage, opens_at, closes_at, mode, description
        FROM waves
        WHERE event_id = ?
        ORDER BY sequence ASC
        """,
        (event_id,),
    ).fetchall()
    result: list[WaveState] = []
    for r in rows:
        status_str, remaining = compute_wave_status(r["opens_at"], r["closes_at"], now=now)
        result.append(
            WaveState(
                wave_id=r["id"],
                sequence=r["sequence"],
                name=r["name"],
                stage=r["stage"],
                mode=r["mode"],
                opens_at=_iso_str(r["opens_at"]),
                closes_at=_iso_str(r["closes_at"]),
                status=status_str,
                seconds_remaining=remaining,
                description=r["description"],
            )
        )
    return result


def evaluate_challenge_access(
    conn: Any,
    *,
    event_status: str,
    wave: Mapping[str, Any] | Any,
    team_id: int | None,
    now: datetime | None = None,
) -> dict[int, ChallengeAccess]:
    """Compute unlock and solve state for every published challenge in a wave."""
    wave_status, _ = compute_wave_status(wave["opens_at"], wave["closes_at"], now=now)
    challenges = conn.execute(
        """
        SELECT id, sort_order
        FROM challenges
        WHERE wave_id = ? AND status = 'published'
        ORDER BY sort_order ASC, id ASC
        """,
        (wave["id"],),
    ).fetchall()

    solved_ids: set[int] = set()
    if team_id is not None:
        solved_rows = conn.execute(
            "SELECT challenge_id FROM solves WHERE team_id = ?",
            (team_id,),
        ).fetchall()
        solved_ids = {r["challenge_id"] for r in solved_rows}

    access_map: dict[int, ChallengeAccess] = {}
    previous_solved = True  # First challenge in sequential wave is unlocked when wave is open.

    for ch in challenges:
        ch_id = ch["id"]
        is_solved = ch_id in solved_ids

        if event_status not in {"running", "frozen"}:
            unlocked = False
            reason = f"Event is currently {event_status}."
        elif wave_status == "upcoming":
            unlocked = False
            reason = "Wave has not opened yet (server time)."
        elif wave_status == "closed":
            unlocked = False
            reason = "Wave has closed."
        elif team_id is None:
            unlocked = False
            reason = "Join or create a team to unlock challenges."
        elif wave["mode"] == "sequential" and not previous_solved:
            unlocked = False
            reason = "Solve the previous challenge in this sequential wave to unlock."
        else:
            unlocked = True
            reason = None

        access_map[ch_id] = ChallengeAccess(
            challenge_id=ch_id,
            unlocked=unlocked,
            solved=is_solved,
            lock_reason=reason,
        )
        previous_solved = is_solved

    return access_map
