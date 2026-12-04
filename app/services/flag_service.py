"""Team-specific flag generation, HMAC digest storage, and constant-time validation.

Blueprint Section 11:
- Use a cryptographically secure random generator.
- Store keyed HMAC digest rather than plaintext flags in the database.
- Never expose flag allocations in public APIs, client bundles, or logs.
- Reject duplicate solves and foreign-team flags without revealing flag ownership.
"""

from __future__ import annotations

import secrets
from typing import Any

from app.config import settings
from app.db import utc_now_iso
from app.security import compute_flag_digest, constant_time_equals


def generate_random_flag(slug: str) -> str:
    """Generate a high-entropy CSPRNG flag in standard COOKIES{...} format."""
    token = secrets.token_hex(12)
    clean_slug = "".join(c for c in slug.lower() if c.isalnum() or c == "-")[:20].strip("-")
    return f"{settings.flag_prefix}{{{clean_slug}_{token}}}"


def allocate_team_flag(
    conn: Any,
    *,
    team_id: int,
    challenge_id: int,
    challenge_slug: str,
    rotate: bool = False,
) -> tuple[str | None, str]:
    """Allocate a unique team flag if missing (or rotate if requested).

    Returns (plaintext_flag_if_created, digest). Plaintext is returned ONLY once
    to the provisioning caller/admin and is NEVER persisted in the database.
    """
    existing = conn.execute(
        "SELECT id, flag_digest FROM team_flags WHERE team_id = ? AND challenge_id = ?",
        (team_id, challenge_id),
    ).fetchone()

    if existing and not rotate:
        return None, existing["flag_digest"]

    raw_flag = generate_random_flag(challenge_slug)
    digest = compute_flag_digest(raw_flag)
    now_iso = utc_now_iso()

    if existing:
        conn.execute(
            "UPDATE team_flags SET flag_digest = ?, status = 'active', created_at = ? WHERE id = ?",
            (digest, now_iso, existing["id"]),
        )
    else:
        conn.execute(
            """
            INSERT INTO team_flags (team_id, challenge_id, flag_digest, status, created_at)
            VALUES (?, ?, ?, 'active', ?)
            """,
            (team_id, challenge_id, digest, now_iso),
        )
    return raw_flag, digest


def allocate_flags_for_all_teams(
    conn: Any,
    *,
    event_id: int,
    challenge_id: int,
    challenge_slug: str,
) -> list[dict[str, Any]]:
    """Allocate team-specific flags for all active teams without an allocation yet.

    Returns newly generated (team_id, team_name, flag) provisioning records so
    challenge authors/infrastructure can bake them into artifacts or services.
    """
    teams = conn.execute(
        "SELECT id, name FROM teams WHERE event_id = ? AND status = 'active' ORDER BY id ASC",
        (event_id,),
    ).fetchall()
    provisioned: list[dict[str, Any]] = []
    for t in teams:
        raw_flag, _ = allocate_team_flag(
            conn,
            team_id=t["id"],
            challenge_id=challenge_id,
            challenge_slug=challenge_slug,
            rotate=False,
        )
        if raw_flag is not None:
            provisioned.append({"team_id": t["id"], "team_name": t["name"], "flag": raw_flag})
    return provisioned


def verify_flag_for_team(
    conn: Any,
    *,
    team_id: int,
    challenge_row: Any,
    submitted_flag: str,
) -> tuple[bool, int | None]:
    """Verify submitted flag in constant time.

    Returns (is_valid_for_team, foreign_owning_team_id_if_detected).
    """
    candidate_digest = compute_flag_digest(submitted_flag)
    flag_mode = challenge_row["flag_mode"]
    challenge_id = challenge_row["id"]

    if flag_mode == "shared":
        shared_digest = challenge_row["shared_flag_digest"] or ""
        if shared_digest and constant_time_equals(candidate_digest, shared_digest):
            return True, None
        return False, None

    # Team-specific flag mode
    alloc = conn.execute(
        """
        SELECT flag_digest FROM team_flags
        WHERE team_id = ? AND challenge_id = ? AND status = 'active'
        """,
        (team_id, challenge_id),
    ).fetchone()

    if alloc and constant_time_equals(candidate_digest, alloc["flag_digest"]):
        return True, None

    # Check if this digest belongs to another team for the same challenge
    other_rows = conn.execute(
        """
        SELECT team_id, flag_digest FROM team_flags
        WHERE challenge_id = ? AND team_id != ? AND status = 'active'
        """,
        (challenge_id, team_id),
    ).fetchall()
    for row in other_rows:
        if constant_time_equals(candidate_digest, row["flag_digest"]):
            return False, int(row["team_id"])

    return False, None
