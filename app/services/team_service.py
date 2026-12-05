"""Shared team roster aggregation and team deletion helpers."""

from __future__ import annotations

from typing import Any

from app.audit import record_audit_log
from app.db import fetch_scalar


def list_teams_with_details(conn: Any, search_query: str = "") -> list[dict[str, Any]]:
    """Return teams with score, solve count, captain details, invite count, and full member list."""
    like = f"%{search_query.strip()}%"
    team_rows = conn.execute(
        """
        SELECT t.*,
               u.username AS captain_username,
               u.display_name AS captain_display_name,
               u.email AS captain_email,
               (SELECT COUNT(*) FROM team_members tm WHERE tm.team_id = t.id) AS member_count,
               (SELECT COUNT(*) FROM solves s WHERE s.team_id = t.id) AS solve_count,
               (
                   SELECT COUNT(*)
                   FROM team_invites ti
                   WHERE ti.team_id = t.id AND ti.used_at IS NULL AND ti.revoked_at IS NULL
               ) AS active_invites,
               COALESCE((SELECT SUM(se.delta) FROM score_events se WHERE se.team_id = t.id), 0) AS score
        FROM teams t
        JOIN users u ON u.id = t.captain_user_id
        WHERE t.name LIKE ?
           OR u.username LIKE ?
           OR EXISTS (
               SELECT 1
               FROM team_members tm2
               JOIN users u2 ON u2.id = tm2.user_id
               WHERE tm2.team_id = t.id
                 AND (u2.username LIKE ? OR u2.display_name LIKE ? OR u2.email LIKE ?)
           )
        ORDER BY score DESC, t.id ASC
        """,
        (like, like, like, like, like),
    ).fetchall()

    member_rows = conn.execute(
        """
        SELECT tm.team_id, tm.role, tm.joined_at,
               u.id AS user_id, u.display_name, u.username, u.email
        FROM team_members tm
        JOIN users u ON u.id = tm.user_id
        ORDER BY CASE WHEN tm.role = 'captain' THEN 0 ELSE 1 END, tm.joined_at ASC, u.id ASC
        """
    ).fetchall()

    members_by_team: dict[int, list[dict[str, Any]]] = {}
    for m in member_rows:
        members_by_team.setdefault(int(m["team_id"]), []).append(dict(m))

    result: list[dict[str, Any]] = []
    for t in team_rows:
        t_dict = dict(t)
        t_dict["members"] = members_by_team.get(int(t["id"]), [])
        result.append(t_dict)
    return result


def delete_team_record(
    conn: Any,
    *,
    team_id: int,
    actor_id: int,
    reason: str,
) -> dict[str, Any] | None:
    """Safely delete a team and its dependent rows while preserving security_events audit history."""
    team = conn.execute(
        "SELECT id, name, event_id, captain_user_id FROM teams WHERE id = ?",
        (team_id,),
    ).fetchone()
    if team is None:
        return None

    member_count = fetch_scalar(conn, "SELECT COUNT(*) FROM team_members WHERE team_id = ?", (team_id,))
    score = fetch_scalar(conn, "SELECT COALESCE(SUM(delta), 0) FROM score_events WHERE team_id = ?", (team_id,))

    conn.execute("UPDATE security_events SET team_id = NULL WHERE team_id = ?", (team_id,))
    conn.execute("DELETE FROM teams WHERE id = ?", (team_id,))
    record_audit_log(
        conn,
        actor_id=actor_id,
        action="team_deleted",
        target_type="team",
        target_id=team_id,
        reason=reason,
        metadata={
            "team_name": team["name"],
            "member_count": member_count,
            "score": score,
        },
    )
    return {
        "id": int(team["id"]),
        "name": str(team["name"]),
        "member_count": member_count,
        "score": score,
    }
