"""Audit log and security event writers.

Never records passwords, session tokens, raw flags, or sensitive request bodies.
"""

from __future__ import annotations

import json
from typing import Any

from app.db import utc_now_iso

SENSITIVE_KEYS = {"password", "password_hash", "token", "session", "flag", "raw_flag", "secret", "csrf_token"}


def _sanitize_metadata(metadata: dict[str, Any] | None) -> str:
    if not metadata:
        return "{}"
    cleaned: dict[str, Any] = {}
    for k, v in metadata.items():
        if any(bad in k.lower() for bad in SENSITIVE_KEYS):
            cleaned[k] = "[REDACTED]"
        elif isinstance(v, str) and len(v) > 200:
            cleaned[k] = v[:200] + "..."
        else:
            cleaned[k] = v
    return json.dumps(cleaned, default=str)


def record_audit_log(
    conn: Any,
    *,
    actor_id: int | None,
    action: str,
    target_type: str,
    target_id: str | int,
    reason: str = "",
    metadata: dict[str, Any] | None = None,
) -> None:
    conn.execute(
        """
        INSERT INTO audit_logs (actor_id, action, target_type, target_id, reason, metadata_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            actor_id,
            action,
            target_type,
            str(target_id),
            reason.strip(),
            _sanitize_metadata(metadata),
            utc_now_iso(),
        ),
    )


def record_security_event(
    conn: Any,
    *,
    event_type: str,
    severity: str,
    user_id: int | None = None,
    team_id: int | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    if severity not in {"low", "medium", "high", "critical"}:
        severity = "medium"
    conn.execute(
        """
        INSERT INTO security_events (event_type, severity, user_id, team_id, sanitized_metadata, resolved, created_at)
        VALUES (?, ?, ?, ?, ?, FALSE, ?)
        """,
        (
            event_type,
            severity,
            user_id,
            team_id,
            _sanitize_metadata(metadata),
            utc_now_iso(),
        ),
    )
