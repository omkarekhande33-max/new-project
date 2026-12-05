"""Server-rendered HTML pages for Participants and Organizers (Jinja2)."""

from __future__ import annotations

from datetime import timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from app.config import settings
from app.db import db_session, fetch_scalar, is_postgres, parse_iso, utc_now_iso
from app.dependencies import AuthContext, get_optional_auth
from app.routers.challenges import get_challenge_detail, list_challenges
from app.routers.devices import list_my_devices
from app.routers.support import purge_expired_support_messages
from app.routers.teams import get_my_team
from app.services.email_service import is_email_configured
from app.services.participant_service import list_verified_participants
from app.services.scoring_service import get_leaderboard
from app.services.team_service import list_teams_with_details
from app.services.wave_engine import get_event_waves

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


IST = timezone(timedelta(hours=5, minutes=30), name="IST")


def format_display_time(value: Any) -> str:
    """Format an ISO timestamp or datetime into 12-hour AM/PM IST (India Time) display."""
    if value is None or value == "":
        return "—"
    try:
        dt = parse_iso(value).astimezone(IST)
        return dt.strftime("%d %b %Y, %I:%M %p IST")
    except Exception:
        return str(value)


templates.env.filters["fmt_time"] = format_display_time

router = APIRouter(include_in_schema=False)


def get_participant_team_rank(auth: AuthContext | None) -> dict[str, Any] | None:
    """Return live leaderboard rank summary for active participants across all pages."""
    if auth is None or auth.roles or auth.status != "active":
        return None
    with db_session() as conn:
        ev = conn.execute("SELECT id FROM events ORDER BY id DESC LIMIT 1").fetchone()
        if ev is None:
            return None
        frozen, _, board = get_leaderboard(conn, event_id=ev["id"], include_frozen_updates=False)
    total_teams = len(board)
    if auth.team_id is not None:
        for row in board:
            if int(row["team_id"]) == auth.team_id:
                return {
                    "has_team": True,
                    "rank": int(row["rank"]),
                    "total_teams": total_teams,
                    "score": int(row["score"]),
                    "team_name": row["team_name"],
                    "frozen": frozen,
                }
    return {
        "has_team": False,
        "rank": None,
        "total_teams": total_teams,
        "score": 0,
        "team_name": auth.team_name or "No Team",
        "frozen": frozen,
    }


def _base_ctx(request: Request, auth: AuthContext | None, active_nav: str) -> dict[str, Any]:
    return {
        "request": request,
        "auth": auth,
        "active_nav": active_nav,
        "server_time_utc": utc_now_iso(),
        "participant_rank": get_participant_team_rank(auth),
    }


def _require_page_auth(auth: AuthContext | None) -> AuthContext | None:
    return auth


def _require_admin_page(auth: AuthContext | None, *roles: str) -> AuthContext:
    if auth is None:
        raise HTTPException(status_code=303, headers={"Location": "/login"})
    if not auth.roles:
        raise HTTPException(status_code=403, detail="Admin access required.")
    if "super_admin" not in auth.roles and not (auth.roles & set(roles)):
        raise HTTPException(status_code=403, detail="Insufficient administrative privileges.")
    return auth


@router.get("/", response_class=HTMLResponse)
def landing_page(request: Request, auth: AuthContext | None = Depends(get_optional_auth)):
    if auth:
        dest = "/admin" if (auth.roles and auth.status == "active") else "/dashboard"
        return RedirectResponse(url=dest, status_code=303)
    with db_session() as conn:
        event = conn.execute("SELECT id, name, max_team_size FROM events ORDER BY id DESC LIMIT 1").fetchone()
    ctx = _base_ctx(request, auth, "welcome")
    ctx["event"] = event
    return templates.TemplateResponse(request, "welcome.html", ctx)


@router.get("/overview", response_class=HTMLResponse)
def overview_page(request: Request, auth: AuthContext | None = Depends(get_optional_auth)):
    with db_session() as conn:
        event = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 1").fetchone()
        waves = get_event_waves(conn, event["id"]) if event else []
        announcements = (
            conn.execute(
                "SELECT * FROM announcements WHERE event_id = ? ORDER BY id DESC LIMIT 4",
                (event["id"],),
            ).fetchall()
            if event
            else []
        )
    ctx = _base_ctx(request, auth, "home")
    ctx.update({"event": event, "waves": waves, "announcements": announcements})
    return templates.TemplateResponse(request, "index.html", ctx)


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, auth: AuthContext | None = Depends(get_optional_auth)):
    if auth:
        return RedirectResponse(url="/admin" if auth.roles else "/dashboard", status_code=303)
    return templates.TemplateResponse(request, "auth/login.html", _base_ctx(request, auth, "login"))


@router.get("/register", response_class=HTMLResponse)
def register_page(request: Request, auth: AuthContext | None = Depends(get_optional_auth)):
    if auth:
        return RedirectResponse(url="/admin" if auth.roles else "/dashboard", status_code=303)
    return RedirectResponse(url="/login", status_code=303)


@router.get("/forgot-password", response_class=HTMLResponse)
def forgot_password_page(request: Request, auth: AuthContext | None = Depends(get_optional_auth)):
    return templates.TemplateResponse(
        request, "auth/forgot_password.html", _base_ctx(request, auth, "login")
    )


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(request: Request, auth: AuthContext | None = Depends(get_optional_auth)):
    if auth is None:
        return RedirectResponse(url="/login", status_code=303)
    if auth.roles and auth.status == "active":
        return RedirectResponse(url="/admin", status_code=303)
    with db_session() as conn:
        event = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 1").fetchone()
        waves = get_event_waves(conn, event["id"]) if event else []
        announcements = (
            conn.execute(
                "SELECT * FROM announcements WHERE event_id = ? ORDER BY id DESC LIMIT 5",
                (event["id"],),
            ).fetchall()
            if event
            else []
        )
        team = (
            conn.execute("SELECT * FROM teams WHERE id = ?", (auth.team_id,)).fetchone()
            if auth.team_id
            else None
        )
        team_members = (
            conn.execute(
                """
                SELECT u.username, u.display_name, tm.role
                FROM team_members tm
                JOIN users u ON u.id = tm.user_id
                WHERE tm.team_id = ?
                ORDER BY CASE WHEN tm.role = 'captain' THEN 0 ELSE 1 END, tm.joined_at ASC
                """,
                (auth.team_id,),
            ).fetchall()
            if auth.team_id
            else []
        )
        team_score = 0
        team_rank = None
        solve_count = 0
        if event and auth.team_id:
            team_score = fetch_scalar(
                conn, "SELECT COALESCE(SUM(delta), 0) FROM score_events WHERE team_id = ?", (auth.team_id,)
            )
            solve_count = fetch_scalar(
                conn, "SELECT COUNT(*) FROM solves WHERE team_id = ?", (auth.team_id,)
            )
            _, _, board = get_leaderboard(conn, event_id=event["id"], include_frozen_updates=False)
            for row in board:
                if row["team_id"] == auth.team_id:
                    team_rank = row["rank"]
                    break
    challenge_waves = list_challenges(auth)["waves"] if auth.status == "active" else []
    ctx = _base_ctx(request, auth, "dashboard")
    ctx.update(
        {
            "event": event,
            "waves": waves,
            "challenge_waves": challenge_waves,
            "announcements": announcements,
            "team": team,
            "team_members": team_members,
            "team_score": team_score,
            "team_rank": team_rank,
            "solve_count": solve_count,
        }
    )
    return templates.TemplateResponse(request, "participant/dashboard.html", ctx)


@router.get("/team", response_class=HTMLResponse)
def team_page(request: Request, auth: AuthContext | None = Depends(get_optional_auth)):
    if auth is None:
        return RedirectResponse(url="/login", status_code=303)
    if auth.status != "active":
        return RedirectResponse(url="/dashboard", status_code=303)
    with db_session() as conn:
        event = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 1").fetchone()
    team_data = get_my_team(auth)["team"]
    ctx = _base_ctx(request, auth, "team")
    ctx.update({"event": event, "team": team_data})
    return templates.TemplateResponse(request, "participant/team.html", ctx)


@router.get("/challenges", response_class=HTMLResponse)
def challenges_page(request: Request, auth: AuthContext | None = Depends(get_optional_auth)):
    if auth is None:
        return RedirectResponse(url="/login", status_code=303)
    if auth.status != "active":
        return RedirectResponse(url="/dashboard", status_code=303)
    data = list_challenges(auth)
    ctx = _base_ctx(request, auth, "challenges")
    ctx.update(data)
    return templates.TemplateResponse(request, "participant/challenges.html", ctx)


@router.get("/challenges/{challenge_id}", response_class=HTMLResponse)
def challenge_detail_page(
    challenge_id: int, request: Request, auth: AuthContext | None = Depends(get_optional_auth)
):
    if auth is None:
        return RedirectResponse(url="/login", status_code=303)
    if auth.status != "active":
        return RedirectResponse(url="/dashboard", status_code=303)
    detail = get_challenge_detail(challenge_id, auth)
    recent_submissions = []
    if auth.team_id:
        with db_session() as conn:
            recent_submissions = conn.execute(
                """
                SELECT s.submitted_at, s.outcome, u.username
                FROM submissions s
                JOIN users u ON u.id = s.user_id
                WHERE s.team_id = ? AND s.challenge_id = ?
                ORDER BY s.id DESC
                LIMIT 10
                """,
                (auth.team_id, challenge_id),
            ).fetchall()
    ctx = _base_ctx(request, auth, "challenges")
    ctx.update({"challenge": detail, "recent_submissions": recent_submissions})
    return templates.TemplateResponse(request, "participant/challenge_detail.html", ctx)


@router.get("/leaderboard", response_class=HTMLResponse)
def leaderboard_page(request: Request, auth: AuthContext | None = Depends(get_optional_auth)):
    with db_session() as conn:
        ev = conn.execute("SELECT id, tie_break_rule FROM events ORDER BY id DESC LIMIT 1").fetchone()
        if ev:
            is_admin = bool(
                auth
                and auth.roles & {"super_admin", "score_manager", "event_manager"}
                and (not auth.mfa_enabled or auth.mfa_verified)
            )
            frozen, freeze_at, board = get_leaderboard(
                conn, event_id=ev["id"], include_frozen_updates=is_admin
            )
            tie_break = ev["tie_break_rule"]
        else:
            frozen, freeze_at, board, tie_break = False, None, [], ""
    ctx = _base_ctx(request, auth, "leaderboard")
    ctx.update(
        {
            "scoreboard_frozen": frozen,
            "freeze_at": freeze_at,
            "standings": board,
            "tie_break_rule": tie_break,
        }
    )
    return templates.TemplateResponse(request, "participant/leaderboard.html", ctx)


@router.get("/announcements", response_class=HTMLResponse)
def announcements_page(request: Request, auth: AuthContext | None = Depends(get_optional_auth)):
    with db_session() as conn:
        event = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 1").fetchone()
        announcements = (
            conn.execute(
                "SELECT * FROM announcements WHERE event_id = ? ORDER BY id DESC",
                (event["id"],),
            ).fetchall()
            if event
            else []
        )
    ctx = _base_ctx(request, auth, "announcements")
    ctx.update({"event": event, "announcements": announcements})
    return templates.TemplateResponse(request, "participant/announcements.html", ctx)


@router.get("/account/devices", response_class=HTMLResponse)
def account_devices_page(request: Request, auth: AuthContext | None = Depends(get_optional_auth)):
    if auth is None:
        return RedirectResponse(url="/login", status_code=303)
    if auth.status != "active":
        return RedirectResponse(url="/dashboard", status_code=303)
    dev_data = list_my_devices(auth)
    ctx = _base_ctx(request, auth, "devices")
    ctx.update(dev_data)
    return templates.TemplateResponse(request, "participant/account_devices.html", ctx)


@router.get("/support", response_class=HTMLResponse)
def support_page(request: Request, auth: AuthContext | None = Depends(get_optional_auth)):
    if auth is None:
        return RedirectResponse(url="/login", status_code=303)
    if auth.status != "active":
        return RedirectResponse(url="/dashboard", status_code=303)
    with db_session(immediate=True) as conn:
        purge_expired_support_messages(conn)
        msgs = conn.execute(
            """
            SELECT sm.*, u.username AS replier_username
            FROM support_messages sm
            LEFT JOIN users u ON u.id = sm.replied_by
            WHERE sm.user_id = ?
            ORDER BY sm.id DESC
            LIMIT 50
            """,
            (auth.user_id,),
        ).fetchall()
    ctx = _base_ctx(request, auth, "support")
    ctx.update({"messages": msgs})
    return templates.TemplateResponse(request, "participant/support.html", ctx)


@router.get("/admin", response_class=HTMLResponse)
def admin_overview_page(request: Request, auth: AuthContext | None = Depends(get_optional_auth)):
    admin = _require_admin_page(
        auth, "event_manager", "challenge_manager", "security_admin", "score_manager"
    )
    with db_session() as conn:
        event = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 1").fetchone()
        counts = {
            "users": fetch_scalar(conn, "SELECT COUNT(*) FROM users"),
            "teams": fetch_scalar(conn, "SELECT COUNT(*) FROM teams"),
            "challenges": fetch_scalar(conn, "SELECT COUNT(*) FROM challenges"),
            "published_challenges": fetch_scalar(
                conn, "SELECT COUNT(*) FROM challenges WHERE status = 'published'"
            ),
            "open_security_events": fetch_scalar(
                conn, "SELECT COUNT(*) FROM security_events WHERE resolved = FALSE"
            ),
        }
        announcements = (
            conn.execute(
                "SELECT * FROM announcements WHERE event_id = ? ORDER BY id DESC LIMIT 50",
                (event["id"],),
            ).fetchall()
            if event
            else []
        )
    ctx = _base_ctx(request, admin, "admin")
    ctx.update(
        {
            "admin_tab": "overview",
            "event": event,
            "counts": counts,
            "announcements": announcements,
        }
    )
    return templates.TemplateResponse(request, "admin/overview.html", ctx)


@router.get("/admin/waves", response_class=HTMLResponse)
def admin_waves_page(request: Request, auth: AuthContext | None = Depends(get_optional_auth)):
    admin = _require_admin_page(auth, "event_manager", "challenge_manager")
    with db_session() as conn:
        waves = conn.execute("SELECT * FROM waves ORDER BY event_id DESC, sequence ASC").fetchall()
    ctx = _base_ctx(request, admin, "admin")
    ctx.update({"admin_tab": "waves", "waves": waves})
    return templates.TemplateResponse(request, "admin/waves.html", ctx)


CHALLENGE_CATEGORIES = (
    "Web",
    "Cryptography",
    "Forensics",
    "Reverse Engineering",
    "Pwn",
    "Network",
    "OSINT",
    "Miscellaneous",
    "Steganography",
)


@router.get("/admin/challenges", response_class=HTMLResponse)
def admin_challenges_page(request: Request, auth: AuthContext | None = Depends(get_optional_auth)):
    admin = _require_admin_page(auth, "challenge_manager", "event_manager")
    with db_session() as conn:
        waves = conn.execute("SELECT * FROM waves ORDER BY sequence ASC").fetchall()
        challenges = conn.execute(
            """
            SELECT c.*, w.name AS wave_name,
                   (SELECT COUNT(*) FROM team_flags tf WHERE tf.challenge_id = c.id) AS allocated_flag_count,
                   (SELECT COUNT(*) FROM solves s WHERE s.challenge_id = c.id) AS solve_count,
                   (SELECT COUNT(*) FROM challenge_files cf WHERE cf.challenge_id = c.id) AS file_count
            FROM challenges c
            JOIN waves w ON w.id = c.wave_id
            ORDER BY w.sequence ASC, c.sort_order ASC, c.id ASC
            """
        ).fetchall()
    counts_by_cat: dict[str, int] = {k: 0 for k in CHALLENGE_CATEGORIES}
    for ch in challenges:
        if ch["status"] == "archived":
            continue
        cat = str(ch["category"])
        counts_by_cat[cat] = counts_by_cat.get(cat, 0) + 1
    category_coverage = [
        {"category": cat, "count": count}
        for cat, count in counts_by_cat.items()
    ]
    ctx = _base_ctx(request, admin, "admin")
    ctx.update(
        {
            "admin_tab": "challenges",
            "waves": waves,
            "challenges": challenges,
            "category_coverage": category_coverage,
            "total_challenges": sum(counts_by_cat.values()),
        }
    )
    return templates.TemplateResponse(request, "admin/challenges.html", ctx)


@router.get("/admin/teams", response_class=HTMLResponse)
def admin_teams_page(
    request: Request,
    q: str = "",
    auth: AuthContext | None = Depends(get_optional_auth),
):
    admin = _require_admin_page(auth, "event_manager", "security_admin", "score_manager")
    like = f"%{q.strip()}%"
    with db_session() as conn:
        event = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 1").fetchone()
        teams = list_teams_with_details(conn, q)
        users = conn.execute(
            """
            SELECT u.id, u.email, u.username, u.display_name, u.status, u.mfa_enabled,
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
        role_rows = conn.execute("SELECT user_id, role FROM admin_roles").fetchall()
    roles_by_user: dict[int, list[str]] = {}
    for r in role_rows:
        roles_by_user.setdefault(int(r["user_id"]), []).append(r["role"])

    ctx = _base_ctx(request, admin, "admin")
    ctx.update(
        {
            "admin_tab": "teams",
            "event": event,
            "teams": teams,
            "users": users,
            "roles_by_user": roles_by_user,
            "search_query": q,
        }
    )
    return templates.TemplateResponse(request, "admin/teams.html", ctx)


@router.get("/admin/scoring", response_class=HTMLResponse)
def admin_scoring_page(request: Request, auth: AuthContext | None = Depends(get_optional_auth)):
    admin = _require_admin_page(auth, "score_manager", "event_manager")
    with db_session() as conn:
        ev = conn.execute("SELECT id FROM events ORDER BY id DESC LIMIT 1").fetchone()
        _, _, live_board = (
            get_leaderboard(conn, event_id=ev["id"], include_frozen_updates=True)
            if ev
            else (False, None, [])
        )
        ledger = conn.execute(
            """
            SELECT se.*, t.name AS team_name, u.username AS actor_username
            FROM score_events se
            JOIN teams t ON t.id = se.team_id
            LEFT JOIN users u ON u.id = se.actor_id
            ORDER BY se.id DESC
            LIMIT 100
            """
        ).fetchall()
    ctx = _base_ctx(request, admin, "admin")
    ctx.update({"admin_tab": "scoring", "live_leaderboard": live_board, "score_ledger": ledger})
    return templates.TemplateResponse(request, "admin/scoring.html", ctx)


@router.get("/admin/security", response_class=HTMLResponse)
def admin_security_page(request: Request, auth: AuthContext | None = Depends(get_optional_auth)):
    admin = _require_admin_page(auth, "security_admin")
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
        foreign_flags = [e for e in events if e["event_type"] == "foreign_flag_submission"]
    ctx = _base_ctx(request, admin, "admin")
    ctx.update(
        {
            "admin_tab": "security",
            "security_events": events,
            "flag_sharing_alerts": foreign_flags,
        }
    )
    return templates.TemplateResponse(request, "admin/security.html", ctx)


@router.get("/admin/devices", response_class=HTMLResponse)
def admin_devices_page(request: Request, auth: AuthContext | None = Depends(get_optional_auth)):
    admin = _require_admin_page(auth, "security_admin")
    with db_session() as conn:
        devices = conn.execute(
            """
            SELECT d.*, u.username, u.email
            FROM device_enrollments d
            JOIN users u ON u.id = d.user_id
            ORDER BY CASE WHEN d.status IN ('pending', 'reset_requested') THEN 0 ELSE 1 END, d.id DESC
            """
        ).fetchall()
        sessions = conn.execute(
            """
            SELECT s.id, s.user_id, u.username, s.user_agent_summary, s.mfa_verified, s.last_seen_at
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.revoked_at IS NULL
            ORDER BY s.last_seen_at DESC
            LIMIT 100
            """
        ).fetchall()
    ctx = _base_ctx(request, admin, "admin")
    ctx.update({"admin_tab": "devices", "devices": devices, "active_sessions": sessions})
    return templates.TemplateResponse(request, "admin/devices.html", ctx)


@router.get("/admin/audit", response_class=HTMLResponse)
def admin_audit_page(request: Request, auth: AuthContext | None = Depends(get_optional_auth)):
    admin = _require_admin_page(auth, "security_admin", "score_manager", "event_manager")
    with db_session() as conn:
        db_ok = fetch_scalar(conn, "SELECT 1") == 1
        logs = conn.execute(
            """
            SELECT al.*, u.username AS actor_username
            FROM audit_logs al
            LEFT JOIN users u ON u.id = al.actor_id
            ORDER BY al.id DESC
            LIMIT 200
            """
        ).fetchall()
        health = {
            "status": "HEALTHY" if db_ok and settings.storage_dir.exists() else "DEGRADED",
            "database_engine": "PostgreSQL (Supabase)" if is_postgres() else "SQLite WAL",
            "storage_ready": settings.storage_dir.exists(),
            "active_sessions": fetch_scalar(
                conn, "SELECT COUNT(*) FROM sessions WHERE revoked_at IS NULL"
            ),
            "submissions": fetch_scalar(conn, "SELECT COUNT(*) FROM submissions"),
            "solves": fetch_scalar(conn, "SELECT COUNT(*) FROM solves"),
        }
    ctx = _base_ctx(request, admin, "admin")
    ctx.update({"admin_tab": "audit", "audit_logs": logs, "health": health})
    return templates.TemplateResponse(request, "admin/audit.html", ctx)


@router.get("/admin/support", response_class=HTMLResponse)
def admin_support_page(request: Request, auth: AuthContext | None = Depends(get_optional_auth)):
    admin = _require_admin_page(auth, "event_manager", "challenge_manager", "security_admin")
    with db_session(immediate=True) as conn:
        purge_expired_support_messages(conn)
        msgs = conn.execute(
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
    ctx = _base_ctx(request, admin, "admin")
    ctx.update({"admin_tab": "support", "support_messages": msgs})
    return templates.TemplateResponse(request, "admin/support.html", ctx)


@router.get("/admin/verified-emails", response_class=HTMLResponse)
def admin_verified_emails_page(
    request: Request,
    q: str = "",
    auth: AuthContext | None = Depends(get_optional_auth),
):
    admin = _require_admin_page(auth, "event_manager", "security_admin")
    with db_session() as conn:
        participants = list_verified_participants(conn, q)
    ctx = _base_ctx(request, admin, "admin")
    ctx.update(
        {
            "admin_tab": "verified_emails",
            "participants": participants,
            "search_query": q,
            "email_configured": is_email_configured(),
        }
    )
    return templates.TemplateResponse(request, "admin/verified_emails.html", ctx)
