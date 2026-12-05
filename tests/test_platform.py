"""Comprehensive functional, RBAC, wave, flag, and security tests for COOKIES CTF.

Uses an in-process ASGI test client over asyncio so the full FastAPI middleware,
routing, cookies, CSRF checks, file downloads, and Jinja2 HTML rendering execute
without requiring network sockets or external test dependencies.
"""

from __future__ import annotations

import asyncio
import json
import os
import selectors
import shutil
import signal
import sys
import tempfile
import threading
import unittest
from datetime import timedelta
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

_TMP_DIR = Path(tempfile.mkdtemp(prefix="cookies_ctf_test_"))
os.environ["COOKIES_ENV"] = "test"
os.environ["DATABASE_URL"] = ""
os.environ["COOKIES_SECRET_KEY"] = "test-secret-key-at-least-32-chars-long-0001"
os.environ["COOKIES_FLAG_HMAC_SECRET"] = "test-flag-hmac-secret-at-least-32-chars-0002"
os.environ["COOKIES_DB_PATH"] = str(_TMP_DIR / "test_cookies.db")
os.environ["COOKIES_STORAGE_DIR"] = str(_TMP_DIR / "storage")
os.environ["COOKIES_COOKIE_SECURE"] = "false"

from app.db import db_session, init_db, utc_now  # noqa: E402
from app.main import app  # noqa: E402
from app.security import current_totp, rate_limiter  # noqa: E402
from app.seed import seed_demo_data  # noqa: E402


class ASGIResponse:
    def __init__(self, status_code: int, headers: dict[str, str], body: bytes) -> None:
        self.status_code = status_code
        self.headers = headers
        self.content = body

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.content.decode("utf-8"))


class _WakeSelector(selectors.BaseSelector):
    """Socket-free selector for running ASGI tests in restricted sandboxes."""

    def __init__(self) -> None:
        self._ev = threading.Event()
        self._map: dict[Any, selectors.SelectorKey] = {}

    def register(self, fileobj: Any, events: int, data: Any = None) -> selectors.SelectorKey:
        return selectors.SelectorKey(fileobj, -1, events, data)

    def unregister(self, fileobj: Any) -> Any:
        return None

    def modify(self, fileobj: Any, events: int, data: Any = None) -> selectors.SelectorKey:
        return selectors.SelectorKey(fileobj, -1, events, data)

    def select(self, timeout: float | None = None) -> list[tuple[selectors.SelectorKey, int]]:
        self._ev.wait(timeout)
        self._ev.clear()
        return []

    def close(self) -> None:
        self._ev.set()

    def get_map(self) -> dict[Any, selectors.SelectorKey]:
        return self._map


class _DummySock:
    def fileno(self) -> int:
        return -1

    def close(self) -> None:
        pass


class _NoSockLoop(asyncio.SelectorEventLoop):
    def _make_self_pipe(self) -> None:
        self._ssock = _DummySock()  # type: ignore[assignment]
        self._csock = _DummySock()  # type: ignore[assignment]
        self._internal_fds = 0

    def _write_to_self(self) -> None:
        self._selector._ev.set()  # type: ignore[attr-defined]

    def _close_self_pipe(self) -> None:
        pass


class ASGISession:
    def __init__(self) -> None:
        self.cookies: dict[str, str] = {}

    def request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        query: dict[str, Any] | None = None,
    ) -> ASGIResponse:
        orig_wakeup = signal.set_wakeup_fd
        signal.set_wakeup_fd = lambda fd, **kw: -1  # type: ignore[assignment]
        try:
            with asyncio.Runner(loop_factory=lambda: _NoSockLoop(_WakeSelector())) as runner:
                return runner.run(
                    self._arequest(method, path, json_body=json_body, headers=headers, query=query)
                )
        finally:
            signal.set_wakeup_fd = orig_wakeup

    def get(self, path: str, *, headers: dict[str, str] | None = None, query: dict[str, Any] | None = None) -> ASGIResponse:
        return self.request("GET", path, headers=headers, query=query)

    def post(
        self,
        path: str,
        *,
        json: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        query: dict[str, Any] | None = None,
    ) -> ASGIResponse:
        return self.request("POST", path, json_body=json, headers=headers, query=query)

    def patch(
        self,
        path: str,
        *,
        json: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> ASGIResponse:
        return self.request("PATCH", path, json_body=json, headers=headers)

    def delete(
        self,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        query: dict[str, Any] | None = None,
    ) -> ASGIResponse:
        return self.request("DELETE", path, headers=headers, query=query)

    async def _arequest(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None,
        headers: dict[str, str] | None,
        query: dict[str, Any] | None,
    ) -> ASGIResponse:
        raw_path, _, existing_qs = path.partition("?")
        qs = existing_qs
        if query:
            extra_qs = urlencode(query)
            qs = f"{qs}&{extra_qs}" if qs else extra_qs

        req_headers: list[tuple[bytes, bytes]] = [
            (b"host", b"testserver"),
            (b"user-agent", b"CookiesCTF-TestClient/1.0"),
        ]
        body_bytes = b""
        if json_body is not None:
            body_bytes = json.dumps(json_body).encode("utf-8")
            req_headers.append((b"content-type", b"application/json"))
            req_headers.append((b"content-length", str(len(body_bytes)).encode("ascii")))

        if self.cookies:
            cookie_str = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
            req_headers.append((b"cookie", cookie_str.encode("latin-1")))

        if headers:
            for k, v in headers.items():
                req_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method.upper(),
            "scheme": "http",
            "path": raw_path,
            "raw_path": raw_path.encode("ascii"),
            "query_string": qs.encode("ascii"),
            "headers": req_headers,
            "client": ("127.0.0.1", 50000),
            "server": ("testserver", 80),
        }

        sent_body = False
        response_done = asyncio.Event()

        async def receive() -> dict[str, Any]:
            nonlocal sent_body
            if not sent_body:
                sent_body = True
                return {"type": "http.request", "body": body_bytes, "more_body": False}
            await response_done.wait()
            return {"type": "http.disconnect"}

        status_code = 500
        resp_headers: dict[str, str] = {}
        chunks: list[bytes] = []

        async def send(message: dict[str, Any]) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
                for k_b, v_b in message.get("headers", []):
                    k = k_b.decode("latin-1").lower()
                    v = v_b.decode("latin-1")
                    if k == "set-cookie":
                        sc = SimpleCookie()
                        sc.load(v)
                        for morsel_name, morsel in sc.items():
                            if morsel["max-age"] == "0" or morsel.value == "":
                                self.cookies.pop(morsel_name, None)
                            else:
                                self.cookies[morsel_name] = morsel.value
                    else:
                        resp_headers[k] = v
            elif message["type"] == "http.response.body":
                chunks.append(message.get("body", b""))
                if not message.get("more_body", False):
                    response_done.set()

        asgi_app: Any = app
        await asgi_app(scope, receive, send)
        return ASGIResponse(status_code, resp_headers, b"".join(chunks))


class PlatformIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        init_db()
        seed_demo_data()

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(_TMP_DIR, ignore_errors=True)

    def setUp(self) -> None:
        rate_limiter.reset()

    def _login_session(self, email: str, password: str, totp_code: str | None = None) -> tuple[ASGISession, str]:
        sess = ASGISession()
        payload: dict[str, Any] = {"email": email, "password": password}
        if totp_code:
            payload["totp_code"] = totp_code
        r = sess.post("/api/v1/auth/login", json=payload)
        self.assertEqual(r.status_code, 200, r.text)
        csrf = r.json()["csrf_token"]
        return sess, csrf

    def test_01_public_pages_and_security_headers(self) -> None:
        s = ASGISession()
        for path in ("/", "/overview", "/login", "/leaderboard", "/announcements", "/health", "/static/img/cookies-logo.png", "/static/img/cookie-hacker.png", "/static/css/welcome.css"):
            r = s.get(path)
            self.assertEqual(r.status_code, 200, f"{path} failed: {r.status_code} {r.text}")
            self.assertEqual(r.headers.get("x-content-type-options"), "nosniff")
            self.assertEqual(r.headers.get("x-frame-options"), "DENY")
        r_reg_page = s.get("/register")
        self.assertEqual(r_reg_page.status_code, 303)
        self.assertEqual(r_reg_page.headers.get("location"), "/login")
        login_r = s.get("/login")
        self.assertNotIn('href="/register"', login_r.text)
        self.assertNotIn("Register here", login_r.text)
        self.assertIn('id="toggle-login-password"', login_r.text)
        self.assertNotIn('href="/register"', s.get("/overview").text)
        home_r = s.get("/")
        self.assertIn("fonts.googleapis.com", home_r.headers.get("content-security-policy", ""))
        self.assertIn("Chakra+Petch", home_r.text)
        self.assertIn("/static/img/cookie-hacker.png", home_r.text)
        self.assertIn("WELCOME TO", home_r.text)
        self.assertIn("THINK", home_r.text)
        self.assertIn("HACK", home_r.text)
        self.assertIn("CONQUER", home_r.text)
        self.assertIn("Crack challenges, collect flags", home_r.text)
        self.assertIn('href="/login"', home_r.text)
        self.assertNotIn('href="/register"', home_r.text)
        for mode in ('data-theme-choice="light"', 'data-theme-choice="light-dark"', 'data-theme-choice="dark"'):
            self.assertIn(mode, home_r.text)
            self.assertIn(mode, login_r.text)
        self.assertRegex(s.get("/overview").text, r"\d{2} [A-Za-z]{3} \d{4}, \d{2}:\d{2} (AM|PM) IST")
        from app.routers.pages import format_display_time

        self.assertEqual(format_display_time("2026-12-05T10:27:00+00:00"), "05 Dec 2026, 03:57 PM IST")
        css_r = s.get("/static/css/cookies.css")
        self.assertEqual(css_r.status_code, 200)
        self.assertIn("--font-site", css_r.text)
        self.assertNotIn("JetBrains Mono", css_r.text)
        for theme_sel in ('html[data-theme="light"]', 'html[data-theme="light-dark"]', 'html[data-theme="dark"]'):
            self.assertIn(theme_sel, css_r.text)
        self.assertIn(".btn.is-loading", css_r.text)
        self.assertIn(".btn-dots", css_r.text)
        wcss_r = s.get("/static/css/welcome.css")
        self.assertEqual(wcss_r.status_code, 200)
        self.assertIn('html[data-theme="light-dark"]', wcss_r.text)
        self.assertIn('html[data-theme="light"]', wcss_r.text)
        js_r = s.get("/static/js/app.js")
        self.assertEqual(js_r.status_code, 200)
        self.assertIn("setTheme", js_r.text)
        self.assertIn("withTrackedButton", js_r.text)
        self.assertIn("setButtonLoading", js_r.text)
        self.assertIn("${ampm} IST", js_r.text)

        # Authenticated users hitting "/" redirect directly to their workspace
        alice_sess, _ = self._login_session("alice@cookiesctf.local", "Participant#2026!")
        r_alice_root = alice_sess.get("/")
        self.assertEqual(r_alice_root.status_code, 303)
        self.assertEqual(r_alice_root.headers.get("location"), "/dashboard")

        admin_sess, _ = self._login_session("admin@cookiesctf.local", "CookiesAdmin#2026!")
        r_admin_root = admin_sess.get("/")
        self.assertEqual(r_admin_root.status_code, 303)
        self.assertEqual(r_admin_root.headers.get("location"), "/admin")

    def test_02_strict_schema_and_generic_auth_failure(self) -> None:
        s = ASGISession()
        r = s.post(
            "/api/v1/auth/login",
            json={"email": "nobody@cookiesctf.local", "password": "wrong", "extra_field": 1},
        )
        self.assertEqual(r.status_code, 422)

        r2 = s.post(
            "/api/v1/auth/login",
            json={"email": "nobody@cookiesctf.local", "password": "wrong"},
        )
        self.assertEqual(r2.status_code, 401)
        self.assertEqual(r2.json()["detail"], "Invalid email or password.")

    def test_03_single_session_and_csrf_protection(self) -> None:
        sess1, _ = self._login_session("alice@cookiesctf.local", "Participant#2026!")
        r_nocsrf = sess1.post("/api/v1/devices/challenge", json={"purpose": "register"})
        self.assertEqual(r_nocsrf.status_code, 403)

        sess2, csrf2 = self._login_session("alice@cookiesctf.local", "Participant#2026!")
        r_old = sess1.get("/api/v1/auth/me")
        self.assertEqual(r_old.status_code, 401)
        r_new = sess2.get("/api/v1/auth/me")
        self.assertEqual(r_new.status_code, 200)

        r_out = sess2.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf2}, json={})
        self.assertEqual(r_out.status_code, 200)

    def test_04_registration_team_invite_single_use_and_rbac(self) -> None:
        anon = ASGISession()
        # Self-registration is disabled: public /api/v1/auth/register rejects with 403
        r_self_reg = anon.post(
            "/api/v1/auth/register",
            json={
                "email": "unverified@cookiesctf.local",
                "username": "unverified_user",
                "display_name": "Unverified",
                "password": "StrongPassword#2026",
                "accept_rules": True,
            },
        )
        self.assertEqual(r_self_reg.status_code, 403)
        # Unregistered email cannot log in as a participant
        self.assertEqual(
            anon.post(
                "/api/v1/auth/login",
                json={"email": "unverified@cookiesctf.local", "password": "StrongPassword#2026"},
            ).status_code,
            401,
        )

        # Admin opens Enter Verified Mail page and registers Bob & Carol
        admin_reg, admin_reg_csrf = self._login_session("admin@cookiesctf.local", "CookiesAdmin#2026!")
        r_vm_page = admin_reg.get("/admin/verified-emails")
        self.assertEqual(r_vm_page.status_code, 200)
        self.assertIn("Enter Verified Mail", r_vm_page.text)

        for uname, email in [("bob_sec", "bob@cookiesctf.local"), ("carol_sec", "carol@cookiesctf.local")]:
            r = admin_reg.post(
                "/api/v1/admin/verified-emails",
                headers={"X-CSRF-Token": admin_reg_csrf},
                json={
                    "email": email,
                    "username": uname,
                    "display_name": uname.title(),
                    "password": "StrongPassword#2026",
                },
            )
            self.assertEqual(r.status_code, 201, r.text)

        bob_sess, bob_csrf = self._login_session("bob@cookiesctf.local", "StrongPassword#2026")
        carol_sess, carol_csrf = self._login_session("carol@cookiesctf.local", "StrongPassword#2026")

        # Participant blocked from admin routes (including Enter Verified Mail)
        r_adm = bob_sess.get("/api/v1/admin/overview")
        self.assertEqual(r_adm.status_code, 403)
        self.assertEqual(bob_sess.get("/admin/verified-emails").status_code, 403)
        self.assertEqual(
            bob_sess.post(
                "/api/v1/admin/verified-emails",
                headers={"X-CSRF-Token": bob_csrf},
                json={"email": "rogue@cookiesctf.local", "password": "Password123!"},
            ).status_code,
            403,
        )

        # Bob creates team
        r_team = bob_sess.post(
            "/api/v1/teams",
            headers={"X-CSRF-Token": bob_csrf},
            json={"name": "Macaron Squad"},
        )
        self.assertEqual(r_team.status_code, 201, r_team.text)
        team_id = r_team.json()["team_id"]

        # Bob creates single-use invite
        r_inv = bob_sess.post(
            f"/api/v1/teams/{team_id}/invites",
            headers={"X-CSRF-Token": bob_csrf},
            json={"expires_hours": 12},
        )
        self.assertEqual(r_inv.status_code, 201, r_inv.text)
        invite_token = r_inv.json()["invite_token"]

        # Carol joins using invite
        r_join = carol_sess.post(
            "/api/v1/teams/join",
            headers={"X-CSRF-Token": carol_csrf},
            json={"invite_token": invite_token},
        )
        self.assertEqual(r_join.status_code, 200, r_join.text)

        # Reusing the same invite must fail
        r_reuse = carol_sess.post(
            "/api/v1/teams/join",
            headers={"X-CSRF-Token": carol_csrf},
            json={"invite_token": invite_token},
        )
        self.assertEqual(r_reuse.status_code, 400)

    def test_05_wave_sequential_unlock_downloads_and_atomic_scoring(self) -> None:
        alice_sess, alice_csrf = self._login_session("alice@cookiesctf.local", "Participant#2026!")

        # Smoke test participant HTML pages + bottom-right live team rank circle
        for page in ("/overview", "/dashboard", "/team", "/challenges", "/challenges/1", "/leaderboard", "/announcements", "/account/devices", "/support"):
            r_page = alice_sess.get(page)
            self.assertEqual(r_page.status_code, 200, f"{page} failed")
            self.assertIn('data-live-section="participant-live-rank"', r_page.text)
            self.assertIn('<span class="live-rank-number">#1</span>', r_page.text)

        self.assertNotIn('data-live-section="participant-live-rank"', ASGISession().get("/overview").text)
        adm_rank_sess, _ = self._login_session("admin@cookiesctf.local", "CookiesAdmin#2026!")
        self.assertNotIn('data-live-section="participant-live-rank"', adm_rank_sess.get("/admin").text)

        r_list = alice_sess.get("/api/v1/challenges")
        self.assertEqual(r_list.status_code, 200)
        waves = r_list.json()["waves"]

        w1 = next(w for w in waves if w["sequence"] == 1)
        w2 = next(w for w in waves if w["sequence"] == 2)
        w3 = next(w for w in waves if w["sequence"] == 3)
        w4 = next(w for w in waves if w["sequence"] == 4)

        self.assertEqual(w1["status"], "open")
        self.assertEqual(w2["status"], "open")
        self.assertEqual(w2["mode"], "open")
        self.assertIn("Easy & Moderate", w2["name"])
        self.assertEqual(w3["status"], "upcoming")
        self.assertEqual(w3["mode"], "open")
        self.assertIn("Moderate to Hard", w3["name"])
        self.assertEqual(w4["status"], "upcoming")
        self.assertEqual(w4["mode"], "sequential")
        self.assertIn("Hard & Sequential", w4["name"])

        # Wave 1 (open) exposes both Easy and Moderate challenges unlocked immediately
        w1_pantry = next(c for c in w2["challenges"] if c["slug"] == "wave1-pantry-key")
        w1_vault = next(c for c in w2["challenges"] if c["slug"] == "wave1-vault-recipe")
        self.assertTrue(w1_pantry["unlocked"])
        self.assertTrue(w1_vault["unlocked"])

        # Download authorized artifact
        ch1 = next(c for c in w1["challenges"] if c["slug"] == "crumbs-in-the-header")
        r_det = alice_sess.get(f"/api/v1/challenges/{ch1['id']}")
        self.assertEqual(r_det.status_code, 200)
        file_id = r_det.json()["files"][0]["id"]
        r_dl = alice_sess.get(f"/api/v1/challenges/{ch1['id']}/files/{file_id}")
        self.assertEqual(r_dl.status_code, 200)
        self.assertIn(b"X-Bakery-Trace", r_dl.content)

        # Solve Wave 1 Pantry Key (150 pts)
        r_sub1 = alice_sess.post(
            "/api/v1/submissions",
            headers={"X-CSRF-Token": alice_csrf},
            json={"challenge_id": w1_pantry["id"], "flag": "COOKIES{seq_gate_one_unlocked}"},
        )
        self.assertEqual(r_sub1.status_code, 200)
        self.assertTrue(r_sub1.json()["accepted"])
        self.assertEqual(r_sub1.json()["points_awarded"], 150)

        # Duplicate solve must NOT award points
        r_dup = alice_sess.post(
            "/api/v1/submissions",
            headers={"X-CSRF-Token": alice_csrf},
            json={"challenge_id": w1_pantry["id"], "flag": "COOKIES{seq_gate_one_unlocked}"},
        )
        self.assertEqual(r_dup.status_code, 200)
        self.assertFalse(r_dup.json()["accepted"])
        self.assertEqual(r_dup.json()["outcome"], "duplicate")

        # Solved card flips with logo + received points + click-to-original
        r_solved_page = alice_sess.get("/challenges")
        self.assertEqual(r_solved_page.status_code, 200)
        self.assertIn("challenge-flip-summary", r_solved_page.text)
        self.assertIn("/static/img/cookies-logo.png", r_solved_page.text)
        self.assertIn("+150 pts Received", r_solved_page.text)
        self.assertIn("toggleSolvedCard(this)", r_solved_page.text)

        # Leaderboard reflects 150 points
        r_lb = alice_sess.get("/api/v1/leaderboard")
        self.assertEqual(r_lb.status_code, 200)
        alice_row = next(s for s in r_lb.json()["standings"] if s["team_name"] == "Shortbread Sec")
        self.assertEqual(alice_row["score"], 150)
        self.assertEqual(alice_row["solve_count"], 1)

        # Open Wave 3 (Hard & Sequential) and verify sequential locking works on Wave 3
        admin_sess, admin_csrf = self._login_session("admin@cookiesctf.local", "CookiesAdmin#2026!")
        past_open = (utc_now() - timedelta(minutes=5)).isoformat(timespec="seconds")
        r_open_w4 = admin_sess.patch(
            f"/api/v1/admin/waves/{w4['id']}",
            headers={"X-CSRF-Token": admin_csrf},
            json={"opens_at": past_open, "reason": "Open Wave 3 for sequential check"},
        )
        self.assertEqual(r_open_w4.status_code, 200)

        waves_after = alice_sess.get("/api/v1/challenges").json()["waves"]
        w4_live = next(w for w in waves_after if w["sequence"] == 4)
        self.assertEqual(w4_live["status"], "open")
        gate1 = next(c for c in w4_live["challenges"] if c["slug"] == "seq-gate-1")
        gate2 = next(c for c in w4_live["challenges"] if c["slug"] == "seq-gate-2")
        self.assertTrue(gate1["unlocked"])
        self.assertFalse(gate2["unlocked"])
        self.assertEqual(alice_sess.get(f"/api/v1/challenges/{gate2['id']}").status_code, 403)

        r_sub_g1 = alice_sess.post(
            "/api/v1/submissions",
            headers={"X-CSRF-Token": alice_csrf},
            json={"challenge_id": gate1["id"], "flag": "COOKIES{wave3_seq_gate_1}"},
        )
        self.assertEqual(r_sub_g1.status_code, 200)
        self.assertTrue(r_sub_g1.json()["accepted"])
        self.assertEqual(r_sub_g1.json()["points_awarded"], 350)

        self.assertEqual(alice_sess.get(f"/api/v1/challenges/{gate2['id']}").status_code, 200)
        self.assertEqual(alice_sess.get(f"/challenges/{gate2['id']}").status_code, 200)

    def test_06_team_specific_flag_and_foreign_flag_detection(self) -> None:
        admin_sess, admin_csrf = self._login_session("admin@cookiesctf.local", "CookiesAdmin#2026!")

        r_chs = admin_sess.get("/api/v1/admin/challenges")
        cocoa = next(c for c in r_chs.json()["challenges"] if c["slug"] == "cocoa-cipher")

        with db_session() as conn:
            team2 = conn.execute("SELECT id FROM teams WHERE name = 'Macaron Squad'").fetchone()

        r_prov = admin_sess.post(
            f"/api/v1/admin/challenges/{cocoa['id']}/allocate-flags",
            query={"rotate_team_id": team2["id"]},
            headers={"X-CSRF-Token": admin_csrf},
            json={},
        )
        self.assertEqual(r_prov.status_code, 200, r_prov.text)
        team2_flag = r_prov.json()["provisioned"][0]["flag"]

        # Alice (team 1) submits Team 2's flag -> generic rejection without ownership leak
        alice_sess, alice_csrf = self._login_session("alice@cookiesctf.local", "Participant#2026!")
        r_foreign = alice_sess.post(
            "/api/v1/submissions",
            headers={"X-CSRF-Token": alice_csrf},
            json={"challenge_id": cocoa["id"], "flag": team2_flag},
        )
        self.assertEqual(r_foreign.status_code, 200)
        self.assertFalse(r_foreign.json()["accepted"])
        self.assertEqual(r_foreign.json()["message"], "Incorrect flag.")

        # Security Admin sees alert without raw flag leaked
        r_sec = admin_sess.get("/api/v1/admin/security-events")
        self.assertEqual(r_sec.status_code, 200)
        alerts = r_sec.json()["flag_sharing_alerts"]
        self.assertTrue(len(alerts) >= 1)
        self.assertNotIn(team2_flag, str(alerts))

        # Bob (team 2) submits his team's flag -> accepted
        bob_sess, bob_csrf = self._login_session("bob@cookiesctf.local", "StrongPassword#2026")
        r_bob_ok = bob_sess.post(
            "/api/v1/submissions",
            headers={"X-CSRF-Token": bob_csrf},
            json={"challenge_id": cocoa["id"], "flag": team2_flag},
        )
        self.assertEqual(r_bob_ok.status_code, 200)
        self.assertTrue(r_bob_ok.json()["accepted"])
        self.assertEqual(r_bob_ok.json()["points_awarded"], 200)

    def test_07_device_enrollment_admin_mfa_pages_and_score_audit(self) -> None:
        bob_sess, bob_csrf = self._login_session("bob@cookiesctf.local", "StrongPassword#2026")
        r_ch = bob_sess.post(
            "/api/v1/devices/challenge",
            headers={"X-CSRF-Token": bob_csrf},
            json={"purpose": "register"},
        )
        self.assertEqual(r_ch.status_code, 200)
        challenge_b64 = r_ch.json()["challenge_b64"]

        r_enr = bob_sess.post(
            "/api/v1/devices/enroll",
            headers={"X-CSRF-Token": bob_csrf},
            json={
                "label": "Bob Venue Laptop",
                "credential_id": "cred_bob_webauthn_123456",
                "public_key_b64": "pk_demo_b64",
                "attestation_type": "webauthn",
                "challenge_b64": challenge_b64,
            },
        )
        self.assertEqual(r_enr.status_code, 201, r_enr.text)
        device_id = r_enr.json()["device_id"]
        self.assertEqual(r_enr.json()["status"], "approved")

        # Request device reset
        r_rst = bob_sess.post(
            f"/api/v1/devices/{device_id}/request-reset",
            headers={"X-CSRF-Token": bob_csrf},
            json={"reason": "Switched to backup venue laptop"},
        )
        self.assertEqual(r_rst.status_code, 200)

        # Admin enables MFA and verifies step-up requirement
        admin_sess, admin_csrf = self._login_session("admin@cookiesctf.local", "CookiesAdmin#2026!")
        r_setup = admin_sess.post(
            "/api/v1/auth/mfa/setup",
            headers={"X-CSRF-Token": admin_csrf},
            json={},
        )
        self.assertEqual(r_setup.status_code, 200)
        secret = r_setup.json()["secret"]
        type(self)._admin_totp_secret = secret

        r_enable = admin_sess.post(
            "/api/v1/auth/mfa/enable",
            headers={"X-CSRF-Token": admin_csrf},
            json={"code": current_totp(secret)},
        )
        self.assertEqual(r_enable.status_code, 200)

        admin_unverified, _ = self._login_session("admin@cookiesctf.local", "CookiesAdmin#2026!")
        r_blocked = admin_unverified.get("/api/v1/admin/overview")
        self.assertEqual(r_blocked.status_code, 403)

        admin_ok, ok_csrf = self._login_session(
            "admin@cookiesctf.local", "CookiesAdmin#2026!", totp_code=current_totp(secret)
        )
        r_dash_redirect = admin_ok.get("/dashboard")
        self.assertEqual(r_dash_redirect.status_code, 303)
        self.assertEqual(r_dash_redirect.headers.get("location"), "/admin")
        for admin_page in (
            "/admin",
            "/admin/waves",
            "/admin/challenges",
            "/admin/teams",
            "/admin/scoring",
            "/admin/security",
            "/admin/devices",
            "/admin/audit",
        ):
            r_ap = admin_ok.get(admin_page)
            self.assertEqual(r_ap.status_code, 200, f"{admin_page} failed")

        # Organizer approves Bob's device reset
        r_dec = admin_ok.post(
            f"/api/v1/admin/devices/{device_id}/decision",
            headers={"X-CSRF-Token": ok_csrf},
            json={"decision": "approve", "reason": "Verified laptop serial at check-in"},
        )
        self.assertEqual(r_dec.status_code, 200)

        # Audited score adjustment
        r_adj = admin_ok.post(
            "/api/v1/admin/scores/adjust",
            headers={"X-CSRF-Token": ok_csrf},
            json={"team_id": 1, "delta": 25, "reason": "Verified infrastructure compensation"},
        )
        self.assertEqual(r_adj.status_code, 201, r_adj.text)

        # Audit log recorded both actions
        r_audit = admin_ok.get("/api/v1/admin/audit-logs")
        self.assertEqual(r_audit.status_code, 200)
        actions = [l["action"] for l in r_audit.json()["audit_logs"]]
        self.assertIn("score_adjustment", actions)
        self.assertIn("device_approve", actions)

    def test_08_recovery_roles_finalists_and_health(self) -> None:
        secret = getattr(type(self), "_admin_totp_secret")
        admin_ok, ok_csrf = self._login_session(
            "admin@cookiesctf.local", "CookiesAdmin#2026!", totp_code=current_totp(secret)
        )

        # Public forgot-password page renders cleanly
        anon = ASGISession()
        self.assertEqual(anon.get("/forgot-password").status_code, 200)

        # Organizer issues single-use recovery token for Carol
        with db_session() as conn:
            carol = conn.execute("SELECT id FROM users WHERE username = 'carol_sec'").fetchone()
            macaron = conn.execute("SELECT id FROM teams WHERE name = 'Macaron Squad'").fetchone()

        r_tok = admin_ok.post(
            f"/api/v1/admin/users/{carol['id']}/reset-token",
            headers={"X-CSRF-Token": ok_csrf},
            json={"reason": "Verified student ID at help desk", "expires_hours": 2},
        )
        self.assertEqual(r_tok.status_code, 200, r_tok.text)
        reset_token = r_tok.json()["reset_token"]

        # Carol completes recovery and logs in with new password
        r_res = anon.post(
            "/api/v1/auth/reset-password",
            json={"reset_token": reset_token, "new_password": "RecoveredPassword#2026"},
        )
        self.assertEqual(r_res.status_code, 200, r_res.text)
        carol_sess, carol_csrf = self._login_session("carol@cookiesctf.local", "RecoveredPassword#2026")

        # Carol changes password while logged in
        r_chg = carol_sess.post(
            "/api/v1/auth/change-password",
            headers={"X-CSRF-Token": carol_csrf},
            json={"current_password": "RecoveredPassword#2026", "new_password": "FinalPassword#2026"},
        )
        self.assertEqual(r_chg.status_code, 200)

        # Reusing recovery token fails
        r_reuse = anon.post(
            "/api/v1/auth/reset-password",
            json={"reset_token": reset_token, "new_password": "AnotherPassword#2026"},
        )
        self.assertEqual(r_reuse.status_code, 400)

        # Organizer finalist selection + captain transfer
        r_fin = admin_ok.post(
            "/api/v1/admin/events/1/select-finalists",
            headers={"X-CSRF-Token": ok_csrf},
            json={"top_n": 1, "reason": "Top 1 advancement test"},
        )
        self.assertEqual(r_fin.status_code, 200)
        self.assertEqual(r_fin.json()["selected_count"], 1)

        r_cap = admin_ok.post(
            f"/api/v1/admin/teams/{macaron['id']}/transfer-captain",
            headers={"X-CSRF-Token": ok_csrf},
            json={"new_captain_user_id": carol["id"], "reason": "Original captain unavailable"},
        )
        self.assertEqual(r_cap.status_code, 200)

        # Super Admin grants challenge_manager role to Carol, then Carol can view admin challenge detail
        r_role = admin_ok.post(
            f"/api/v1/admin/users/{carol['id']}/roles",
            headers={"X-CSRF-Token": ok_csrf},
            json={"roles": ["challenge_manager"], "reason": "Appointed challenge author"},
        )
        self.assertEqual(r_role.status_code, 200)

        carol_sess2, _ = self._login_session("carol@cookiesctf.local", "FinalPassword#2026")
        r_ch_det = carol_sess2.get("/api/v1/admin/challenges/1")
        self.assertEqual(r_ch_det.status_code, 200)
        self.assertNotIn("shared_flag_digest", r_ch_det.json()["challenge"])
        # Carol still cannot access security_admin routes (least privilege!)
        self.assertEqual(carol_sess2.get("/api/v1/admin/security-events").status_code, 403)

        # Admin system health endpoint
        r_health = admin_ok.get("/api/v1/admin/health")
        self.assertEqual(r_health.status_code, 200)
        self.assertEqual(r_health.json()["status"], "ok")

        # Admin event configuration changes reflect on participant dashboard
        r_ev = admin_ok.patch(
            "/api/v1/admin/events/1",
            headers={"X-CSRF-Token": ok_csrf},
            json={
                "status": "frozen",
                "max_team_size": 5,
                "registration_open": False,
                "scoreboard_frozen": True,
                "reason": "Testing live reflection on participant dashboard",
            },
        )
        self.assertEqual(r_ev.status_code, 200, r_ev.text)
        alice_sess, alice_csrf = self._login_session("alice@cookiesctf.local", "Participant#2026!")
        r_part_dash = alice_sess.get("/dashboard")
        self.assertEqual(r_part_dash.status_code, 200)
        self.assertIn("FROZEN", r_part_dash.text)
        self.assertIn("Max Team Size: <strong>5</strong>", r_part_dash.text)
        self.assertIn("Closed", r_part_dash.text)

        # Admin announcement creation, overview/admin delete controls, and deletion
        r_ann = admin_ok.post(
            "/api/v1/admin/announcements",
            headers={"X-CSRF-Token": ok_csrf},
            json={
                "event_id": 1,
                "title": "Temp Notice To Delete",
                "body": "Temporary notice verifying admin delete on overview and admin console.",
                "severity": "info",
            },
        )
        self.assertEqual(r_ann.status_code, 201, r_ann.text)
        ann_id = int(r_ann.json()["id"])

        r_home_admin = admin_ok.get("/overview")
        self.assertEqual(r_home_admin.status_code, 200)
        self.assertIn("Temp Notice To Delete", r_home_admin.text)
        self.assertIn(f"removeOverviewAnnouncement({ann_id})", r_home_admin.text)

        r_admin_ov = admin_ok.get("/admin")
        self.assertEqual(r_admin_ov.status_code, 200)
        self.assertIn("Published Announcements", r_admin_ov.text)
        self.assertIn(f"deleteAnnouncement({ann_id})", r_admin_ov.text)

        # Participant must not be able to delete announcement
        r_part_del = alice_sess.delete(
            f"/api/v1/admin/announcements/{ann_id}",
            headers={"X-CSRF-Token": alice_csrf},
        )
        self.assertEqual(r_part_del.status_code, 403)

        r_ann_del = admin_ok.delete(
            f"/api/v1/admin/announcements/{ann_id}",
            headers={"X-CSRF-Token": ok_csrf},
            query={"reason": "Cleanup test announcement"},
        )
        self.assertEqual(r_ann_del.status_code, 200, r_ann_del.text)
        self.assertNotIn("Temp Notice To Delete", admin_ok.get("/overview").text)
        self.assertNotIn("Temp Notice To Delete", admin_ok.get("/admin").text)

        # Admin challenge creation, UI delete control, and challenge deletion
        r_new_ch = admin_ok.post(
            "/api/v1/admin/challenges",
            headers={"X-CSRF-Token": ok_csrf},
            json={
                "wave_id": 1,
                "slug": "temp-delete-challenge",
                "title": "Temp Challenge To Delete",
                "category": "Miscellaneous",
                "difficulty": "Easy",
                "points": 50,
                "statement": "Temporary challenge created to verify delete functionality in admin panel.",
                "flag_mode": "shared",
                "shared_flag": "COOKIES{temp_delete_flag}",
            },
        )
        self.assertEqual(r_new_ch.status_code, 201, r_new_ch.text)
        temp_ch_id = int(r_new_ch.json()["id"])

        r_ch_page = admin_ok.get("/admin/challenges")
        self.assertEqual(r_ch_page.status_code, 200)
        self.assertIn("Temp Challenge To Delete", r_ch_page.text)
        self.assertIn(f"deleteChallenge({temp_ch_id}", r_ch_page.text)

        # Non-existent artifact deletion returns 404 cleanly
        r_file_404 = admin_ok.delete(
            f"/api/v1/admin/challenges/{temp_ch_id}/files/999999",
            headers={"X-CSRF-Token": ok_csrf},
        )
        self.assertEqual(r_file_404.status_code, 404)

        r_ch_del = admin_ok.delete(
            f"/api/v1/admin/challenges/{temp_ch_id}",
            headers={"X-CSRF-Token": ok_csrf},
            query={"reason": "Cleanup test challenge"},
        )
        self.assertEqual(r_ch_del.status_code, 200, r_ch_del.text)
        self.assertNotIn("Temp Challenge To Delete", admin_ok.get("/admin/challenges").text)

        # Admin suspends participant Alice -> message + frozen dashboard with Hamse Hoshiyari Nahi Mittar
        alice_row = next(
            u for u in admin_ok.get("/api/v1/admin/teams").json()["users"]
            if u["email"] == "alice@cookiesctf.local"
        )
        alice_id = int(alice_row["id"])
        admin_teams_html = admin_ok.get("/admin/teams").text
        self.assertIn(f"setUserStatus({alice_id}, 'suspended')", admin_teams_html)

        r_susp = admin_ok.post(
            f"/api/v1/admin/users/{alice_id}/status",
            headers={"X-CSRF-Token": ok_csrf},
            json={"status": "suspended", "reason": "Rule violation test"},
        )
        self.assertEqual(r_susp.status_code, 200, r_susp.text)
        self.assertEqual(r_susp.json()["message"], "Account suspended successfully.")

        # Existing Alice session sees frozen dashboard and cannot access interactive pages/APIs
        r_frozen_dash = alice_sess.get("/dashboard")
        self.assertEqual(r_frozen_dash.status_code, 200)
        self.assertIn("Hamse Hoshiyari Nahi Mittar", r_frozen_dash.text)
        self.assertIn("ACCOUNT SUSPENDED", r_frozen_dash.text)
        self.assertNotIn("Open Challenges", r_frozen_dash.text)

        for locked_page in ("/challenges", "/team", "/account/devices"):
            r_redir = alice_sess.get(locked_page)
            self.assertEqual(r_redir.status_code, 303, locked_page)
            self.assertEqual(r_redir.headers.get("location"), "/dashboard")

        self.assertEqual(alice_sess.get("/api/v1/challenges").status_code, 403)
        self.assertEqual(
            alice_sess.post(
                "/api/v1/submissions",
                headers={"X-CSRF-Token": alice_csrf},
                json={"challenge_id": 1, "flag": "COOKIES{test}"},
            ).status_code,
            403,
        )

        # Fresh login for suspended participant also lands on frozen dashboard, and logout still works
        alice_susp2, alice_susp2_csrf = self._login_session("alice@cookiesctf.local", "Participant#2026!")
        r_frozen2 = alice_susp2.get("/dashboard")
        self.assertEqual(r_frozen2.status_code, 200)
        self.assertIn("Hamse Hoshiyari Nahi Mittar", r_frozen2.text)
        r_susp_logout = alice_susp2.post("/api/v1/auth/logout", headers={"X-CSRF-Token": alice_susp2_csrf})
        self.assertEqual(r_susp_logout.status_code, 200)

        # Admin restores Alice -> interactive access returns
        r_rest = admin_ok.post(
            f"/api/v1/admin/users/{alice_id}/status",
            headers={"X-CSRF-Token": ok_csrf},
            json={"status": "active", "reason": "Restored after verification"},
        )
        self.assertEqual(r_rest.status_code, 200)
        self.assertEqual(r_rest.json()["message"], "Account restored successfully.")
        alice_restored, _ = self._login_session("alice@cookiesctf.local", "Participant#2026!")
        self.assertEqual(alice_restored.get("/challenges").status_code, 200)

        # Admin creating a challenge with status='published' + hints makes it immediately visible to participants
        admin_ch_html = admin_ok.get("/admin/challenges").text
        self.assertIn('id="ch-author"', admin_ch_html)
        self.assertIn('id="ch-service"', admin_ch_html)
        self.assertIn('id="ch-files"', admin_ch_html)
        self.assertIn('id="ch-hint-1-text"', admin_ch_html)
        self.assertIn('id="ch-hint-1-cost"', admin_ch_html)
        self.assertIn('id="ch-hint-3-text"', admin_ch_html)
        self.assertIn('id="ch-hint-3-cost"', admin_ch_html)
        self.assertNotIn('id="ch-flag-mode"', admin_ch_html)
        self.assertNotIn("Provision Flags", admin_ch_html)
        self.assertIn("Total Challenges:", admin_ch_html)
        self.assertNotIn("/ 45", admin_ch_html)
        self.assertNotIn("Targets:", admin_ch_html)
        r_pub_ch = admin_ok.post(
            "/api/v1/admin/challenges",
            headers={"X-CSRF-Token": ok_csrf},
            json={
                "wave_id": 1,
                "slug": "instant-live-challenge",
                "title": "Instant Live Challenge",
                "category": "Web",
                "difficulty": "Easy",
                "points": 125,
                "author_name": "Chef Cookie",
                "service_url": "https://alpha.cookiesctf.local\nhttps://beta.cookiesctf.local",
                "statement": "Created directly as published and visible to participants immediately.",
                "flag_mode": "shared",
                "shared_flag": "COOKIES{instant_live}",
                "status": "published",
                "hints": ["Check the response cookie header"],
            },
        )
        self.assertEqual(r_pub_ch.status_code, 201, r_pub_ch.text)
        self.assertEqual(r_pub_ch.json()["status"], "published")
        pub_ch_id = int(r_pub_ch.json()["id"])

        r_alice_dash = alice_restored.get("/dashboard")
        self.assertEqual(r_alice_dash.status_code, 200)
        self.assertIn("Instant Live Challenge", r_alice_dash.text)
        r_alice_ch = alice_restored.get("/challenges")
        self.assertEqual(r_alice_ch.status_code, 200)
        self.assertIn("Instant Live Challenge", r_alice_ch.text)
        self.assertIn("Chef Cookie", r_alice_ch.text)
        r_pub_detail = alice_restored.get(f"/challenges/{pub_ch_id}")
        self.assertEqual(r_pub_detail.status_code, 200)
        self.assertIn("Chef Cookie", r_pub_detail.text)
        self.assertIn("https://alpha.cookiesctf.local", r_pub_detail.text)
        self.assertIn("https://beta.cookiesctf.local", r_pub_detail.text)
        self.assertIn("Unlock Hint (-30 pts)", r_pub_detail.text)

        self.assertEqual(
            admin_ok.delete(
                f"/api/v1/admin/challenges/{pub_ch_id}",
                headers={"X-CSRF-Token": ok_csrf},
                query={"reason": "Cleanup instant live test challenge"},
            ).status_code,
            200,
        )

        # Live sync version increments on admin changes (no manual page refresh needed)
        v_before = alice_restored.get("/api/v1/live/version")
        self.assertEqual(v_before.status_code, 200)
        v0 = int(v_before.json()["version"])

        r_live_ann = admin_ok.post(
            "/api/v1/admin/announcements",
            headers={"X-CSRF-Token": ok_csrf},
            json={
                "event_id": 1,
                "title": "Live Sync Announcement",
                "body": "Verifying live sync pushes version bump for participant pages.",
                "severity": "info",
            },
        )
        self.assertEqual(r_live_ann.status_code, 201)
        live_ann_id = int(r_live_ann.json()["id"])

        v_after = alice_restored.get("/api/v1/live/version")
        self.assertEqual(v_after.status_code, 200)
        self.assertGreater(int(v_after.json()["version"]), v0)
        self.assertEqual(v_after.json()["scope"], "announcements")
        self.assertIn('data-live-section="participant-dashboard"', alice_restored.get("/dashboard").text)
        self.assertIn('data-live-section="participant-challenges"', alice_restored.get("/challenges").text)

        self.assertEqual(
            admin_ok.delete(
                f"/api/v1/admin/announcements/{live_ann_id}",
                headers={"X-CSRF-Token": ok_csrf},
                query={"reason": "Cleanup live sync test announcement"},
            ).status_code,
            200,
        )

        # Participant Help & Support messaging + Admin Support Desk reply + live popup triggers
        alice_sess_ok, alice_csrf_ok = self._login_session("alice@cookiesctf.local", "Participant#2026!")
        r_sup_page = alice_sess_ok.get("/support")
        self.assertEqual(r_sup_page.status_code, 200)
        self.assertIn("Do NOT ask for hints", r_sup_page.text)
        self.assertIn("live-popup-modal", r_sup_page.text)
        self.assertIn('href="/support"', r_sup_page.text)

        r_sup_create = alice_sess_ok.post(
            "/api/v1/support/messages",
            headers={"X-CSRF-Token": alice_csrf_ok},
            json={
                "category": "challenge_issue",
                "subject": "Artifact download slow",
                "message": "Challenge service seems to return 502 intermittently.",
            },
        )
        self.assertEqual(r_sup_create.status_code, 201, r_sup_create.text)
        sup_id = int(r_sup_create.json()["id"])

        v_sup = admin_ok.get("/api/v1/live/version").json()
        self.assertEqual(v_sup["scope"], "support_ticket")

        # Participant cannot view admin support desk
        self.assertEqual(alice_sess_ok.get("/api/v1/admin/support/messages").status_code, 403)

        r_adm_sup_page = admin_ok.get("/admin/support")
        self.assertEqual(r_adm_sup_page.status_code, 200)
        self.assertIn("Artifact download slow", r_adm_sup_page.text)
        self.assertIn("Support Desk", r_adm_sup_page.text)

        r_adm_reply = admin_ok.post(
            f"/api/v1/admin/support/messages/{sup_id}/reply",
            headers={"X-CSRF-Token": ok_csrf},
            json={"reply": "We restarted the service container; please try again.", "status": "replied"},
        )
        self.assertEqual(r_adm_reply.status_code, 200, r_adm_reply.text)

        v_rep = alice_sess_ok.get("/api/v1/live/version").json()
        self.assertEqual(v_rep["scope"], "support_reply")
        self.assertEqual(int(v_rep["target_user_id"]), alice_id)

        r_sup_after = alice_sess_ok.get("/support")
        self.assertEqual(r_sup_after.status_code, 200)
        self.assertIn("We restarted the service container; please try again.", r_sup_after.text)
        self.assertIn("We restarted the service container", alice_sess_ok.get("/api/v1/support/messages").text)

        # Messages older than 10 minutes are automatically deleted from both participant & admin views
        old_iso = (utc_now() - timedelta(minutes=11)).isoformat(timespec="seconds")
        with db_session(immediate=True) as conn:
            conn.execute("UPDATE support_messages SET created_at = ? WHERE id = ?", (old_iso, sup_id))

        self.assertEqual(len(alice_sess_ok.get("/api/v1/support/messages").json()["messages"]), 0)
        self.assertEqual(len(admin_ok.get("/api/v1/admin/support/messages").json()["messages"]), 0)
        self.assertNotIn("Artifact download slow", alice_sess_ok.get("/support").text)
        self.assertNotIn("Artifact download slow", admin_ok.get("/admin/support").text)

        # Unfreeze event cleanly after freeze test so live score changes reflect on participant leaderboard
        self.assertEqual(
            admin_ok.patch(
                "/api/v1/admin/events/1",
                headers={"X-CSRF-Token": ok_csrf},
                json={"status": "running", "scoreboard_frozen": False, "reason": "Unfreeze for hint score test"},
            ).status_code,
            200,
        )

        # Taking a hint reduces THIS challenge's points (100 -> 70), NOT current total score, and awards 70 on solve
        score_before = next(
            r["score"]
            for r in alice_sess_ok.get("/api/v1/leaderboard").json()["standings"]
            if r["team_name"] == "Shortbread Sec"
        )
        r_ch1_api = alice_sess_ok.get("/api/v1/challenges/1")
        self.assertEqual(r_ch1_api.status_code, 200)
        self.assertEqual(r_ch1_api.json()["points"], 100)
        self.assertFalse(r_ch1_api.json()["hints"][0]["unlocked"])
        self.assertIsNone(r_ch1_api.json()["hints"][0]["text"])
        self.assertEqual(r_ch1_api.json()["hints"][0]["cost"], 30)

        r_ch1_html = alice_sess_ok.get("/challenges/1")
        self.assertEqual(r_ch1_html.status_code, 200)
        self.assertIn("Unlock Hint (-30 pts)", r_ch1_html.text)
        self.assertNotIn("X-Bakery-Trace", r_ch1_html.text)

        r_unlock = alice_sess_ok.post(
            "/api/v1/challenges/1/hints/0/unlock",
            headers={"X-CSRF-Token": alice_csrf_ok},
            json={},
        )
        self.assertEqual(r_unlock.status_code, 200, r_unlock.text)
        self.assertEqual(r_unlock.json()["points_deducted"], 30)
        self.assertEqual(r_unlock.json()["challenge_points"], 70)
        self.assertFalse(r_unlock.json()["already_unlocked"])
        self.assertIn("X-Bakery-Trace", r_unlock.json()["text"])

        # Total score stays unchanged when unlocking a hint; challenge points drop to 70
        score_after_hint = next(
            r["score"]
            for r in alice_sess_ok.get("/api/v1/leaderboard").json()["standings"]
            if r["team_name"] == "Shortbread Sec"
        )
        self.assertEqual(score_after_hint, score_before)
        self.assertEqual(alice_sess_ok.get("/api/v1/challenges/1").json()["points"], 70)
        self.assertIn("70 pts", alice_sess_ok.get("/challenges/1").text)

        # Repeat unlock does not reduce challenge points a second time
        r_unlock_again = alice_sess_ok.post(
            "/api/v1/challenges/1/hints/0/unlock",
            headers={"X-CSRF-Token": alice_csrf_ok},
            json={},
        )
        self.assertEqual(r_unlock_again.status_code, 200)
        self.assertTrue(r_unlock_again.json()["already_unlocked"])
        self.assertEqual(r_unlock_again.json()["points_deducted"], 0)
        self.assertEqual(r_unlock_again.json()["challenge_points"], 70)
        self.assertIn("X-Bakery-Trace", alice_sess_ok.get("/challenges/1").text)

        # Solving this 100-pt challenge after 1 hint awards only 70 points to total score
        r_solve_hinted = alice_sess_ok.post(
            "/api/v1/submissions",
            headers={"X-CSRF-Token": alice_csrf_ok},
            json={"challenge_id": 1, "flag": "COOKIES{warm_chocolate_chip_demo}"},
        )
        self.assertEqual(r_solve_hinted.status_code, 200, r_solve_hinted.text)
        self.assertTrue(r_solve_hinted.json()["accepted"])
        self.assertEqual(r_solve_hinted.json()["points_awarded"], 70)

        score_after_solve = next(
            r["score"]
            for r in alice_sess_ok.get("/api/v1/leaderboard").json()["standings"]
            if r["team_name"] == "Shortbread Sec"
        )
        self.assertEqual(score_after_solve, score_before + 70)
        self.assertIn("+70 pts Received", alice_sess_ok.get("/challenges").text)
        lb_html = alice_sess_ok.get("/leaderboard").text
        self.assertIn("Live Standings", lb_html)
        self.assertIn(str(score_after_solve), lb_html)

        # Admin creates a challenge with 3 custom-cost hints (15, 25, 40) and participant unlocks 2 of them before solving
        r_custom_ch = admin_ok.post(
            "/api/v1/admin/challenges",
            headers={"X-CSRF-Token": ok_csrf},
            json={
                "wave_id": 1,
                "slug": "custom-hint-costs",
                "title": "Custom Hint Costs",
                "category": "Web",
                "difficulty": "Medium",
                "points": 200,
                "statement": "Challenge with 3 hints having custom point reductions.",
                "flag_mode": "shared",
                "shared_flag": "COOKIES{custom_hints_flag}",
                "status": "published",
                "hints": [
                    {"text": "First clue", "cost": 15},
                    {"text": "Second clue", "cost": 25},
                    {"text": "Third clue", "cost": 40},
                ],
            },
        )
        self.assertEqual(r_custom_ch.status_code, 201, r_custom_ch.text)
        custom_ch_id = int(r_custom_ch.json()["id"])

        r_admin_detail = admin_ok.get(f"/api/v1/admin/challenges/{custom_ch_id}")
        self.assertEqual(r_admin_detail.status_code, 200)
        self.assertEqual(
            r_admin_detail.json()["challenge"]["hints"],
            [
                {"text": "First clue", "cost": 15},
                {"text": "Second clue", "cost": 25},
                {"text": "Third clue", "cost": 40},
            ],
        )

        custom_html = alice_sess_ok.get(f"/challenges/{custom_ch_id}").text
        self.assertIn("Unlock Hint (-15 pts)", custom_html)
        self.assertIn("Unlock Hint (-25 pts)", custom_html)
        self.assertIn("Unlock Hint (-40 pts)", custom_html)
        self.assertNotIn("First clue", custom_html)

        r_u1 = alice_sess_ok.post(
            f"/api/v1/challenges/{custom_ch_id}/hints/0/unlock",
            headers={"X-CSRF-Token": alice_csrf_ok},
            json={},
        )
        self.assertEqual(r_u1.status_code, 200, r_u1.text)
        self.assertEqual(r_u1.json()["points_deducted"], 15)
        self.assertEqual(r_u1.json()["challenge_points"], 185)
        self.assertEqual(r_u1.json()["text"], "First clue")

        r_u2 = alice_sess_ok.post(
            f"/api/v1/challenges/{custom_ch_id}/hints/1/unlock",
            headers={"X-CSRF-Token": alice_csrf_ok},
            json={},
        )
        self.assertEqual(r_u2.status_code, 200, r_u2.text)
        self.assertEqual(r_u2.json()["points_deducted"], 25)
        self.assertEqual(r_u2.json()["challenge_points"], 160)
        self.assertEqual(r_u2.json()["text"], "Second clue")

        r_solve_custom = alice_sess_ok.post(
            "/api/v1/submissions",
            headers={"X-CSRF-Token": alice_csrf_ok},
            json={"challenge_id": custom_ch_id, "flag": "COOKIES{custom_hints_flag}"},
        )
        self.assertEqual(r_solve_custom.status_code, 200, r_solve_custom.text)
        self.assertTrue(r_solve_custom.json()["accepted"])
        self.assertEqual(r_solve_custom.json()["points_awarded"], 160)

        final_score = next(
            r["score"]
            for r in alice_sess_ok.get("/api/v1/leaderboard").json()["standings"]
            if r["team_name"] == "Shortbread Sec"
        )
        self.assertEqual(final_score, score_after_solve + 160)

        # Second team (Macaron Squad) also solves custom_ch_id without hints (+200 pts)
        bob_sess_del, bob_csrf_del = self._login_session("bob@cookiesctf.local", "StrongPassword#2026")
        bob_before_custom = next(
            r["score"]
            for r in bob_sess_del.get("/api/v1/leaderboard").json()["standings"]
            if r["team_name"] == "Macaron Squad"
        )
        r_bob_solve = bob_sess_del.post(
            "/api/v1/submissions",
            headers={"X-CSRF-Token": bob_csrf_del},
            json={"challenge_id": custom_ch_id, "flag": "COOKIES{custom_hints_flag}"},
        )
        self.assertEqual(r_bob_solve.status_code, 200, r_bob_solve.text)
        self.assertEqual(r_bob_solve.json()["points_awarded"], 200)

        alice_solves_before_del = next(
            r["solve_count"]
            for r in alice_sess_ok.get("/api/v1/leaderboard").json()["standings"]
            if r["team_name"] == "Shortbread Sec"
        )
        bob_solves_before_del = next(
            r["solve_count"]
            for r in bob_sess_del.get("/api/v1/leaderboard").json()["standings"]
            if r["team_name"] == "Macaron Squad"
        )

        # Admin deletes custom_ch_id -> exact earned points are deducted from ALL solving teams across dashboard, team, and leaderboard
        r_del_custom = admin_ok.delete(
            f"/api/v1/admin/challenges/{custom_ch_id}",
            headers={"X-CSRF-Token": ok_csrf},
            query={"reason": "Verify multi-team score deduction on challenge delete"},
        )
        self.assertEqual(r_del_custom.status_code, 200, r_del_custom.text)

        standings_after_del = alice_sess_ok.get("/api/v1/leaderboard").json()["standings"]
        alice_row_after_del = next(r for r in standings_after_del if r["team_name"] == "Shortbread Sec")
        bob_row_after_del = next(r for r in standings_after_del if r["team_name"] == "Macaron Squad")
        self.assertEqual(alice_row_after_del["score"], score_after_solve)
        self.assertEqual(alice_row_after_del["solve_count"], alice_solves_before_del - 1)
        self.assertEqual(bob_row_after_del["score"], bob_before_custom)
        self.assertEqual(bob_row_after_del["solve_count"], bob_solves_before_del - 1)
        self.assertEqual(alice_sess_ok.get("/api/v1/teams/me").json()["team"]["score"], score_after_solve)
        self.assertIn(str(score_after_solve), alice_sess_ok.get("/dashboard").text)

        # Unified team slot in /admin/teams + Super Admin Delete Team + Captain-only Delete Team
        # Admin registers cap_del & mem_del via Enter Verified Mail using only email + password
        verified_ids: dict[str, int] = {}
        for u_email, u_pw in (
            ("cap_del@cookiesctf.local", "CaptainPass#2026!"),
            ("mem_del@cookiesctf.local", "MemberPass#2026!"),
        ):
            r_reg = admin_ok.post(
                "/api/v1/admin/verified-emails",
                headers={"X-CSRF-Token": ok_csrf},
                json={"email": u_email, "password": u_pw},
            )
            self.assertEqual(r_reg.status_code, 201, r_reg.text)
            verified_ids[u_email] = int(r_reg.json()["user_id"])

        cap_sess, cap_csrf = self._login_session("cap_del@cookiesctf.local", "CaptainPass#2026!")
        mem_sess, mem_csrf = self._login_session("mem_del@cookiesctf.local", "MemberPass#2026!")

        r_mk_team = cap_sess.post(
            "/api/v1/teams",
            headers={"X-CSRF-Token": cap_csrf},
            json={"name": "Ephemeral Cookie Squad"},
        )
        self.assertEqual(r_mk_team.status_code, 201, r_mk_team.text)
        ephem_team_id = int(r_mk_team.json()["team_id"])

        r_mk_inv = cap_sess.post(
            f"/api/v1/teams/{ephem_team_id}/invites",
            headers={"X-CSRF-Token": cap_csrf},
            json={"expires_hours": 24},
        )
        self.assertEqual(r_mk_inv.status_code, 201, r_mk_inv.text)
        r_join_mem = mem_sess.post(
            "/api/v1/teams/join",
            headers={"X-CSRF-Token": mem_csrf},
            json={"invite_token": r_mk_inv.json()["invite_token"]},
        )
        self.assertEqual(r_join_mem.status_code, 200, r_join_mem.text)

        # Admin sees all team details (captain, members, emails, invites) in one slot + Delete Team button
        admin_teams_html = admin_ok.get("/admin/teams").text
        self.assertIn(f'id="admin-team-slot-{ephem_team_id}"', admin_teams_html)
        self.assertIn("Ephemeral Cookie Squad", admin_teams_html)
        self.assertIn("cap_del@cookiesctf.local", admin_teams_html)
        self.assertIn("mem_del@cookiesctf.local", admin_teams_html)
        self.assertIn(
            f'data-team-id="{ephem_team_id}" data-team-name="Ephemeral Cookie Squad" onclick="deleteTeamAdmin(this)"',
            admin_teams_html,
        )

        # Toggle finalist status on & off (Remove Finalist) cleanly
        r_mark_fin = admin_ok.post(
            f"/api/v1/admin/teams/{ephem_team_id}/finalist",
            headers={"X-CSRF-Token": ok_csrf},
            json={"qualified": True, "reason": "Verify mark finalist works"},
        )
        self.assertEqual(r_mark_fin.status_code, 200, r_mark_fin.text)
        self.assertTrue(r_mark_fin.json()["qualified_for_final"])
        r_rem_fin = admin_ok.post(
            f"/api/v1/admin/teams/{ephem_team_id}/finalist",
            headers={"X-CSRF-Token": ok_csrf},
            json={"qualified": False, "reason": "Verify remove finalist works"},
        )
        self.assertEqual(r_rem_fin.status_code, 200, r_rem_fin.text)
        self.assertFalse(r_rem_fin.json()["qualified_for_final"])

        # PgConnectionWrapper preserves cursor.rowcount on UPDATE/DELETE (prevents false 404 on PostgreSQL)
        from app.db import PgConnectionWrapper

        class _FakePgCursor:
            rowcount = 1

            def fetchone(self):
                return None

            def fetchall(self):
                return []

        class _FakePgRawConn:
            def execute(self, _sql, _params=()):
                return _FakePgCursor()

        pg_res = PgConnectionWrapper(_FakePgRawConn()).execute(
            "UPDATE teams SET qualified_for_final = ? WHERE id = ?",
            (False, ephem_team_id),
        )
        self.assertEqual(pg_res.rowcount, 1)

        # Captain sees Delete Team & Copy Token on /team, Delete Team on /dashboard; non-captain member does NOT and gets 403 on DELETE
        cap_team_html = cap_sess.get("/team").text
        self.assertIn("CookiesCTF.deleteMyTeam(", cap_team_html)
        self.assertIn("copyInviteToken()", cap_team_html)
        self.assertIn('id="copy-invite-token-btn"', cap_team_html)
        self.assertIn("CookiesCTF.deleteMyTeam(", cap_sess.get("/dashboard").text)
        self.assertNotIn("CookiesCTF.deleteMyTeam(", mem_sess.get("/team").text)
        self.assertNotIn("CookiesCTF.deleteMyTeam(", mem_sess.get("/dashboard").text)
        self.assertEqual(
            mem_sess.delete(f"/api/v1/teams/{ephem_team_id}", headers={"X-CSRF-Token": mem_csrf}).status_code,
            403,
        )

        # Captain deletes team cleanly
        r_cap_del = cap_sess.delete(f"/api/v1/teams/{ephem_team_id}", headers={"X-CSRF-Token": cap_csrf})
        self.assertEqual(r_cap_del.status_code, 200, r_cap_del.text)
        self.assertIsNone(cap_sess.get("/api/v1/teams/me").json()["team"])

        # Super Admin deletes a team (even with a referencing security_events row)
        r_mk_team2 = cap_sess.post(
            "/api/v1/teams",
            headers={"X-CSRF-Token": cap_csrf},
            json={"name": "AdminTarget Squad"},
        )
        self.assertEqual(r_mk_team2.status_code, 201, r_mk_team2.text)
        target_tid = int(r_mk_team2.json()["team_id"])
        with db_session(immediate=True) as conn:
            conn.execute(
                "INSERT INTO security_events (event_type, severity, team_id, created_at) VALUES ('test_evt', 'low', ?, ?)",
                (target_tid, "2026-12-05T00:00:00+00:00"),
            )
        r_adm_del = admin_ok.delete(
            f"/api/v1/admin/teams/{target_tid}",
            headers={"X-CSRF-Token": ok_csrf},
            query={"reason": "Super Admin team cleanup test"},
        )
        self.assertEqual(r_adm_del.status_code, 200, r_adm_del.text)
        self.assertNotIn("AdminTarget Squad", admin_ok.get("/admin/teams").text)

        # Enter Verified Mail: update participant password, verify email preview & mocked SMTP delivery, remove participant
        mem_uid = verified_ids["mem_del@cookiesctf.local"]
        r_vp_pw = admin_ok.post(
            f"/api/v1/admin/verified-emails/{mem_uid}/password",
            headers={"X-CSRF-Token": ok_csrf},
            json={"password": "UpdatedPass#2026!", "reason": "Verified email password reset test"},
        )
        self.assertEqual(r_vp_pw.status_code, 200, r_vp_pw.text)
        preview = r_vp_pw.json()["email_preview"]
        self.assertIn("Welcome to COOKIES CTF! \U0001f36a", preview)
        self.assertIn("Login URL: https://new-project-ocxm.onrender.com", preview)
        self.assertIn("Email: mem_del@cookiesctf.local", preview)
        self.assertIn("Password: UpdatedPass#2026!", preview)
        self.assertIn("Break the Code. Capture the Flag.", preview)
        self._login_session("mem_del@cookiesctf.local", "UpdatedPass#2026!")

        from unittest.mock import patch

        sent_messages: list[Any] = []

        class _FakeSmtp:
            def __init__(self, *_a: Any, **_kw: Any) -> None:
                pass

            def __enter__(self) -> "_FakeSmtp":
                return self

            def __exit__(self, *_a: Any) -> None:
                return None

            def ehlo(self) -> None:
                pass

            def starttls(self, *_a: Any, **_kw: Any) -> None:
                pass

            def login(self, *_a: Any, **_kw: Any) -> None:
                pass

            def send_message(self, msg: Any) -> None:
                sent_messages.append(msg)

        with patch.dict(
            os.environ,
            {
                "COOKIES_SMTP_HOST": "smtp.example.org",
                "COOKIES_SMTP_PORT": "587",
                "COOKIES_SMTP_USERNAME": "noreply@example.org",
                "COOKIES_SMTP_PASSWORD": "app-password-secret",
                "COOKIES_SMTP_FROM_EMAIL": "noreply@example.org",
            },
            clear=False,
        ), patch("app.services.email_service.smtplib.SMTP", _FakeSmtp):
            r_smtp_reg = admin_ok.post(
                "/api/v1/admin/verified-emails",
                headers={"X-CSRF-Token": ok_csrf},
                json={
                    "email": "mailer_test@cookiesctf.local",
                    "display_name": "Mailer Player",
                    "password": "MailPass#2026!",
                    "send_email": True,
                },
            )
        self.assertEqual(r_smtp_reg.status_code, 201, r_smtp_reg.text)
        self.assertTrue(r_smtp_reg.json()["email_sent"])
        self.assertEqual(r_smtp_reg.json()["email_status"], "sent")
        self.assertEqual(len(sent_messages), 1)
        self.assertEqual(sent_messages[0]["To"], "mailer_test@cookiesctf.local")
        body_text = sent_messages[0].get_content()
        self.assertIn("Hello Mailer Player,", body_text)
        self.assertIn("Login URL: https://new-project-ocxm.onrender.com", body_text)
        self.assertIn("Email: mailer_test@cookiesctf.local", body_text)
        self.assertIn("Password: MailPass#2026!", body_text)

        # Verify HTTPS webhook delivery (works on Render Free Tier even when SMTP ports are blocked)
        webhook_calls: list[dict[str, Any]] = []

        class _FakeWebhookResp:
            status = 200

            def __enter__(self) -> "_FakeWebhookResp":
                return self

            def __exit__(self, *_a: Any) -> None:
                return None

            def read(self) -> bytes:
                return b'{"ok": true}'

        def _fake_urlopen(req: Any, timeout: float = 15) -> _FakeWebhookResp:
            webhook_calls.append({"url": req.full_url, "payload": json.loads(req.data.decode("utf-8"))})
            return _FakeWebhookResp()

        with patch.dict(
            os.environ,
            {
                "COOKIES_MAIL_WEBHOOK_URL": "https://script.google.com/macros/s/demo/exec",
                "COOKIES_MAIL_WEBHOOK_SECRET": "hook-secret",
            },
            clear=False,
        ), patch("app.services.email_service.urllib.request.urlopen", _fake_urlopen):
            r_hook_reg = admin_ok.post(
                "/api/v1/admin/verified-emails",
                headers={"X-CSRF-Token": ok_csrf},
                json={
                    "email": "hook_player@cookiesctf.local",
                    "password": "HookPass#2026!",
                    "send_email": True,
                },
            )
        self.assertEqual(r_hook_reg.status_code, 201, r_hook_reg.text)
        self.assertTrue(r_hook_reg.json()["email_sent"])
        self.assertEqual(len(webhook_calls), 1)
        self.assertEqual(webhook_calls[0]["payload"]["to"], "hook_player@cookiesctf.local")
        self.assertEqual(webhook_calls[0]["payload"]["secret"], "hook-secret")
        self.assertIn("Password: HookPass#2026!", webhook_calls[0]["payload"]["text"])

        r_vp_del = admin_ok.delete(
            f"/api/v1/admin/verified-emails/{mem_uid}",
            headers={"X-CSRF-Token": ok_csrf},
            query={"reason": "Remove test verified participant"},
        )
        self.assertEqual(r_vp_del.status_code, 200, r_vp_del.text)
        self.assertNotIn("mem_del@cookiesctf.local", admin_ok.get("/admin/verified-emails").text)
        self.assertEqual(
            ASGISession().post(
                "/api/v1/auth/login",
                json={"email": "mem_del@cookiesctf.local", "password": "UpdatedPass#2026!"},
            ).status_code,
            401,
        )


if __name__ == "__main__":
    unittest.main()
