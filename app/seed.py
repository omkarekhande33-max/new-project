"""Development seed data for COOKIES CTF local testing and rehearsal."""

from __future__ import annotations

import hashlib
import json
from datetime import timedelta

from app.config import settings
from app.db import db_session, fetch_scalar, init_db, inserted_id, utc_now, utc_now_iso
from app.security import compute_flag_digest, hash_password
from app.services.flag_service import allocate_team_flag


def seed_demo_data() -> None:
    """Populate initial event, waves, sample challenges, and demo accounts if DB is empty."""
    init_db()
    now = utc_now()
    now_iso = now.isoformat(timespec="seconds")

    with db_session(immediate=True) as conn:
        existing_events = fetch_scalar(conn, "SELECT COUNT(*) FROM events")
        if existing_events > 0:
            # One-time update for previously seeded default wave schedule names/modes without overwriting custom edits.
            conn.execute(
                """
                UPDATE waves
                SET name = ?, mode = 'open', description = ?
                WHERE sequence = 2 AND name = ?
                """,
                (
                    "Offline Final — Wave 1 (Easy & Moderate)",
                    "All Wave 1 challenges open simultaneously (Easy and Moderate difficulty).",
                    "Offline Final — Wave 1 (Sequential)",
                ),
            )
            conn.execute(
                """
                UPDATE waves
                SET name = ?, mode = 'open', description = ?
                WHERE sequence = 3 AND name = ?
                """,
                (
                    "Offline Final — Wave 2 (Moderate to Hard)",
                    "All Wave 2 challenges open simultaneously (Moderate to Hard difficulty).",
                    "Offline Final — Wave 2 (Open)",
                ),
            )
            conn.execute(
                """
                UPDATE waves
                SET name = ?, mode = 'sequential', description = ?
                WHERE sequence = 4 AND name = ?
                """,
                (
                    "Offline Final — Wave 3 (Hard & Sequential)",
                    "Challenge N unlocks strictly after Challenge N-1 is solved by your team (Hard difficulty).",
                    "Offline Final — Wave 3 (Advanced)",
                ),
            )
            conn.execute(
                """
                UPDATE challenges
                SET title = ?, statement = ?
                WHERE slug = 'seq-gate-1' AND title = ?
                """,
                (
                    "Wave 1: Pantry Key",
                    "Easy challenge in Offline Final Wave 1 (Easy & Moderate). All Wave 1 challenges are open simultaneously.",
                    "Sequential Gate 1: Pantry Key",
                ),
            )
            conn.execute(
                """
                UPDATE challenges
                SET title = ?, statement = ?
                WHERE slug = 'seq-gate-2' AND title = ?
                """,
                (
                    "Wave 1: Vault Recipe",
                    "Moderate challenge in Offline Final Wave 1 (Easy & Moderate). Open simultaneously alongside Wave 1 challenges.",
                    "Sequential Gate 2: Vault Recipe",
                ),
            )
            return

        # 1. Create event
        ev_cur = conn.execute(
            """
            INSERT INTO events (
                name, slug, description, start_at, end_at, status,
                registration_open, max_team_size, max_teams, scoreboard_frozen,
                tie_break_rule, rules_version, rules_markdown, created_at
            )
            VALUES (?, ?, ?, ?, ?, 'running', TRUE, 4, 200, FALSE, ?, '1.0', ?, ?)
            """,
            (
                "COOKIES CTF 2026",
                "cookies-ctf-2026",
                "National-level team cybersecurity competition featuring an online qualifier and multi-wave offline final.",
                (now - timedelta(hours=1)).isoformat(timespec="seconds"),
                (now + timedelta(days=3)).isoformat(timespec="seconds"),
                "Earliest verified last-scoring-solve UTC timestamp breaks ties.",
                (
                    "1. Individual accounts only; credential sharing is prohibited.\n"
                    "2. Each team receives unique team-specific flags where configured.\n"
                    "3. Do not attack platform infrastructure or submit another team's flag.\n"
                    "4. Offline finals require WebAuthn device enrollment and venue verification.\n"
                    "5. Follow the published AI assistance policy for each stage."
                ),
                now_iso,
            ),
        )
        event_id = inserted_id(ev_cur)

        # 2. Create Admin & Demo Participant
        admin_cur = conn.execute(
            """
            INSERT INTO users (email, username, display_name, password_hash, status, mfa_enabled, created_at)
            VALUES (?, ?, ?, ?, 'active', FALSE, ?)
            """,
            (
                "admin@cookiesctf.local",
                "organizer_admin",
                "Lead Organizer",
                hash_password("CookiesAdmin#2026!"),
                now_iso,
            ),
        )
        admin_id = inserted_id(admin_cur)
        for role in (
            "super_admin",
            "event_manager",
            "challenge_manager",
            "security_admin",
            "score_manager",
        ):
            conn.execute(
                "INSERT INTO admin_roles (user_id, role, granted_by, created_at) VALUES (?, ?, ?, ?)",
                (admin_id, role, admin_id, now_iso),
            )

        alice_cur = conn.execute(
            """
            INSERT INTO users (email, username, display_name, password_hash, status, mfa_enabled, created_at)
            VALUES (?, ?, ?, ?, 'active', FALSE, ?)
            """,
            (
                "alice@cookiesctf.local",
                "alice_sec",
                "Alice (Captain)",
                hash_password("Participant#2026!"),
                now_iso,
            ),
        )
        alice_id = inserted_id(alice_cur)

        team_cur = conn.execute(
            """
            INSERT INTO teams (event_id, name, captain_user_id, status, qualified_for_final, created_at)
            VALUES (?, ?, ?, 'active', TRUE, ?)
            """,
            (event_id, "Shortbread Sec", alice_id, now_iso),
        )
        team_id = inserted_id(team_cur)
        conn.execute(
            "INSERT INTO team_members (team_id, user_id, event_id, role, joined_at) VALUES (?, ?, ?, 'captain', ?)",
            (team_id, alice_id, event_id, now_iso),
        )

        # 3. Create Waves (Online Qualifier + 3 Offline Final Waves)
        waves_spec = [
            (
                1,
                "Online Qualifier — Open Batch",
                "qualifier",
                (now - timedelta(hours=1)).isoformat(timespec="seconds"),
                (now + timedelta(hours=48)).isoformat(timespec="seconds"),
                "open",
                "5-challenge qualifier across Web, Crypto, Forensics, Reverse Engineering, and Misc.",
            ),
            (
                2,
                "Offline Final — Wave 1 (Easy & Moderate)",
                "final",
                (now - timedelta(hours=1)).isoformat(timespec="seconds"),
                (now + timedelta(hours=48)).isoformat(timespec="seconds"),
                "open",
                "All Wave 1 challenges open simultaneously (Easy and Moderate difficulty).",
            ),
            (
                3,
                "Offline Final — Wave 2 (Moderate to Hard)",
                "final",
                (now + timedelta(days=1)).isoformat(timespec="seconds"),
                (now + timedelta(days=2)).isoformat(timespec="seconds"),
                "open",
                "All Wave 2 challenges open simultaneously (Moderate to Hard difficulty).",
            ),
            (
                4,
                "Offline Final — Wave 3 (Hard & Sequential)",
                "final",
                (now + timedelta(days=2)).isoformat(timespec="seconds"),
                (now + timedelta(days=3)).isoformat(timespec="seconds"),
                "sequential",
                "Challenge N unlocks strictly after Challenge N-1 is solved by your team (Hard difficulty).",
            ),
        ]
        wave_ids: dict[int, int] = {}
        for seq, name, stage, opens_at, closes_at, mode, desc in waves_spec:
            w_cur = conn.execute(
                """
                INSERT INTO waves (event_id, sequence, name, stage, opens_at, closes_at, mode, description)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (event_id, seq, name, stage, opens_at, closes_at, mode, desc),
            )
            wave_ids[seq] = inserted_id(w_cur)

        # 4. Seed Sample Challenges
        sample_challenges = [
            (
                wave_ids[1],
                "crumbs-in-the-header",
                "Crumbs in the Header",
                "Web",
                "Easy",
                100,
                1,
                "An internal bakery portal left diagnostic metadata inside its HTTP response archive. Inspect the attached bundle and recover the flag.",
                "shared",
                compute_flag_digest("COOKIES{warm_chocolate_chip_demo}"),
                ["Check the custom X-Bakery-Trace response header inside the capture."],
            ),
            (
                wave_ids[1],
                "cocoa-cipher",
                "Cocoa Cipher",
                "Cryptography",
                "Medium",
                200,
                2,
                "Our pastry chef encrypted a recipe key using repeated-XOR with a short ASCII phrase. Recover your team-specific flag.",
                "team_specific",
                None,
                ["Look for repeating key lengths via Hamming distance."],
            ),
            (
                wave_ids[1],
                "broken-batch-pcap",
                "Broken Batch Capture",
                "Forensics",
                "Hard",
                300,
                3,
                "Analyze the exported packet trace from the venue kitchen terminal and reconstruct the exfiltrated cookie order.",
                "team_specific",
                None,
                ["Filter DNS TXT queries in chronological order."],
            ),
            (
                wave_ids[1],
                "oven-firmware",
                "Smart Oven Firmware",
                "Reverse Engineering",
                "Super Hard",
                450,
                4,
                "Reverse the temperature controller validation routine to find the maintenance unlock token.",
                "team_specific",
                None,
                ["Inspect the CRC32 table check in verify_pin()."],
            ),
            (
                wave_ids[1],
                "fortune-cookie-paradox",
                "Fortune Cookie Paradox",
                "Miscellaneous",
                "Unconventional",
                400,
                5,
                "Twelve bakers signed a ledger, yet one batch weight does not sum up. Identify the anomalous batch.",
                "team_specific",
                None,
                ["Compare timestamps modulo 60 against the batch checksum."],
            ),
            (
                wave_ids[2],
                "wave1-pantry-key",
                "Wave 1: Pantry Key",
                "Web",
                "Easy",
                150,
                1,
                "Easy challenge in Offline Final Wave 1 (Easy & Moderate). All Wave 1 challenges are open simultaneously.",
                "shared",
                compute_flag_digest("COOKIES{seq_gate_one_unlocked}"),
                ["Read the starter artifact carefully."],
            ),
            (
                wave_ids[2],
                "wave1-vault-recipe",
                "Wave 1: Vault Recipe",
                "Cryptography",
                "Medium",
                250,
                2,
                "Moderate challenge in Offline Final Wave 1 (Easy & Moderate). Open simultaneously alongside Wave 1 challenges.",
                "team_specific",
                None,
                ["Derive the nonce reuse secret."],
            ),
            (
                wave_ids[4],
                "seq-gate-1",
                "Sequential Gate 1: Master Vault",
                "Reverse Engineering",
                "Hard",
                350,
                1,
                "First hard sequential challenge in Offline Final Wave 3. Solving this unlocks Sequential Gate 2.",
                "shared",
                compute_flag_digest("COOKIES{wave3_seq_gate_1}"),
                ["Trace the multi-stage checksum routine."],
            ),
            (
                wave_ids[4],
                "seq-gate-2",
                "Sequential Gate 2: Iron Core",
                "Pwn",
                "Hard",
                450,
                2,
                "Second hard sequential challenge in Offline Final Wave 3. Only unlocked after Sequential Gate 1 is solved.",
                "team_specific",
                None,
                ["Leak the heap base pointer before overwriting the handler."],
            ),
        ]

        first_ch_id = None
        for (
            w_id,
            slug,
            title,
            category,
            difficulty,
            points,
            sort_order,
            statement,
            flag_mode,
            shared_digest,
            hints,
        ) in sample_challenges:
            c_cur = conn.execute(
                """
                INSERT INTO challenges (
                    wave_id, slug, title, category, difficulty, points, sort_order,
                    statement, flag_mode, shared_flag_digest, hints_json,
                    author_name, reviewer_name, status, version, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'COOKIES Authoring Team', 'QA Reviewer', 'published', 1, ?, ?)
                """,
                (
                    w_id,
                    slug,
                    title,
                    category,
                    difficulty,
                    points,
                    sort_order,
                    statement,
                    flag_mode,
                    shared_digest,
                    json.dumps(hints),
                    now_iso,
                    now_iso,
                ),
            )
            ch_id = inserted_id(c_cur)
            if first_ch_id is None:
                first_ch_id = ch_id
            if flag_mode == "team_specific":
                allocate_team_flag(
                    conn,
                    team_id=team_id,
                    challenge_id=ch_id,
                    challenge_slug=slug,
                )

        # Attach a sample artifact to the first challenge
        if first_ch_id is not None:
            sample_artifact = (
                b"HTTP/1.1 200 OK\r\n"
                b"Server: CookiesBakery/1.0\r\n"
                b"X-Bakery-Trace: Q09PS0lFU3t3YXJtX2Nob2NvbGF0ZV9jaGlwX2RlbW99\r\n"
                b"Content-Type: text/plain\r\n\r\n"
                b"Diagnostic header captured. Decode base64 trace.\n"
            )
            checksum = hashlib.sha256(sample_artifact).hexdigest()
            obj_key = "seed_crumbs_http_trace.txt"
            dest = settings.storage_dir / obj_key
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(sample_artifact)
            conn.execute(
                """
                INSERT INTO challenge_files (challenge_id, filename, object_key, checksum, size_bytes, created_at)
                VALUES (?, 'http_trace.txt', ?, ?, ?, ?)
                """,
                (first_ch_id, obj_key, checksum, len(sample_artifact), now_iso),
            )

        # 5. Initial Announcement
        conn.execute(
            """
            INSERT INTO announcements (event_id, title, body, severity, created_by, created_at)
            VALUES (?, ?, ?, 'info', ?, ?)
            """,
            (
                event_id,
                "Welcome to COOKIES CTF 2026",
                "The Online Qualifier is live. Create or join your team, enroll your competition device, and check wave schedules.",
                admin_id,
                now_iso,
            ),
        )


if __name__ == "__main__":
    seed_demo_data()
    print("COOKIES CTF database initialized and seeded.")
