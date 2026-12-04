# COOKIES CTF Platform

Custom team-based cybersecurity competition platform built from `COOKIES_CTF_Full_Platform_Implementation_Blueprint.pdf`.

## Implemented Features

- **Accounts & RBAC**: Individual accounts (`bcrypt` password hashing), separate admin roles (`super_admin`, `event_manager`, `challenge_manager`, `security_admin`, `score_manager`), TOTP MFA setup/verification, and single-active-session enforcement.
- **Teams & Invites**: Team creation, expiring single-use invite tokens (hashed in DB), captain-managed member removal, and configurable maximum team size.
- **Server-Authoritative Wave Engine**:
  - Open waves (Online Qualifier, Wave 2, Wave 3)
  - Sequential waves (Wave 1: Challenge N unlocks strictly after Challenge N-1 is solved by the team)
- **Team-Specific Flags & Atomic Scoring**:
  - CSPRNG team-specific flags stored only as keyed HMAC-SHA256 digests (`COOKIES_FLAG_HMAC_SECRET` kept outside the DB)
  - Constant-time flag validation inside atomic DB transactions (`solves` + `score_events` ledger)
  - Foreign-team flag detection logged to `security_events` without leaking ownership to participants
  - Scoreboard freeze support (`freeze_at`) and tie-break rule (`last_score_at` ascending)
- **Device Enrollment & Security Console**:
  - Browser WebAuthn/passkey device enrollment with server-issued nonces, organizer approval/reset workflow, session revocation, CSRF protection, strict Pydantic schemas (`extra="forbid"`), rate limiting, and audit logs.
- **Restrained Cookie-Inspired UI**:
  - Warm cream, charcoal, cocoa brown, and muted purple design system for both Participant and Admin Consoles.

## Quick Start (Local Development)

1. Run the application:
   ```powershell
   python run.py
   ```
   The server starts at `http://127.0.0.1:8000`.
   API documentation is available at `http://127.0.0.1:8000/docs`.

2. **Development Seed Accounts** (seeded automatically only when `COOKIES_ENV != "production"` and DB is empty):
   - **Lead Organizer (All Admin Roles)**: `admin@cookiesctf.local` / `CookiesAdmin#2026!`
   - **Sample Participant Captain (Team: Shortbread Sec)**: `alice@cookiesctf.local` / `Participant#2026!`
   - **Demo Flag (Crumbs in the Header)**: inspect the downloadable `http_trace.txt` artifact (`COOKIES{warm_chocolate_chip_demo}`).

   > **Important:** Rotate or remove demo credentials, set `COOKIES_ENV=production`, configure strong `COOKIES_SECRET_KEY` and `COOKIES_FLAG_HMAC_SECRET`, and enable Admin MFA before any live event.

## Running Automated Tests

```powershell
python -m unittest discover -s tests -v
```

## Future Use: Starting, Stopping & Managing Supabase

1. **Open the project folder in Terminal / PowerShell:**
   ```powershell
   cd "d:\Projects\sanjivni CTF"
   ```
2. **Confirm `.env` is present:**
   - [.env](.env) already stores `DATABASE_URL` pointing to your Supabase Transaction Pooler (`port 6543`, `sslmode=require`).
   - Never share `.env` or commit it to Git (it is listed in `.gitignore`).
3. **Start the platform:**
   ```powershell
   python run.py
   ```
   Wait 5–10 seconds until you see `Uvicorn running on http://127.0.0.1:8000`.
4. **Open in your browser:**
   - Web UI: `http://127.0.0.1:8000`
   - Health check: `http://127.0.0.1:8000/health`
   - API docs: `http://127.0.0.1:8000/docs`
5. **Stop the server:**
   - Press `Ctrl + C` in the terminal window.
6. **If Supabase pauses after 7 days of inactivity (Free Tier):**
   - Open your Supabase Dashboard → click **Restore / Unpause project** before starting `python run.py`.
7. **Before going live for a real event:**
   - Set `COOKIES_ENV=production` and `COOKIES_COOKIE_SECURE=true` in `.env` (behind HTTPS).
   - Generate strong 64-character random hex values for `COOKIES_SECRET_KEY` and `COOKIES_FLAG_HMAC_SECRET` in `.env`.
   - Log in as `admin@cookiesctf.local`, change/disable demo accounts, and enable **TOTP MFA** in `/account/devices`.
