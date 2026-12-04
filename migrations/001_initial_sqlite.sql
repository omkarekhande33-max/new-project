-- COOKIES CTF Initial Database Schema (SQLite)
-- Matches Blueprint Section 10: Primary entities & Data constraints

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'pending')),
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    mfa_secret_enc TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_roles (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (
        role IN ('event_manager', 'challenge_manager', 'security_admin', 'score_manager', 'super_admin')
    ),
    granted_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL,
    PRIMARY KEY (user_id, role)
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    slug TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    start_at TEXT NOT NULL,
    end_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'draft' CHECK (
        status IN ('draft', 'registration', 'running', 'frozen', 'ended')
    ),
    registration_open INTEGER NOT NULL DEFAULT 1,
    max_team_size INTEGER NOT NULL DEFAULT 4,
    max_teams INTEGER NOT NULL DEFAULT 200,
    scoreboard_frozen INTEGER NOT NULL DEFAULT 0,
    freeze_at TEXT,
    tie_break_rule TEXT NOT NULL DEFAULT 'Earliest last solve timestamp breaks ties.',
    rules_version TEXT NOT NULL DEFAULT '1.0',
    rules_markdown TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS teams (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    captain_user_id INTEGER NOT NULL REFERENCES users(id),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'disqualified')),
    qualified_for_final INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    UNIQUE (event_id, name)
);

CREATE TABLE IF NOT EXISTS team_members (
    team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('captain', 'member')),
    joined_at TEXT NOT NULL,
    PRIMARY KEY (team_id, user_id),
    UNIQUE (event_id, user_id)
);

CREATE TABLE IF NOT EXISTS team_invites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    invite_hash TEXT NOT NULL UNIQUE,
    created_by INTEGER NOT NULL REFERENCES users(id),
    expires_at TEXT NOT NULL,
    used_at TEXT,
    used_by INTEGER REFERENCES users(id),
    revoked_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS waves (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    sequence INTEGER NOT NULL,
    name TEXT NOT NULL,
    stage TEXT NOT NULL DEFAULT 'qualifier' CHECK (stage IN ('qualifier', 'final')),
    opens_at TEXT NOT NULL,
    closes_at TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'open' CHECK (mode IN ('sequential', 'open')),
    description TEXT NOT NULL DEFAULT '',
    UNIQUE (event_id, sequence)
);

CREATE TABLE IF NOT EXISTS challenges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    wave_id INTEGER NOT NULL REFERENCES waves(id) ON DELETE CASCADE,
    slug TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    category TEXT NOT NULL CHECK (
        category IN (
            'Web', 'Cryptography', 'Forensics', 'Reverse Engineering',
            'Pwn', 'Network', 'OSINT', 'Miscellaneous', 'Steganography'
        )
    ),
    difficulty TEXT NOT NULL CHECK (
        difficulty IN ('Easy', 'Medium', 'Hard', 'Super Hard', 'Unconventional')
    ),
    points INTEGER NOT NULL CHECK (points > 0),
    sort_order INTEGER NOT NULL DEFAULT 1,
    statement TEXT NOT NULL,
    service_url TEXT NOT NULL DEFAULT '',
    flag_mode TEXT NOT NULL DEFAULT 'team_specific' CHECK (flag_mode IN ('team_specific', 'shared')),
    shared_flag_digest TEXT,
    hints_json TEXT NOT NULL DEFAULT '[]',
    official_writeup TEXT NOT NULL DEFAULT '',
    expected_solve_path TEXT NOT NULL DEFAULT '',
    author_name TEXT NOT NULL DEFAULT '',
    reviewer_name TEXT NOT NULL DEFAULT '',
    deployment_status TEXT NOT NULL DEFAULT 'static',
    status TEXT NOT NULL DEFAULT 'draft' CHECK (
        status IN ('draft', 'in_review', 'approved', 'published', 'archived')
    ),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS challenge_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_id INTEGER NOT NULL REFERENCES challenges(id) ON DELETE CASCADE,
    filename TEXT NOT NULL,
    object_key TEXT NOT NULL UNIQUE,
    checksum TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    access_policy TEXT NOT NULL DEFAULT 'unlocked_team',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS team_flags (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    challenge_id INTEGER NOT NULL REFERENCES challenges(id) ON DELETE CASCADE,
    flag_digest TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'rotated', 'revoked')),
    created_at TEXT NOT NULL,
    UNIQUE (team_id, challenge_id)
);

CREATE INDEX IF NOT EXISTS idx_team_flags_challenge_digest
    ON team_flags (challenge_id, flag_digest);

CREATE TABLE IF NOT EXISTS submissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    challenge_id INTEGER NOT NULL REFERENCES challenges(id) ON DELETE CASCADE,
    submitted_at TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (
        outcome IN ('accepted', 'incorrect', 'duplicate', 'locked', 'rate_limited', 'foreign_flag')
    )
);

CREATE INDEX IF NOT EXISTS idx_submissions_team_challenge
    ON submissions (team_id, challenge_id, submitted_at);

CREATE TABLE IF NOT EXISTS solves (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    challenge_id INTEGER NOT NULL REFERENCES challenges(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    solved_at TEXT NOT NULL,
    points INTEGER NOT NULL,
    UNIQUE (team_id, challenge_id)
);

CREATE TABLE IF NOT EXISTS score_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    challenge_id INTEGER REFERENCES challenges(id) ON DELETE SET NULL,
    delta INTEGER NOT NULL,
    reason TEXT NOT NULL,
    actor_id INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_score_events_team
    ON score_events (team_id, created_at);

CREATE TABLE IF NOT EXISTS device_enrollments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label TEXT NOT NULL,
    credential_ref TEXT NOT NULL UNIQUE,
    public_key_b64 TEXT NOT NULL DEFAULT '',
    attestation_type TEXT NOT NULL DEFAULT 'webauthn',
    status TEXT NOT NULL DEFAULT 'pending' CHECK (
        status IN ('pending', 'approved', 'revoked', 'reset_requested')
    ),
    approved_by INTEGER REFERENCES users(id),
    approved_at TEXT,
    revoked_at TEXT,
    reset_reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webauthn_challenges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    challenge_b64 TEXT NOT NULL UNIQUE,
    purpose TEXT NOT NULL CHECK (purpose IN ('register', 'assert')),
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_hash TEXT NOT NULL UNIQUE,
    csrf_token TEXT NOT NULL,
    device_id INTEGER REFERENCES device_enrollments(id) ON DELETE SET NULL,
    mfa_verified INTEGER NOT NULL DEFAULT 0,
    user_agent_summary TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_sessions_user
    ON sessions (user_id, revoked_at);

CREATE TABLE IF NOT EXISTS announcements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info' CHECK (severity IN ('info', 'warning', 'urgent')),
    created_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER REFERENCES users(id),
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created
    ON audit_logs (created_at DESC);

CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    user_id INTEGER REFERENCES users(id),
    team_id INTEGER REFERENCES teams(id),
    sanitized_metadata TEXT NOT NULL DEFAULT '{}',
    resolved INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_security_events_created
    ON security_events (created_at DESC);

CREATE TABLE IF NOT EXISTS password_resets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS support_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    team_id INTEGER REFERENCES teams(id) ON DELETE SET NULL,
    category TEXT NOT NULL DEFAULT 'general' CHECK (
        category IN ('technical', 'challenge_issue', 'account_team', 'general')
    ),
    subject TEXT NOT NULL,
    message TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'replied', 'closed')),
    admin_reply TEXT NOT NULL DEFAULT '',
    replied_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    replied_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_support_messages_user_created
    ON support_messages (user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS hint_unlocks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    challenge_id INTEGER NOT NULL REFERENCES challenges(id) ON DELETE CASCADE,
    hint_index INTEGER NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    cost_points INTEGER NOT NULL DEFAULT 30,
    unlocked_at TEXT NOT NULL,
    UNIQUE (team_id, challenge_id, hint_index)
);
