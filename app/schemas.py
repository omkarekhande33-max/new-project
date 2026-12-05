"""Strict Pydantic v2 request and response schemas.

All incoming request models set extra='forbid' to reject unexpected fields
(Blueprint Section 12: API behavior standards).
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class RegisterRequest(StrictModel):
    email: str = Field(min_length=5, max_length=254)
    username: str = Field(min_length=3, max_length=32, pattern=r"^[a-zA-Z0-9_-]+$")
    display_name: str = Field(min_length=2, max_length=64)
    password: str = Field(min_length=10, max_length=128)
    accept_rules: bool = True

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        lower = v.lower()
        if "@" not in lower or "." not in lower.split("@", 1)[1]:
            raise ValueError("Invalid email address format.")
        return lower


class LoginRequest(StrictModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=128)
    totp_code: str | None = Field(default=None, max_length=12)


class MfaVerifyRequest(StrictModel):
    code: str = Field(min_length=6, max_length=12)


class CreateTeamRequest(StrictModel):
    name: str = Field(min_length=2, max_length=48)
    event_id: int | None = None


class CreateInviteRequest(StrictModel):
    expires_hours: int = Field(default=24, ge=1, le=168)


class JoinTeamRequest(StrictModel):
    invite_token: str = Field(min_length=12, max_length=256)


class RemoveMemberRequest(StrictModel):
    user_id: int
    reason: str = Field(default="Captain removed member", max_length=200)


class FlagSubmissionRequest(StrictModel):
    challenge_id: int = Field(gt=0)
    flag: str = Field(min_length=1, max_length=256)


class DeviceChallengeRequest(StrictModel):
    purpose: Literal["register", "assert"] = "register"


class DeviceEnrollRequest(StrictModel):
    label: str = Field(min_length=2, max_length=80)
    credential_id: str = Field(min_length=8, max_length=512)
    public_key_b64: str = Field(default="", max_length=2048)
    attestation_type: Literal["webauthn", "browser-key"] = "webauthn"
    challenge_b64: str = Field(min_length=8, max_length=256)


class DeviceResetRequest(StrictModel):
    reason: str = Field(min_length=5, max_length=300)


class AdminEventUpdateRequest(StrictModel):
    status: Literal["draft", "registration", "running", "frozen", "ended"] | None = None
    registration_open: bool | None = None
    max_team_size: int | None = Field(default=None, ge=1, le=10)
    max_teams: int | None = Field(default=None, ge=1, le=5000)
    scoreboard_frozen: bool | None = None
    freeze_at: str | None = None
    tie_break_rule: str | None = Field(default=None, max_length=300)
    rules_markdown: str | None = Field(default=None, max_length=20000)
    reason: str = Field(min_length=3, max_length=300)


class AdminWaveCreateRequest(StrictModel):
    event_id: int
    sequence: int = Field(ge=1, le=50)
    name: str = Field(min_length=2, max_length=80)
    stage: Literal["qualifier", "final"] = "final"
    opens_at: str
    closes_at: str
    mode: Literal["sequential", "open"] = "open"
    description: str = Field(default="", max_length=500)


class AdminWaveUpdateRequest(StrictModel):
    name: str | None = Field(default=None, min_length=2, max_length=80)
    opens_at: str | None = None
    closes_at: str | None = None
    mode: Literal["sequential", "open"] | None = None
    description: str | None = Field(default=None, max_length=500)
    reason: str = Field(min_length=3, max_length=300)


ChallengeCategory = Literal[
    "Web",
    "Cryptography",
    "Forensics",
    "Reverse Engineering",
    "Pwn",
    "Network",
    "OSINT",
    "Miscellaneous",
    "Steganography",
]

ChallengeDifficulty = Literal["Easy", "Medium", "Hard", "Super Hard", "Unconventional"]
ChallengeStatus = Literal["draft", "in_review", "approved", "published", "archived"]


class ChallengeHintInput(StrictModel):
    text: str = Field(min_length=1, max_length=1000)
    cost: int = Field(default=30, ge=0, le=5000)


class AdminChallengeCreateRequest(StrictModel):
    wave_id: int
    slug: str = Field(min_length=2, max_length=64, pattern=r"^[a-z0-9-]+$")
    title: str = Field(min_length=2, max_length=120)
    category: ChallengeCategory
    difficulty: ChallengeDifficulty
    points: int = Field(ge=10, le=5000)
    sort_order: int = Field(default=1, ge=1, le=1000)
    statement: str = Field(min_length=5, max_length=10000)
    service_url: str = Field(default="", max_length=2000)
    flag_mode: Literal["team_specific", "shared"] = "shared"
    shared_flag: str | None = Field(default=None, max_length=256)
    hints: list[str | ChallengeHintInput] = Field(default_factory=list, max_length=5)
    official_writeup: str = Field(default="", max_length=20000)
    expected_solve_path: str = Field(default="", max_length=4000)
    author_name: str = Field(default="", max_length=80)
    reviewer_name: str = Field(default="", max_length=80)
    status: ChallengeStatus = "draft"


class AdminChallengeUpdateRequest(StrictModel):
    title: str | None = Field(default=None, min_length=2, max_length=120)
    category: ChallengeCategory | None = None
    difficulty: ChallengeDifficulty | None = None
    points: int | None = Field(default=None, ge=10, le=5000)
    sort_order: int | None = Field(default=None, ge=1, le=1000)
    statement: str | None = Field(default=None, min_length=5, max_length=10000)
    service_url: str | None = Field(default=None, max_length=2000)
    hints: list[str | ChallengeHintInput] | None = Field(default=None, max_length=5)
    official_writeup: str | None = Field(default=None, max_length=20000)
    expected_solve_path: str | None = Field(default=None, max_length=4000)
    author_name: str | None = Field(default=None, max_length=80)
    reviewer_name: str | None = Field(default=None, max_length=80)
    deployment_status: str | None = Field(default=None, max_length=40)
    status: ChallengeStatus | None = None
    reason: str = Field(min_length=3, max_length=300)


class AdminScoreAdjustRequest(StrictModel):
    team_id: int = Field(gt=0)
    challenge_id: int | None = None
    delta: int = Field(ge=-5000, le=5000)
    reason: str = Field(min_length=5, max_length=300)


class AdminAccountStatusRequest(StrictModel):
    status: Literal["active", "suspended"]
    reason: str = Field(default="Updated by organizer", min_length=3, max_length=300)


class AdminDeviceDecisionRequest(StrictModel):
    decision: Literal["approve", "revoke"]
    reason: str = Field(min_length=3, max_length=300)


class AdminAnnouncementRequest(StrictModel):
    event_id: int
    title: str = Field(min_length=3, max_length=120)
    body: str = Field(min_length=5, max_length=4000)
    severity: Literal["info", "warning", "urgent"] = "info"


class ChangePasswordRequest(StrictModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=10, max_length=128)


class PasswordResetConfirmRequest(StrictModel):
    reset_token: str = Field(min_length=16, max_length=256)
    new_password: str = Field(min_length=10, max_length=128)


class AdminIssueResetRequest(StrictModel):
    reason: str = Field(min_length=5, max_length=300)
    expires_hours: int = Field(default=2, ge=1, le=24)


AdminRoleName = Literal[
    "event_manager",
    "challenge_manager",
    "security_admin",
    "score_manager",
    "super_admin",
]


class AdminRoleUpdateRequest(StrictModel):
    roles: list[AdminRoleName] = Field(max_length=5)
    reason: str = Field(min_length=5, max_length=300)


class AdminSelectFinalistsRequest(StrictModel):
    top_n: int = Field(default=30, ge=1, le=500)
    reason: str = Field(min_length=5, max_length=300)


class AdminTeamFinalistToggleRequest(StrictModel):
    qualified: bool
    reason: str = Field(min_length=5, max_length=300)


class AdminTeamCaptainTransferRequest(StrictModel):
    new_captain_user_id: int = Field(gt=0)
    reason: str = Field(min_length=5, max_length=300)


SupportCategory = Literal["technical", "challenge_issue", "account_team", "general"]


class SupportMessageCreateRequest(StrictModel):
    category: SupportCategory = "general"
    subject: str = Field(min_length=3, max_length=120)
    message: str = Field(min_length=5, max_length=2000)


class AdminSupportReplyRequest(StrictModel):
    reply: str = Field(min_length=2, max_length=2000)
    status: Literal["replied", "closed"] = "replied"


class AdminVerifiedParticipantCreateRequest(StrictModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=6, max_length=128)
    display_name: str | None = Field(default=None, max_length=64)
    username: str | None = Field(default=None, max_length=32)
    send_email: bool = True

    @field_validator("email")
    @classmethod
    def validate_verified_email(cls, v: str) -> str:
        lower = v.lower()
        if "@" not in lower or "." not in lower.split("@", 1)[1]:
            raise ValueError("Invalid email address format.")
        return lower

    @field_validator("display_name")
    @classmethod
    def normalize_display_name(cls, v: str | None) -> str | None:
        if v is None or not v.strip():
            return None
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Display name must be at least 2 characters.")
        return cleaned

    @field_validator("username")
    @classmethod
    def normalize_username(cls, v: str | None) -> str | None:
        if v is None or not v.strip():
            return None
        cleaned = v.strip()
        if not re.fullmatch(r"[a-zA-Z0-9_-]{3,32}", cleaned):
            raise ValueError("Username must be 3-32 characters (letters, numbers, underscores, hyphens).")
        return cleaned


class AdminVerifiedParticipantPasswordRequest(StrictModel):
    password: str = Field(min_length=6, max_length=128)
    reason: str = Field(default="Password updated by organizer", min_length=3, max_length=300)
    send_email: bool = True
