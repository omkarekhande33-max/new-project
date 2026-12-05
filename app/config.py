"""Application configuration loaded from environment variables.

Secrets (session signing, flag HMAC key, MFA encryption key) are never stored
in the database and should be injected via environment variables or a secret manager.
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _load_dotenv() -> None:
    env_file = BASE_DIR / ".env"
    if not env_file.exists():
        return
    for raw_line in env_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = val


_load_dotenv()


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    app_name: str = "COOKIES CTF"
    environment: str = os.getenv("COOKIES_ENV", "development")
    secret_key: str = os.getenv("COOKIES_SECRET_KEY", "")
    flag_hmac_secret: str = os.getenv("COOKIES_FLAG_HMAC_SECRET", "")
    database_path: Path = Path(
        os.getenv("COOKIES_DB_PATH", str(BASE_DIR / "data" / "cookies_ctf.db"))
    )
    database_url: str = os.getenv("DATABASE_URL", "")
    storage_dir: Path = Path(
        os.getenv("COOKIES_STORAGE_DIR", str(BASE_DIR / "storage" / "challenge_files"))
    )
    session_ttl_hours: int = int(os.getenv("COOKIES_SESSION_TTL_HOURS", "12"))
    invite_ttl_hours: int = int(os.getenv("COOKIES_INVITE_TTL_HOURS", "24"))
    cookie_secure: bool = _env_bool("COOKIES_COOKIE_SECURE", False)
    enforce_single_session: bool = _env_bool("COOKIES_SINGLE_SESSION", True)
    enforce_device_enrollment_for_submit: bool = _env_bool(
        "COOKIES_REQUIRE_APPROVED_DEVICE_FOR_SUBMIT", False
    )
    webauthn_rp_id: str = os.getenv("COOKIES_WEBAUTHN_RP_ID", "localhost")
    webauthn_rp_name: str = os.getenv("COOKIES_WEBAUTHN_RP_NAME", "COOKIES CTF")
    webauthn_origin: str = os.getenv("COOKIES_WEBAUTHN_ORIGIN", "http://localhost:8000")
    flag_prefix: str = os.getenv("COOKIES_FLAG_PREFIX", "COOKIES")
    public_url: str = os.getenv("COOKIES_PUBLIC_URL", "https://new-project-ocxm.onrender.com").rstrip("/")
    smtp_host: str = os.getenv("COOKIES_SMTP_HOST", "")
    smtp_port: int = int(os.getenv("COOKIES_SMTP_PORT", "587"))
    smtp_username: str = os.getenv("COOKIES_SMTP_USERNAME", "")
    smtp_password: str = os.getenv("COOKIES_SMTP_PASSWORD", "")
    smtp_from_email: str = os.getenv("COOKIES_SMTP_FROM_EMAIL", "")
    smtp_from_name: str = os.getenv("COOKIES_SMTP_FROM_NAME", "COOKIES CTF Team")
    smtp_use_tls: bool = _env_bool("COOKIES_SMTP_USE_TLS", True)
    resend_api_key: str = os.getenv("COOKIES_RESEND_API_KEY", os.getenv("RESEND_API_KEY", ""))
    brevo_api_key: str = os.getenv("COOKIES_BREVO_API_KEY", os.getenv("BREVO_API_KEY", ""))
    mail_webhook_url: str = os.getenv("COOKIES_MAIL_WEBHOOK_URL", "")
    mail_webhook_secret: str = os.getenv("COOKIES_MAIL_WEBHOOK_SECRET", "")


def load_settings() -> Settings:
    settings = Settings()
    # In local development, generate ephemeral process-local fallback secrets if
    # unset so defaults are never hardcoded predictable strings in source code.
    secret_key = settings.secret_key
    flag_secret = settings.flag_hmac_secret

    if settings.environment == "production":
        if len(secret_key) < 32:
            raise RuntimeError(
                "COOKIES_SECRET_KEY must be set to >= 32 characters in production."
            )
        if len(flag_secret) < 32:
            raise RuntimeError(
                "COOKIES_FLAG_HMAC_SECRET must be set to >= 32 characters in production."
            )
    else:
        dev_secret_file = BASE_DIR / "data" / ".dev_secrets"
        if not secret_key or not flag_secret:
            dev_secret_file.parent.mkdir(parents=True, exist_ok=True)
            if dev_secret_file.exists():
                lines = dev_secret_file.read_text(encoding="utf-8").splitlines()
                kv = dict(line.split("=", 1) for line in lines if "=" in line)
                secret_key = secret_key or kv.get("SECRET_KEY", "")
                flag_secret = flag_secret or kv.get("FLAG_HMAC_SECRET", "")
            if not secret_key:
                secret_key = secrets.token_hex(32)
            if not flag_secret:
                flag_secret = secrets.token_hex(32)
            dev_secret_file.write_text(
                f"SECRET_KEY={secret_key}\nFLAG_HMAC_SECRET={flag_secret}\n",
                encoding="utf-8",
            )

    settings.database_path.parent.mkdir(parents=True, exist_ok=True)
    settings.storage_dir.mkdir(parents=True, exist_ok=True)

    return Settings(
        app_name=settings.app_name,
        environment=settings.environment,
        secret_key=secret_key,
        flag_hmac_secret=flag_secret,
        database_path=settings.database_path,
        database_url=settings.database_url,
        storage_dir=settings.storage_dir,
        session_ttl_hours=settings.session_ttl_hours,
        invite_ttl_hours=settings.invite_ttl_hours,
        cookie_secure=settings.cookie_secure,
        enforce_single_session=settings.enforce_single_session,
        enforce_device_enrollment_for_submit=settings.enforce_device_enrollment_for_submit,
        webauthn_rp_id=settings.webauthn_rp_id,
        webauthn_rp_name=settings.webauthn_rp_name,
        webauthn_origin=settings.webauthn_origin,
        flag_prefix=settings.flag_prefix,
        public_url=settings.public_url,
        smtp_host=settings.smtp_host,
        smtp_port=settings.smtp_port,
        smtp_username=settings.smtp_username,
        smtp_password=settings.smtp_password,
        smtp_from_email=settings.smtp_from_email,
        smtp_from_name=settings.smtp_from_name,
        smtp_use_tls=settings.smtp_use_tls,
        resend_api_key=settings.resend_api_key,
        brevo_api_key=settings.brevo_api_key,
        mail_webhook_url=settings.mail_webhook_url,
        mail_webhook_secret=settings.mail_webhook_secret,
    )


settings = load_settings()
