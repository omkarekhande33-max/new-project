"""Direct email delivery helpers for participant credential notifications."""

from __future__ import annotations

import json
import os
import smtplib
import ssl
import urllib.error
import urllib.request
from email.message import EmailMessage
from typing import Any

from app.config import settings


def _mail_config() -> dict[str, Any]:
    smtp_host = (os.getenv("COOKIES_SMTP_HOST") or settings.smtp_host).strip()
    smtp_port_raw = os.getenv("COOKIES_SMTP_PORT")
    smtp_port = int(smtp_port_raw) if smtp_port_raw else settings.smtp_port
    smtp_username = (os.getenv("COOKIES_SMTP_USERNAME") or settings.smtp_username).strip()
    smtp_password = os.getenv("COOKIES_SMTP_PASSWORD") or settings.smtp_password
    smtp_from_email = (os.getenv("COOKIES_SMTP_FROM_EMAIL") or settings.smtp_from_email or smtp_username).strip()
    smtp_from_name = (os.getenv("COOKIES_SMTP_FROM_NAME") or settings.smtp_from_name or "COOKIES CTF Team").strip()
    tls_raw = os.getenv("COOKIES_SMTP_USE_TLS")
    smtp_use_tls = settings.smtp_use_tls if tls_raw is None else tls_raw.strip().lower() in {"1", "true", "yes", "on"}
    resend_key = (os.getenv("COOKIES_RESEND_API_KEY") or os.getenv("RESEND_API_KEY") or settings.resend_api_key).strip()
    public_url = (os.getenv("COOKIES_PUBLIC_URL") or settings.public_url or "https://new-project-ocxm.onrender.com").strip().rstrip("/")
    return {
        "smtp_host": smtp_host,
        "smtp_port": smtp_port,
        "smtp_username": smtp_username,
        "smtp_password": smtp_password,
        "smtp_from_email": smtp_from_email,
        "smtp_from_name": smtp_from_name,
        "smtp_use_tls": smtp_use_tls,
        "resend_api_key": resend_key,
        "public_url": public_url,
    }


def is_email_configured() -> bool:
    """Return True if either Resend API or SMTP credentials are configured."""
    cfg = _mail_config()
    if cfg["resend_api_key"] and cfg["smtp_from_email"]:
        return True
    return bool(cfg["smtp_host"] and cfg["smtp_from_email"] and cfg["smtp_password"])


def build_participant_credentials_email(
    *,
    participant_name: str,
    participant_email: str,
    password: str,
    login_url: str | None = None,
) -> tuple[str, str]:
    """Format the participant welcome email subject and plain-text body."""
    resolved_url = (login_url or _mail_config()["public_url"]).strip().rstrip("/")
    subject = "Welcome to COOKIES CTF! Your Login Credentials"
    body = (
        f"Hello {participant_name},\n\n"
        "Welcome to COOKIES CTF! \U0001f36a\n\n"
        "Your participant account has been created successfully. Here are your login credentials:\n\n"
        f"Login URL: {resolved_url}\n"
        f"Email: {participant_email}\n"
        f"Password: {password}\n\n"
        "Please keep your credentials confidential.\n\n"
        "Get ready to test your skills, solve challenges, and capture the flags!\n\n"
        "Best Regards,\n"
        "COOKIES CTF Team\n"
        "Break the Code. Capture the Flag."
    )
    return subject, body


def _send_via_resend(cfg: dict[str, Any], *, to_email: str, subject: str, body: str) -> None:
    sender = f"{cfg['smtp_from_name']} <{cfg['smtp_from_email']}>"
    payload = json.dumps(
        {
            "from": sender,
            "to": [to_email],
            "subject": subject,
            "text": body,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        "https://api.resend.com/emails",
        data=payload,
        headers={
            "Authorization": f"Bearer {cfg['resend_api_key']}",
            "Content-Type": "application/json",
            "User-Agent": "cookies-ctf/1.0",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=12) as resp:
        if resp.status >= 400:
            raise RuntimeError(f"Email API returned HTTP {resp.status}")


def _send_via_smtp(cfg: dict[str, Any], *, to_email: str, subject: str, body: str) -> None:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = f"{cfg['smtp_from_name']} <{cfg['smtp_from_email']}>"
    msg["To"] = to_email
    msg.set_content(body, subtype="plain", charset="utf-8")

    port = int(cfg["smtp_port"])
    context = ssl.create_default_context()
    password = cfg["smtp_password"]
    if cfg["smtp_host"].lower().endswith("gmail.com") and len(password.replace(" ", "")) == 16:
        password = password.replace(" ", "")

    if port == 465:
        with smtplib.SMTP_SSL(cfg["smtp_host"], port, timeout=12, context=context) as server:
            if cfg["smtp_username"] and password:
                server.login(cfg["smtp_username"], password)
            server.send_message(msg)
        return

    with smtplib.SMTP(cfg["smtp_host"], port, timeout=12) as server:
        server.ehlo()
        if cfg["smtp_use_tls"]:
            server.starttls(context=context)
            server.ehlo()
        if cfg["smtp_username"] and password:
            server.login(cfg["smtp_username"], password)
        server.send_message(msg)


def send_participant_credentials_email(
    *,
    participant_name: str,
    participant_email: str,
    password: str,
) -> dict[str, Any]:
    """Attempt to deliver the welcome credentials email; never raises on delivery error."""
    cfg = _mail_config()
    subject, body = build_participant_credentials_email(
        participant_name=participant_name,
        participant_email=participant_email,
        password=password,
        login_url=cfg["public_url"],
    )

    if cfg["resend_api_key"] and cfg["smtp_from_email"]:
        try:
            _send_via_resend(cfg, to_email=participant_email, subject=subject, body=body)
            return {"sent": True, "status": "sent", "provider": "resend", "subject": subject, "body": body, "error": ""}
        except (urllib.error.URLError, OSError, RuntimeError) as exc:
            return {"sent": False, "status": "failed", "provider": "resend", "subject": subject, "body": body, "error": str(exc)}

    if cfg["smtp_host"] and cfg["smtp_from_email"]:
        try:
            _send_via_smtp(cfg, to_email=participant_email, subject=subject, body=body)
            return {"sent": True, "status": "sent", "provider": "smtp", "subject": subject, "body": body, "error": ""}
        except (smtplib.SMTPException, OSError, ValueError) as exc:
            err_msg = str(exc)
            if cfg["smtp_host"].lower().endswith("gmail.com") and (
                isinstance(exc, (smtplib.SMTPAuthenticationError, smtplib.SMTPServerDisconnected))
                or "535" in err_msg
            ):
                err_msg = (
                    f"{err_msg} — Gmail requires a 16-character Google App Password "
                    "(Account Security -> 2-Step Verification -> App passwords), not your regular Gmail password."
                )
            return {"sent": False, "status": "failed", "provider": "smtp", "subject": subject, "body": body, "error": err_msg}

    return {
        "sent": False,
        "status": "not_configured",
        "provider": "none",
        "subject": subject,
        "body": body,
        "error": "Email server is not configured (set COOKIES_SMTP_HOST, COOKIES_SMTP_USERNAME, COOKIES_SMTP_PASSWORD).",
    }
