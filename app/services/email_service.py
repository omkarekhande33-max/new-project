"""Direct email delivery helpers for participant credential notifications.

Supports HTTPS transports (Google Apps Script webhook, Brevo API, Resend API)
for platforms like Render Free Tier that block outbound SMTP ports 25/465/587,
plus IPv4-enforced SMTP TLS/SSL with automatic port fallback.
"""

from __future__ import annotations

import errno
import json
import os
import smtplib
import socket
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
    brevo_key = (os.getenv("COOKIES_BREVO_API_KEY") or os.getenv("BREVO_API_KEY") or settings.brevo_api_key).strip()
    webhook_url = (os.getenv("COOKIES_MAIL_WEBHOOK_URL") or settings.mail_webhook_url).strip()
    webhook_secret = (os.getenv("COOKIES_MAIL_WEBHOOK_SECRET") or settings.mail_webhook_secret).strip()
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
        "brevo_api_key": brevo_key,
        "mail_webhook_url": webhook_url,
        "mail_webhook_secret": webhook_secret,
        "public_url": public_url,
    }


def is_email_configured() -> bool:
    """Return True if an HTTPS mail transport or SMTP credentials are configured."""
    cfg = _mail_config()
    if cfg["mail_webhook_url"]:
        return True
    if cfg["brevo_api_key"] and cfg["smtp_from_email"]:
        return True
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


def _post_json(url: str, payload: dict[str, Any], headers: dict[str, str] | None = None) -> bytes:
    merged_headers = {
        "Content-Type": "application/json",
        "User-Agent": "cookies-ctf/1.0",
    }
    if headers:
        merged_headers.update(headers)
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=merged_headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        if resp.status >= 400:
            raise RuntimeError(f"Email API returned HTTP {resp.status}")
        return resp.read()


def _send_via_webhook(cfg: dict[str, Any], *, to_email: str, subject: str, body: str) -> None:
    payload: dict[str, Any] = {
        "to": to_email,
        "subject": subject,
        "text": body,
        "from_name": cfg["smtp_from_name"],
        "from_email": cfg["smtp_from_email"],
    }
    if cfg["mail_webhook_secret"]:
        payload["secret"] = cfg["mail_webhook_secret"]
    raw = _post_json(cfg["mail_webhook_url"], payload)
    if raw:
        try:
            parsed = json.loads(raw.decode("utf-8"))
            if isinstance(parsed, dict) and parsed.get("ok") is False:
                raise RuntimeError(str(parsed.get("error") or "Webhook returned failure"))
        except ValueError:
            pass


def _send_via_brevo(cfg: dict[str, Any], *, to_email: str, subject: str, body: str) -> None:
    _post_json(
        "https://api.brevo.com/v3/smtp/email",
        {
            "sender": {"name": cfg["smtp_from_name"], "email": cfg["smtp_from_email"]},
            "to": [{"email": to_email}],
            "subject": subject,
            "textContent": body,
        },
        headers={"api-key": cfg["brevo_api_key"]},
    )


def _send_via_resend(cfg: dict[str, Any], *, to_email: str, subject: str, body: str) -> None:
    _post_json(
        "https://api.resend.com/emails",
        {
            "from": f"{cfg['smtp_from_name']} <{cfg['smtp_from_email']}>",
            "to": [to_email],
            "subject": subject,
            "text": body,
        },
        headers={"Authorization": f"Bearer {cfg['resend_api_key']}"},
    )


def _connect_ipv4_socket(host: str, port: int, timeout: float) -> socket.socket:
    """Resolve and connect exclusively over IPv4 to avoid IPv6 ENETUNREACH in containers."""
    infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    last_err: OSError | None = None
    for family, socktype, proto, _canon, sockaddr in infos:
        sock: socket.socket | None = None
        try:
            sock = socket.socket(family, socktype, proto)
            sock.settimeout(timeout)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_err = exc
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    if last_err is not None:
        raise last_err
    raise OSError(f"No IPv4 address resolved for {host}:{port}")


_ORIG_SMTP = smtplib.SMTP
_ORIG_SMTP_SSL = smtplib.SMTP_SSL


class _IPv4SMTP(smtplib.SMTP):
    def _get_socket(self, host: str, port: int, timeout: float | None) -> socket.socket:  # type: ignore[override]
        return _connect_ipv4_socket(host, port, timeout or 12)


class _IPv4SMTP_SSL(smtplib.SMTP_SSL):
    def _get_socket(self, host: str, port: int, timeout: float | None) -> socket.socket:  # type: ignore[override]
        sock = _connect_ipv4_socket(host, port, timeout or 12)
        return self.context.wrap_socket(sock, server_hostname=getattr(self, "_host", None) or host)


def _send_via_smtp_port(
    cfg: dict[str, Any],
    *,
    port: int,
    use_ssl: bool,
    password: str,
    msg: EmailMessage,
) -> None:
    context = ssl.create_default_context()
    if use_ssl:
        ssl_cls = _IPv4SMTP_SSL if smtplib.SMTP_SSL is _ORIG_SMTP_SSL else smtplib.SMTP_SSL
        with ssl_cls(cfg["smtp_host"], port, timeout=12, context=context) as server:
            if cfg["smtp_username"] and password:
                server.login(cfg["smtp_username"], password)
            server.send_message(msg)
        return

    smtp_cls = _IPv4SMTP if smtplib.SMTP is _ORIG_SMTP else smtplib.SMTP
    with smtp_cls(cfg["smtp_host"], port, timeout=12) as server:
        server.ehlo()
        if cfg["smtp_use_tls"]:
            server.starttls(context=context)
            server.ehlo()
        if cfg["smtp_username"] and password:
            server.login(cfg["smtp_username"], password)
        server.send_message(msg)


def _send_via_smtp(cfg: dict[str, Any], *, to_email: str, subject: str, body: str) -> None:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = f"{cfg['smtp_from_name']} <{cfg['smtp_from_email']}>"
    msg["To"] = to_email
    msg.set_content(body, subtype="plain", charset="utf-8")

    port = int(cfg["smtp_port"])
    password = cfg["smtp_password"]
    if cfg["smtp_host"].lower().endswith("gmail.com") and len(password.replace(" ", "")) == 16:
        password = password.replace(" ", "")

    if port == 465:
        _send_via_smtp_port(cfg, port=465, use_ssl=True, password=password, msg=msg)
        return

    try:
        _send_via_smtp_port(cfg, port=port, use_ssl=False, password=password, msg=msg)
    except OSError as exc:
        if port == 587 and getattr(exc, "errno", None) in {errno.ENETUNREACH, errno.ETIMEDOUT, errno.ECONNREFUSED}:
            _send_via_smtp_port(cfg, port=465, use_ssl=True, password=password, msg=msg)
            return
        raise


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

    https_transports: list[tuple[str, Any]] = []
    if cfg["mail_webhook_url"]:
        https_transports.append(("webhook", lambda: _send_via_webhook(cfg, to_email=participant_email, subject=subject, body=body)))
    if cfg["brevo_api_key"] and cfg["smtp_from_email"]:
        https_transports.append(("brevo", lambda: _send_via_brevo(cfg, to_email=participant_email, subject=subject, body=body)))
    if cfg["resend_api_key"] and cfg["smtp_from_email"]:
        https_transports.append(("resend", lambda: _send_via_resend(cfg, to_email=participant_email, subject=subject, body=body)))

    for provider, sender in https_transports:
        try:
            sender()
            return {"sent": True, "status": "sent", "provider": provider, "subject": subject, "body": body, "error": ""}
        except (urllib.error.URLError, OSError, RuntimeError) as exc:
            return {"sent": False, "status": "failed", "provider": provider, "subject": subject, "body": body, "error": str(exc)}

    if cfg["smtp_host"] and cfg["smtp_from_email"]:
        try:
            _send_via_smtp(cfg, to_email=participant_email, subject=subject, body=body)
            return {"sent": True, "status": "sent", "provider": "smtp", "subject": subject, "body": body, "error": ""}
        except (smtplib.SMTPException, OSError, ValueError) as exc:
            err_msg = str(exc)
            if getattr(exc, "errno", None) == errno.ENETUNREACH or "Network is unreachable" in err_msg:
                err_msg = (
                    f"{err_msg} — Render Free Tier blocks outbound SMTP ports (25/465/587). "
                    "Set COOKIES_MAIL_WEBHOOK_URL (free Google Apps Script Gmail sender) or "
                    "COOKIES_BREVO_API_KEY / COOKIES_RESEND_API_KEY in Render Environment Variables to send over HTTPS."
                )
            elif cfg["smtp_host"].lower().endswith("gmail.com") and (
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
        "error": "Email server is not configured (set COOKIES_MAIL_WEBHOOK_URL, COOKIES_BREVO_API_KEY, COOKIES_RESEND_API_KEY, or SMTP env vars).",
    }
