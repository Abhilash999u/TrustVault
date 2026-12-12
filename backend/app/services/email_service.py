"""Safe SMTP email delivery helper for TrustVault password resets (Brevo compatible)."""

from email.message import EmailMessage
import logging
import smtplib
import ssl

from app.config import get_settings

logger = logging.getLogger(__name__)


def is_smtp_configured() -> bool:
    """Return True when required SMTP host and sender settings are present."""
    settings = get_settings()
    return bool(
        settings.smtp_host
        and settings.smtp_host.strip()
        and settings.smtp_from_email
        and settings.smtp_from_email.strip()
    )


def send_password_reset_email(recipient_email: str, reset_url: str) -> bool:
    """Send a password-reset email via configured SMTP with strict TLS verification.

    Compatible with Brevo SMTP relay (`smtp-relay.brevo.com`, port 587 STARTTLS or
    port 465 SSL/TLS). Returns True on delivery, False if SMTP is unconfigured or
    delivery fails. Never logs or returns reset tokens, reset URLs, or credentials.
    """
    settings = get_settings()
    if not is_smtp_configured():
        logger.warning(
            "Password reset email skipped: SMTP_HOST or SMTP_FROM_EMAIL is not configured."
        )
        return False

    smtp_host = (settings.smtp_host or "").strip()
    smtp_from = (settings.smtp_from_email or "").strip()
    smtp_user = settings.smtp_username.strip() if settings.smtp_username else None
    clean_recipient = recipient_email.strip()

    message = EmailMessage()
    message["Subject"] = f"{settings.app_name} — Password Reset Request"
    message["From"] = smtp_from
    message["To"] = clean_recipient
    message.set_content(
        f"You requested a password reset for your {settings.app_name} account.\n\n"
        f"Use the link below within {settings.password_reset_token_expire_minutes} minutes "
        "to choose a new password:\n\n"
        f"{reset_url}\n\n"
        "If you did not request this reset, you can safely ignore this email."
    )

    tls_context = ssl.create_default_context()

    try:
        if settings.smtp_use_ssl:
            with smtplib.SMTP_SSL(
                smtp_host,
                settings.smtp_port,
                timeout=10,
                context=tls_context,
            ) as smtp:
                smtp.ehlo()
                if smtp_user and settings.smtp_password is not None:
                    smtp.login(
                        smtp_user,
                        settings.smtp_password.get_secret_value(),
                    )
                smtp.send_message(message)
        else:
            with smtplib.SMTP(smtp_host, settings.smtp_port, timeout=10) as smtp:
                smtp.ehlo()
                if settings.smtp_use_tls:
                    smtp.starttls(context=tls_context)
                    smtp.ehlo()
                if smtp_user and settings.smtp_password is not None:
                    smtp.login(
                        smtp_user,
                        settings.smtp_password.get_secret_value(),
                    )
                smtp.send_message(message)
        return True
    except (smtplib.SMTPException, ssl.SSLError, OSError) as exc:
        logger.warning(
            "Password reset email delivery failed via SMTP (%s).",
            type(exc).__name__,
        )
        return False
