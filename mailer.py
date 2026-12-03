"""Email sending. Real SMTP when configured; prints to the terminal in development only."""
import os
import smtplib
from email.message import EmailMessage


def is_configured() -> bool:
    return bool(os.environ.get("SMTP_HOST"))


def send_email(to: str, subject: str, body: str) -> None:
    host = os.environ.get("SMTP_HOST")
    if not host:  # development fallback (app.py refuses to start in production without SMTP)
        print(f"\n===== DEV EMAIL (SMTP not configured) =====\nTo: {to}\nSubject: {subject}\n\n{body}\n===========================================\n")
        return
    port = int(os.environ.get("SMTP_PORT", "587"))
    user = os.environ.get("SMTP_USER", "")
    password = os.environ.get("SMTP_PASSWORD", "")
    msg = EmailMessage()
    msg["From"] = os.environ.get("MAIL_FROM", user)
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)
    if port == 465:
        server = smtplib.SMTP_SSL(host, port, timeout=15)
    else:
        server = smtplib.SMTP(host, port, timeout=15)
        server.starttls()
    with server:
        if user:
            server.login(user, password)
        server.send_message(msg)
