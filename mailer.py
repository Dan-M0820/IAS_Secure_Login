"""Email sending. Real SMTP when configured; prints to the terminal in development only."""
import json
import os
import smtplib
import urllib.request
from email.message import EmailMessage


def is_configured() -> bool:
    return bool(os.environ.get("BREVO_API_KEY") or os.environ.get("SMTP_HOST"))


def _send_brevo(to: str, subject: str, body: str) -> None:
    """Send over HTTPS (port 443) - works on hosts that block SMTP ports, e.g. Render free tier."""
    sender = os.environ.get("MAIL_FROM") or os.environ.get("SMTP_USER", "")
    payload = {"sender": {"name": os.environ.get("MAIL_FROM_NAME", "IAS Secure Login"), "email": sender},
               "to": [{"email": to}], "subject": subject, "textContent": body}
    req = urllib.request.Request(
        "https://api.brevo.com/v3/smtp/email", data=json.dumps(payload).encode(), method="POST",
        headers={"api-key": os.environ["BREVO_API_KEY"], "content-type": "application/json",
                 "accept": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        if resp.status >= 300:
            raise RuntimeError(f"Brevo API returned {resp.status}")


def send_email(to: str, subject: str, body: str) -> None:
    if os.environ.get("BREVO_API_KEY"):
        return _send_brevo(to, subject, body)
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
