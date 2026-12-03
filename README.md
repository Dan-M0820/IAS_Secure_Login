# IAS 101 - Secure Login System (Python / Flask / SQLite)

## What changed from the first version
- Registration no longer asks for a verification code. Instead **login is two-step**: password, then a **real one-time code emailed to the user**. The first successful code also marks the email as verified.
- **Forgot password / change password** works through an emailed one-time link (30 min, single use).
- After login there is a **dashboard** with "Signed in as <username>", a **Sign out** button, account details and recent security activity.
- It is now a web app, so it can be deployed.

## 1. Run locally in VS Code
1. Install Python 3.10+ (Windows: tick "Add Python to PATH"). Install the **Python** extension in VS Code.
2. File > Open Folder > `IAS_Secure_Login`.
3. Terminal (Ctrl+`):
   ```
   python -m venv .venv
   .venv\Scripts\activate          (Mac/Linux: source .venv/bin/activate)
   pip install -r requirements.txt
   python app.py
   ```
4. Open http://127.0.0.1:5000
5. Tests: `python -m unittest -v`

With no SMTP settings, emails are **printed in the VS Code terminal** (development only), so you can test the whole flow without sending mail.

## 2. Send REAL emails (OTP + reset link)
Using a Gmail account as the sender:
1. Turn on 2-Step Verification: https://myaccount.google.com/security
2. Create an **App Password**: https://myaccount.google.com/apppasswords (16 characters; your normal password will not work).
3. Set these environment variables (PowerShell example):
   ```
   $env:SMTP_HOST="smtp.gmail.com"; $env:SMTP_PORT="587"
   $env:SMTP_USER="you@gmail.com"; $env:SMTP_PASSWORD="your-app-password"; $env:MAIL_FROM="you@gmail.com"
   python app.py
   ```
   (Mac/Linux: `export SMTP_HOST=...` etc.) Any SMTP provider works: Brevo, SendGrid, Mailgun, Amazon SES. For a public site, a transactional provider is better than Gmail (Gmail caps at about 500 mails/day).

## 2b. Email on Render's free tier (SMTP is blocked there) - use Brevo's HTTPS API
Render free web services block SMTP ports 25/465/587, so Gmail SMTP will not work there. Use Brevo (free, 300 emails/day, no domain needed):
1. Sign up at https://www.brevo.com and confirm your email.
2. Senders & IP > Senders > **Add a sender**: use your own email and click the verification link Brevo emails you.
3. SMTP & API > **API Keys** > Generate a key (starts with `xkeysib-`).
4. In Render > Environment set `BREVO_API_KEY` = that key and `MAIL_FROM` = the **verified sender email**. (You can remove the `SMTP_*` variables.)
5. Redeploy. If sending still fails, Render > Logs shows a line `MAIL_ERROR ...` with the exact reason.
Mail from a Gmail address may land in spam; check the spam folder when testing.

## 3. Deploy (example: Render.com)
1. Put the folder in a GitHub repo (`.env` and `*.db` are already git-ignored).
2. Render > New > Web Service > connect the repo.
   - Build command: `pip install -r requirements.txt`
   - Start command: `gunicorn wsgi:app`
3. Add environment variables:
   | Variable | Value |
   |---|---|
   | `APP_ENV` | `production` (forces HTTPS-only cookies + HSTS; app refuses to start without SECRET_KEY and SMTP) |
   | `SECRET_KEY` | long random string: `python -c "import secrets;print(secrets.token_hex(32))"` |
   | `APP_BASE_URL` | your public URL, e.g. `https://yourapp.onrender.com` (used in reset links) |
   | `TRUST_PROXY` | `1` (so rate limiting sees real client IPs) |
   | `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `MAIL_FROM` | from your mail provider |
   | `DATABASE_PATH` | `/var/data/secure_auth.db` (see below) |
4. **If deploy fails with `unable to open database file`:** the folder in `DATABASE_PATH` doesn't exist because no persistent disk is attached (disks need a paid Render plan). Either delete the `DATABASE_PATH` variable (data then resets on every restart/deploy) or attach a disk. The app now falls back automatically and prints a warning.
   **Database warning:** SQLite is a file. On hosts with an ephemeral disk (Render free tier, Heroku) it is wiped on every deploy/restart. Attach a **persistent disk** (Render: Disks, mount at `/var/data`) or move to PostgreSQL. SQLite is fine for a class project / low traffic.
5. Always serve over **HTTPS** (Render does this automatically).

## Security features (for your report)
| Concept | Implementation |
|---|---|
| Confidentiality | Salted scrypt password hashes; OTPs, reset tokens and session tokens stored only as SHA-256 hashes |
| Strong passwords | 12+ chars, mixed classes, entropy meter, common/sequence/username checks (client meter + server enforcement) |
| MFA | Emailed 6-digit OTP on every login: 5-minute expiry, 5 tries, 60 s resend cooldown |
| Brute-force defence | 5 failed logins = 5-minute lockout stored in DB; OTP exhaustion counts as a failure; per-IP request limit |
| Account recovery | Emailed single-use 30-min link; generic response (no account enumeration); reset signs out all sessions |
| Injection | Parameterized SQL everywhere; Jinja auto-escaping against XSS |
| CSRF | Per-session token on every POST |
| Session security | Random server-side sessions, 15-min idle timeout, HttpOnly + SameSite + Secure cookies, session reset on login (fixation) |
| Headers | CSP, X-Frame-Options, nosniff, no-referrer, no-store, HSTS in production |
| Timing / enumeration | Constant-time comparisons, dummy hash for unknown users, identical error text |
| Accountability | Audit log of all security events (user sees their own on the dashboard) |

## Known limitations
- Lockout by username lets someone deliberately lock another user out (DoS trade-off).
- Rate limiting is per process in memory (resets on restart; use Redis for multi-server).
- Small common-password list; no breached-password check (e.g. HaveIBeenPwned k-anonymity API).
- SQLite is not ideal for heavy concurrent traffic.

## Files
`app.py` routes and security headers - `auth_service.py` logic + DB - `security.py` hashing and strength - `mailer.py` SMTP - `templates/`, `static/` UI - `wsgi.py` + `Procfile` deployment - `test_auth.py` 18 tests
