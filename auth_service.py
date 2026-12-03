"""Authentication logic: registration, password + email-OTP login, lockout,
password-reset links, DB-backed sessions and audit logging (parameterized SQL only)."""
import hmac
import re
import secrets
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass

from security import check_password_strength, hash_code, hash_password, verify_password

MAX_ATTEMPTS = 5             # failed logins before lockout
LOCKOUT_SECONDS = 300        # 5 minutes
OTP_TTL = 300                # login OTP valid 5 minutes
MAX_OTP_TRIES = 5
OTP_RESEND_COOLDOWN = 60
RESET_TTL = 1800             # reset link valid 30 minutes
RESET_COOLDOWN = 60
SESSION_IDLE_SECONDS = 900   # 15 minutes
USERNAME_RE = re.compile(r"^[a-z0-9_]{3,20}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
GENERIC_LOGIN_ERROR = "Invalid username or password."


@dataclass
class Result:
    ok: bool
    message: str
    data: str | None = None


class AuthService:
    def __init__(self, db_path, mailer, base_url="http://127.0.0.1:5000", clock=time.time):
        self.db_path, self.mailer, self.base_url, self.now = db_path, mailer, base_url.rstrip("/"), clock
        self.init_db()

    # ---------- database ----------
    def _conn(self):
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def init_db(self):
        with closing(self._conn()) as conn, conn:
            conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash BLOB NOT NULL,
                salt BLOB NOT NULL,
                email_verified INTEGER NOT NULL DEFAULT 0,
                otp_hash TEXT, otp_expires REAL, otp_tries INTEGER NOT NULL DEFAULT 0,
                otp_sent_at REAL NOT NULL DEFAULT 0,
                created_at REAL NOT NULL,
                last_login REAL
            );
            CREATE TABLE IF NOT EXISTS login_attempts (
                username TEXT PRIMARY KEY, failed INTEGER NOT NULL DEFAULT 0,
                locked_until REAL NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS reset_tokens (
                token_hash TEXT PRIMARY KEY, username TEXT NOT NULL,
                created REAL NOT NULL, expires REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY, username TEXT NOT NULL,
                created REAL NOT NULL, last_seen REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL,
                username TEXT, event TEXT NOT NULL, detail TEXT
            );
            """)

    def log(self, username, event, detail=""):
        with closing(self._conn()) as conn, conn:
            conn.execute("INSERT INTO audit_log (ts,username,event,detail) VALUES (?,?,?,?)",
                         (self.now(), username, event, detail))

    def get_audit_log(self, username=None, limit=20):
        with closing(self._conn()) as conn:
            if username:
                return conn.execute("SELECT * FROM audit_log WHERE username=? ORDER BY id DESC LIMIT ?",
                                    (username, limit)).fetchall()
            return conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()

    def get_user(self, username):
        with closing(self._conn()) as conn:
            return conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()

    def _mail(self, to, subject, body) -> bool:
        try:
            self.mailer(to, subject, body)
            return True
        except Exception as exc:  # network/SMTP failure must not crash the app
            print(f"MAIL_ERROR sending to {to}: {type(exc).__name__}: {exc}", flush=True)  # visible in host logs
            self.log("-", "MAIL_ERROR", type(exc).__name__)
            return False

    # ---------- registration ----------
    def register(self, username, email, password, confirm) -> Result:
        username, email = username.strip().lower(), email.strip().lower()
        if not USERNAME_RE.match(username):
            return Result(False, "Username must be 3-20 characters: letters, numbers, underscore.")
        if not EMAIL_RE.match(email):
            return Result(False, "Please enter a valid email address.")
        if password != confirm:
            return Result(False, "Passwords do not match.")
        if not check_password_strength(password, username, email)["acceptable"]:
            return Result(False, "Password is too weak. Meet every requirement shown.")
        pwd_hash, salt = hash_password(password)
        try:
            with closing(self._conn()) as conn, conn:
                conn.execute("INSERT INTO users (username,email,password_hash,salt,created_at) "
                             "VALUES (?,?,?,?,?)", (username, email, pwd_hash, salt, self.now()))
        except sqlite3.IntegrityError:
            self.log(username, "REGISTER_FAILED", "duplicate")
            return Result(False, "That username or email is already registered.")
        self.log(username, "REGISTER")
        return Result(True, "Account created. Log in - we'll email you a one-time code to verify your email.")

    # ---------- login: step 1 password ----------
    def _lock_remaining(self, username) -> int:
        with closing(self._conn()) as conn:
            row = conn.execute("SELECT locked_until FROM login_attempts WHERE username=?", (username,)).fetchone()
        return int(row["locked_until"] - self.now()) + 1 if row and row["locked_until"] > self.now() else 0

    def _record_failure(self, username) -> int:
        with closing(self._conn()) as conn, conn:
            row = conn.execute("SELECT failed, locked_until FROM login_attempts WHERE username=?",
                               (username,)).fetchone()
            expired = row is not None and row["locked_until"] and row["locked_until"] <= self.now()
            failed = 1 if row is None or expired else row["failed"] + 1
            locked_until = self.now() + LOCKOUT_SECONDS if failed >= MAX_ATTEMPTS else 0
            conn.execute("INSERT INTO login_attempts (username,failed,locked_until) VALUES (?,?,?) "
                         "ON CONFLICT(username) DO UPDATE SET failed=excluded.failed, "
                         "locked_until=excluded.locked_until", (username, failed, locked_until))
        if locked_until:
            self.log(username, "ACCOUNT_LOCKED", f"{MAX_ATTEMPTS} failed attempts")
        return failed

    def login_password(self, username, password) -> Result:
        """Step 1. On success an OTP is emailed; caller must then call verify_login_otp."""
        username = username.strip().lower()
        wait = self._lock_remaining(username)
        if wait:
            self.log(username, "LOGIN_BLOCKED", "locked out")
            return Result(False, f"Too many failed attempts. Try again in {wait // 60}m {wait % 60}s.", "LOCKED")
        u = self.get_user(username)
        if u is None:
            hash_password(password, b"\x00" * 16)   # equal work: timing/enumeration defence
            ok = False
        else:
            ok = verify_password(password, u["password_hash"], u["salt"])
        if not ok:
            failed = self._record_failure(username)
            self.log(username, "LOGIN_FAILED")
            left = MAX_ATTEMPTS - failed
            if left <= 0:
                return Result(False, f"Account locked for {LOCKOUT_SECONDS // 60} minutes.", "LOCKED")
            return Result(False, f"{GENERIC_LOGIN_ERROR} ({left} attempt(s) left)")
        res = self._issue_otp(u, force=True)
        if not res.ok:
            return res
        self.log(username, "PASSWORD_OK", "OTP sent")
        return Result(True, "Password correct. We emailed you a 6-digit code.")

    def _issue_otp(self, u, force=False) -> Result:
        wait = int(u["otp_sent_at"] + OTP_RESEND_COOLDOWN - self.now()) + 1
        if not force and wait > 0:
            return Result(False, f"Please wait {wait}s before requesting another code.")
        code = f"{secrets.randbelow(1_000_000):06d}"
        with closing(self._conn()) as conn, conn:
            conn.execute("UPDATE users SET otp_hash=?, otp_expires=?, otp_tries=0, otp_sent_at=? WHERE username=?",
                         (hash_code(code), self.now() + OTP_TTL, self.now(), u["username"]))
        body = (f"Hello {u['username']},\n\nYour one-time login code is: {code}\n\n"
                f"It expires in {OTP_TTL // 60} minutes. If you did not try to log in, "
                f"change your password immediately.\n")
        if not self._mail(u["email"], "Your login verification code", body):
            return Result(False, "Could not send the email. Please try again later.")
        return Result(True, "Code sent.")

    def resend_otp(self, username) -> Result:
        u = self.get_user(username)
        if u is None:
            return Result(False, "Please log in again.")
        res = self._issue_otp(u)
        if res.ok:
            self.log(username, "OTP_RESENT")
            return Result(True, "A new code was emailed to you.")
        return res

    # ---------- login: step 2 OTP ----------
    def verify_login_otp(self, username, code) -> Result:
        username, code = username.strip().lower(), code.strip()
        outcome = None
        with closing(self._conn()) as conn, conn:
            u = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            if u is None or not u["otp_hash"]:
                return Result(False, "Code not found. Please log in again.", "RESTART")
            if self.now() > (u["otp_expires"] or 0):
                return Result(False, "Code expired. Request a new one.")
            if hmac.compare_digest(hash_code(code), u["otp_hash"]):
                conn.execute("UPDATE users SET otp_hash=NULL, otp_expires=NULL, otp_tries=0, "
                             "email_verified=1, last_login=? WHERE username=?", (self.now(), username))
                conn.execute("DELETE FROM login_attempts WHERE username=?", (username,))
                outcome = "ok"
            elif u["otp_tries"] + 1 >= MAX_OTP_TRIES:
                conn.execute("UPDATE users SET otp_hash=NULL, otp_tries=0 WHERE username=?", (username,))
                outcome = "exhausted"
            else:
                conn.execute("UPDATE users SET otp_tries=otp_tries+1 WHERE username=?", (username,))
                outcome = "wrong"
        if outcome == "ok":
            token = secrets.token_urlsafe(32)
            with closing(self._conn()) as conn, conn:
                conn.execute("INSERT INTO sessions (token_hash,username,created,last_seen) VALUES (?,?,?,?)",
                             (hash_code(token), username, self.now(), self.now()))
            self.log(username, "LOGIN_OK", "OTP verified")
            return Result(True, "Logged in.", token)
        if outcome == "exhausted":
            self._record_failure(username)
            self.log(username, "OTP_EXHAUSTED")
            return Result(False, "Too many wrong codes. Please log in again.", "RESTART")
        self.log(username, "OTP_FAILED")
        return Result(False, "Incorrect code.")

    # ---------- sessions ----------
    def session_user(self, token):
        if not token:
            return None
        h = hash_code(token)
        with closing(self._conn()) as conn, conn:
            row = conn.execute("SELECT username,last_seen FROM sessions WHERE token_hash=?", (h,)).fetchone()
            if not row:
                return None
            if self.now() - row["last_seen"] > SESSION_IDLE_SECONDS:
                conn.execute("DELETE FROM sessions WHERE token_hash=?", (h,))
                expired = row["username"]
            else:
                conn.execute("UPDATE sessions SET last_seen=? WHERE token_hash=?", (self.now(), h))
                return row["username"]
        self.log(expired, "SESSION_EXPIRED")
        return None

    def logout(self, token):
        user = self.session_user(token)
        with closing(self._conn()) as conn, conn:
            conn.execute("DELETE FROM sessions WHERE token_hash=?", (hash_code(token or ""),))
        if user:
            self.log(user, "LOGOUT")

    # ---------- password reset by emailed link ----------
    def request_password_reset(self, email) -> Result:
        """Always returns the same message (no account enumeration)."""
        generic = Result(True, "If that email is registered, a password-reset link has been sent.")
        email = email.strip().lower()
        with closing(self._conn()) as conn:
            u = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
            last = conn.execute("SELECT MAX(created) AS c FROM reset_tokens WHERE username=?",
                                (u["username"],)).fetchone()["c"] if u else None
        if u is None or (last and self.now() - last < RESET_COOLDOWN):
            return generic
        token = secrets.token_urlsafe(32)
        with closing(self._conn()) as conn, conn:
            conn.execute("DELETE FROM reset_tokens WHERE username=?", (u["username"],))
            conn.execute("INSERT INTO reset_tokens VALUES (?,?,?,?)",
                         (hash_code(token), u["username"], self.now(), self.now() + RESET_TTL))
        body = (f"Hello {u['username']},\n\nUse this link to set a new password "
                f"(valid {RESET_TTL // 60} minutes, one use):\n\n{self.base_url}/reset/{token}\n\n"
                f"If you did not request this, ignore this email.\n")
        self._mail(u["email"], "Reset your password", body)
        self.log(u["username"], "RESET_REQUESTED")
        return generic

    def reset_token_user(self, token):
        with closing(self._conn()) as conn:
            row = conn.execute("SELECT username FROM reset_tokens WHERE token_hash=? AND expires>?",
                               (hash_code(token), self.now())).fetchone()
        return row["username"] if row else None

    def reset_password(self, token, password, confirm) -> Result:
        username = self.reset_token_user(token)
        if not username:
            return Result(False, "This reset link is invalid or has expired.", "BADTOKEN")
        if password != confirm:
            return Result(False, "Passwords do not match.")
        u = self.get_user(username)
        if not check_password_strength(password, username, u["email"])["acceptable"]:
            return Result(False, "Password is too weak. Meet every requirement shown.")
        pwd_hash, salt = hash_password(password)
        with closing(self._conn()) as conn, conn:
            conn.execute("UPDATE users SET password_hash=?, salt=?, email_verified=1 WHERE username=?",
                         (pwd_hash, salt, username))
            conn.execute("DELETE FROM reset_tokens WHERE username=?", (username,))
            conn.execute("DELETE FROM sessions WHERE username=?", (username,))   # sign out everywhere
            conn.execute("DELETE FROM login_attempts WHERE username=?", (username,))
        self.log(username, "PASSWORD_CHANGED", "via reset link")
        return Result(True, "Password updated. Please log in.")
