"""Password-strength analysis and password hashing helpers (IAS fundamentals)."""
import hashlib
import hmac
import math
import re
import secrets

MIN_LENGTH = 12

# Tiny sample of the most common passwords (real systems use lists of millions).
COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456", "12345678", "123456789",
    "qwerty", "qwerty123", "abc123", "letmein", "welcome", "admin", "admin123",
    "iloveyou", "monkey", "dragon", "football", "baseball", "login", "passw0rd",
    "p@ssw0rd", "p@ssword", "welcome1", "changeme", "trustno1", "1q2w3e4r",
}

LABELS = ["Very Weak", "Weak", "Fair", "Strong", "Very Strong"]


def _has_sequence(pw: str, length: int = 4) -> bool:
    """True if pw contains an ascending/descending run such as 'abcd' or '4321'."""
    low = pw.lower()
    for i in range(len(low) - length + 1):
        chunk = low[i:i + length]
        codes = [ord(c) for c in chunk]
        diffs = {codes[j + 1] - codes[j] for j in range(length - 1)}
        if diffs == {1} or diffs == {-1}:
            return True
    return False


def check_password_strength(password: str, username: str = "", email: str = "") -> dict:
    """Return score (0-4), label, entropy (bits), per-rule checks and tips."""
    checks = {
        f"At least {MIN_LENGTH} characters": len(password) >= MIN_LENGTH,
        "Uppercase letter (A-Z)": bool(re.search(r"[A-Z]", password)),
        "Lowercase letter (a-z)": bool(re.search(r"[a-z]", password)),
        "Number (0-9)": bool(re.search(r"\d", password)),
        "Symbol (!@#$...)": bool(re.search(r"[^A-Za-z0-9]", password)),
    }

    pool = 0
    if re.search(r"[a-z]", password): pool += 26
    if re.search(r"[A-Z]", password): pool += 26
    if re.search(r"\d", password): pool += 10
    if re.search(r"[^A-Za-z0-9]", password): pool += 33
    entropy = len(password) * math.log2(pool) if pool else 0.0

    problems = []
    low = password.lower()
    if low in COMMON_PASSWORDS:
        problems.append("This is a very common password.")
        entropy = min(entropy, 10)
    user_part = username.strip().lower()
    mail_part = email.split("@")[0].strip().lower() if email else ""
    for part in (user_part, mail_part):
        if len(part) >= 3 and part in low:
            problems.append("Do not include your username or email name.")
            entropy *= 0.5
            break
    if re.search(r"(.)\1{2,}", password):
        problems.append("Avoid repeating the same character 3+ times.")
        entropy *= 0.7
    if _has_sequence(password):
        problems.append("Avoid sequences like 'abcd' or '1234'.")
        entropy *= 0.7

    if entropy < 28: score = 0
    elif entropy < 45: score = 1
    elif entropy < 60: score = 2
    elif entropy < 80: score = 3
    else: score = 4
    if not password: score = 0

    all_rules = all(checks.values())
    # A password only counts as acceptable if it meets every rule AND has no problems.
    acceptable = all_rules and not problems and score >= 3
    if not all_rules:
        score = min(score, 2)
    if problems:
        score = min(score, 1)

    return {
        "score": score,
        "label": LABELS[score],
        "entropy": round(entropy, 1),
        "checks": checks,
        "problems": problems,
        "acceptable": acceptable,
    }


def hash_password(password: str, salt: bytes | None = None) -> tuple[bytes, bytes]:
    """Salted scrypt (memory-hard KDF). Returns (hash, salt)."""
    if salt is None:
        salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"), salt=salt,
        n=16384, r=8, p=1, maxmem=32 * 1024 * 1024, dklen=64,
    )
    return digest, salt


def verify_password(password: str, stored_hash: bytes, salt: bytes) -> bool:
    candidate, _ = hash_password(password, salt)
    return hmac.compare_digest(candidate, stored_hash)  # constant-time compare


def hash_code(code: str) -> str:
    """One-way hash for short-lived verification codes (never stored in plaintext)."""
    return hashlib.sha256(code.encode("utf-8")).hexdigest()
