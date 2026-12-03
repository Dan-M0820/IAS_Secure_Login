import os, re, tempfile, unittest
from auth_service import (AuthService, MAX_ATTEMPTS, LOCKOUT_SECONDS, OTP_TTL, SESSION_IDLE_SECONDS,
                          RESET_TTL, OTP_RESEND_COOLDOWN)
from security import check_password_strength
from app import create_app

GOOD = "Tr1cky!Horse#Battery"
NEW = "Another#Strong9Phrase"


class Clock:
    t = 1_000_000.0
    def __call__(self): return self.t


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.clock, self.outbox = Clock(), []
        self.svc = AuthService(os.path.join(self.dir.name, "t.db"),
                               lambda to, sub, body: self.outbox.append((to, sub, body)), clock=self.clock)
    def tearDown(self): self.dir.cleanup()
    def raw(self):
        with open(self.svc.db_path, "rb") as f: return f.read()
    def otp(self): return re.search(r"code is: (\d{6})", self.outbox[-1][2]).group(1)
    def link_token(self): return re.search(r"/reset/(\S+)", self.outbox[-1][2]).group(1)
    def user(self, name="alice"):
        self.assertTrue(self.svc.register(name, f"{name}@example.com", GOOD, GOOD).ok)
    def full_login(self, name="alice"):
        self.assertTrue(self.svc.login_password(name, GOOD).ok)
        r = self.svc.verify_login_otp(name, self.otp()); self.assertTrue(r.ok); return r.data


class ServiceTests(Base):
    def test_strength(self):
        self.assertEqual(check_password_strength("abc")["label"], "Very Weak")
        self.assertFalse(check_password_strength("password123")["acceptable"])
        self.assertFalse(check_password_strength("alicealice!A1xyz", "alice")["acceptable"])
        self.assertTrue(check_password_strength(GOOD)["acceptable"])

    def test_register_rules(self):
        self.assertFalse(self.svc.register("bob", "b@x.com", "weak", "weak").ok)
        self.assertFalse(self.svc.register("bob", "b@x.com", GOOD, GOOD + "x").ok)
        self.user(); self.assertFalse(self.svc.register("alice", "o@x.com", GOOD, GOOD).ok)

    def test_no_plaintext_and_no_otp_at_register(self):
        self.user()
        self.assertNotIn(GOOD.encode(), self.raw())
        self.assertEqual(self.outbox, [])            # nothing emailed until login

    def test_otp_login_flow(self):
        self.user()
        self.assertFalse(self.svc.login_password("alice", "nope").ok)
        tok = self.full_login()
        self.assertEqual(self.svc.session_user(tok), "alice")
        self.assertEqual(self.svc.get_user("alice")["email_verified"], 1)
        self.svc.logout(tok); self.assertIsNone(self.svc.session_user(tok))

    def test_wrong_otp_and_exhaustion(self):
        self.user(); self.svc.login_password("alice", GOOD)
        real = self.otp(); bad = "000000" if real != "000000" else "111111"
        for _ in range(4): self.assertFalse(self.svc.verify_login_otp("alice", bad).ok)
        r = self.svc.verify_login_otp("alice", bad)
        self.assertEqual(r.data, "RESTART")
        self.assertFalse(self.svc.verify_login_otp("alice", real).ok)   # code now dead

    def test_otp_expiry_and_resend_cooldown(self):
        self.user(); self.svc.login_password("alice", GOOD); old = self.otp()
        self.assertFalse(self.svc.resend_otp("alice").ok)
        self.clock.t += OTP_TTL + 1
        self.assertFalse(self.svc.verify_login_otp("alice", old).ok)
        self.assertTrue(self.svc.resend_otp("alice").ok)
        self.assertTrue(self.svc.verify_login_otp("alice", self.otp()).ok)

    def test_lockout_persists(self):
        self.user()
        for _ in range(MAX_ATTEMPTS): self.svc.login_password("alice", "wrong")
        self.assertFalse(self.svc.login_password("alice", GOOD).ok)
        svc2 = AuthService(self.svc.db_path, self.svc.mailer, clock=self.clock)
        self.assertFalse(svc2.login_password("alice", GOOD).ok)
        self.clock.t += LOCKOUT_SECONDS + 1
        self.assertTrue(svc2.login_password("alice", GOOD).ok)

    def test_enumeration_and_sqli(self):
        m = {self.svc.login_password("ghost", "x").message.split(" (")[0]}
        self.assertEqual(m, {"Invalid username or password."})
        self.user()
        self.assertFalse(self.svc.login_password("alice' OR '1'='1' --", "x").ok)
        self.assertFalse(self.svc.login_password("alice", "' OR '1'='1").ok)

    def test_session_idle(self):
        self.user(); tok = self.full_login()
        self.clock.t += SESSION_IDLE_SECONDS + 1
        self.assertIsNone(self.svc.session_user(tok))

    def test_reset_flow(self):
        self.user(); tok = self.full_login()
        n = len(self.outbox)
        self.assertTrue(self.svc.request_password_reset("nobody@x.com").ok)
        self.assertEqual(len(self.outbox), n)                           # no email, same reply
        self.svc.request_password_reset("alice@example.com"); t = self.link_token()
        self.assertFalse(self.svc.reset_password(t, "weak", "weak").ok)
        self.assertTrue(self.svc.reset_password(t, NEW, NEW).ok)
        self.assertIsNone(self.svc.session_user(tok))                   # signed out everywhere
        self.assertFalse(self.svc.reset_password(t, NEW, NEW).ok)       # single use
        self.assertFalse(self.svc.login_password("alice", GOOD).ok)
        self.clock.t += 61
        self.assertTrue(self.svc.login_password("alice", NEW).ok)

    def test_reset_link_expiry(self):
        self.user(); self.svc.request_password_reset("alice@example.com"); t = self.link_token()
        self.clock.t += RESET_TTL + 1
        self.assertFalse(self.svc.reset_password(t, NEW, NEW).ok)

    def test_mail_failure_handled(self):
        def boom(*a): raise OSError("smtp down")
        svc = AuthService(os.path.join(self.dir.name, "m.db"), boom, clock=self.clock)
        svc.register("carl", "c@x.com", GOOD, GOOD)
        self.assertFalse(svc.login_password("carl", GOOD).ok)


class WebTests(Base):
    def setUp(self):
        super().setUp()
        self.app = create_app(os.path.join(self.dir.name, "w.db"),
                              mailer=lambda to, s, b: self.outbox.append((to, s, b)), test_config={"TESTING": True})
        self.c = self.app.test_client()
    def csrf(self, path):
        html = self.c.get(path).get_data(as_text=True)
        return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)
    def post(self, path, data, get_from=None):
        data["csrf_token"] = self.csrf(get_from or path)
        return self.c.post(path, data=data, follow_redirects=True)

    def test_csrf_required(self):
        self.assertEqual(self.c.post("/login", data={"username": "a", "password": "b"}).status_code, 400)

    def test_dashboard_requires_login(self):
        r = self.c.get("/dashboard", follow_redirects=True)
        self.assertIn("Please log in", r.get_data(as_text=True))

    def test_full_web_flow(self):
        r = self.post("/register", {"username": "dana", "email": "d@x.com", "password": GOOD, "confirm": GOOD})
        self.assertIn("Account created", r.get_data(as_text=True))
        r = self.post("/login", {"username": "dana", "password": GOOD})
        self.assertIn("Check your email", r.get_data(as_text=True))
        self.assertEqual(self.c.get("/dashboard").status_code, 302)     # password alone is not enough
        r = self.post("/verify", {"code": self.otp()})
        page = r.get_data(as_text=True)
        self.assertIn("Signed in as <b>dana</b>", page); self.assertIn("Sign out", page)
        r = self.post("/logout", {}, get_from="/dashboard")
        self.assertIn("signed out", r.get_data(as_text=True))
        self.assertEqual(self.c.get("/dashboard").status_code, 302)

    def test_headers(self):
        r = self.c.get("/login")
        self.assertIn("frame-ancestors 'none'", r.headers["Content-Security-Policy"])
        self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")

    def test_reset_via_web(self):
        self.post("/register", {"username": "erin", "email": "erin@example.com", "password": GOOD, "confirm": GOOD})
        self.post("/forgot", {"email": "erin@example.com"})
        t = self.link_token()
        r = self.post(f"/reset/{t}", {"password": NEW, "confirm": NEW})
        self.assertIn("Password updated", r.get_data(as_text=True))
        self.assertIn("invalid or has expired", self.c.get(f"/reset/{t}", follow_redirects=True).get_data(as_text=True))

    def test_xss_escaped(self):
        self.post("/register", {"username": "<script>", "email": "x@x.com", "password": GOOD, "confirm": GOOD})
        self.assertNotIn("<script>alert", self.c.get("/login").get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
