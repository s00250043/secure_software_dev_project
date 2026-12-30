import hashlib
import re
import secrets
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidTag
from app import create_app
from storage import IDLE, LIFETIME, Store, import_legacy


class PortalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.folder = Path(cls.temp.name)
        cls.secret = secrets.token_bytes(32)
        cls.store = Store(cls.folder / "db", cls.secret)
        cls.app = create_app(cls.store)
        cls.app.testing = True

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        with self.store.transaction() as db:
            for statement in ("DELETE FROM sessions", "DELETE FROM accounts",
                              "DELETE FROM budget", "DELETE FROM audit"):
                db.execute(statement)
        self.client = self.app.test_client()
        self.password = secrets.token_urlsafe(24)
        self.name = "Fern.27"
        self.address = "fern.27@example.edu"

    def get(self, route, client=None):
        return (client or self.client).get(route, base_url="https://localhost")

    def post(self, route, fields, client=None):
        client = client or self.client
        page = self.get("/" if route == "/logout" else route, client)
        cookie = client.get_cookie("__Host-rollbook")
        csrf = self.app.session_interface.get_signing_serializer(self.app).loads(cookie.value)["csrf"]
        self.assertEqual(page.status_code, 200)
        return client.post(route, base_url="https://localhost", data=dict(fields, csrf=csrf))

    def register(self, **overrides):
        fields = dict(username=self.name, email=self.address,
                      password=self.password, confirm_password=self.password)
        return self.post("/register", fields | overrides)

    def login(self, **overrides):
        return self.post("/login", dict(username=self.name, password=self.password) | overrides)

    def enroll(self):
        self.assertEqual(self.register().status_code, 303)
        self.assertEqual(self.login().status_code, 303)

    def test_round_trip_restart_and_storage(self):
        self.enroll()
        self.assertIn(self.address.encode(), self.get("/dashboard").data)
        reopened = Store(self.store.path, self.secret)
        with reopened.transaction() as db:
            row = db.execute("SELECT * FROM accounts").fetchone()
            self.assertTrue(row["verifier"].startswith("$argon2id$"))
            self.assertEqual(reopened.reveal(row["id"], "email", row["email"]), self.address)
        data = self.store.path.read_bytes()
        for value in (self.name, self.address, self.password):
            self.assertNotIn(value.encode(), data)

    def test_wrong_operator_secret_stops(self):
        with self.assertRaisesRegex(ValueError, "unlocked"):
            Store(self.store.path, secrets.token_bytes(32))

    def test_ciphertext_bound_to_field_and_owner(self):
        owner = "example"
        first = self.store.seal(owner, "email", self.address)
        second = self.store.seal(owner, "email", self.address)
        self.assertNotEqual(first[:12], second[:12])
        for uid, field, blob in [(owner, "username", first), ("different", "email", first),
                                 (owner, "email", first[:-1] + bytes([first[-1] ^ 1]))]:
            with self.assertRaises(InvalidTag):
                self.store.reveal(uid, field, blob)

    def test_profile_integrity_error_is_generic_and_logged(self):
        self.enroll()
        with self.store.transaction() as db:
            db.execute("UPDATE accounts SET email=username")
        response = self.get("/dashboard")
        self.assertEqual(response.status_code, 503)
        self.assertNotIn(self.address.encode(), response.data)
        with self.store.transaction() as db:
            self.assertEqual(db.execute("SELECT event FROM audit ORDER BY seq DESC").fetchone()[0],
                             "profile.integrity_error")

    def test_anonymous_and_owner_isolation(self):
        self.assertEqual(self.get("/dashboard").status_code, 303)
        self.enroll()
        self.assertEqual(self.register(username="Other.user", email="other@example.edu").status_code, 303)
        self.assertEqual(self.login(username="Other.user").status_code, 303)
        view = self.get("/dashboard?username=Fern.27")
        self.assertIn(b"other@example.edu", view.data)
        self.assertNotIn(self.address.encode(), view.data)

    def test_wrong_and_unknown_credentials(self):
        self.register()
        wrong = self.login(password=secrets.token_urlsafe(20))
        missing = self.login(username="Unknown.user")
        self.assertEqual((wrong.status_code, missing.status_code), (401, 401))
        for result in (wrong, missing):
            self.assertIn(b"Username or passphrase was incorrect.", result.data)
        self.assertEqual(self.get("/dashboard").status_code, 303)

    def test_csrf_and_post_only_logout(self):
        self.enroll()
        page = self.get("/dashboard")
        token = re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()
        outsider = self.app.test_client()
        response = outsider.post("/logout", base_url="https://localhost", data={"csrf": token})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.client.post("/logout", base_url="https://localhost").status_code, 403)
        self.assertEqual(self.get("/logout").status_code, 405)
        self.assertEqual(self.get("/dashboard").status_code, 200)

    def test_logout_revokes_prior_cookie(self):
        self.enroll()
        old = self.client.get_cookie("__Host-rollbook").value
        self.assertEqual(self.post("/logout", {}).status_code, 200)
        self.client.set_cookie("__Host-rollbook", old)
        self.assertEqual(self.get("/dashboard").status_code, 303)

    def test_expiry_boundaries(self):
        self.register()
        for idle, age in [(IDLE, IDLE), (1, LIFETIME)]:
            self.login()
            with self.store.transaction() as db:
                db.execute("UPDATE sessions SET seen=?,created=?", (100000-idle, 100000-age))
            with patch("storage.time.time", return_value=100000):
                self.assertEqual(self.get("/dashboard").status_code, 303)

    def test_server_validation_and_duplicate_response(self):
        for fields in ({"username": ""}, {"email": "bad@"}, {"confirm_password": "different"},
                       {"password": "short", "confirm_password": "short"}, {"username": "x"*33}):
            self.assertEqual(self.register(**fields).status_code, 400)
        first = self.register()
        for fields in ({"username": self.name.swapcase()}, {"username":"Another", "email":self.address.upper()}):
            duplicate = self.register(**fields)
            self.assertEqual((duplicate.status_code, duplicate.location), (first.status_code, first.location))
        with self.store.transaction() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM accounts").fetchone()[0], 1)

    def test_rate_limit_atomic_and_expires(self):
        with patch("storage.time.time", return_value=2000):
            with ThreadPoolExecutor(8) as pool:
                allowed = list(pool.map(lambda _: self.store.admit("login", self.name), range(12)))
            self.assertEqual(sum(allowed), 5)
            response = self.login()
            self.assertEqual((response.status_code, response.headers["Retry-After"]), (429, "300"))
        with patch("storage.time.time", return_value=2300):
            self.assertTrue(self.store.admit("login", self.name))
        with self.store.transaction() as db:
            self.assertIn("rate.limited", [r[0] for r in db.execute("SELECT event FROM audit")])

    def test_transport_headers_and_body_limit(self):
        page = self.get("/register")
        for value in ("Secure", "HttpOnly", "SameSite=Strict", "Path=/"):
            self.assertIn(value, page.headers["Set-Cookie"])
        self.assertEqual(page.headers["Cache-Control"], "no-store")
        self.assertIn("frame-ancestors 'none'", page.headers["Content-Security-Policy"])
        self.assertEqual(self.client.get("/").status_code, 400)
        self.assertEqual(self.client.get("/", base_url="https://other.invalid").status_code, 400)
        self.assertEqual(self.client.post("/register", base_url="https://localhost",
                         data={"username":"x"*9000}).status_code, 413)

    def test_audit_and_session_minimisation(self):
        self.enroll()
        cookie = self.client.get_cookie("__Host-rollbook").value
        token = self.app.session_interface.get_signing_serializer(self.app).loads(cookie)["token"]
        with self.store.transaction() as db:
            digest = db.execute("SELECT token FROM sessions").fetchone()[0]
            self.assertEqual(digest, hashlib.sha256(token.encode()).digest())
            events = str([tuple(r) for r in db.execute("SELECT * FROM audit")])
        for secret in (self.name, self.address, self.password, token, cookie):
            self.assertNotIn(secret, events)

    def test_atomic_legacy_import(self):
        old = self.folder / "old.db"
        with closing(sqlite3.connect(old)) as db:
            db.execute("CREATE TABLE Users(id INTEGER,username TEXT,email TEXT,password TEXT)")
            db.executemany("INSERT INTO Users VALUES(?,?,?,?)", [
                (1, self.name, self.address, self.password), (2, "Broken", "invalid", self.password)])
            db.commit()
        with self.assertRaisesRegex(ValueError, "row 2"):
            import_legacy(self.store, old)
        with self.store.transaction() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM accounts").fetchone()[0], 0)
        with closing(sqlite3.connect(old)) as db:
            db.execute("UPDATE Users SET email='valid@example.edu' WHERE id=2")
            db.commit()
        before = old.read_bytes()
        self.assertEqual(import_legacy(self.store, old), 2)
        self.assertEqual(before, old.read_bytes())
        self.assertEqual(self.login().status_code, 303)
        with self.assertRaisesRegex(ValueError, "empty destination"):
            import_legacy(self.store, old)


if __name__ == "__main__":
    unittest.main()

