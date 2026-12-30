import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY, username BLOB NOT NULL, email BLOB NOT NULL,
    name_index BLOB UNIQUE NOT NULL, email_index BLOB UNIQUE NOT NULL,
    verifier TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token BLOB PRIMARY KEY, owner TEXT NOT NULL REFERENCES accounts(id),
    created INTEGER NOT NULL, seen INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS budget (bucket BLOB PRIMARY KEY, until INTEGER, used INTEGER);
CREATE TABLE IF NOT EXISTS audit (seq INTEGER PRIMARY KEY, stamp INTEGER, event TEXT, actor TEXT);
"""
IDLE = 900
LIFETIME = 28800
USERNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{2,31}", re.ASCII)
LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
DOMAIN = re.compile(rf"{LABEL}(?:\.{LABEL})+", re.ASCII)
LOCAL = re.compile(r"[A-Za-z0-9_+%-]+(?:\.[A-Za-z0-9_+%-]+)*", re.ASCII)


def validate(username, email, password, confirmation):
    if not USERNAME.fullmatch(username):
        raise ValueError("Use 3–32 letters, digits, dots, underscores or hyphens. Start with a letter or digit.")
    local, sep, domain = email.partition("@")
    if (len(email) > 254 or not sep or len(local) > 64
            or not LOCAL.fullmatch(local) or not DOMAIN.fullmatch(domain)):
        raise ValueError("Enter an address such as student@example.edu.")
    if not 15 <= len(password) <= 128:
        raise ValueError("Use a passphrase between 15 and 128 characters.")
    if password != confirmation:
        raise ValueError("The two passphrases must match.")


def verifier(password):
    kdf = Argon2id(salt=os.urandom(16), length=32, iterations=2, lanes=1, memory_cost=19456)
    return kdf.derive_phc_encoded(password.encode())


def matches(encoded, password):
    try:
        Argon2id.verify_phc_encoded(password.encode(), encoded)
        return True
    except InvalidKey:
        return False


def record(db, event, actor=None):
    db.execute("INSERT INTO audit(stamp,event,actor) VALUES(?,?,?)",
               (int(time.time()), event, actor))
    db.execute("DELETE FROM audit WHERE seq <= (SELECT max(seq) - 2000 FROM audit)")


class Store:
    def __init__(self, path, passphrase):
        self.path = Path(path)
        with self.transaction() as db:
            tables = {r[0] for r in db.execute("SELECT lower(name) FROM sqlite_master WHERE type='table'")}
            if tables and "settings" not in tables:
                raise ValueError("Choose a separate Rollbook destination. Use import-legacy for the original Users table.")
            for statement in SCHEMA.split(";"):
                if statement.strip():
                    db.execute(statement)
            db.execute("INSERT OR IGNORE INTO settings VALUES('salt',?)", (os.urandom(16),))
            salt = db.execute("SELECT value FROM settings WHERE name='salt'").fetchone()[0]
            root = bytearray(Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(passphrase))
            try:
                def subkey(purpose):
                    return HKDFExpand(hashes.SHA256(), 32, b"rollbook/v1/" + purpose).derive(root)
                self._cipher = AESGCM(subkey(b"profile"))
                self._lookup = subkey(b"lookup")
                self.cookie_key = subkey(b"cookie")
                check = subkey(b"unlock-check")
            finally:
                root[:] = bytes(len(root))
            db.execute("INSERT OR IGNORE INTO settings VALUES('check',?)", (check,))
            saved = db.execute("SELECT value FROM settings WHERE name='check'").fetchone()[0]
            if not hmac.compare_digest(check, saved):
                raise ValueError("The database could not be unlocked.")
        self.dummy = verifier(secrets.token_urlsafe(32))

    @contextmanager
    def transaction(self):
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            with db:
                db.execute("BEGIN IMMEDIATE")
                yield db

    def index(self, field, value):
        return hmac.digest(self._lookup, (field + ":" + value.casefold()).encode(), "sha256")

    def seal(self, owner, field, value):
        nonce = os.urandom(12)
        context = f"v1/{owner}/{field}".encode()
        return nonce + self._cipher.encrypt(nonce, value.encode(), context)

    def reveal(self, owner, field, blob):
        context = f"v1/{owner}/{field}".encode()
        return self._cipher.decrypt(blob[:12], blob[12:], context).decode()

    def add(self, db, username, email, encoded):
        owner = secrets.token_hex(16)
        db.execute("INSERT INTO accounts VALUES(?,?,?,?,?,?)",
                   (owner, self.seal(owner, "username", username), self.seal(owner, "email", email),
                    self.index("username", username), self.index("email", email), encoded))
        record(db, "account.created", owner)

    def admit(self, operation, username=""):
        now = int(time.time())
        buckets = [(self.index("budget", operation + ":all"), 40)]
        if operation == "login":
            buckets.append((self.index("login-budget", username), 5))
        with self.transaction() as db:
            db.execute("DELETE FROM budget WHERE until<=?", (now,))
            for bucket, limit in buckets:
                row = db.execute("SELECT used FROM budget WHERE bucket=?", (bucket,)).fetchone()
                if row and row[0] >= limit:
                    record(db, "rate.limited")
                    return False
            for bucket, _ in buckets:
                db.execute("""INSERT INTO budget VALUES(?,?,1)
                              ON CONFLICT(bucket) DO UPDATE SET used=used+1""", (bucket, now + 300))
        return True

    def authenticate(self, username, password):
        with self.transaction() as db:
            user = db.execute("SELECT id,verifier FROM accounts WHERE name_index=?",
                              (self.index("username", username),)).fetchone()
        valid = matches(user["verifier"] if user else self.dummy, password)
        with self.transaction() as db:
            if not valid or not user:
                record(db, "login.denied")
                return None
            token = secrets.token_urlsafe(32)
            digest = hashlib.sha256(token.encode()).digest()
            now = int(time.time())
            db.execute("DELETE FROM sessions WHERE seen<=? OR created<=?", (now-IDLE, now-LIFETIME))
            db.execute("INSERT INTO sessions VALUES(?,?,?,?)", (digest, user["id"], now, now))
            record(db, "login.accepted", user["id"])
            return token

    def current(self, token, logout=False):
        if not token:
            return None
        digest = hashlib.sha256(token.encode()).digest()
        now = int(time.time())
        with self.transaction() as db:
            row = db.execute("""SELECT accounts.*,sessions.seen,sessions.created FROM sessions
                                JOIN accounts ON accounts.id=sessions.owner WHERE token=?""",
                             (digest,)).fetchone()
            if not row:
                return None
            expired = row["seen"] <= now - IDLE or row["created"] <= now - LIFETIME
            if logout or expired:
                db.execute("DELETE FROM sessions WHERE token=?", (digest,))
                record(db, "session.expired" if expired else "session.closed", row["id"])
                return None
            db.execute("UPDATE sessions SET seen=? WHERE token=?", (now, digest))
            return row


def import_legacy(store, source):
    path = Path(source).resolve(strict=True)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as old:
        with store.transaction() as db:
            if db.execute("SELECT 1 FROM accounts LIMIT 1").fetchone():
                raise ValueError("Import requires an empty destination.")
            total = 0
            for uid, name, email, password in old.execute("SELECT id,username,email,password FROM Users"):
                try:
                    if not all(isinstance(s, str) for s in (name, email, password)):
                        raise ValueError()
                    validate(name, email, password, password)
                    store.add(db, name, email, verifier(password))
                except (ValueError, sqlite3.IntegrityError):
                    raise ValueError(f"Import stopped at source row {uid}. Check format, uniqueness and passphrase length.") from None
                total += 1
            record(db, "import.completed")
            return total

