from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import stat
import threading
import time
from contextlib import contextmanager

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from argusdir.errors import StoreError, StoreLocked
from argusdir.validation import is_safe_path_token

SCHEMA = 1
BLOCK = 128
HALF_LIFE = 30 * 86400.0
MINIMUM_PASSPHRASE = 12
PASSPHRASE_VARIABLE = "ARGUSDIR_PASSPHRASE"


def default_path():
    return os.path.join(os.path.expanduser("~"), ".argusdir", "store.db")


def _derive(key, purpose):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"argusdir/" + purpose).derive(key)


def _stretch(passphrase, salt):
    if len(passphrase) < MINIMUM_PASSPHRASE:
        raise StoreError(f"passphrase must have at least {MINIMUM_PASSPHRASE} characters")
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(passphrase.encode("utf-8"))


class LearningStore:
    def __init__(self, db_path=None, enabled=True, passphrase=None, monitor=None):
        self.path = db_path or default_path()
        self.enabled = enabled
        self.available = False
        self.reason = "" if enabled else "disabled"
        self.monitor = monitor
        self.protection = ""
        self.lock = threading.RLock()
        self.connection = None
        if not enabled:
            return
        try:
            self._open(passphrase or os.environ.get(PASSPHRASE_VARIABLE))
            self.available = True
        except StoreError as exc:
            self.reason = str(exc)
        except (sqlite3.Error, OSError):
            self.reason = "the database could not be opened"
        finally:
            if not self.available and self.connection is not None:
                self.connection.close()
                self.connection = None

    @property
    def key_path(self):
        return f"{self.path}.key"

    def _open(self, passphrase):
        folder = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(folder, mode=0o700, exist_ok=True)
        if os.path.islink(self.path):
            raise StoreError("the database path is a symbolic link")
        os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))
        if os.name == "posix":
            os.chmod(self.path, 0o600)
        self.connection = sqlite3.connect(self.path, check_same_thread=False, timeout=15, isolation_level=None)
        tables = {row[0] for row in self.connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        if "path_stats" in tables:
            raise StoreError("this is an unencrypted database from an older version; choose another path")
        self.connection.execute("PRAGMA secure_delete = ON")
        self.connection.execute("PRAGMA journal_mode = WAL")
        with self._transaction():
            self.connection.execute("CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value BLOB NOT NULL)")
            self.connection.execute(
                "CREATE TABLE IF NOT EXISTS records (kind TEXT NOT NULL, scope BLOB NOT NULL, key BLOB NOT NULL, "
                "payload BLOB NOT NULL, PRIMARY KEY (kind, scope, key)) WITHOUT ROWID")
            meta = dict(self.connection.execute("SELECT name, value FROM meta"))
            if not meta:
                master = secrets.token_bytes(32)
                self._seal_master(master, passphrase)
                self._set_meta("schema", str(SCHEMA).encode())
            else:
                master = self._unseal_master(meta, passphrase)
        self.cipher = AESGCM(_derive(master, b"records"))
        self.index_key = _derive(master, b"index")
        self.master = master

    @contextmanager
    def _transaction(self):
        with self.lock:
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                yield
            except BaseException:
                self.connection.execute("ROLLBACK")
                raise
            self.connection.execute("COMMIT")

    def _set_meta(self, name, value):
        self.connection.execute("INSERT OR REPLACE INTO meta (name, value) VALUES (?, ?)", (name, value))

    def _seal_master(self, master, passphrase):
        salt = secrets.token_bytes(16)
        mode = "passphrase" if passphrase else "keyfile"
        wrapping = _stretch(passphrase, salt) if passphrase else self._key_file(create=True)
        nonce = secrets.token_bytes(12)
        wrapped = nonce + AESGCM(_derive(wrapping, b"wrap")).encrypt(nonce, master, mode.encode())
        for name, value in (("mode", mode.encode()), ("salt", salt), ("wrapped", wrapped)):
            self._set_meta(name, value)
        self.protection = mode

    def _unseal_master(self, meta, passphrase):
        try:
            if int(meta["schema"]) != SCHEMA:
                raise StoreError("the database was created by a different version")
            mode, salt, wrapped = meta["mode"].decode(), meta["salt"], meta["wrapped"]
        except (KeyError, ValueError, AttributeError):
            raise StoreError("the database is damaged") from None
        if mode == "passphrase":
            if not passphrase:
                raise StoreLocked(f"the database is locked; set {PASSPHRASE_VARIABLE} to use it")
            wrapping = _stretch(passphrase, salt)
        else:
            wrapping = self._key_file(create=False)
        try:
            master = AESGCM(_derive(wrapping, b"wrap")).decrypt(wrapped[:12], wrapped[12:], mode.encode())
        except (InvalidTag, ValueError):
            raise StoreLocked("the passphrase or key file does not match this database") from None
        self.protection = mode
        return master

    def _key_file(self, create):
        flags = getattr(os, "O_NOFOLLOW", 0)
        if create:
            try:
                descriptor = os.open(self.key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | flags, 0o600)
            except FileExistsError:
                return self._key_file(create=False)
            key = secrets.token_bytes(32)
            with os.fdopen(descriptor, "w", encoding="ascii") as stream:
                stream.write(key.hex())
            return key
        try:
            descriptor = os.open(self.key_path, os.O_RDONLY | flags)
        except OSError:
            raise StoreLocked("the key file for this database is missing or unreadable") from None
        with os.fdopen(descriptor, encoding="ascii") as stream:
            if os.name == "posix" and os.fstat(stream.fileno()).st_mode & (stat.S_IRWXG | stat.S_IRWXO):
                raise StoreLocked("the key file is readable by other users; restrict it to mode 600")
            try:
                text = stream.read(128).strip()
                if not re.fullmatch(r"[0-9a-f]{64}", text):
                    raise ValueError
                return bytes.fromhex(text)
            except ValueError:
                raise StoreLocked("the key file is damaged") from None

    def protect(self, passphrase):
        self._require()
        with self._transaction():
            self._seal_master(self.master, passphrase)
        if os.path.exists(self.key_path):
            os.unlink(self.key_path)

    def _require(self):
        if not self.available:
            raise StoreError(self.reason or "the database is not available")

    def _blind(self, *parts):
        message = b"".join(len(raw).to_bytes(4, "big") + raw for raw in (str(part).encode("utf-8") for part in parts))
        return hmac.new(self.index_key, message, hashlib.sha256).digest()

    def _encrypt(self, kind, scope, key, value):
        data = json.dumps(value, separators=(",", ":")).encode("utf-8")
        framed = len(data).to_bytes(4, "big") + data
        framed += b"\x00" * (-len(framed) % BLOCK)
        nonce = secrets.token_bytes(12)
        return nonce + self.cipher.encrypt(nonce, framed, kind.encode() + scope + key)

    def _decrypt(self, kind, scope, key, payload):
        try:
            framed = self.cipher.decrypt(payload[:12], payload[12:], kind.encode() + scope + key)
            size = int.from_bytes(framed[:4], "big")
            return json.loads(framed[4:4 + size])
        except (InvalidTag, ValueError, TypeError):
            if self.monitor:
                self.monitor.record("store_tampering", kind)
            return None

    def _get(self, kind, scope, key):
        row = self.connection.execute(
            "SELECT payload FROM records WHERE kind = ? AND scope = ? AND key = ?", (kind, scope, key)).fetchone()
        return self._decrypt(kind, scope, key, row[0]) if row else None

    def _put(self, kind, scope, key, value):
        self.connection.execute(
            "INSERT OR REPLACE INTO records (kind, scope, key, payload) VALUES (?, ?, ?, ?)",
            (kind, scope, key, self._encrypt(kind, scope, key, value)))

    def _all(self, kind, scope):
        rows = self.connection.execute("SELECT key, payload FROM records WHERE kind = ? AND scope = ?", (kind, scope)).fetchall()
        values = (self._decrypt(kind, scope, key, payload) for key, payload in rows)
        return [value for value in values if isinstance(value, dict)]

    def _guarded(self, fallback, action):
        if not self.available:
            return fallback
        try:
            with self.lock:
                return action()
        except sqlite3.Error:
            self.reason = "a database operation failed; learning from this scan may be incomplete"
            return fallback

    def prioritized_paths(self, engagement, limit=50):
        def action():
            now, scored = time.time(), []
            for item in self._all("path", self._blind("engagement", engagement)):
                name, hits, attempts = item.get("path"), item.get("hits", 0), item.get("attempts", 0)
                if hits and is_safe_path_token(name):
                    recency = 0.5 ** (max(0.0, now - item.get("seen", now)) / HALF_LIFE)
                    scored.append(((hits + 1.0) / (attempts + 2.0) * recency, name))
            return [name for _, name in sorted(scored, reverse=True)[:limit]]
        return self._guarded([], action)

    def record_paths(self, engagement, hits, misses_of_known):
        def action():
            scope, now = self._blind("engagement", engagement), time.time()
            with self._transaction():
                for name, hit in [(name, 1) for name in hits] + [(name, 0) for name in misses_of_known]:
                    key = self._blind("path", name)
                    item = self._get("path", scope, key) or {"path": name, "hits": 0, "attempts": 0}
                    item.update(hits=item["hits"] + hit, attempts=item["attempts"] + 1, seen=now if hit else item.get("seen", now))
                    self._put("path", scope, key, item)
        self._guarded(None, action)

    def arm_history(self, stack):
        def action():
            data = self._get("arms", self._blind("stack", stack), self._blind("totals")) or {}
            return {arm: (float(won), float(pulls)) for arm, (won, pulls) in data.items() if 0 <= won <= pulls}
        return self._guarded({}, action)

    def record_arms(self, stack, totals):
        def action():
            scope, key = self._blind("stack", stack), self._blind("totals")
            with self._transaction():
                data = self._get("arms", scope, key) or {}
                for arm, (won, pulls) in totals.items():
                    before = data.get(arm, (0.0, 0.0))
                    data[arm] = (before[0] * 0.8 + won, before[1] * 0.8 + pulls)
                self._put("arms", scope, key, data)
        self._guarded(None, action)

    def load_model(self):
        return self._guarded(None, lambda: self._get("model", self._blind("model"), self._blind("relevance")))

    def save_model(self, state):
        def action():
            with self._transaction():
                self._put("model", self._blind("model"), self._blind("relevance"), state)
        self._guarded(None, action)

    def mark_response(self, engagement, digest, relevant):
        def action():
            scope, key = self._blind("engagement", engagement), self._blind("response", digest)
            with self._transaction():
                self._put("feedback", scope, key, {"digest": digest, "relevant": bool(relevant)})
            return True
        return self._guarded(False, action)

    def dismissed_responses(self, engagement):
        def action():
            items = self._all("feedback", self._blind("engagement", engagement))
            return {item["digest"] for item in items if item.get("relevant") is False}
        return self._guarded(set(), action)

    def forget(self, engagement):
        self._require()
        with self._transaction():
            return self.connection.execute("DELETE FROM records WHERE scope = ?", (self._blind("engagement", engagement),)).rowcount

    def summary(self):
        return self._guarded({}, lambda: dict(self.connection.execute("SELECT kind, COUNT(*) FROM records GROUP BY kind")))

    def check(self):
        self._require()
        with self.lock:
            rows = self.connection.execute("SELECT kind, scope, key, payload FROM records").fetchall()
        return len(rows), sum(self._decrypt(*row) is None for row in rows)

    def close(self):
        with self.lock:
            if self.connection is not None:
                self.connection.close()
                self.connection = None
            self.available = False
