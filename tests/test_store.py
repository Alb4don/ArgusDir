import os
import sqlite3
import threading

import pytest

from argusdir import store as store_module
from argusdir.monitor import SecurityMonitor
from argusdir.store import LearningStore

PASSPHRASE = "correct horse battery"


def raw_bytes(path):
    data = b""
    for suffix in ("", "-wal"):
        if os.path.exists(path + suffix):
            with open(path + suffix, "rb") as stream:
                data += stream.read()
    return data


def test_client_data_is_not_readable_on_disk(tmp_path):
    path = str(tmp_path / "s.db")
    store = LearningStore(path)
    store.record_paths("acme-engagement", ["merger-portal"], [])
    store.mark_response("acme-engagement", "d" * 64, False)
    assert store.prioritized_paths("acme-engagement") == ["merger-portal"]
    data = raw_bytes(path)
    for secret in (b"merger", b"acme", b"d" * 64):
        assert secret not in data
    store.close()
    assert b"merger" not in raw_bytes(path)


@pytest.mark.skipif(os.name != "posix", reason="file modes are a POSIX feature")
def test_files_are_private_and_open_key_is_refused(tmp_path):
    path = str(tmp_path / "s.db")
    LearningStore(path).close()
    assert os.stat(path).st_mode & 0o077 == 0
    assert os.stat(path + ".key").st_mode & 0o077 == 0
    os.chmod(path + ".key", 0o644)
    store = LearningStore(path)
    assert not store.available
    assert "readable by other users" in store.reason


def test_passphrase_protects_and_replaces_key_file(tmp_path, monkeypatch):
    path = str(tmp_path / "s.db")
    store = LearningStore(path)
    store.record_paths("e", ["admin"], [])
    store.protect(PASSPHRASE)
    store.close()
    assert not os.path.exists(path + ".key")
    assert "locked" in LearningStore(path).reason
    assert "does not match" in LearningStore(path, passphrase="wrong passphrase").reason
    monkeypatch.setenv("ARGUSDIR_PASSPHRASE", PASSPHRASE)
    assert LearningStore(path).prioritized_paths("e") == ["admin"]


def test_short_passphrase_is_refused(tmp_path):
    assert "at least" in LearningStore(str(tmp_path / "s.db"), passphrase="short").reason


def test_tampered_and_swapped_records_are_ignored(tmp_path):
    path, monitor = str(tmp_path / "s.db"), SecurityMonitor()
    store = LearningStore(path, monitor=monitor)
    store.record_paths("e", ["one", "two"], [])
    store.close()
    with sqlite3.connect(path) as raw:
        rows = raw.execute("SELECT key, payload FROM records WHERE kind = 'path'").fetchall()
        raw.execute("UPDATE records SET payload = ? WHERE key = ?", (rows[1][1], rows[0][0]))
    store = LearningStore(path, monitor=monitor)
    assert len(store.prioritized_paths("e")) == 1
    assert monitor.counts["store_tampering"] == 1
    assert store.check() == (2, 1)


def test_engagements_are_isolated_and_can_be_forgotten(tmp_path):
    store = LearningStore(str(tmp_path / "s.db"))
    store.record_paths("a", ["x1"], [])
    store.record_paths("b", ["x2"], [])
    assert store.prioritized_paths("a") == ["x1"]
    assert store.forget("a") == 1
    assert store.prioritized_paths("a") == []
    assert store.prioritized_paths("b") == ["x2"]


def test_old_plaintext_database_is_refused_untouched(tmp_path):
    path = str(tmp_path / "learning.db")
    with sqlite3.connect(path) as raw:
        raw.execute("CREATE TABLE path_stats (path TEXT)")
    before = raw_bytes(path)
    store = LearningStore(path)
    assert not store.available
    assert "unencrypted" in store.reason
    assert raw_bytes(path) == before


def test_damaged_file_disables_learning_without_error(tmp_path):
    path = tmp_path / "s.db"
    path.write_bytes(b"not a database" * 400)
    store = LearningStore(str(path))
    assert not store.available
    assert store.prioritized_paths("e") == []
    store.record_paths("e", ["a"], [])


def test_parallel_writers_do_not_lose_updates(tmp_path):
    path = str(tmp_path / "s.db")
    LearningStore(path).close()

    def work():
        store = LearningStore(path)
        for _ in range(10):
            store.record_arms("stack", {"suffix": (0.0, 1)})
            store.record_paths("e", ["admin"], [])
        store.close()

    threads = [threading.Thread(target=work) for _ in range(4)]
    [thread.start() for thread in threads]
    [thread.join() for thread in threads]
    store = LearningStore(path)
    item = store._all("path", store._blind("engagement", "e"))[0]
    assert item["hits"] == 40


def test_kdf_cost_follows_the_owasp_minimum(tmp_path, monkeypatch):
    used = {}
    original = store_module.Scrypt

    def spy(**kwargs):
        used.update(kwargs)
        return original(**kwargs)

    monkeypatch.setattr(store_module, "Scrypt", spy)
    assert LearningStore(str(tmp_path / "s.db"), passphrase=PASSPHRASE).available
    assert (used["n"], used["r"], used["p"], len(used["salt"])) == (2**17, 8, 1, 16)
