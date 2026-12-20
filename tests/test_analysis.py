import os
import tarfile
from io import BytesIO

import pytest
from helpers import NOT_FOUND, found, make_scanner, serve, table

from argusdir.model import FEATURES, RelevanceModel
from argusdir.store import LearningStore
from argusdir.transport import Response
from argusdir.verify import verify


def response(body, status=200, **headers):
    from requests.structures import CaseInsensitiveDict
    return Response(status, CaseInsensitiveDict(headers), body, "http://t/x")


def tar_bytes():
    stream = BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        archive.addfile(tarfile.TarInfo("a"), BytesIO(b""))
    return stream.getvalue()


@pytest.mark.parametrize("token,body", [
    (".git/HEAD", b"ref: refs/heads/main\n"), (".git/config", b"[core]\n\tbare = false\n"), (".git/index", b"DIRC\x00\x00"),
    (".env", b"APP_KEY=abc\nDB_PASSWORD=x\n"), (".env.production", b"export API_URL=x\n"), (".htpasswd", b"admin:$apr1$abc$def\n"),
    ("id_rsa", b"-----BEGIN OPENSSH PRIVATE KEY-----\n"), ("dump.sql", b"-- MySQL dump 10.13\nCREATE TABLE a (b int);"),
    ("backup.zip", b"PK\x03\x04rest"), ("site.tar.gz", b"\x1f\x8b\x08"), ("site.tar", tar_bytes()), ("data.sqlite", b"SQLite format 3\x00"),
    ("wp-config.php.bak", b"<?php define('DB_NAME', 'x');"), ("phpinfo.php", b"<title>phpinfo()</title>PHP Version 8"),
    ("server-status", b"<h1>Apache Server Status for x</h1>"), ("robots.txt", b"User-agent: *\nDisallow: /x"),
    ("openapi.json", b'{"openapi": "3.0.0"}'), ("actuator", b'{"_links": {}}'), ("files/", b"<title>Index of /files</title>"),
])
def test_real_content_is_confirmed(token, body):
    assert verify(token, response(body)).state == "confirmed"


@pytest.mark.parametrize("token", [".env", ".git/HEAD", "dump.sql", "backup.zip", "id_rsa", "robots.txt", "config.json", "index.php.bak"])
def test_html_in_place_of_a_file_is_contradicted(token):
    assert verify(token, response(b"<!doctype html><html><body>Welcome</body></html>")).state == "contradicted"


def test_secret_values_are_never_stored():
    with serve(table({".env": (200, {}, b"DB_PASSWORD=hunter2hunter2\n")})) as (base, _):
        scanner = make_scanner()
        scanner.scan(base, [".env"])
        record = next(item for item in scanner.results if item["url"].endswith("/.env"))
        assert record["verification"] == "confirmed"
        assert "DB_PASSWORD" in record["evidence"]
        assert "hunter2" not in str(scanner.report())


def test_extension_specific_error_pages_are_suppressed():
    def route(token):
        if token.endswith(".php"):
            return 200, {}, b"<html>No input file specified for " + token.encode() + b"</html>"
        return NOT_FOUND

    with serve(route) as (base, _):
        scanner = make_scanner(extensions=["php"])
        scanner.scan(base, ["admin", "config", "login"])
        assert found(scanner, base) == set()
        assert scanner.health[base].suppressed >= 3


def test_apache_ht_prefix_rule_is_suppressed():
    with serve(lambda t: (403, {}, b"Forbidden") if t.split("/")[-1].startswith(".ht") else NOT_FOUND) as (base, _):
        scanner = make_scanner()
        scanner.scan(base, [".htaccess", ".htpasswd"])
        assert found(scanner, base) == set()


def test_login_redirect_for_every_path_is_suppressed():
    with serve(lambda t: (302, {"Location": f"/login?next=/{t}"}, b"")) as (base, _):
        scanner = make_scanner()
        scanner.scan(base, ["admin", "api", "users"])
        assert found(scanner, base) == set()


def test_dynamic_soft_404_is_suppressed_and_real_page_kept():
    import secrets

    def route(token):
        if token == "portal":
            return 200, {}, b"<html><title>Staff portal</title>" + b"<p>Menu entry for staff members</p>" * 30 + b"</html>"
        noise = " ".join(secrets.token_hex(3) for _ in range(3))
        return 200, {}, f"<html><title>Shop</title>{'<p>We could not locate that product today</p>' * 10}<i>{noise}</i></html>".encode()

    with serve(route) as (base, _):
        scanner = make_scanner()
        scanner.scan(base, ["portal"] + [f"x{i}" for i in range(40)])
        assert found(scanner, base) == {"portal"}


def test_blanket_response_is_grouped_as_unverified():
    words = [f"admin{i}" for i in range(12)]
    with serve(lambda t: (403, {}, b"blocked by policy") if t.startswith("admin") else NOT_FOUND) as (base, _):
        scanner = make_scanner(adaptive_budget=0)
        scanner.scan(base, words)
        assert {item["verification"] for item in scanner.results} == {"unverified"}
        assert "12 paths return this same response" in scanner.results[0]["evidence"]


def test_git_directory_is_followed_by_a_head_check():
    pages = {".git": (403, {}, b"denied here"), ".git/HEAD": (200, {}, b"ref: refs/heads/main\n")}
    with serve(table(pages)) as (base, _):
        scanner = make_scanner(adaptive_budget=0)
        scanner.scan(base, [".git"])
        assert next(item for item in scanner.results if item["url"].endswith("HEAD"))["verification"] == "confirmed"


def test_model_needs_both_kinds_of_example_and_then_separates_them():
    model = RelevanceModel()
    real = [1.0, 0.1, 0, 1, 1, 1, 0, 0.1, 1, 0, 0, 0, 0.2]
    noise = [1.0, 0.8, 0, 0, 0, 1, 0, 0.9, 1, 0, 0, 0, 0.0]
    assert len(real) == len(FEATURES)
    for _ in range(9):
        model.learn(real, True)
        model.learn(noise, False)
    assert model.predict(noise) is None
    model.learn(real, True)
    model.learn(noise, False)
    assert model.predict(noise) < 0.2 < 0.8 < model.predict(real)
    restored = RelevanceModel(model.state())
    assert restored.predict(noise) == model.predict(noise)


@pytest.mark.parametrize("state", [None, {}, {"features": list(FEATURES), "weights": ["x"], "seen": [1, 1]},
                                   {"features": list(FEATURES), "weights": [float("nan")] * len(FEATURES), "seen": [50, 50]}])
def test_damaged_model_state_is_ignored(state):
    assert RelevanceModel(state).weights == [0.0] * len(FEATURES)


def test_model_can_lower_confidence_but_never_hides_a_finding(tmp_path):
    with serve(table({"promo": (200, {}, b"<html><body>buy now</body></html>")})) as (base, _):
        scanner = make_scanner()
        scanner.model.seen = [50, 50]
        scanner.model.weights[0] = -10.0
        scanner.scan(base, ["promo"])
        record = next(item for item in scanner.results if item["url"].endswith("/promo"))
        assert record["verification"] == "unverified"
        assert "previously judged false" in record["evidence"]


def test_operator_judgement_improves_the_next_scan(tmp_path):
    pages = {"promo": (200, {}, b"<html><body>seasonal landing page</body></html>"), "admin": (200, {}, b"<html>admin console</html>")}
    path = str(tmp_path / "s.db")
    with serve(table(pages)) as (base, _):
        first = make_scanner(learning=LearningStore(path))
        first.scan(base, ["promo", "admin"])
        record = next(item for item in first.results if item["url"].endswith("/promo"))
        assert first.mark(record, False)
        second = make_scanner(learning=LearningStore(path))
        second.scan(base, ["promo", "admin"])
        assert found(second, base) == {"admin"}
        assert "you marked as false" in second.suppressed[0]["reason"]


def test_generated_discovery_is_remembered_for_the_engagement(tmp_path):
    pages = {"admin": (200, {}, b"admin area"), "admin_old": (200, {}, b"earlier version of it")}
    path = str(tmp_path / "s.db")
    with serve(table(pages)) as (base, _):
        make_scanner(learning=LearningStore(path)).scan(base, ["admin"])
        again = make_scanner(learning=LearningStore(path), adaptive_budget=0)
        again.scan(base, ["admin"])
        assert found(again, base) == {"admin", "admin_old"}


def test_seeds_respect_scope_and_side_effects():
    pages = {
        "robots.txt": (200, {}, b"User-agent: *\nDisallow: /staff-area\nDisallow: /logout\nDisallow: /../etc\n"),
        "sitemap.xml": (200, {}, b"<urlset><url><loc>https://elsewhere.example/x</loc></url></urlset>"),
        "staff-area": (200, {}, b"staff only area"),
    }
    with serve(table(pages)) as (base, log):
        scanner = make_scanner(seeds=True, adaptive_budget=0)
        scanner.scan(base, ["nothing"])
        assert "staff-area" in found(scanner, base)
        assert not any("logout" in token or "etc" in token for _, _, token in log)


def test_default_path_is_new_so_old_data_is_untouched():
    from argusdir.store import default_path
    assert os.path.basename(default_path()) == "store.db"


def test_path_word_that_also_appears_in_the_redirect_is_suppressed():
    with serve(lambda t: (302, {"Location": f"/login?next=/{t}"}, b"")) as (base, _):
        scanner = make_scanner()
        scanner.scan(base, ["admin/login", "login/login"])
        assert found(scanner, base) == set()


def test_blanket_responses_are_not_learned(tmp_path):
    store = LearningStore(str(tmp_path / "s.db"))
    words = [f"admin{i}" for i in range(12)]
    pages = {"portal": (200, {}, b"a distinct portal page")}
    with serve(lambda t: (403, {}, b"blocked by policy") if t.startswith("admin") else pages.get(t, NOT_FOUND)) as (base, _):
        make_scanner(learning=store, adaptive_budget=0).scan(base, [*words, "portal"])
    assert store.prioritized_paths(base.split("//")[1]) == ["portal"]
