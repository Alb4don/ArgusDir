import csv
import json
import os
import subprocess
import sys
import time

from helpers import NOT_FOUND, found, make_scanner, serve, table

import ai_dirscan as engine
import argus_console as console_mod
import argus_triage as triage

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_control_plain_hits_found_and_misses_ignored():
    pages = {"admin": (200, {}, b"admin panel"), "vault": (403, {}, b"forbidden, staff only")}
    with serve(table(pages)) as (base, _):
        s = make_scanner()
        s.scan(base, ["admin", "vault", "absent"])
        assert found(s, base) == {"admin", "vault"}


def test_control_fresh_recursion_finds_nested_path():
    pages = {"app": (200, {}, b"application shell"), "app/secret": (200, {}, b"nested hit")}
    with serve(table(pages)) as (base, _):
        s = make_scanner(depth=1)
        s.scan(base, ["app", "secret"])
        assert "app/secret" in found(s, base)


def test_control_rate_cap_holds_without_head_first():
    pages = {f"w{i}": (200, {}, f"page {i} ".encode() * (i + 5)) for i in range(40)}
    with serve(table(pages)) as (base, log):
        s = make_scanner(max_rps=20)
        s.scan(base, list(pages))
        times = [t for t, _, tok in log if tok in pages]
        assert (len(times) - 1) / (times[-1] - times[0]) <= 22


def test_control_private_ipv4_is_blocked():
    assert make_scanner()._private_target("127.0.0.1:8080")



def test_env_file_containing_404_digits_is_reported():
    env = b"APP_ENV=production\nPORT=4040\nDB_PASSWORD=example\n"
    with serve(table({".env": (200, {}, env)})) as (base, _):
        s = make_scanner()
        s.scan(base, [".env"])
        assert ".env" in found(s, base)


def test_empty_bodied_403_and_redirect_survive_empty_404():
    pages = {"admin": (403, {}, b""), "portal": (302, {"Location": "/sso"}, b"")}
    with serve(table(pages, (404, {}, b""))) as (base, _):
        s = make_scanner()
        s.scan(base, ["admin", "portal"])
        assert {"admin", "portal"} <= found(s, base)


def test_real_page_sharing_template_head_with_soft_404_is_reported():
    head = b"<html><head>" + b"<link rel=stylesheet href=/a.css>" * 40 + b"</head><body>"
    admin = head + b"<h1>Admin</h1>" + b"<tr><td>user</td></tr>" * 400
    with serve(table({"admin": (200, {}, admin)}, (200, {}, head + b"Oops"))) as (base, _):
        s = make_scanner()
        s.scan(base, ["admin"])
        assert "admin" in found(s, base)


def test_api_400_and_422_are_reported():
    pages = {"graphql": (400, {}, b'{"errors":["Must provide query string"]}'),
             "orders": (422, {}, b'{"detail":"field required"}')}
    with serve(table(pages)) as (base, _):
        s = make_scanner()
        s.scan(base, ["graphql", "orders"])
        assert {"graphql", "orders"} <= found(s, base)


def test_recursion_recalibrates_per_directory():
    words = [f"w{i}" for i in range(40)]

    def route(token):
        if token == "app":
            return 200, {}, b"<html>application shell</html>"
        if token.startswith("app/"):
            return 200, {}, b"<html>single page app fallback</html>"
        return NOT_FOUND

    with serve(route) as (base, _):
        s = make_scanner(depth=1)
        s.scan(base, ["app", *words])
        assert len([p for p in found(s, base) if p.startswith("app/")]) == 0


def test_leading_slash_wordlist_is_accepted(tmp_path):
    wl = tmp_path / "w.txt"
    wl.write_text("/secret-panel\n/console\n")
    assert len(engine.load_wordlist(str(wl), False)) == 2



def test_rate_limited_paths_are_retried():
    seen = {}

    def route(token):
        if token == "admin":
            seen["n"] = seen.get("n", 0) + 1
            return (429, {}, b"slow down") if seen["n"] == 1 else (200, {}, b"admin panel")
        return NOT_FOUND

    with serve(route) as (base, _):
        s = make_scanner()
        s.scan(base, ["admin"])
        assert "admin" in found(s, base)


def test_503_triggers_backoff():
    def route(token):
        return (503, {}, b"busy") if token.startswith("w") else NOT_FOUND

    with serve(route) as (base, _):
        s = make_scanner(retries=0, threads=2)
        s.scan(base, [f"w{i}" for i in range(10)])
        assert max(s.rate.host_backoff.values(), default=0) > 0


def test_failed_requests_are_not_checkpointed_as_done(tmp_path):
    down = {"on": True}

    def route(token):
        if token == "admin":
            return (503, {}, b"") if down["on"] else (200, {}, b"admin panel")
        return NOT_FOUND

    cp = str(tmp_path / "cp.json")
    with serve(route) as (base, _):
        s = make_scanner(checkpoint=engine.Checkpoint(cp), retries=0)
        s.scan(base, ["admin"])
        down["on"] = False
        again = engine.Checkpoint(cp)
        again.load()
        s = make_scanner(checkpoint=again)
        s.scan(base, ["admin"])
        assert "admin" in found(s, base)


def test_resume_keeps_pending_recursion(tmp_path):
    pages = {"app": (200, {}, b"application shell"), "app/secret": (200, {}, b"nested hit")}
    cp = str(tmp_path / "cp.json")
    with serve(table(pages)) as (base, _):
        with open(cp, "w") as fh:
            json.dump({base: {"completed": ["app"], "results": [{"url": f"{base}/app", "status": 200}]}}, fh)
        state = engine.Checkpoint(cp)
        state.load()
        s = make_scanner(checkpoint=state, depth=1)
        s.scan(base, ["app", "secret"])
        assert "app/secret" in found(s, base)



def test_max_rps_counts_every_request():
    pages = {f"w{i}": (200, {}, f"page {i} ".encode() * (i + 5)) for i in range(40)}
    with serve(table(pages)) as (base, log):
        s = make_scanner(max_rps=20, head_first=True)
        s.scan(base, list(pages))
        times = [t for t, _, tok in log if tok in pages]
        rate = (len(times) - 1) / (times[-1] - times[0])
        assert rate <= 22, f"cap 20 rps, observed {rate:.1f}"


def test_server_cannot_stall_worker_with_retry_after():
    def route(token):
        return (429, {"Retry-After": "12"}, b"") if token == "trap" else NOT_FOUND

    with serve(route) as (base, _):
        s = make_scanner(timeout=1)
        start = time.monotonic()
        s.scan(base, ["trap"])
        assert time.monotonic() - start < 8


def test_body_download_is_bounded():
    blob = b"\x00\x8f\x12\xfe" * (10 * 1024 * 1024)
    with serve(table({"backup.zip": (200, {"Content-Type": "application/zip"}, blob)})) as (base, _):
        s = make_scanner()
        sizes = []
        original = s._evaluate
        s._evaluate = lambda r, h: (sizes.append(len(r.content)), original(r, h))[1]
        s.scan(base, ["backup.zip"])
        assert max(sizes) <= 5 * 1024 * 1024, f"read {max(sizes) / 2**20:.0f} MiB into memory"


def test_redirects_stay_in_scope():
    with serve(table({"landing": (200, {}, b"third party host")})) as (other, other_log):
        with serve(table({"go": (302, {"Location": f"{other}/landing"}, b"")})) as (base, _):
            s = make_scanner(follow_redirects=True)
            s.scan(base, ["go"])
            assert other_log == []


def test_ipv6_loopback_is_treated_as_private():
    assert make_scanner()._private_target("[::1]:8080")


def test_learned_paths_do_not_cross_engagements(tmp_path):
    store = engine.LearningStore(str(tmp_path / "l.db"))
    headers = {"X-Powered-By": "PHP/8.2"}
    missing = (404, headers, b"nope")
    with serve(table({"acme-merger-portal": (200, headers, b"client A")}, missing)) as (a, _):
        make_scanner(learning=store).scan(a, ["acme-merger-portal"])
    with serve(table({}, missing)) as (b, log_b):
        make_scanner(learning=store).scan(b, ["admin"])
        assert "acme-merger-portal" not in [tok for _, _, tok in log_b]


def test_url_credentials_are_not_printed(capsys):
    with serve(table({"admin": (200, {}, b"panel")})) as (base, _):
        make_scanner().scan(base.replace("//", "//user:s3cret@"), ["admin"])
        assert "s3cret" not in capsys.readouterr().out



def test_bandit_changes_which_candidates_are_tested():
    tagged = [(f"{arm}-{i}", arm) for arm in ("extension", "pattern", "suffix") for i in range(60)]
    picks = []
    for winner in ("extension", "pattern"):
        s = make_scanner()
        for _ in range(200):
            for arm in ("extension", "pattern", "suffix"):
                s.bandit.update(arm, 1.0 if arm == winner else 0.0)
        picks.append({c for c, _ in s._order_candidates(tagged, 60)})
    assert picks[0] != picks[1]


def test_adaptive_budget_reaches_every_discovery():
    s = make_scanner()
    hits = sorted([".env", ".git", "admin", "api", "login"])
    chosen = [c for c, _ in s._order_candidates(s._generate_candidates(hits), 60)]
    reached = {h for h in hits if any(h in c for c in chosen)}
    assert reached == set(hits), f"only reached {sorted(reached)}"



def test_console_set_keeps_findings():
    with serve(table({"admin": (200, {}, b"panel")})) as (base, _):
        args = console_mod.build_parser().parse_args(["--allow-private", "--no-cache", "--no-color"])
        c = console_mod.Console(args)
        c.wordlist = ["admin"]
        c.do_scan(base)
        before = len(c._current_results())
        c.route("set threads 5")
        assert before and len(c._current_results()) == before


def test_env_redirecting_to_login_is_not_critical():
    item = triage.triage_finding({"url": "https://t/.env", "status": 302})
    assert item["severity"] != "critical"


def test_access_control_lowers_non_critical_severity():
    rank = triage.SEVERITY_RANK
    ok = triage.triage_finding({"url": "https://t/backup.zip", "status": 200})
    denied = triage.triage_finding({"url": "https://t/backup.zip", "status": 403})
    assert rank[denied["severity"]] < rank[ok["severity"]]


def test_csv_export_neutralises_formulas(tmp_path):
    out = tmp_path / "o.csv"
    with serve(table({"admin": (200, {"Content-Type": '=HYPERLINK("http://x","y")'}, b"panel")})) as (base, _):
        s = make_scanner()
        s.scan(base, ["admin"])
        s.export(str(out), "csv")
    rows = list(csv.DictReader(out.open()))
    assert not any(r["content_type"].startswith("=") for r in rows)


def test_unreachable_target_exits_non_zero():
    run = subprocess.run(
        [sys.executable, os.path.join(REPO, "ai_dirscan.py"), "-u", "http://127.0.0.1:9",
         "--allow-private", "--no-cache", "--retries", "0"],
        capture_output=True, text=True, timeout=60)
    assert run.returncode != 0
