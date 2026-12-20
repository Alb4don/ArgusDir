import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone

import pytest
from helpers import NOT_FOUND, make_scanner, serve, table

import ai_dirscan as engine
import argus_console
from argusdir import cli, registry
from argusdir.audit import AuditLog, verify_audit_log
from argusdir.errors import InputError, ScopeError, WindowClosed
from argusdir.scope import Scope, load_engagement
from argusdir.ui import WORDMARK, TerminalUI
from argusdir.validation import parse_target

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGES = {
    "admin": (200, {}, b"<html><title>Admin</title><form><input type=password></form></html>"),
    ".env": (200, {}, b"SECRET_KEY=abcdef123456\n"), "robots.txt": (200, {}, b"User-agent: *\nDisallow:\n"),
}


def run(*arguments, env=None, stdin=""):
    return subprocess.run([sys.executable, *arguments], capture_output=True, text=True, timeout=90, cwd=ROOT, input=stdin, env={**os.environ, **(env or {})})


def engagement_file(tmp_path, **over):
    data = {"id": "acme-2026", "hosts": ["127.0.0.1"], **over}
    path = tmp_path / "engagement.json"
    path.write_text(json.dumps(data))
    return str(path)


@pytest.mark.parametrize("fmt", ["json", "report", "jsonl", "csv", "sarif", "html"])
def test_given_findings_when_exported_then_every_format_is_written(tmp_path, fmt):
    out = tmp_path / f"out.{fmt}"
    with serve(table(PAGES)) as (base, _):
        assert cli.scan_entry(["-u", base, "--allow-private", "--no-cache", "-o", str(out), "--format", fmt]) == 0
    text = out.read_text(encoding="utf-8")
    assert "/.env" in text
    assert "abcdef123456" not in text


def test_given_saved_results_when_triaged_then_findings_are_ranked(tmp_path, capsys):
    out = tmp_path / "out.json"
    with serve(table(PAGES)) as (base, _):
        cli.scan_entry(["-u", base, "--allow-private", "--no-cache", "-o", str(out)])
    rows = json.loads(out.read_text())
    assert isinstance(rows, list)
    assert {"url", "status", "content_type", "directory_listing", "cms", "strategy"} <= set(rows[0])
    capsys.readouterr()
    assert cli.triage_entry(["-f", str(out), "--once", "critical", "--no-color"]) == 0
    shown = capsys.readouterr().out
    assert "/.env" in shown
    assert "/admin" not in shown
    assert cli.triage_entry(["-f", str(out), "--once", "explain .env"]) == 0
    assert "rotate" in capsys.readouterr().out


def test_given_no_findings_when_scanned_then_output_file_still_exists(tmp_path):
    out = tmp_path / "out.json"
    with serve(table({})) as (base, _):
        assert cli.scan_entry(["-u", base, "--allow-private", "--no-cache", "-o", str(out)]) == 0
    assert json.loads(out.read_text()) == []


def test_exit_codes_distinguish_partial_failed_and_usage(tmp_path, capsys):
    def flaky(token):
        return (503, {}, b"") if token == "login" else NOT_FOUND

    with serve(flaky) as (base, _):
        assert cli.scan_entry(["-u", base, "--allow-private", "--no-cache"]) == 3
    assert cli.scan_entry(["-u", "http://127.0.0.1:9", "--allow-private", "--no-cache", "--retries", "0"]) == 4
    assert cli.scan_entry(["-u", "http://127.0.0.1:9", "--threads", "0"]) == 2
    assert cli.scan_entry(["-u", "http://127.0.0.1:9", "-l", str(tmp_path / "missing.txt")]) == 2
    assert "Traceback" not in "".join(capsys.readouterr())


def test_internal_failures_show_only_a_reference(tmp_path, monkeypatch, capsys):
    log = tmp_path / "log.txt"
    monkeypatch.setattr(cli, "load_wordlist", lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("password=hunter2 /etc/private")))
    assert cli.scan_entry(["-u", "http://127.0.0.1:9", "--log-file", str(log)]) == 1
    shown = "".join(capsys.readouterr())
    assert "reference" in shown
    for leaked in ("hunter2", "Traceback", "RuntimeError", "/etc/private", ".py"):
        assert leaked not in shown
    assert "RuntimeError" in log.read_text()
    assert "hunter2" not in log.read_text()


def test_worker_crash_is_counted_and_scan_continues(monkeypatch, capsys):
    with serve(table(PAGES)) as (base, _):
        scanner = make_scanner(adaptive_budget=0)
        original = scanner._evaluate

        def fragile(response, host):
            if response.token == "admin":
                raise RuntimeError("secret detail")
            return original(response, host)

        scanner._evaluate = fragile
        scanner.scan(base, ["admin", ".env"])
        assert scanner.health[base].failed == 1
        assert scanner.health[base].state == "partial"
        assert len(scanner.results) == 1
    assert "secret detail" not in capsys.readouterr().out


def test_engagement_controls_scope_window_exclusions_and_audit(tmp_path):
    path, audit = engagement_file(tmp_path, exclude_paths=["/admin", "/*.env"], max_rps=200, headers=["X-Test: acme"]), tmp_path / "audit.log"
    with serve(table(PAGES)) as (base, log):
        code = cli.scan_entry(["-u", base, "--allow-private", "--no-cache", "--engagement", path, "--audit-log", str(audit)])
        tokens = [token for _, _, token in log]
    assert code == 0
    assert "admin" not in tokens
    assert ".env" not in tokens
    intact, count, _ = verify_audit_log(str(audit))
    assert intact
    assert count == len(log)
    lines = audit.read_text().splitlines()
    audit.write_text("\n".join(lines[:2] + lines[3:]) + "\n")
    assert not verify_audit_log(str(audit))[0]
    with pytest.raises(InputError):
        AuditLog(str(audit))


def test_target_outside_engagement_is_refused(tmp_path):
    engagement = load_engagement(engagement_file(tmp_path, hosts=["*.acme.example", "api.other.example:8443"]))
    Scope(parse_target("https://www.acme.example"), engagement)
    Scope(parse_target("https://api.other.example:8443"), engagement)
    for url in ("https://acme.example", "https://evilacme.example", "https://api.other.example", "https://www.acme.example.evil.example"):
        with pytest.raises(ScopeError):
            Scope(parse_target(url), engagement)


def test_closed_window_prevents_every_request(tmp_path):
    now = datetime.now(timezone.utc)
    path = engagement_file(tmp_path, window={"start": (now - timedelta(days=2)).isoformat(), "end": (now - timedelta(days=1)).isoformat()})
    with serve(table(PAGES)) as (base, log):
        scanner = engine.Scanner(engine.build_parser().parse_args(["-u", "x", "--allow-private"]), None, None, load_engagement(path))
        with pytest.raises(WindowClosed):
            scanner.scan(base, ["admin"])
        assert log == []
        assert cli.scan_entry(["-u", base, "--allow-private", "--no-cache", "--engagement", path]) == 3


@pytest.mark.parametrize("data", [
    {"hosts": []}, {"id": "../x"}, {"surprise": 1}, {"max_rps": -1}, {"max_rps": True}, {"window": {"start": "2026-01-01T00:00:00"}},
    {"headers": ["X: a\r\nY: b"]}, {"hosts": "127.0.0.1"},
])
def test_invalid_engagement_files_are_refused(tmp_path, data):
    with pytest.raises(InputError):
        load_engagement(engagement_file(tmp_path, **data))


def test_filters_remove_matching_responses():
    pages = {"one": (200, {}, b"maintenance banner"), "two": (200, {}, b"x" * 33), "three": (418, {}, b"teapot page"), "four": (200, {}, b"kept page body")}
    with serve(table(pages)) as (base, _):
        scanner = make_scanner(exclude_regex="maintenance", exclude_size=[33], exclude_status=[418], adaptive_budget=0)
        scanner.scan(base, list(pages))
        assert [item["url"].rsplit("/", 1)[1] for item in scanner.results] == ["four"]


def test_lost_session_stops_the_scan():
    started = time.monotonic()

    def route(token):
        if token == "account":
            return (200, {}, b"your account") if time.monotonic() - started < 1 else (302, {"Location": "/login"}, b"")
        return NOT_FOUND

    with serve(route) as (base, _):
        scanner = make_scanner(auth_check="account", max_rps=20)
        scanner.scan(base, [f"w{i}" for i in range(30)])
        assert "session" in scanner.health[base].reason


def test_request_limit_is_reported_as_partial():
    with serve(table({})) as (base, log):
        scanner = make_scanner(max_requests=20, threads=2)
        scanner.scan(base, [f"w{i}" for i in range(100)])
        assert scanner.health[base].state == "partial"
        assert len(log) <= 22


def test_console_session_from_scan_to_export(tmp_path, capsys, monkeypatch):
    out = tmp_path / "my report.html"
    with serve(table(PAGES)) as (base, _):
        script = iter([
            f"scan {base}", "2", "critical", "show .env", "check absent", "check robots.txt", "false /admin", "set threads 4", "set threads lots",
            "findings", "suppressed", "settings", f'export "{out}"', "export x.exe", "show 99999", "home", "nonsense words", "ask hi", "quit",
        ])
        console = argus_console.Console(argus_console.build_parser().parse_args(["--allow-private", "--no-color"]))
        monkeypatch.setattr(console, "_input", lambda _prompt: next(script))
        console.run()
        console.close()
    shown = capsys.readouterr().out
    for expected in ("ArgusDir 3.0.0", "/.env", "rotate", "not found", "marked false", "threads is now 4", "needs a number", "use one of these", "not recognised", "no language model"):
        assert expected in shown, expected
    assert "Traceback" not in shown
    assert out.exists()


def test_console_hides_internal_errors(monkeypatch, capsys):
    console = argus_console.Console(argus_console.build_parser().parse_args(["--no-cache"]))
    monkeypatch.setattr(console, "do_settings", lambda: 1 / 0)
    assert console.handle("settings")
    shown = capsys.readouterr().out
    assert "reference" in shown
    assert "ZeroDivision" not in shown


def test_wordmark_and_banner_spell_the_tool_name(capsys):
    TerminalUI().banner()
    assert capsys.readouterr().out.startswith("ArgusDir 3.0.0")
    pyfiglet = pytest.importorskip("pyfiglet")
    expected = [line.rstrip() for line in pyfiglet.figlet_format("ArgusDir", font="standard").splitlines() if line.strip()]
    assert [line.rstrip() for line in WORDMARK] == expected


def test_old_commands_still_run():
    for script in ("ai_dirscan.py", "argus_console.py", "argus_triage.py"):
        assert run(script, "-h").returncode == 0
    assert run("-m", "argusdir", "--version").stdout.strip() == "ArgusDir 3.0.0"
    sample = json.dumps([{"url": "https://t/.git", "status": 403, "content_type": "", "directory_listing": False, "cms": None, "strategy": "base"}])
    assert "/.git" in run("argus_triage.py", "-f", "-", "--report", stdin=sample).stdout


def test_diff_and_store_commands(tmp_path, capsys):
    before, after = tmp_path / "a.json", tmp_path / "b.json"
    before.write_text(json.dumps([{"url": "https://t/a", "status": 200}, {"url": "https://t/b", "status": 200}]))
    after.write_text(json.dumps([{"url": "https://t/b", "status": 403}, {"url": "https://t/c", "status": 200}]))
    assert cli.entry(["diff", str(before), str(after)]) == 0
    assert "1 new, 1 gone, 1 changed" in capsys.readouterr().out
    assert cli.entry(["store", "status", "--cache-db", str(tmp_path / "s.db")]) == 0
    assert cli.entry(["store", "forget", "nobody", "--cache-db", str(tmp_path / "s.db")]) == 0


def test_damaged_checkpoint_is_reported(tmp_path, capsys):
    path = tmp_path / "cp.json"
    path.write_text("{broken")
    assert cli.scan_entry(["-u", "http://127.0.0.1:9", "--checkpoint", str(path), "--no-cache"]) == 2
    assert "--no-resume" in "".join(capsys.readouterr())


def test_plugins_load_only_by_name_and_cannot_replace_builtins(monkeypatch):
    class Point:
        name = "demo"

        @staticmethod
        def load():
            def register(exporters, generators, verifiers):
                exporters.register("demo-text", lambda report: "demo")
            return register

    monkeypatch.setattr(registry, "_entry_points", lambda: [Point])
    monkeypatch.setattr(registry.exporters, "_items", dict(registry.exporters._items))
    assert registry.load_plugins(None) == []
    assert "demo-text" not in registry.exporters.names()
    registry.load_plugins(["demo"])
    assert registry.exporters.get("demo-text")({}) == "demo"
    with pytest.raises(InputError):
        registry.exporters.register("json", lambda report: "")
    with pytest.raises(InputError):
        registry.load_plugins(["absent"])


@pytest.mark.skipif(os.name != "posix", reason="uses POSIX signals")
def test_interrupt_keeps_results_and_resumes(tmp_path):
    import signal
    words, cp, out = tmp_path / "w.txt", tmp_path / "cp.json", tmp_path / "o.json"
    words.write_text("\n".join(["admin"] + [f"w{i}" for i in range(400)]))
    command = [sys.executable, "ai_dirscan.py", "-l", str(words), "--allow-private", "--no-cache", "--checkpoint", str(cp), "-o", str(out), "-u"]
    with serve(table(PAGES)) as (base, log):
        process = subprocess.Popen([*command, base, "--max-rps", "60"], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        time.sleep(3)
        process.send_signal(signal.SIGINT)
        shown, _ = process.communicate(timeout=30)
        assert process.returncode == 130, shown
        assert "Traceback" not in shown
        assert json.loads(out.read_text())
        first = len(log)
        assert subprocess.run([*command, base], cwd=ROOT, capture_output=True, timeout=60).returncode == 0
        tokens = [token for _, _, token in log]
        assert tokens[first:].count("admin") == 0
        assert all(f"w{i}" in tokens for i in range(400))


def test_html_report_escapes_target_controlled_text():
    hostile = "https://t/<script>alert(1)</script>\"onload=x"
    item = {"url": hostile, "status": 200, "verification": "<b>x</b>", "evidence": "<img src=x onerror=alert(1)>"}
    page = registry.exporters.get("html")({"findings": [item], "scans": [], "security_events": [], "engagement": "<i>e</i>"})
    for text in ("<script", "<img", "<b>x", "<i>e"):
        assert text not in page
    assert "default-src 'none'" in page


def test_allocator_gives_most_of_the_budget_to_the_better_strategy():
    scanner = make_scanner()
    for _ in range(50):
        scanner.bandit.update("good", 1.0)
        scanner.bandit.update("poor", 0.0)
    tagged = [(f"{arm}-{index}", arm) for arm in ("good", "poor") for index in range(100)]
    chosen = [arm for _, arm in scanner._order_candidates(tagged, 60)]
    assert chosen.count("good") >= 55
