import gzip
import socket
import threading
import time

import pytest
from helpers import NOT_FOUND, make_scanner, serve, table

import ai_dirscan as engine
from argusdir import transport
from argusdir.errors import ScopeError, TransportFailure, Unreachable
from argusdir.transport import is_internal_address, retry_after_seconds


@pytest.mark.parametrize("address", [
    "127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fe80::1%eth0", "fd00::1",
    "::ffff:127.0.0.1", "64:ff9b::a9fe:a9fe", "2002:7f00:1::", "224.0.0.1",
])
def test_internal_addresses_are_recognised(address):
    assert is_internal_address(address)


@pytest.mark.parametrize("address", ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946", "64:ff9b::5db8:d822"])
def test_public_addresses_are_allowed(address):
    assert not is_internal_address(address)


def test_dns_rebinding_is_blocked_at_connection_time(monkeypatch):
    with serve(table({})) as (base, log):
        port = int(base.rsplit(":", 1)[1])
        answers = iter(["93.184.216.34"])
        original = socket.getaddrinfo

        def rebinding(host, *args, **kwargs):
            if host != "rebind.example":
                return original(host, *args, **kwargs)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (next(answers, "127.0.0.1"), port))]

        monkeypatch.setattr(transport.socket, "getaddrinfo", rebinding)
        scanner = make_scanner(allow_private=False, retries=0)
        with pytest.raises((ScopeError, Unreachable)):
            scanner.scan(f"http://rebind.example:{port}", ["admin"])
        assert log == []
        assert scanner.monitor.counts["private_address"] >= 1


def test_private_target_is_refused_without_permission():
    with serve(table({})) as (base, log):
        with pytest.raises(ValueError, match="allow-private"):
            make_scanner(allow_private=False).scan(base, ["admin"])
        assert log == []


def test_unresolvable_name_fails_closed(monkeypatch):
    monkeypatch.setattr(transport.socket, "getaddrinfo", lambda *_a, **_k: (_ for _ in ()).throw(socket.gaierror()))
    with pytest.raises(Unreachable):
        make_scanner(allow_private=False).scan("http://missing.example", ["admin"])


def test_decompression_bomb_is_cut_off_and_reported():
    bomb = gzip.compress(b"\x00" * (64 * 1024 * 1024))
    with serve(table({"admin": (200, {"Content-Encoding": "gzip"}, bomb)})) as (base, _):
        scanner = make_scanner()
        scanner.scan(base, ["admin"])
        assert scanner.results[0]["truncated"]
        assert scanner.results[0]["length"] <= 1024 * 1024
        assert scanner.monitor.counts["decompression_bomb"] >= 1


def test_repeated_hostile_responses_stop_the_target():
    bomb = gzip.compress(b"\x00" * (8 * 1024 * 1024))
    pages = {f"p{i}": (200, {"Content-Encoding": "gzip"}, bomb) for i in range(60)}
    with serve(table(pages)) as (base, log):
        scanner = make_scanner(threads=2)
        scanner.scan(base, list(pages))
        assert scanner.health[base].state == "partial"
        assert "hostile" in scanner.health[base].reason
        assert len(log) < 30


def test_slow_response_is_closed_at_the_deadline():
    listener = socket.create_server(("127.0.0.1", 0))
    closing = threading.Event()

    def drip(connection):
        connection.recv(4096)
        connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
        while not closing.wait(0.1):
            try:
                connection.sendall(b"x")
            except OSError:
                return

    def accept():
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=drip, args=(connection,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    scanner = make_scanner(timeout=0.5, retries=0)
    session = scanner._open_session(f"http://127.0.0.1:{listener.getsockname()[1]}")
    started = time.monotonic()
    with pytest.raises(TransportFailure, match="too long"):
        session.client.request("GET", session.target.base_url + "/")
    assert time.monotonic() - started < 6
    assert scanner.monitor.counts["slow_response"] == 1
    closing.set()
    listener.close()


def test_credentials_are_not_sent_to_another_origin(tmp_path):
    from argusdir.scope import load_engagement

    received = {}
    with serve(table({"landing": (200, {}, b"other host")})) as (other, _):
        with serve(table({"go": (302, {"Location": f"{other}/landing"}, b"")})) as (base, _):
            path = tmp_path / "e.json"
            path.write_text('{"id": "x", "hosts": ["127.0.0.1"]}')
            scanner = engine.Scanner(
                _args(headers=["Authorization: Bearer abc", "Cookie: s=1"], follow_redirects=True), None, None, load_engagement(str(path)))
            session = scanner._open_session(base)
            original = session.client.session.request

            def spy(method, url, headers=None, **kwargs):
                received[url] = {name.lower() for name in headers}
                return original(method, url, headers=headers, **kwargs)

            session.client.session.request = spy
            session.client.request("GET", f"{base}/go")
    assert "authorization" in received[f"{base}/go"]
    assert not {"authorization", "cookie"} & received[f"{other}/landing"]


def _args(**over):
    args = engine.build_parser().parse_args(["-u", "x", "--allow-private", "--no-color"])
    args.jitter = 0
    for key, value in over.items():
        setattr(args, key, value)
    engine.STOP_EVENT.clear()
    return args


def test_environment_proxy_is_ignored_unless_requested(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    with serve(table({"admin": (200, {}, b"panel")})) as (base, _):
        scanner = make_scanner()
        assert scanner.scan(base, ["admin"]) >= 1


def test_explicit_proxy_and_replay_proxy_receive_requests():
    def route(token):
        if "admin" in token:
            return 200, {}, b"admin panel"
        return NOT_FOUND

    with serve(route) as (proxy, seen):
        scanner = make_scanner(proxy=proxy)
        scanner.scan("http://target.example", ["admin"])
        assert any(token.startswith("http://target.example") for _, _, token in seen)
    with serve(table({})) as (replay, replayed):
        with serve(table({"admin": (200, {}, b"panel")})) as (base, _):
            make_scanner(replay_proxy=replay).scan(base, ["admin", "absent"])
        assert [token for _, _, token in replayed] == [f"{base}/admin"]


@pytest.mark.parametrize("value,low,high", [("5", 5, 5), ("", 0, 0), ("nonsense", 0, 0), ("-3", 0, 0), ("9" * 400, 1, 10**8)])
def test_retry_after_parsing(value, low, high):
    assert low <= retry_after_seconds(value) <= high
