from __future__ import annotations

import http.cookiejar
import ipaddress
import random
import socket
import threading
import time
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin, urlsplit

import requests
import urllib3
from requests.adapters import HTTPAdapter
from requests.structures import CaseInsensitiveDict
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.util import connection as socket_util

from argusdir import TOOL_NAME, __version__
from argusdir.errors import ScopeError, StopRequested, TransportFailure
from argusdir.validation import has_terminal_control, normalize_host

NAT64 = ipaddress.ip_network("64:ff9b::/96")
REDIRECTS = frozenset([301, 302, 303, 307, 308])
TRANSIENT = frozenset([502, 504])
MAX_HOPS = 5
SENSITIVE_HEADERS = ("authorization", "cookie", "proxy-authorization", "x-api-key")


class BlockedAddress(OSError):
    pass


def is_internal_address(address):
    ip = ipaddress.ip_address(address.split("%")[0])
    if ip.version == 6:
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif ip.sixtofour:
            ip = ip.sixtofour
        elif ip in NAT64:
            ip = ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
    return not ip.is_global or ip.is_multicast


def resolve(host, port):
    try:
        found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        return []
    return list(dict.fromkeys(item[4][0] for item in found))


class Watchdog:
    def __init__(self):
        self.lock = threading.Lock()
        self.entries = {}
        self.local = threading.local()
        self.closed = threading.Event()
        self.thread = None

    def arm(self, seconds):
        self.local.deadline = time.monotonic() + seconds

    def attach(self, sock):
        deadline = getattr(self.local, "deadline", None)
        if sock is None or deadline is None:
            return
        with self.lock:
            self.entries[threading.get_ident()] = (sock, deadline)
            if self.thread is None:
                self.thread = threading.Thread(target=self._run, daemon=True)
                self.thread.start()

    def release(self):
        with self.lock:
            self.entries.pop(threading.get_ident(), None)
        deadline = getattr(self.local, "deadline", None)
        self.local.deadline = None
        return deadline is not None and time.monotonic() >= deadline

    def _run(self):
        while not self.closed.wait(0.1):
            now = time.monotonic()
            with self.lock:
                for key, (sock, deadline) in list(self.entries.items()):
                    if now >= deadline:
                        self.entries.pop(key)
                        try:
                            sock.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            continue


def _connection_classes(watchdog, allow_internal, guard):
    class Deadline:
        def request(self, *args, **kwargs):
            result = super().request(*args, **kwargs)
            watchdog.attach(self.sock)
            return result

        def connect(self):
            result = super().connect()
            watchdog.attach(self.sock)
            return result

    class Vetted:
        def _new_conn(self):
            if not guard or allow_internal:
                return super()._new_conn()
            addresses = resolve(self.host.strip("[]"), self.port)
            if not addresses:
                raise urllib3.exceptions.NewConnectionError(self, "name resolution failed")
            if any(is_internal_address(address) for address in addresses):
                raise BlockedAddress("internal address")
            failure = None
            for address in addresses:
                try:
                    return socket_util.create_connection(
                        (address, self.port), self.timeout,
                        source_address=self.source_address, socket_options=self.socket_options,
                    )
                except OSError as exc:
                    failure = exc
            raise urllib3.exceptions.NewConnectionError(self, "connection failed") from failure

    plain = type("GuardedHTTPConnection", (Deadline, Vetted, HTTPConnection), {})
    secure = type("GuardedHTTPSConnection", (Deadline, Vetted, HTTPSConnection), {})
    return {
        "http": type("GuardedHTTPPool", (HTTPConnectionPool,), {"ConnectionCls": plain}),
        "https": type("GuardedHTTPSPool", (HTTPSConnectionPool,), {"ConnectionCls": secure}),
    }


class GuardedAdapter(HTTPAdapter):
    def __init__(self, watchdog, allow_internal, size):
        self.direct_classes = _connection_classes(watchdog, allow_internal, True)
        self.proxy_classes = _connection_classes(watchdog, allow_internal, False)
        super().__init__(max_retries=0, pool_connections=size, pool_maxsize=size)

    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = self.direct_classes

    def proxy_manager_for(self, proxy, **kwargs):
        manager = super().proxy_manager_for(proxy, **kwargs)
        if not proxy.lower().startswith("socks"):
            manager.pool_classes_by_scheme = self.proxy_classes
        return manager


class Response:
    def __init__(self, status_code, headers, content, url, truncated=False, declared=None):
        self.status_code = status_code
        self.headers = headers
        self.content = content
        self.url = url
        self.truncated = truncated
        self.declared = declared
        self.token = ""
        self._text = None

    @property
    def length(self):
        return self.declared if self.declared is not None else len(self.content)

    @property
    def text(self):
        if self._text is None:
            if b"\x00" in self.content[:2048]:
                self._text = ""
            else:
                kind = self.headers.get("content-type", "").lower()
                charset = kind.partition("charset=")[2].split(";")[0].strip(" \"'") or "utf-8"
                try:
                    self._text = self.content.decode(charset, "replace")
                except LookupError:
                    self._text = self.content.decode("utf-8", "replace")
        return self._text


def retry_after_seconds(value):
    if not value:
        return 0.0
    text = value.strip()
    if text.isdigit():
        return float(min(int(text[:9]), 10**8))
    try:
        return max(0.0, parsedate_to_datetime(text).timestamp() - time.time())
    except (TypeError, ValueError, OverflowError):
        return 0.0


class Client:
    def __init__(self, scope, rate, monitor, stop, settings, audit=None, proxy=None):
        self.scope = scope
        self.rate = rate
        self.monitor = monitor
        self.stop = stop
        self.settings = settings
        self.audit = audit
        self.watchdog = Watchdog()
        self.sent = 0
        self.lock = threading.Lock()
        self.rng = random.SystemRandom()
        self.session = requests.Session()
        self.session.trust_env = settings.env_proxy
        self.session.cookies.set_policy(http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))
        adapter = GuardedAdapter(self.watchdog, settings.allow_private, settings.threads * 2)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)
        chosen = proxy or settings.proxy
        if chosen:
            self.session.proxies = {"http": chosen, "https": chosen}
        if settings.client_cert:
            self.session.cert = settings.client_cert
        if settings.insecure:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        self.headers = CaseInsensitiveDict({
            "User-Agent": settings.user_agent or f"{TOOL_NAME}/{__version__}",
            "Accept": "*/*",
            "Accept-Encoding": "gzip, deflate",
        })
        for name, value in settings.headers:
            self.headers[name] = value
        if scope.target.authorization and "authorization" not in self.headers:
            self.headers["Authorization"] = scope.target.authorization

    def _headers_for(self, url):
        parts = urlsplit(url)
        origin = (parts.scheme, normalize_host(parts.hostname or ""), parts.port or (443 if parts.scheme == "https" else 80))
        target = self.scope.target
        same = origin == (target.scheme, target.host, target.port)
        upgraded = origin == ("https", target.host, 443) and target.port == 80
        if same or upgraded:
            return self.headers
        trusted = CaseInsensitiveDict({"User-Agent": self.headers["User-Agent"], "Accept": "*/*", "Accept-Encoding": "gzip, deflate"})
        return trusted

    def _read(self, reply, method):
        if method == "HEAD":
            return b"", False
        limit = self.settings.max_body
        chunks, total = [], 0
        for chunk in reply.raw.stream(8192, decode_content=True):
            chunks.append(chunk)
            total += len(chunk)
            if total >= limit:
                received = max(1, reply.raw.tell())
                if reply.headers.get("content-encoding") and total > received * 50:
                    self.monitor.record("decompression_bomb")
                return b"".join(chunks)[:limit], True
        return b"".join(chunks), False

    def _send(self, method, url):
        self.scope.check(url)
        host = self.scope.target.netloc
        if not self.rate.wait(host):
            raise StopRequested("stopped")
        self.scope.check(url)
        with self.lock:
            self.sent += 1
        self.watchdog.arm(self.settings.timeout * 2 + 2)
        reply, outcome, size, late = None, "error", 0, False
        try:
            reply = self.session.request(
                method, url, headers=dict(self._headers_for(url)), timeout=self.settings.timeout,
                allow_redirects=False, stream=True, verify=not self.settings.insecure,
            )
            content, truncated = self._read(reply, method)
            late = self.watchdog.release()
            if late:
                raise TransportFailure("response took too long")
            outcome, size = str(reply.status_code), len(content)
            declared = reply.headers.get("content-length", "")
            encoded = reply.headers.get("content-encoding")
            length = int(declared) if truncated and not encoded and declared.isdigit() else None
            if any(has_terminal_control(value) for value in reply.headers.values()):
                self.monitor.record("terminal_control", url)
            return Response(reply.status_code, reply.headers, content, reply.url, truncated, length)
        except (requests.exceptions.RequestException, urllib3.exceptions.HTTPError, OSError, ValueError) as exc:
            late = self.watchdog.release()
            reason = self._describe(exc, late)
            if reason == "blocked":
                self.monitor.record("private_address", url)
                raise ScopeError("hostname resolves to a private address") from exc
            raise TransportFailure(reason) from exc
        finally:
            if late:
                self.monitor.record("slow_response", url)
            if reply is not None:
                reply.close()
            if self.audit:
                self.audit.write(method, url, outcome, size)

    @staticmethod
    def _describe(exc, late):
        if late:
            return "response took too long"
        seen, current = set(), exc
        while current is not None and id(current) not in seen:
            if isinstance(current, BlockedAddress):
                return "blocked"
            seen.add(id(current))
            current = current.__cause__ or current.__context__
        if isinstance(exc, requests.exceptions.SSLError):
            return "TLS verification failed"
        if isinstance(exc, requests.exceptions.Timeout):
            return "timed out"
        if isinstance(exc, requests.exceptions.ProxyError):
            return "proxy refused the connection"
        if isinstance(exc, (requests.exceptions.ConnectionError, OSError)):
            return "connection failed"
        return "invalid response"

    def request(self, method, url):
        attempts = self.settings.retries + 1
        for attempt in range(attempts):
            last = attempt == attempts - 1
            try:
                response = self._follow(method, url)
            except TransportFailure:
                if last:
                    raise
            else:
                if response.status_code not in TRANSIENT:
                    return response
                if last:
                    raise TransportFailure("gateway error")
            if self.stop.wait(0.3 * 2**attempt + self.rng.uniform(0, 0.1)):
                raise StopRequested("stopped")
        raise TransportFailure("no attempts were made")

    def _follow(self, method, url):
        response = self._send(method, url)
        if not self.settings.follow_redirects:
            return response
        for _ in range(MAX_HOPS):
            location = response.headers.get("location")
            if response.status_code not in REDIRECTS or not location:
                return response
            destination = urljoin(response.url, location)
            try:
                self.scope.check(destination)
            except ScopeError:
                self.monitor.record("out_of_scope_redirect", destination)
                return response
            response = self._send(method, destination)
        return response

    def close(self):
        self.watchdog.closed.set()
        self.session.close()
