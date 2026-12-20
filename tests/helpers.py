import contextlib
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import ai_dirscan as engine

NOT_FOUND = (404, {}, b"<html><h1>Not Found</h1></html>")


@contextlib.contextmanager
def serve(route):
    log = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _reply(self):
            token = self.path.lstrip("/")
            log.append((time.monotonic(), self.command, token))
            status, headers, body = route(token)
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                with contextlib.suppress(OSError):
                    self.wfile.write(body)

        do_GET = do_HEAD = _reply

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", log
    finally:
        server.shutdown()
        server.server_close()


def make_scanner(learning=None, checkpoint=None, **over):
    args = engine.build_parser().parse_args(["-u", "x", "--allow-private", "--no-color"])
    args.jitter = 0
    for key, value in over.items():
        setattr(args, key, value)
    engine.STOP_EVENT.clear()
    return engine.Scanner(args, learning, checkpoint)


def found(scanner, base):
    return {r["url"][len(base) + 1:] for r in scanner.results}


def table(entries, default=NOT_FOUND):
    return lambda token: entries.get(token, default)
