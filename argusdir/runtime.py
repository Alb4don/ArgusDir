from __future__ import annotations

import getpass
import os
import signal
import sys
import threading
from contextlib import contextmanager

from argusdir.errors import InputError
from argusdir.store import PASSPHRASE_VARIABLE, LearningStore
from argusdir.ui import TerminalUI
from argusdir.validation import clean_wordlist_entry, is_safe_path_token, safe_text

DEFAULT_WORDS = (
    "admin", "administrator", "api", "assets", "backup", "cache", "config", "css", "data", "db", "dev", "docs",
    "downloads", "files", "images", "img", "includes", "js", "logs", "media", "private", "public", "scripts",
    "static", "temp", "test", "tmp", "uploads", "user", "users", "var", "wp-admin", "wp-content", "wp-includes",
    "phpmyadmin", "login", "dashboard", "server-status", ".git", ".env", "robots.txt", "sitemap.xml",
)


def load_wordlist(filepath, use_color=True, ui=None):
    ui = ui or TerminalUI(no_color=not use_color)
    if not filepath:
        return list(DEFAULT_WORDS)
    try:
        if filepath == "-":
            lines = sys.stdin.read().splitlines()
        else:
            with open(filepath, encoding="utf-8", errors="replace") as stream:
                lines = stream.read().splitlines()
    except OSError:
        raise InputError(f"wordlist could not be read: {safe_text(filepath)}") from None
    entries = [clean_wordlist_entry(line) for line in lines if line.strip() and not line.startswith("#")]
    words = list(dict.fromkeys(entry for entry in entries if is_safe_path_token(entry)))
    rejected = sum(not is_safe_path_token(entry) for entry in entries if entry)
    if not words:
        raise InputError("the wordlist has no usable entries")
    if rejected:
        ui.warn(f"{rejected} wordlist entries cannot be used as paths and were skipped")
    return words


def open_store(args, ui):
    enabled = not args.no_cache
    store = LearningStore(args.cache_db, enabled=enabled)
    if enabled and not store.available and "is locked" in store.reason and sys.stdin.isatty():
        try:
            passphrase = getpass.getpass("Database passphrase (leave empty to continue without it): ")
        except (EOFError, KeyboardInterrupt):
            passphrase = ""
        if passphrase:
            store = LearningStore(args.cache_db, passphrase=passphrase)
    if enabled and not store.available:
        ui.warn(f"learning is off: {store.reason}")
    return store


def proxy_notice(args, ui):
    present = any(os.environ.get(name) for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"))
    if present and not (args.proxy or args.env_proxy):
        ui.note("proxy variables are set but not used; add --env-proxy to use them")


@contextmanager
def interruptible(stop, ui):
    stop.clear()
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    previous = signal.getsignal(signal.SIGINT)

    def handler(_number, _frame):
        if stop.is_set():
            raise KeyboardInterrupt
        stop.set()

    signal.signal(signal.SIGINT, handler)
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, previous)
        if stop.is_set():
            ui.line("  interrupted; results so far were kept")


__all__ = ["DEFAULT_WORDS", "PASSPHRASE_VARIABLE", "interruptible", "load_wordlist", "open_store", "proxy_notice"]
