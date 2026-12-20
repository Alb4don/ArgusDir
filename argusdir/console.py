from __future__ import annotations

import os
import re
import shlex

from argusdir.allocation import PRIOR_LIMIT
from argusdir.engine import STOP_EVENT, Scanner
from argusdir.errors import ArgusError, InputError
from argusdir.logs import log_internal_error
from argusdir.monitor import SecurityMonitor
from argusdir.runtime import interruptible, load_wordlist, open_store
from argusdir.settings import Settings
from argusdir.triage import TriageSession, severity_counts
from argusdir.ui import TerminalUI
from argusdir.validation import parse_target, safe_text

COMMANDS = (
    ("scan <url>", "scan a target, or the current one when no address is given"),
    ("check <path>", "request one path and compare it with random paths"),
    ("findings [filter]", "list findings; filter by critical, 403, confirmed or first"),
    ("show <number or path>", "why a finding matters and what to do about it"),
    ("real / false <number>", "record your judgement so later scans use it"),
    ("suppressed", "responses that were left out, and why"),
    ("set <option> <value>", "threads, timeout, depth, rps, delay, retries, budget, head-first, wordlist"),
    ("settings", "current options"),
    ("export <file>", "save by extension: .json .jsonl .csv .html .sarif"),
    ("ask <question>", "discuss findings with the configured language model"),
    ("home, help, quit", ""),
)
MENU = (("1", "scan"), ("2", "findings"), ("3", "settings"), ("4", "export"), ("5", "help"))
OPTIONS = {
    "threads": ("threads", int), "timeout": ("timeout", float), "depth": ("depth", int), "rps": ("max_rps", float),
    "max-rps": ("max_rps", float), "delay": ("delay", float), "retries": ("retries", int), "budget": ("adaptive_budget", int),
}
FORMATS = {".json": "json", ".jsonl": "jsonl", ".csv": "csv", ".html": "html", ".htm": "html", ".sarif": "sarif"}


class Console:
    def __init__(self, args, learning=None, engagement=None, audit=None, ui=None, model=None, monitor=None):
        self.args = args
        self.ui = ui or TerminalUI(no_color=args.no_color)
        self.wordlist = load_wordlist(args.list_file, not args.no_color, ui=self.ui)
        self.learning = learning if learning is not None else open_store(args, self.ui)
        self.engagement, self.audit, self.model = engagement, audit, model
        self.monitor = monitor or SecurityMonitor()
        self.scanner = self._build()
        self.target = None
        self.listed = []

    def _build(self):
        return Scanner(self.args, self.learning, None, self.engagement, self.audit, self.ui, self.monitor)

    def _current_results(self):
        if not self.target:
            return []
        return [item for item in self.scanner.results if Scanner._belongs(item, self.target)]

    def _triage(self):
        return TriageSession(self._current_results())

    def _facts(self):
        counts = ", ".join(f"{count} {label}" for label, count in severity_counts(self._triage().items)) or "none"
        store = self.learning
        if store.available:
            records = sum(store.summary().values())
            memory = f"encrypted, opened with {'a passphrase' if store.protection == 'passphrase' else 'a key file'}, {records} records"
        else:
            memory = f"off ({store.reason})"
        rate = f", up to {self.args.max_rps:g} requests/s" if self.args.max_rps else ""
        return (
            ("target", self.target or "none"),
            ("engagement", self.engagement.identifier if self.engagement else "none; findings are remembered per host"),
            ("findings", counts), ("memory", memory),
            ("scan", f"{len(self.wordlist)} words, {self.args.threads} threads, depth {self.args.depth}{rate}"),
        )

    def home(self):
        self.ui.banner(self._facts())
        self.ui.line("  ".join(f"{key} {name}" for key, name in MENU))
        self.ui.line("Scan only systems you are authorised to test.", "dim")
        self.ui.line()

    def do_scan(self, text):
        url = text.strip() or self.target
        if not url:
            raise InputError("no target yet; use: scan https://example.com")
        base = parse_target(url).base_url
        self.target = base
        with interruptible(STOP_EVENT, self.ui):
            found = self.scanner.scan(url, list(self.wordlist))
        health = self.scanner.health[base]
        ending = f"{found} new finding(s), {health.tested} tested, {health.suppressed} suppressed, {health.seconds:g}s"
        self.ui.line(f"  {health.state}: {ending}")
        if health.state != "complete":
            self.ui.warn(health.reason)
        self.ui.line()

    def do_check(self, text):
        if not self.target:
            raise InputError("no target yet; scan one first")
        if not text:
            raise InputError("name a path, for example: check .env")
        with interruptible(STOP_EVENT, self.ui):
            result = self.scanner.probe(self.scanner.prepare_target(self.target), text)
        if result["label"] == "hit":
            if not result["record"]:
                self.ui.line("  already in the findings")
        else:
            reason = {"missing": "not found", "filtered": "removed by your filters"}.get(result["label"], result["reason"])
            self.ui.line(f"  {result['status']}  {safe_text(result['url'], 300)}  {reason}")

    def do_findings(self, text):
        title, self.listed = self._triage().select(text or "all")
        if title is None:
            raise InputError("filter not recognised; try critical, high, 403, confirmed or first")
        self.ui.findings(self.listed, title)

    def _pick(self, text):
        choice = text.strip().lstrip("#")
        if not choice:
            raise InputError("name a finding by its number or path")
        if choice.isdigit() and len(choice) < 6:
            items = self.listed or self._triage().items
            if 1 <= int(choice) <= len(items):
                return items[int(choice) - 1]
        matches = self._triage().find(choice)
        if not matches:
            raise InputError("no finding matches that number or path")
        return matches[0]

    def do_show(self, text):
        self.ui.finding(self._pick(text))

    def do_mark(self, text, relevant):
        item = self._pick(text)
        record = next(entry for entry in self.scanner.results if entry["url"] == item["url"])
        saved = self.scanner.mark(record, relevant)
        seen = self.scanner.model.seen
        self.ui.line(f"  {item['path']} marked {'real' if relevant else 'false'}" + ("" if saved else "; kept for this session only"))
        if not self.scanner.model.ready:
            self.ui.note(f"the relevance model starts after 10 examples of each kind; it has {seen[1]} real and {seen[0]} false")

    def do_suppressed(self):
        items = [item for item in self.scanner.suppressed if self.target and Scanner._belongs(item, self.target)]
        for item in items[:50]:
            self.ui.line(f"  {item['status']}  {safe_text(item['url'], 300)}  {item['reason']}")
        self.ui.line(f"  {len(items)} response(s) suppressed" + ("; showing 50" if len(items) > 50 else ""))

    def do_set(self, text):
        name, _, value = text.strip().partition(" ")
        name, value = name.lower().replace("_", "-"), value.strip()
        if not name or not value:
            raise InputError("use: set threads 20")
        if name == "wordlist":
            self.wordlist = load_wordlist(value, not self.args.no_color, ui=self.ui)
            return
        if name == "head-first":
            if value.lower() not in ("on", "off"):
                raise InputError("head-first is on or off")
            field, parsed = "head_first", value.lower() == "on"
        elif name in OPTIONS:
            field, convert = OPTIONS[name]
            try:
                parsed = convert(value)
            except ValueError:
                raise InputError(f"{name} needs a number") from None
            if field == "max_rps" and parsed == 0:
                parsed = None
        else:
            raise InputError("unknown option; try " + ", ".join([*sorted(OPTIONS), "head-first", "wordlist"]))
        previous = getattr(self.args, field)
        setattr(self.args, field, parsed)
        try:
            Settings.from_args(self.args)
        except InputError:
            setattr(self.args, field, previous)
            raise
        old = self.scanner
        self.scanner = self._build()
        self.scanner.adopt(old)
        old.close()
        self.ui.line(f"  {name} is now {value}")

    def do_settings(self):
        rows = [(name, getattr(self.args, name)) for name in ("threads", "timeout", "depth", "retries", "delay")]
        rows += [("rps", self.args.max_rps or "no cap"), ("budget", self.args.adaptive_budget), ("head-first", "on" if self.args.head_first else "off")]
        history = self.scanner.model.seen
        rows += [("wordlist", f"{len(self.wordlist)} words"), ("relevance model", f"{'active' if self.scanner.model.ready else 'collecting examples'}, {history[1]} real and {history[0]} false")]
        rows += [("strategy memory", f"earlier results count for at most {PRIOR_LIMIT:g} requests")]
        self.ui.pairs([(name, str(value)) for name, value in rows])

    def do_export(self, text):
        try:
            parts = shlex.split(text, posix=os.name == "posix")
        except ValueError:
            raise InputError("the file name has an unclosed quote") from None
        if len(parts) != 1:
            raise InputError("use: export report.html")
        filepath = parts[0].strip("\"'")
        extension = os.path.splitext(filepath)[1].lower()
        if extension not in FORMATS:
            raise InputError("use one of these extensions: " + " ".join(FORMATS))
        if os.path.exists(filepath) and self.ui.interactive and self._input(f"Replace {safe_text(filepath, 80)}? [y/N] ").strip().lower() != "y":
            return
        self.scanner.export(filepath, FORMATS[extension])
        self.ui.line(f"  saved {safe_text(filepath)}")

    def do_ask(self, text):
        if self.model is None:
            raise InputError("no language model is configured; start with --llm")
        items = self._triage().items
        if not items:
            raise InputError("there are no findings to discuss")
        answer, problem = self.model.ask(text, items)
        if answer:
            self.ui.line(answer)
            self.ui.note("written by a language model; severities and checks above come from the rules")
        else:
            self.ui.warn(problem)

    def do_help(self):
        self.ui.pairs(COMMANDS)

    def _input(self, prompt):
        return input(prompt)

    def _menu(self, choice):
        if choice == "1":
            self.do_scan(self._input(f"Target{f' [{self.target}]' if self.target else ''}: "))
        elif choice == "4":
            self.do_export(self._input("File (.html, .json, .jsonl, .csv, .sarif): "))
        else:
            {"2": lambda: self.do_findings(""), "3": self.do_settings, "5": self.do_help}[choice]()

    def route(self, text):
        raw = text.strip()
        word, _, rest = raw.partition(" ")
        command, rest = word.lower(), rest.strip()
        if not raw:
            return True
        if command in ("quit", "exit", "bye", "q", ":q"):
            return False
        if raw in dict(MENU):
            self._menu(raw)
        elif command in ("scan", "run", "rescan"):
            self.do_scan("" if rest.lower() == "again" else rest)
        elif command in ("check", "probe", "verify", "test", "try"):
            self.do_check(rest)
        elif command == "set":
            self.do_set(rest)
        elif command in ("show", "explain", "why"):
            self.do_show(rest)
        elif command in ("real", "false"):
            self.do_mark(rest, command == "real")
        elif command == "export":
            self.do_export(rest)
        elif command == "ask":
            self.do_ask(rest)
        elif command in ("findings", "results", "list", "recap"):
            self.do_findings(rest)
        elif command == "suppressed":
            self.do_suppressed()
        elif command in ("settings", "config", "status", "setup"):
            self.do_settings()
        elif command in ("home", "clear", "banner"):
            self.ui.console.clear()
            self.home()
        elif command in ("help", "?", "commands"):
            self.do_help()
        elif re.match(r"https?://", raw, re.I):
            self.ui.line(f"To scan that address: scan {safe_text(raw, 300)}")
        else:
            session = self._triage()
            title, items = session.select(raw)
            if title is None:
                raise InputError("command not recognised; type help")
            self.listed = items
            self.ui.findings(items, title)
        return True

    def handle(self, text):
        try:
            return self.route(text)
        except ArgusError as exc:
            self.ui.error(str(exc))
        except KeyboardInterrupt:
            self.ui.line("  stopped")
        except Exception as exc:
            self.ui.error(f"something went wrong (reference {log_internal_error(exc)})")
        return True

    def run(self):
        enable_history()
        self.home()
        while True:
            try:
                text = self._input("argusdir> ")
            except (EOFError, KeyboardInterrupt):
                self.ui.line()
                break
            if not self.handle(text):
                break

    def close(self):
        self.scanner.close()
        self.learning.close()


def enable_history():
    try:
        import readline
    except ImportError:
        return
    words = sorted({entry[0].split()[0] for entry in COMMANDS[:-1]} | {"false", "home", "help", "quit"})

    def complete(text, state):
        options = [word for word in words if word.startswith(text)]
        return options[state] if state < len(options) else None

    readline.set_completer(complete)
    readline.parse_and_bind("tab: complete")


