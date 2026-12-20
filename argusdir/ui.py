from __future__ import annotations

import sys
from urllib.parse import urlsplit

from rich.console import Console
from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeRemainingColumn
from rich.table import Table
from rich.text import Text

from argusdir import TOOL_NAME, __version__
from argusdir.triage import severity_counts, triage_all
from argusdir.validation import safe_text

WORDMARK = (
    r"    _                        ____  _",
    r"   / \   _ __ __ _ _   _ ___|  _ \(_)_ __",
    r"  / _ \ | '__/ _` | | | / __| | | | | '__|",
    r" / ___ \| | | (_| | |_| \__ \ |_| | | |",
    r"/_/   \_\_|  \__, |\__,_|___/____/|_|_|",
    r"             |___/",
)
SEVERITY_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "blue", "info": "dim"}


def status_style(status):
    if status < 300:
        return "green"
    if status < 400:
        return "cyan"
    return "yellow" if status < 500 else "red"


class TerminalUI:
    def __init__(self, no_color=False, quiet=False, stderr=False):
        self.console = Console(no_color=no_color, highlight=False, markup=False, emoji=False, stderr=stderr, soft_wrap=False)
        self.quiet = quiet
        self.progress = None
        self.job = None
        self.origin = ""

    @property
    def interactive(self):
        return self.console.is_terminal and sys.stdin.isatty()

    def line(self, text="", style=None):
        if not self.quiet:
            self.console.print(Text(text, style=style or ""))

    def note(self, text):
        self.line(f"  {text}", "dim")

    def warn(self, text):
        self.console.print(Text.assemble(("  warning  ", "yellow"), text))

    def error(self, text):
        self.console.print(Text.assemble(("error  ", "bold red"), safe_text(text, 400)))

    def banner(self, facts=()):
        if self.quiet:
            return
        if self.console.width >= 60 and self.console.is_terminal:
            for row in WORDMARK:
                self.console.print(Text(row, style="bold"), no_wrap=True)
        self.console.print(Text.assemble((f"{TOOL_NAME} {__version__}", "bold"), ("  content discovery for authorised security testing", "dim")))
        if facts:
            self.pairs(facts)

    def pairs(self, rows):
        table = Table.grid(padding=(0, 3))
        table.add_column(style="dim", no_wrap=True)
        table.add_column(overflow="fold")
        for name, value in rows:
            table.add_row(name, value if isinstance(value, Text) else safe_text(value, 300))
        self.console.print()
        self.console.print(table)
        self.console.print()

    def target(self, origin, name, words, settings, engagement):
        self.origin = origin
        parts = [f"{words} words", f"{settings.threads} threads"]
        rate = settings.max_rps or (engagement.max_rps if engagement else None)
        if rate:
            parts.append(f"up to {rate:g} requests/s")
        if settings.depth:
            parts.append(f"depth {settings.depth}")
        self.line()
        if not self.quiet:
            self.console.print(Text.assemble((name, "bold"), ("  " + ", ".join(parts), "dim")))

    def _short(self, url):
        return url[len(self.origin):] if self.origin and url.startswith(self.origin + "/") else url

    def phase(self, text):
        self.line(f"  {text}", "dim")

    def start(self, total):
        if self.quiet or not self.console.is_terminal:
            return
        self.progress = Progress(
            TextColumn("  {task.fields[found]} found"), BarColumn(bar_width=28), MofNCompleteColumn(),
            TimeRemainingColumn(compact=True), console=self.console, transient=True, refresh_per_second=8,
        )
        self.job = self.progress.add_task("", total=total, found=0)
        self.progress.start()

    def extend(self, count):
        if self.progress:
            self.progress.update(self.job, total=(self.progress.tasks[0].total or 0) + count)

    def advance(self):
        if self.progress:
            self.progress.update(self.job, advance=1)

    def finish(self):
        if self.progress:
            self.progress.stop()
            self.progress = None

    def hit(self, record, severity):
        if self.progress:
            self.progress.update(self.job, found=self.progress.tasks[0].fields["found"] + 1)
        if self.quiet:
            self.console.print(Text(safe_text(record["url"], 2048)), soft_wrap=True)
            return
        row = Text.assemble(
            "  ", (str(record["status"]), status_style(record["status"])), "  ",
            (f"{severity:<8}", SEVERITY_STYLE[severity]), "  ", (f"{record['verification']:<12}", "dim"), "  ", safe_text(self._short(record["url"]), 2048))
        if record.get("location"):
            row.append(f"  to {self._short(record['location'])}", style="dim")
        self.console.print(row, soft_wrap=True)
        for warning in record.get("warnings", []):
            self.warn(warning)

    def findings(self, items, title="findings"):
        if not items:
            self.line(f"No {title}." if title != "findings" else "No findings.")
            return
        table = Table(box=None, pad_edge=False, padding=(0, 2, 0, 0), header_style="dim", title_justify="left")
        table.add_column("#", justify="right", style="dim", no_wrap=True)
        table.add_column("severity", no_wrap=True)
        table.add_column("status", no_wrap=True)
        table.add_column("check", no_wrap=True)
        origins = {urlsplit(item["url"]).netloc for item in items}
        shown = "path" if len(origins) == 1 else "url"
        table.add_column("path" if shown == "path" else "address", overflow="fold", ratio=2)
        table.add_column("evidence", overflow="fold", style="dim", ratio=3)
        for number, item in enumerate(items, 1):
            table.add_row(
                str(number), Text(item["severity"], style=SEVERITY_STYLE[item["severity"]]),
                Text(str(item["status"]), style=status_style(item["status"])), safe_text(item["verification"], 20),
                Text(safe_text(item[shown], 300)), Text(safe_text(item["evidence"] or item["note"], 160)))
        self.console.print()
        self.console.print(table)
        self.console.print()

    def finding(self, item):
        self.console.print()
        self.console.print(Text.assemble((item["severity"], SEVERITY_STYLE[item["severity"]]), "  ", (safe_text(item["url"], 2048), "bold")))
        self.pairs([row for row in (
            ("status", f"{item['status']} {item['note']}".strip()), ("check", item["verification"]),
            ("evidence", item["evidence"]), ("why", item["reason"]), ("fix", item["recommendation"])) if row[1]])

    def summary(self, scanner):
        if self.quiet:
            return
        items = triage_all(scanner.results)
        if items:
            self.findings(items)
        counts = ", ".join(f"{count} {label}" for label, count in severity_counts(items)) or "none"
        rows = [("findings", counts)]
        for health in scanner.health.values():
            state = Text(health.state, style="green" if health.state == "complete" else "yellow")
            if health.reason:
                state.append(f"  {health.reason}", style="dim")
            rows.append((health.target, state))
            detail = f"{health.tested} tested, {health.suppressed} suppressed, {health.failed} failed, {health.throttled} rate limited, {health.skipped} excluded"
            rows.append(("", f"{detail}; {health.requests} requests in {health.seconds:g}s"))
        for event in scanner.monitor.summary():
            rows.append(("security", f"{event['message']} ({event['count']})"))
        self.pairs(rows)

