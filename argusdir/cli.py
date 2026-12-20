from __future__ import annotations

import argparse
import getpass
import os
import sys

from argusdir import TOOL_NAME, __version__
from argusdir.audit import AuditLog, verify_audit_log
from argusdir.checkpoint import Checkpoint
from argusdir.console import Console
from argusdir.engine import STOP_EVENT, Scanner
from argusdir.errors import ArgusError, InputError, StoreError, WindowClosed
from argusdir.llm import LanguageModel
from argusdir.logs import configure_logging, log_internal_error
from argusdir.monitor import SecurityMonitor
from argusdir.registry import exporters, load_plugins
from argusdir.runtime import PASSPHRASE_VARIABLE, interruptible, load_wordlist, open_store, proxy_notice
from argusdir.scope import load_engagement
from argusdir.store import LearningStore
from argusdir.triage import TriageSession, compare, load_findings, severity_counts
from argusdir.ui import TerminalUI
from argusdir.validation import safe_text

EXIT_OK, EXIT_USAGE, EXIT_PARTIAL, EXIT_FAILED, EXIT_INTERRUPTED = 0, 2, 3, 4, 130
NOTICE = "Scan only systems you own or are authorised to test."


def header_option(text):
    if not text.startswith("@"):
        return [text]
    try:
        with open(text[1:], encoding="utf-8") as stream:
            return [line.strip() for line in stream if line.strip()]
    except OSError:
        raise argparse.ArgumentTypeError("header file could not be read") from None


def numbers_option(text):
    try:
        return [int(item) for item in text.split(",")]
    except ValueError:
        raise argparse.ArgumentTypeError("expected numbers separated by commas") from None


def names_option(text):
    return text.split(",")


class Extend(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        setattr(namespace, self.dest, [*(getattr(namespace, self.dest) or []), *values])


def add_scan_options(parser):
    pace = parser.add_argument_group("pace")
    pace.add_argument("-t", "--threads", type=int, default=10, help="worker threads (default 10)")
    pace.add_argument("--timeout", type=float, default=8, help="request timeout in seconds (default 8)")
    pace.add_argument("--retries", type=int, default=1, help="retries after a connection failure (default 1)")
    pace.add_argument("--delay", type=float, default=0.0, help="pause before each request in seconds")
    pace.add_argument("--jitter", type=float, default=0.05, help="random extra pause in seconds (default 0.05)")
    pace.add_argument("--max-rps", type=float, help="limit on requests per second, counting every request")
    pace.add_argument("--max-requests", type=int, default=200000, help="stop a target after this many requests (default 200000)")
    pace.add_argument("--max-retry-after", type=float, default=2.0, help="longest Retry-After pause to honour in seconds (default 2)")
    reach = parser.add_argument_group("discovery")
    reach.add_argument("-l", "--list", dest="list_file", help="wordlist file, or - for standard input")
    reach.add_argument("-x", "--extensions", type=names_option, action=Extend, help="also try these extensions, for example php,bak")
    reach.add_argument("--depth", type=int, default=0, help="how many directory levels to descend (default 0)")
    reach.add_argument("--adaptive-budget", type=int, default=60, help="requests for generated paths (default 60, 0 turns it off)")
    reach.add_argument("--seeds", action="store_true", help="add paths listed in robots.txt and sitemap.xml")
    reach.add_argument("--follow-redirects", action="store_true", help="follow redirects and page links inside the scope")
    reach.add_argument("--head-first", action="store_true", help="send HEAD before GET")
    filters = parser.add_argument_group("filters")
    filters.add_argument("--exclude-path", dest="exclude_paths", action="append", help="never request this path or pattern; repeatable")
    filters.add_argument("--exclude-status", type=numbers_option, action=Extend, help="hide these status codes")
    filters.add_argument("--exclude-size", type=numbers_option, action=Extend, help="hide responses with these sizes in bytes")
    filters.add_argument("--exclude-regex", help="hide responses whose body matches")
    access = parser.add_argument_group("access")
    access.add_argument("-H", "--header", dest="headers", type=header_option, action=Extend, help="request header, or @file with one per line")
    access.add_argument("--user-agent", help=f"User-Agent value (default {TOOL_NAME}/{__version__})")
    access.add_argument("--auth-check", metavar="PATH", help="stop if the response for this path changes during the scan")
    access.add_argument("--client-cert", help="PEM file with client certificate and key")
    access.add_argument("--proxy", help="send requests through this proxy")
    access.add_argument("--replay-proxy", help="send findings again through this proxy")
    access.add_argument("--env-proxy", action="store_true", help="use proxy variables and .netrc from the environment")
    access.add_argument("--insecure", action="store_true", help="skip TLS verification")
    access.add_argument("--allow-private", action="store_true", help="allow private and internal addresses")
    control = parser.add_argument_group("engagement and storage")
    control.add_argument("--engagement", help="JSON file with scope, exclusions, window and rate limit")
    control.add_argument("--audit-log", help="append every request to this file")
    control.add_argument("--log-file", help="write diagnostic messages to this file")
    control.add_argument("--cache-db", help="encrypted database path")
    control.add_argument("--no-cache", action="store_true", help="do not read or write the database")
    control.add_argument("--plugin", dest="plugins", action="append", help="load an installed plugin by name; repeatable")
    control.add_argument("--no-color", action="store_true", help="plain output")


def build_scan_parser(prog="argusdir scan", add_help=True):
    parser = argparse.ArgumentParser(prog=prog, add_help=add_help, description="Find and check exposed paths on web targets.", epilog=NOTICE)
    parser.add_argument("-u", "--url", nargs="+", dest="urls", required=True, help="target address; more than one is allowed")
    add_scan_options(parser)
    output = parser.add_argument_group("output")
    output.add_argument("-o", "--output", help="write results to this file")
    output.add_argument("--format", dest="fmt", default="json", help="json, report, jsonl, csv, sarif or html (default json)")
    output.add_argument("-q", "--quiet", action="store_true", help="print only the addresses found")
    output.add_argument("--checkpoint", help="progress file; an interrupted scan resumes from it")
    output.add_argument("--no-resume", action="store_true", help="ignore progress saved earlier")
    parser.add_argument("--version", action="version", version=f"{TOOL_NAME} {__version__}")
    return parser


def build_console_parser(prog="argusdir console", add_help=True):
    parser = argparse.ArgumentParser(prog=prog, add_help=add_help, description="Work on one target interactively.", epilog=NOTICE)
    parser.add_argument("-u", "--url", help="target to scan at start")
    add_scan_options(parser)
    parser.add_argument("--llm", action="store_true", help="enable the ask command (needs ARGUS_LLM_* variables)")
    return parser


def build_triage_parser(prog="argusdir triage", add_help=True):
    parser = argparse.ArgumentParser(prog=prog, add_help=add_help, description="Review saved results without contacting the target.")
    parser.add_argument("-f", "--findings", required=True, help="results file, or - for standard input")
    parser.add_argument("--once", metavar="QUESTION", help="answer one question and exit")
    parser.add_argument("--report", action="store_true", help="print every finding with advice and exit")
    parser.add_argument("--llm", action="store_true", help="also answer with the configured language model")
    parser.add_argument("--no-color", action="store_true", help="plain output")
    return parser


def checked_client_cert(args):
    if args.client_cert and not os.path.isfile(args.client_cert):
        raise InputError("client certificate file not found")


def scan_command(args):
    ui = TerminalUI(no_color=args.no_color, quiet=args.quiet)
    ui.banner()
    configure_logging(args.log_file)
    load_plugins(args.plugins)
    exporters.get(args.fmt)
    checked_client_cert(args)
    engagement = load_engagement(args.engagement) if args.engagement else None
    proxy_notice(args, ui)
    words = load_wordlist(args.list_file, not args.no_color, ui=ui)
    checkpoint = Checkpoint(args.checkpoint) if args.checkpoint else None
    if checkpoint and os.path.isfile(args.checkpoint) and not args.no_resume:
        checkpoint.load()
    audit = AuditLog(args.audit_log, engagement.identifier if engagement else "") if args.audit_log else None
    store = open_store(args, ui)
    scanner = Scanner(args, store, checkpoint, engagement, audit, ui)
    rejected = 0
    try:
        with interruptible(STOP_EVENT, ui):
            for url in args.urls:
                if STOP_EVENT.is_set():
                    break
                try:
                    scanner.scan(url, words)
                except WindowClosed:
                    raise
                except ArgusError as exc:
                    rejected += 1
                    ui.error(str(exc))
            interrupted = STOP_EVENT.is_set()
        ui.summary(scanner)
        if args.output:
            scanner.export(args.output, args.fmt)
            ui.line(f"saved {safe_text(args.output)}")
    finally:
        scanner.close()
        store.close()
        if audit:
            audit.close()
    if interrupted:
        return EXIT_INTERRUPTED
    states = [item.state for item in scanner.health.values()]
    if rejected and rejected == len(args.urls):
        return EXIT_FAILED
    return EXIT_PARTIAL if rejected or any(state != "complete" for state in states) else EXIT_OK


def console_command(args):
    ui = TerminalUI(no_color=args.no_color)
    configure_logging(args.log_file)
    load_plugins(args.plugins)
    checked_client_cert(args)
    engagement = load_engagement(args.engagement) if args.engagement else None
    monitor = SecurityMonitor()
    model = LanguageModel(monitor) if args.llm else None
    audit = AuditLog(args.audit_log, engagement.identifier if engagement else "") if args.audit_log else None
    proxy_notice(args, ui)
    console = Console(args, None, engagement, audit, ui, model, monitor)
    try:
        if args.url:
            console.handle(f"scan {args.url}")
        console.run()
    finally:
        console.close()
        if audit:
            audit.close()
    return EXIT_OK


def answer(session, ui, text):
    asked = text.strip()
    detail = asked.partition(" ")[2] if asked.lower().startswith(("show ", "explain ", "why ")) else ""
    if detail:
        title, items = session.select(detail)
        matches = session.find(detail)
        if matches and (title is None or not items):
            ui.finding(matches[0])
            return True
        if title is None:
            raise InputError("no finding matches that path")
        ui.findings(items, title)
        return True
    title, items = session.select(asked)
    if title is None:
        matches = session.find(asked)
        if not matches:
            raise InputError("not recognised; try: first, critical, 403, confirmed, all, or show <path>")
        ui.finding(matches[0])
        return True
    ui.findings(items, title)
    return True


def triage_command(args):
    ui = TerminalUI(no_color=args.no_color)
    configure_logging()
    session = TriageSession(load_findings(args.findings))
    model = LanguageModel(SecurityMonitor()) if args.llm else None
    if model:
        ui.note(f"severity, status and category of each finding are sent to {model.host}; addresses are not")
    if args.report:
        for item in session.items:
            ui.finding(item)
        if not session.items:
            ui.line("No findings.")
        return EXIT_OK

    def respond(text):
        answer_error = None
        try:
            answer(session, ui, text)
        except InputError as exc:
            if not model:
                raise
            answer_error = exc
        if model and session.items:
            reply, problem = model.ask(text, session.items)
            if reply:
                ui.line(reply)
                ui.note("written by a language model; severities and checks come from the rules")
            elif answer_error:
                raise answer_error
            else:
                ui.warn(problem)

    if args.once:
        respond(args.once)
        return EXIT_OK
    counts = ", ".join(f"{count} {label}" for label, count in severity_counts(session.items)) or "none"
    ui.banner([("file", args.findings), ("findings", counts)])
    ui.line("Type a filter such as critical, 403 or confirmed, show <path>, or quit.", "dim")
    while True:
        try:
            text = input("triage> ").strip()
        except (EOFError, KeyboardInterrupt):
            ui.line()
            return EXIT_OK
        if text.lower() in ("quit", "exit", "q"):
            return EXIT_OK
        if text:
            try:
                respond(text)
            except InputError as exc:
                ui.error(str(exc))


def diff_command(args):
    ui = TerminalUI(no_color=args.no_color)
    result = compare(load_findings(args.before), load_findings(args.after))
    for label, style, entries in (("new", "green", result["new"]), ("gone", "red", result["gone"])):
        for url in entries:
            ui.line(f"{label:<8} {safe_text(url, 2048)}", style)
    for item in result["changed"]:
        ui.line(f"{'changed':<8} {safe_text(item['url'], 2048)}  {item['before']} to {item['after']} ({', '.join(item['fields'])})", "yellow")
    ui.line(f"{len(result['new'])} new, {len(result['gone'])} gone, {len(result['changed'])} changed")
    return EXIT_OK


def store_command(args):
    ui = TerminalUI()
    store = LearningStore(args.cache_db)
    if not store.available and "is locked" in store.reason and sys.stdin.isatty():
        store = LearningStore(args.cache_db, passphrase=getpass.getpass("Database passphrase: "))
    if not store.available:
        raise StoreError(store.reason)
    try:
        if args.action == "status":
            total, damaged = store.check()
            rows = [("database", store.path), ("protected by", store.protection), ("records", total), ("failed integrity check", damaged)]
            ui.pairs([(name, str(value)) for name, value in rows])
            return EXIT_OK if not damaged else EXIT_PARTIAL
        if args.action == "protect":
            first = os.environ.get("ARGUSDIR_NEW_PASSPHRASE") or getpass.getpass("New passphrase: ")
            if "ARGUSDIR_NEW_PASSPHRASE" not in os.environ and getpass.getpass("Repeat it: ") != first:
                raise InputError("the passphrases do not match")
            store.protect(first)
            ui.line(f"The database now needs the passphrase. Set {PASSPHRASE_VARIABLE} for unattended use.")
            return EXIT_OK
        if not args.name:
            raise InputError("name the engagement or host to forget")
        ui.line(f"{store.forget(args.name)} record(s) removed")
        return EXIT_OK
    finally:
        store.close()


def audit_command(args):
    intact, count, seal = verify_audit_log(args.file)
    ui = TerminalUI()
    if intact:
        ui.line(f"intact: {count} entries, last seal {seal}")
        return EXIT_OK
    ui.error(f"verification failed after entry {count}")
    return EXIT_PARTIAL


def build_parser():
    parser = argparse.ArgumentParser(prog="argusdir", description=f"{TOOL_NAME} {__version__}. Content discovery for authorised security testing.", epilog=NOTICE)
    parser.add_argument("--version", action="version", version=f"{TOOL_NAME} {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="command")
    parts = (
        ("scan", build_scan_parser, scan_command, "scan one or more targets"),
        ("console", build_console_parser, console_command, "work on a target interactively"),
        ("triage", build_triage_parser, triage_command, "review saved results offline"),
    )
    for name, build, run, text in parts:
        child = commands.add_parser(name, parents=[build(add_help=False)], help=text, epilog=NOTICE)
        child.set_defaults(run=run)
    diff = commands.add_parser("diff", help="compare two result files")
    diff.add_argument("before")
    diff.add_argument("after")
    diff.add_argument("--no-color", action="store_true")
    diff.set_defaults(run=diff_command)
    store = commands.add_parser("store", help="inspect or protect the encrypted database")
    store.add_argument("action", choices=["status", "protect", "forget"])
    store.add_argument("name", nargs="?", help="engagement or host, for forget")
    store.add_argument("--cache-db")
    store.set_defaults(run=store_command)
    audit = commands.add_parser("audit", help="verify an audit log")
    audit.add_argument("file")
    audit.set_defaults(run=audit_command)
    return parser


def guarded(run, args):
    try:
        return run(args)
    except KeyboardInterrupt:
        return EXIT_INTERRUPTED
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return EXIT_OK
    except ArgusError as exc:
        TerminalUI(stderr=True).error(str(exc))
        return exc.exit_code
    except Exception as exc:
        reference = log_internal_error(exc)
        TerminalUI(stderr=True).error(f"something went wrong (reference {reference}); use --log-file for details")
        return 1


def entry(argv=None):
    args = build_parser().parse_args(argv)
    return guarded(args.run, args)


def scan_entry(argv=None):
    return guarded(scan_command, build_scan_parser("ai_dirscan.py").parse_args(argv))


def console_entry(argv=None):
    return guarded(console_command, build_console_parser("argus_console.py").parse_args(argv))


def triage_entry(argv=None):
    return guarded(triage_command, build_triage_parser("argus_triage.py").parse_args(argv))
