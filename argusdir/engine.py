from __future__ import annotations

import queue
import threading
import time
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

from argusdir import __version__
from argusdir.allocation import CandidatePool, ThompsonAllocator
from argusdir.baseline import Assessment, ControlBook, declares_not_found, heading_of, last_segment
from argusdir.candidates import FOLLOW_UPS, generate, links_in, seeds_from
from argusdir.errors import ArgusError, ExcludedPath, InputError, ScopeError, StopRequested, TransportFailure, Unreachable, WindowClosed
from argusdir.exporters import write_report
from argusdir.guard import inspect_text
from argusdir.logs import log_internal_error
from argusdir.model import RelevanceModel, extract_features
from argusdir.monitor import SecurityMonitor
from argusdir.ratelimit import RateController
from argusdir.registry import generators
from argusdir.scope import Scope
from argusdir.settings import Settings
from argusdir.transport import Client, is_internal_address, resolve, retry_after_seconds
from argusdir.triage import triage_finding
from argusdir.ui import TerminalUI
from argusdir.validation import clean_wordlist_entry, is_safe_path_token, parse_target, safe_text
from argusdir.verify import Verification, has_listing, verify

STOP_EVENT = threading.Event()
MISSING = frozenset([404, 410])
THROTTLED = frozenset([429, 503])
HEAD_UNSUPPORTED = frozenset([400, 405, 501])
THROTTLE_ATTEMPTS = 3
REPEAT_PRINT = 5
REPEAT_GROUP = 8
LABELS_PER_SCAN = 20
LEARNED_PER_SCAN = 500
STACKS = (
    ("wordpress", ("/wp-content/", "/wp-includes/")),
    ("drupal", ("drupal.settings", "/sites/default/files", "/core/misc/drupal")),
    ("joomla", ("/media/jui/", "/media/system/js/", "option=com_")),
    ("django", ("csrfmiddlewaretoken", "/static/admin/")),
    ("laravel", ("/vendor/laravel", "laravel_session")),
)


@dataclass
class Health:
    target: str
    tested: int = 0
    failed: int = 0
    throttled: int = 0
    skipped: int = 0
    suppressed: int = 0
    requests: int = 0
    state: str = "complete"
    reason: str = ""
    started: str = ""
    seconds: float = 0.0


@dataclass(frozen=True)
class Verdict:
    label: str
    reason: str = ""
    verification: Verification | None = None
    assessment: Assessment | None = None
    features: tuple = ()


@dataclass(frozen=True)
class Task:
    token: str
    arm: str
    depth: int = 0
    attempt: int = 0


class Session:
    def __init__(self, target, scope, client, replay, engagement):
        self.target = target
        self.scope = scope
        self.client = client
        self.replay = replay
        self.engagement = engagement
        self.book = None
        self.stack = ""
        self.cms = None
        self.dismissed = set()


class Scanner:
    def __init__(self, args, learning_store=None, checkpoint=None, engagement=None, audit=None, ui=None, monitor=None):
        self.settings = Settings.from_args(args)
        self.learning = learning_store
        self.checkpoint = checkpoint
        self.engagement = engagement
        self.audit = audit
        self.ui = ui or TerminalUI(no_color=self.settings.no_color)
        self.monitor = monitor or SecurityMonitor()
        if learning_store is not None and learning_store.monitor is None:
            learning_store.monitor = self.monitor
        limits = [value for value in (self.settings.max_rps, engagement.max_rps if engagement else None) if value]
        self.rate = RateController(self.settings.delay, self.settings.jitter, min(limits) if limits else None, STOP_EVENT)
        self.bandit = ThompsonAllocator()
        self.model = RelevanceModel(learning_store.load_model() if learning_store else None)
        self.lock = threading.RLock()
        self.results = []
        self.suppressed = []
        self.seen_results = set()
        self.health = {}
        self.training = {}
        self.repeats = Counter()
        self.sessions = {}
        self.head_supported = {}
        self.current = None

    def _private_target(self, netloc):
        target = parse_target(f"http://{netloc.rsplit('@', 1)[-1]}")
        return any(is_internal_address(address) for address in resolve(target.host, target.port))

    def _open_session(self, url):
        target = parse_target(url)
        existing = self.sessions.get(target.base_url)
        if existing:
            return existing
        scope = Scope(target, self.engagement, self.settings.exclude_paths)
        if not (self.settings.proxy or self.settings.env_proxy):
            addresses = resolve(target.host, target.port)
            if not addresses:
                raise Unreachable(f"{target.host} could not be resolved")
            if not self.settings.allow_private and any(is_internal_address(address) for address in addresses):
                raise ScopeError(f"{target.netloc} resolves to a private address; use --allow-private to scan it")
        settings = self.settings
        if self.engagement and self.engagement.headers:
            merged = {name.lower(): (name, value) for name, value in self.engagement.headers + settings.headers}
            settings = Settings(**{**settings.__dict__, "headers": tuple(merged.values())})
        client = Client(scope, self.rate, self.monitor, STOP_EVENT, settings, self.audit)
        replay = None
        if settings.replay_proxy:
            replay = Client(scope, self.rate, self.monitor, STOP_EVENT, settings, self.audit, proxy=settings.replay_proxy)
        name = self.engagement.identifier if self.engagement else target.netloc
        session = Session(target, scope, client, replay, name)
        session.book = ControlBook(lambda token: self._control_probe(session, token))
        if self.learning:
            session.dismissed = self.learning.dismissed_responses(name)
        self.sessions[target.base_url] = session
        return session

    def _control_probe(self, session, token):
        try:
            response = self._fetch(session, token, head_allowed=False)
        except (TransportFailure, ExcludedPath, ScopeError):
            return None
        return None if response.status_code in THROTTLED else response

    def _fetch(self, session, token, head_allowed=True):
        url = f"{session.target.base_url}/{token}" if token else f"{session.target.base_url}/"
        host = session.target.netloc
        method = "GET"
        if head_allowed and self.settings.head_first and self.head_supported.get(host, True):
            response = session.client.request("HEAD", url)
            if response.status_code in HEAD_UNSUPPORTED:
                self.head_supported[host] = False
            elif response.status_code in MISSING | THROTTLED:
                method = None
        if method:
            response = session.client.request(method, url)
        response.token = token
        throttled = response.status_code in THROTTLED
        pause = 0.0
        if throttled:
            requested = retry_after_seconds(response.headers.get("retry-after"))
            pause = min(requested, self.settings.max_retry_after)
            if requested > self.settings.max_retry_after:
                self.monitor.record("excessive_retry_after", f"{requested:.0f}s")
        self.rate.register_result(host, throttled, pause)
        return response

    @staticmethod
    def _detect_stack(response):
        lowered = response.text[:262144].lower()
        cookies = (response.headers.get("set-cookie", "") or "").lower()
        cms = next((name for name, marks in STACKS if any(mark in lowered or mark in cookies for mark in marks)), None)
        server = (response.headers.get("server", "") or "").split("/")[0].split("(")[0].strip().lower()
        powered = (response.headers.get("x-powered-by", "") or "").split("/")[0].strip().lower()
        return f"{server}|{powered}|{cms or ''}", cms

    def _prepare(self, session):
        control = session.book.control_for("", "plain")
        try:
            root = self._fetch(session, "", head_allowed=False)
            session.stack, session.cms = self._detect_stack(root)
        except (TransportFailure, ExcludedPath) as exc:
            if control is None:
                reason = str(exc) if isinstance(exc, TransportFailure) else "no response"
                raise Unreachable(f"{session.target.netloc} did not answer: {reason}") from exc
        return control

    def _evaluate(self, response, host):
        session = self.current
        token, status = response.token, response.status_code
        settings = self.settings
        if status in MISSING:
            return Verdict("missing")
        if status in settings.exclude_status or response.length in settings.exclude_size or (
                settings.exclude_regex and settings.exclude_regex.search(response.text[:65536])):
            return Verdict("filtered")
        assessment = session.book.assess(response, token)
        if assessment.label == "baseline":
            return Verdict("suppressed", "matches the response for random paths", assessment=assessment)
        if assessment.signature.digest in session.dismissed:
            return Verdict("suppressed", "matches a response you marked as false", assessment=assessment)
        checked = verify(token, response)
        if checked.state != "confirmed" and status == 200 and declares_not_found(response.text):
            return Verdict("suppressed", "page heading says the resource was not found", assessment=assessment)
        features = tuple(extract_features(token, response, assessment))
        if checked.state == "probable":
            if assessment.label != "distinct":
                note = "no control response was available" if assessment.label == "uncontrolled" else "close to the response for random paths"
                checked = Verification("unverified", note)
            else:
                chance = self.model.predict(features)
                if chance is not None and chance < 0.2:
                    checked = Verification("unverified", "resembles responses previously judged false")
        return Verdict("hit", "", checked, assessment, features)

    @staticmethod
    def _is_directory(record, token):
        if record.get("directory_listing"):
            return True
        tail = last_segment(token)
        if record["status"] in (301, 302, 307, 308):
            return urlsplit(record.get("location", "")).path.rstrip("/").endswith("/" + token.strip("/")) and record["location"].endswith("/")
        return record["status"] in (200, 204, 403) and "." not in tail

    def _record(self, session, response, verdict, arm):
        location = response.headers.get("location", "") or ""
        listing = has_listing(response)
        warnings = []
        found = inspect_text(response.text) if response.text else None
        if found and found.flagged:
            warnings.append("instruction-like text aimed at language models")
            self.monitor.record("instruction_text", response.url)
        record = {
            "url": response.url, "status": response.status_code,
            "content_type": safe_text(response.headers.get("content-type", ""), 120),
            "directory_listing": listing, "cms": self._detect_stack(response)[1], "strategy": arm,
            "length": response.length, "truncated": response.truncated,
            "title": safe_text(heading_of(response.text), 120),
            "location": safe_text(urljoin(response.url, location), 300) if location else "",
            "verification": verdict.verification.state, "evidence": verdict.verification.evidence,
            "signature": verdict.assessment.signature.digest, "warnings": warnings,
            "found_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        with self.lock:
            if response.url in self.seen_results:
                return None, False
            self.seen_results.add(response.url)
            self.results.append(record)
            self.training[response.url] = verdict.features
            self.repeats[record["signature"]] += 1
            repeats = self.repeats[record["signature"]]
        state = verdict.verification.state
        if state in ("confirmed", "contradicted"):
            with self.lock:
                label = state == "confirmed"
                if self.labels[label] < LABELS_PER_SCAN:
                    self.labels[label] += 1
                    self.model.learn(verdict.features, label)
        if repeats <= REPEAT_PRINT:
            self.ui.hit(record, triage_finding(record)["severity"])
        elif repeats == REPEAT_PRINT + 1:
            self.ui.note("more paths return this same response; they are grouped in the summary")
        if self.checkpoint:
            self.checkpoint.add_result(session.target.base_url, record)
        if session.replay:
            try:
                session.replay.request("GET", response.url)
            except (TransportFailure, ScopeError, ExcludedPath):
                self.ui.warn("the replay proxy did not accept a request")
        return record, repeats > REPEAT_PRINT

    def _halt(self, state, reason):
        with self.lock:
            if not self.halted:
                self.halted = (state, reason)

    def _process(self, session, task, tasks, outcomes):
        health = self.health[session.target.base_url]
        try:
            response = self._fetch(session, task.token)
        except ExcludedPath:
            with self.lock:
                health.skipped += 1
            return False
        except TransportFailure:
            with self.lock:
                health.failed += 1
                self.failures_in_row += 1
                stuck = self.failures_in_row >= max(20, self.settings.threads * 2)
            if stuck:
                self._halt("partial", "the target stopped responding")
            return False
        with self.lock:
            self.failures_in_row = 0
        if response.status_code in THROTTLED:
            if task.attempt + 1 < THROTTLE_ATTEMPTS:
                tasks.put(Task(task.token, task.arm, task.depth, task.attempt + 1))
                return None
            with self.lock:
                health.throttled += 1
            return False
        verdict = self._evaluate(response, session.target.netloc)
        record, repeated = None, False
        with self.lock:
            health.tested += 1
            if verdict.label == "suppressed":
                health.suppressed += 1
                if len(self.suppressed) < 1000:
                    self.suppressed.append({"url": response.url, "status": response.status_code, "reason": verdict.reason})
        if verdict.label == "hit":
            record, repeated = self._record(session, response, verdict, task.arm)
        self.bandit.update(task.arm, 1.0 if record else 0.0)
        if record:
            outcomes[task.token] = task.depth
            if not repeated:
                self._expand(session, task, response, record, tasks)
        return True

    def _expand(self, session, task, response, record, tasks):
        follow_up = FOLLOW_UPS.get(last_segment(task.token).lower())
        extra = []
        if follow_up:
            parent = task.token.rstrip("/").rpartition("/")[0]
            extra.append(Task(f"{parent}/{follow_up}" if parent else follow_up, "follow-up", self.settings.depth))
        if self.settings.follow_redirects:
            extra += [Task(token, "crawl", self.settings.depth) for token in links_in(response.text, session.target)]
        if task.depth < self.settings.depth and self._is_directory(record, task.token):
            extra += self._children(task.token, task.depth)
        self._enqueue(tasks, extra)

    def _children(self, token, depth):
        return [Task(f"{token.rstrip('/')}/{word}", "recurse", depth + 1) for word in self.words]

    def _enqueue(self, tasks, items):
        added = 0
        with self.lock:
            for item in items:
                if item.token not in self.queued and is_safe_path_token(item.token):
                    self.queued.add(item.token)
                    tasks.put(item)
                    added += 1
        if added:
            self.ui.extend(added)
        return added

    def _worker(self, session, tasks, drained, outcomes):
        while not (STOP_EVENT.is_set() or self.halted or drained.is_set()):
            try:
                task = tasks.get(timeout=0.05)
            except queue.Empty:
                continue
            done = False
            try:
                if session.client.sent >= self.settings.max_requests:
                    self._halt("partial", "the request limit was reached")
                elif self.monitor.tripped():
                    self._halt("partial", "repeated hostile responses; scanning was stopped as a precaution")
                else:
                    done = self._process(session, task, tasks, outcomes)
                    if done and self.checkpoint:
                        self.checkpoint.mark(session.target.base_url, task.token)
            except StopRequested:
                done = False
            except WindowClosed as exc:
                self._halt("partial", str(exc))
            except ArgusError as exc:
                with self.lock:
                    self.health[session.target.base_url].failed += 1
                self.ui.warn(safe_text(str(exc)))
            except Exception as exc:
                reference = log_internal_error(exc)
                with self.lock:
                    self.health[session.target.base_url].failed += 1
                self.ui.warn(f"one path could not be processed (reference {reference})")
            finally:
                if done is not None:
                    self.ui.advance()
                tasks.task_done()

    def _run(self, session, initial):
        tasks, outcomes, drained = queue.Queue(), {}, threading.Event()
        self._enqueue(tasks, initial)
        workers = [
            threading.Thread(target=self._worker, args=(session, tasks, drained, outcomes), daemon=True)
            for _ in range(min(self.settings.threads, max(1, tasks.qsize())) if not self.settings.depth else self.settings.threads)
        ]
        for worker in workers:
            worker.start()
        checked = time.monotonic()
        while tasks.unfinished_tasks and not (STOP_EVENT.is_set() or self.halted):
            STOP_EVENT.wait(0.01)
            if self.settings.auth_check and time.monotonic() - checked > 15:
                checked = time.monotonic()
                self._check_session(session)
        drained.set()
        for worker in workers:
            worker.join(self.settings.timeout * 2 + 5)
        return outcomes

    def _check_session(self, session):
        try:
            response = self._fetch(session, self.settings.auth_check.strip("/"), head_allowed=False)
        except (TransportFailure, StopRequested):
            return
        state = (response.status_code, urlsplit(response.headers.get("location", "") or "").path)
        if self.auth_state is None:
            self.auth_state = state
        elif state != self.auth_state:
            self._halt("partial", "the authenticated session no longer works")

    def _generate_candidates(self, discovered):
        return generate(discovered)

    def _order_candidates(self, tagged, limit):
        pool = CandidatePool()
        pool.extend(tagged)
        return pool.draw(self.bandit, limit)

    def _adaptive_pass(self, session, discoveries):
        budget = self.settings.adaptive_budget
        pool, sources, spent, gained = CandidatePool(), dict(discoveries), 0, 0
        pool.extend(generate(sorted(discoveries)))
        if not budget or not pool.arms():
            return
        self.ui.phase(f"adaptive pass, up to {budget} requests")
        batch = max(1, min(self.settings.threads, 10))
        while spent < budget and not (STOP_EVENT.is_set() or self.halted):
            chosen = pool.draw(self.bandit, min(batch, budget - spent), skip=self.queued)
            if not chosen:
                break
            spent += len(chosen)
            found = self._run(session, [Task(token, arm, self.settings.depth) for token, arm in chosen])
            fresh = {token: depth for token, depth in found.items() if token not in sources}
            sources.update(fresh)
            gained += len(fresh)
            pool.extend(generate(sorted(fresh)))
        self.ui.note(f"adaptive pass: {spent} generated paths tested, {gained} found")

    def _group_repeats(self):
        for record in self.results:
            count = self.repeats[record.get("signature")]
            if count >= REPEAT_GROUP and record.get("verification") != "confirmed":
                record["verification"] = "unverified"
                record["evidence"] = f"{count} paths return this same response"

    def _initial_tasks(self, session, completed):
        learned = self.learning.prioritized_paths(session.engagement) if self.learning else []
        if learned:
            self.ui.note(f"{len(learned)} path(s) known from earlier scans of this engagement go first")
        tasks = [Task(token, "learned") for token in learned]
        if self.settings.seeds:
            texts = []
            for name in ("robots.txt", "sitemap.xml"):
                try:
                    response = self._fetch(session, name, head_allowed=False)
                    texts.append(response.text if response.status_code == 200 else "")
                except (TransportFailure, ExcludedPath):
                    texts.append("")
            seeds = seeds_from(texts[0], texts[1], session.target)
            self.ui.note(f"{len(seeds)} path(s) taken from robots.txt and sitemap.xml")
            tasks += [Task(token, "seed") for token in seeds]
        tasks += [Task(word, "base") for word in self.words]
        return learned, [task for task in tasks if task.token not in completed]

    def scan(self, url, wordlist):
        session = self._open_session(url)
        base = session.target.base_url
        self.current, self.halted, self.auth_state = session, None, None
        self.failures_in_row, self.labels = 0, {True: 0, False: 0}
        entries = [clean_wordlist_entry(word) for word in wordlist]
        entries += [f"{word}{ending}" for word in entries for ending in self.settings.extensions if "." not in last_segment(word)]
        self.words = [word for word in dict.fromkeys(entries) if is_safe_path_token(word)]
        health = self.health[base] = Health(base, started=datetime.now(timezone.utc).isoformat(timespec="seconds"))
        started, sent_before, before = time.monotonic(), session.client.sent, len(self.results)
        self.ui.target(f"{session.target.scheme}://{session.target.netloc}", session.target.netloc, len(self.words), self.settings, self.engagement)
        hits = {}
        try:
            if self._prepare(session) is None:
                self.ui.warn("random-path controls failed; findings will be marked unverified")
            if session.cms:
                self.ui.note(f"stack: {session.cms}")
            if self.settings.auth_check:
                self._check_session(session)
            self.bandit = ThompsonAllocator()
            if self.learning:
                self.bandit.load_prior(self.learning.arm_history(session.stack))
            completed, prior = self.checkpoint.state(base) if self.checkpoint else (set(), [])
            resumed = self._resume(session, completed, prior)
            learned, initial = self._initial_tasks(session, completed)
            with self.lock:
                self.queued = set(completed)
            self.ui.start(0)
            hits = self._run(session, initial + resumed)
            known = {token: 0 for token in self._tokens_of(session, prior)}
            if not (STOP_EVENT.is_set() or self.halted):
                self._adaptive_pass(session, {**known, **hits})
            if self.settings.auth_check and not (STOP_EVENT.is_set() or self.halted):
                self._check_session(session)
            self._learn(session, learned)
        except Unreachable as exc:
            health.state, health.reason = "failed", str(exc)
            raise
        except WindowClosed as exc:
            health.state, health.reason = "failed", str(exc)
            raise
        except StopRequested:
            self.halted = self.halted or ("partial", "interrupted")
        finally:
            self.ui.finish()
            self._group_repeats()
            health.requests = session.client.sent - sent_before
            health.seconds = round(time.monotonic() - started, 2)
            if self.checkpoint:
                self.checkpoint.flush()
                if self.checkpoint.failed:
                    self.ui.warn("the checkpoint file could not be written")
            if health.state == "complete":
                self._settle(health)
        return len(self.results) - before

    def _settle(self, health):
        if STOP_EVENT.is_set():
            health.state, health.reason = "partial", "interrupted"
        elif self.halted:
            health.state, health.reason = self.halted
        elif health.failed or health.throttled:
            health.state = "partial"
            health.reason = f"{health.failed} request(s) failed and {health.throttled} stayed rate limited"

    @staticmethod
    def _belongs(record, base):
        return record["url"] == base or record["url"].startswith(base + "/")

    def _tokens_of(self, session, records):
        base = session.target.base_url + "/"
        tokens = (record["url"][len(base):] for record in records if record["url"].startswith(base))
        return [token for token in tokens if is_safe_path_token(token)]

    def _resume(self, session, completed, prior):
        extra = []
        with self.lock:
            for record in prior:
                if record["url"] not in self.seen_results and isinstance(record.get("status"), int):
                    record.setdefault("found_at", "")
                    self.seen_results.add(record["url"])
                    self.results.append(record)
                    if record.get("signature"):
                        self.repeats[record["signature"]] += 1
        if completed:
            self.ui.note(f"resuming; {len(completed)} tested path(s) will be skipped")
        for record in prior:
            for token in self._tokens_of(session, [record]):
                depth = token.strip("/").count("/")
                if depth < self.settings.depth and self._is_directory({"location": "", **record}, token):
                    extra += [task for task in self._children(token, depth) if task.token not in completed]
        return extra

    def _learn(self, session, learned):
        if not self.learning:
            return
        base = session.target.base_url
        mine = [
            record for record in self.results
            if self._belongs(record, base) and record.get("verification") not in ("contradicted", "dismissed")
            and self.repeats[record.get("signature")] < REPEAT_GROUP
        ]
        mine.sort(key=lambda record: record.get("verification") != "confirmed")
        found = self._tokens_of(session, mine)[:LEARNED_PER_SCAN]
        self.learning.record_paths(session.engagement, found, [token for token in learned if token not in found])
        self.learning.record_arms(session.stack, {arm: value for arm, value in self.bandit.totals().items() if arm in self._arms()})
        if self.model.changed:
            self.learning.save_model(self.model.state())

    @staticmethod
    def _arms():
        return generators.names()

    def prepare_target(self, url):
        session = self._open_session(url)
        self.current = session
        if not session.stack:
            self._prepare(session)
        return session

    def probe(self, session, token):
        token = clean_wordlist_entry(token)
        if not is_safe_path_token(token):
            raise InputError("that path contains characters that are not allowed")
        self.current = session
        self.labels = {True: 0, False: 0}
        response = self._fetch(session, token)
        if response.status_code in THROTTLED:
            raise TransportFailure("the target is rate limiting requests")
        verdict = self._evaluate(response, session.target.netloc)
        record = self._record(session, response, verdict, "manual")[0] if verdict.label == "hit" else None
        return {"status": response.status_code, "url": response.url, "label": verdict.label, "reason": verdict.reason, "record": record}

    def mark(self, record, relevant):
        session = self.current
        features = self.training.get(record["url"])
        if features:
            self.model.learn(features, relevant)
        if not relevant:
            record["verification"], record["evidence"] = "dismissed", "marked false by the operator"
        else:
            record["verification"], record["evidence"] = "confirmed", "confirmed by the operator"
        saved = False
        if self.learning and session and record.get("signature") and record.get("length"):
            saved = self.learning.mark_response(session.engagement, record["signature"], relevant)
            self.learning.save_model(self.model.state())
            session.dismissed = self.learning.dismissed_responses(session.engagement)
        return saved

    def adopt(self, other):
        self.results, self.seen_results = other.results, other.seen_results
        self.suppressed, self.health = other.suppressed, other.health
        self.training, self.model, self.repeats = other.training, other.model, other.repeats

    def report(self):
        return {
            "schema": "argusdir.report/1", "tool": "ArgusDir", "version": __version__,
            "engagement": self.engagement.identifier if self.engagement else None,
            "scans": [asdict(item) for item in self.health.values()],
            "findings": sorted(self.results, key=lambda item: item["url"]),
            "suppressed": self.suppressed, "security_events": self.monitor.summary(),
        }

    def export(self, filepath, name):
        return write_report(self.report(), filepath, name)

    def close(self):
        for session in self.sessions.values():
            session.client.close()
            if session.replay:
                session.replay.close()
        self.sessions.clear()


