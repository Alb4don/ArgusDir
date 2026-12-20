import csv
import io
import json
import unicodedata
from urllib.parse import unquote, urlsplit

from hypothesis import given, settings
from hypothesis import strategies as st
from requests.structures import CaseInsensitiveDict

from argusdir.baseline import ControlBook, build_signature, shape_of, similarity
from argusdir.candidates import generate, links_in, seeds_from
from argusdir.errors import ArgusError
from argusdir.exporters import as_csv, as_html, as_report, as_sarif
from argusdir.guard import inspect_text
from argusdir.llm import LanguageModel
from argusdir.logs import redact
from argusdir.scope import Scope, canonical_path
from argusdir.transport import Response
from argusdir.triage import triage_all
from argusdir.validation import is_safe_path_token, parse_header, parse_target, safe_text
from argusdir.verify import verify

TARGET = parse_target("https://example.com/app")
FINDING = st.fixed_dictionaries({"url": st.text(max_size=80)}, optional={
    "status": st.one_of(st.integers(), st.text(max_size=4), st.none()), "verification": st.text(max_size=12),
    "evidence": st.text(max_size=40), "directory_listing": st.booleans(), "content_type": st.text(max_size=20)})
REPORT = st.lists(FINDING, max_size=6).map(lambda items: {"findings": items, "scans": [], "security_events": [], "engagement": None})


@settings(max_examples=500)
@given(st.text(max_size=60))
def test_accepted_tokens_stay_below_the_target(text):
    if is_safe_path_token(text):
        decoded = text
        for _ in range(4):
            assert ".." not in decoded.replace("\\", "/").split("/")
            assert not any(unicodedata.category(ch) == "Cc" for ch in decoded)
            decoded = unquote(decoded)
        assert urlsplit(f"https://example.com/app/{text}").path.startswith("/app/")


@settings(max_examples=500)
@given(st.one_of(st.text(max_size=80), st.text(max_size=60).map(lambda tail: "http://" + tail)))
def test_target_parsing_rejects_or_returns_a_clean_address(text):
    try:
        target = parse_target(text)
    except ArgusError:
        return
    assert target.scheme in ("http", "https")
    assert "@" not in target.netloc
    assert urlsplit(target.base_url).hostname == target.host
    assert target.base_url.isascii()


@given(st.text(max_size=80))
def test_headers_cannot_be_split(text):
    try:
        name, value = parse_header(text)
    except ArgusError:
        return
    assert not any(ch in name + value for ch in "\r\n\x00")


@given(st.binary(max_size=400), st.integers(100, 599), st.sampled_from(["admin", ".env", "a.zip", "x.json", ".git/HEAD", "actuator", "robots.txt"]))
def test_arbitrary_bodies_are_analysed_safely(body, status, token):
    response = Response(status, CaseInsensitiveDict({"content-type": "text/html; charset=bogus"}), body, f"http://t/{token}")
    assert verify(token, response).state in ("confirmed", "probable", "unverified", "contradicted")
    signature = build_signature(response, token)
    assert similarity(signature, signature) == 1.0
    assert ControlBook(lambda _token: response).assess(response, token).label == "baseline"
    shape_of(token)


@given(st.text(max_size=300))
def test_links_and_seeds_remain_in_scope(text):
    for token in links_in(text, TARGET) + seeds_from(text, text, TARGET):
        assert is_safe_path_token(token)


@given(st.lists(st.text(max_size=20), max_size=5))
def test_generated_candidates_are_valid(items):
    tokens = [item for item in items if is_safe_path_token(item)]
    assert all(is_safe_path_token(candidate) for candidate, _ in generate(tokens))


@given(REPORT)
def test_exports_are_well_formed_for_any_finding(report):
    json.loads(as_report(report))
    json.loads(as_sarif(report))
    page = as_html(report)
    assert "<script" not in page.lower()
    for row in csv.reader(io.StringIO(as_csv(report), newline="")):
        assert not any(cell.startswith(("=", "+", "-", "@", "\t", "\r")) for cell in row)


@given(st.text(max_size=200))
def test_terminal_text_has_no_control_characters(text):
    assert not any(unicodedata.category(ch)[0] == "C" for ch in safe_text(text))


@given(st.text(max_size=200))
def test_inspection_and_model_validation_never_fail(text):
    inspect_text(text)
    LanguageModel.validate(text, {"F1": triage_all([{"url": "http://t/a"}])[0]})


@given(st.text(alphabet=st.characters(min_codepoint=33, max_codepoint=126), min_size=8, max_size=40))
def test_bearer_values_are_redacted(secret):
    assert secret not in redact(f"Authorization: Bearer {secret}")


@given(st.sampled_from(["/admin/delete", "/ADMIN/delete", "/admin//delete", "/%61dmin/delete", "/%2561dmin/delete", "/admin/delete/user"]))
def test_exclusions_cannot_be_bypassed_by_encoding(path):
    assert Scope(parse_target("https://example.com"), exclude_paths=["/admin/delete"]).excluded(path)
    assert canonical_path(path).startswith("/admin/delete")
