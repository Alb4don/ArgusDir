from __future__ import annotations

import csv
import io
import json
from html import escape

from argusdir import TOOL_NAME, __version__
from argusdir.errors import InputError
from argusdir.registry import exporters
from argusdir.triage import severity_counts, triage_all
from argusdir.validation import atomic_write, csv_cell

CSV_FIELDS = (
    "url", "status", "content_type", "directory_listing", "cms", "strategy",
    "length", "title", "location", "verification", "evidence", "found_at",
)
SARIF_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
STYLE = """
:root{--ink:#1d2226;--soft:#5c666d;--line:#d9dde0;--paper:#fff;--band:#f5f6f7;--critical:#a3142b;--high:#b4470f;--medium:#7d5c00;--low:#2b5f8a;--info:#5c666d}
@media (prefers-color-scheme:dark){:root{--ink:#e4e7e9;--soft:#9aa4ab;--line:#363d42;--paper:#16191c;--band:#1e2326;--critical:#ff8a98;--high:#ffa56b;--medium:#e3bd4e;--low:#8fc1ea;--info:#9aa4ab}}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1120px;margin:0 auto;padding:32px 24px 64px}h1{font-size:24px;margin:0 0 4px}h2{font-size:17px;margin:36px 0 10px}
p{margin:0 0 8px}.soft{color:var(--soft)}table{border-collapse:collapse;width:100%}.scroll{overflow-x:auto}
th{text-align:left;font-weight:600;color:var(--soft);font-size:13px}th,td{padding:8px 12px 8px 0;border-bottom:1px solid var(--line);vertical-align:top}
code{font:13px/1.45 ui-monospace,Consolas,Menlo,monospace;overflow-wrap:anywhere}.number{text-align:right;font-variant-numeric:tabular-nums}
.critical,.high,.medium,.low,.info{font-weight:600}.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}.info{color:var(--info)}
.alert{background:var(--band);border:1px solid var(--line);padding:10px 14px;margin:12px 0}td:first-child{white-space:nowrap}
@media print{main{max-width:none;padding:0}tr{break-inside:avoid}}
"""


@exporters.register("json")
def as_json(report):
    return json.dumps(report["findings"], indent=2, ensure_ascii=False) + "\n"


@exporters.register("report")
def as_report(report):
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


@exporters.register("jsonl")
def as_json_lines(report):
    return "".join(json.dumps(item, ensure_ascii=False) + "\n" for item in report["findings"])


@exporters.register("csv")
def as_csv(report):
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    writer.writerow(CSV_FIELDS)
    for item in report["findings"]:
        writer.writerow([csv_cell(item.get(name)) for name in CSV_FIELDS])
    return stream.getvalue()


@exporters.register("sarif")
def as_sarif(report):
    items = triage_all(report["findings"])
    rules = {item["category"]: item for item in reversed(items)}
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": TOOL_NAME, "version": __version__,
                "rules": [{
                    "id": name, "shortDescription": {"text": rules[name]["reason"]}, "help": {"text": rules[name]["recommendation"]},
                } for name in sorted(rules)],
            }},
            "results": [{
                "ruleId": item["category"], "level": SARIF_LEVELS[item["severity"]],
                "message": {"text": f"HTTP {item['status']}, {item['verification']}. {item['reason']}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": item["url"]}}}],
                "properties": {"severity": item["severity"], "verification": item["verification"], "evidence": item["evidence"]},
            } for item in items],
        }],
    }, indent=2, ensure_ascii=False) + "\n"


def _table(headings, rows):
    head = "".join(f"<th>{escape(name)}</th>" for name in headings)
    return f'<div class="scroll"><table><thead><tr>{head}</tr></thead><tbody>{"".join(rows)}</tbody></table></div>'


@exporters.register("html")
def as_html(report):
    items = triage_all(report["findings"])
    scans = report.get("scans", [])
    engagement = f"Engagement {escape(report['engagement'])}. " if report.get("engagement") else ""
    total = ", ".join(f"{count} {label}" for label, count in severity_counts(items)) or "no findings"
    alerts = "".join(
        f'<p class="alert"><strong>{escape(scan["target"])} was not fully scanned:</strong> {escape(scan["reason"])}.</p>'
        for scan in scans if scan["state"] != "complete")
    rows = [
        f'<tr><td class="{item["severity"]}">{item["severity"]}</td><td class="number">{item["status"]}</td>'
        f'<td>{escape(item["verification"])}</td><td><code>{escape(item["url"])}</code>'
        f'<p>{escape(item["reason"])} {escape(item["recommendation"])}</p>'
        f'<p class="soft">{escape("; ".join(text for text in (item["evidence"], item["note"]) if text))}</p></td></tr>'
        for item in items]
    coverage = [
        f'<tr><td><code>{escape(scan["target"])}</code></td><td>{escape(scan["state"])}</td>' + "".join(
            f'<td class="number">{scan[name]}</td>' for name in ("tested", "failed", "throttled", "skipped", "suppressed", "requests")) + "</tr>"
        for scan in scans]
    events = [f'<tr><td>{escape(item["message"])}</td><td class="number">{item["count"]}</td></tr>' for item in report.get("security_events", [])]
    body = f"<h1>Content discovery report</h1><p class=\"soft\">{engagement}{TOOL_NAME} {__version__}</p><p>{escape(total)}</p>{alerts}"
    body += "<h2>Findings</h2>" + (_table(("Severity", "Status", "Verification", "Finding"), rows) if rows else "<p>Nothing was found.</p>")
    body += ("<h2>Coverage</h2>" + _table(("Target", "Result", "Tested", "Failed", "Rate limited", "Excluded", "Suppressed", "Requests"), coverage)) if coverage else ""
    body += ("<h2>Security events</h2>" + _table(("Event", "Count"), events)) if events else ""
    policy = "default-src 'none'; style-src 'unsafe-inline'"
    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<meta http-equiv="Content-Security-Policy" content="{policy}"><meta name="referrer" content="no-referrer">'
        f"<title>{TOOL_NAME} report</title><style>{STYLE}</style></head><body><main>{body}</main></body></html>\n")


def write_report(report, filepath, name):
    render = exporters.get(name)
    try:
        atomic_write(filepath, render(report))
    except OSError:
        raise InputError("the output file could not be written") from None
    return True
