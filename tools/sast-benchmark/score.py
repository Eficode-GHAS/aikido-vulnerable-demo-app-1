#!/usr/bin/env python3
"""Score Aikido SAST and GitHub CodeQL findings against the sast-bench ground truth.

Produces a self-contained HTML report and a per-case CSV. Standard library only.

Example:
  python3 tools/sast-benchmark/score.py \\
      --codeql results/codeql-alerts.json \\
      --aikido results/aikido-issues.json \\
      --aikido-repo aikido-vulnerable-demo-app-1 \\
      --branch false-positives-CodeQL-Aikido-test

Inputs:
  --codeql  GitHub code scanning alerts JSON (`gh api .../code-scanning/alerts`) or a SARIF file.
  --aikido  Aikido issues export (JSON or CSV) from the public API `/issues/export` endpoint.
"""

from __future__ import annotations

import argparse
import csv
import html
import json
import re
import subprocess
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

FAMILIES = {
    "sql-injection": {89, 564, 943},
    "command-injection": {77, 78, 88},
    "xss": {79, 80, 83},
    "path-traversal": {22, 23, 36, 73, 99},
    "ssrf": {918},
    "open-redirect": {601},
}

FAMILY_LABELS = {
    "sql-injection": "SQL injection",
    "command-injection": "Command injection",
    "xss": "Cross-site scripting",
    "path-traversal": "Path traversal",
    "ssrf": "SSRF",
    "open-redirect": "Open redirect",
}

# Used only when a finding carries no CWE that maps to a family.
FAMILY_KEYWORDS = {
    "sql-injection": re.compile(r"sql", re.I),
    "command-injection": re.compile(r"command|shell|subprocess|child[-_ ]?process|os[-_ ]?exec|process[-_ ]?start", re.I),
    "xss": re.compile(r"xss|cross[-_ ]?site[-_ ]?scripting|html[-_ ]?injection", re.I),
    "path-traversal": re.compile(r"path[-_ ]?(traversal|injection)|directory[-_ ]?traversal|tainted[-_ ]?path", re.I),
    "ssrf": re.compile(r"ssrf|request[-_ ]?forgery", re.I),
    "open-redirect": re.compile(r"redirect", re.I),
}

CWE_RE = re.compile(r"cwe[-_/]?0*(\d+)", re.I)

HIDDEN_STATUSES = {"dismissed", "ignored", "snoozed"}
INACTIVE_STATUSES = {"fixed", "closed", "resolved"}

VIEWS = ("visible", "raw")
VIEW_LABELS = {
    "visible": "After triage (open findings only)",
    "raw": "Raw (includes dismissed/ignored/snoozed)",
}

DECL_PATTERNS = {
    "python": r"^\s*(?:async\s+)?def\s+{fn}\s*\(",
    "javascript": r"(?:\bfunction\s+{fn}\s*\(|\b(?:const|let|var)\s+{fn}\s*=)",
    "csharp": r"^\s*(?:public|private|protected|internal)\b[^;=]*\b{fn}\s*\(",
}

COVERAGE_NOTES = [
    ("src/index.php", "PHP command injection is not scored: CodeQL does not support PHP."),
    ("src/components/RichText.vue", "Vue template sinks (v-html) may not be modelled by CodeQL; scored as existing-app case."),
    ("src/python/accounts.py, src/infra/MigratePlatfromTask.cs",
     "Existing-app cases have no HTTP entry point in the repo, so taint-tracking tools may legitimately not report them."),
]


@dataclass
class Case:
    case_id: str
    suite: str
    language: str
    cwe: str
    file: str
    function: str
    expected: str
    pattern: str
    rationale: str
    family: str = ""
    start: int = 0
    end: int = 0


@dataclass
class Finding:
    tool: str
    rule_id: str
    rule_name: str
    path: str
    start_line: int
    end_line: int
    cwes: set
    families: set
    inferred: bool
    severity: str
    status: str
    status_detail: str
    message: str
    case_ids: list = field(default_factory=list)
    location_kind: str = ""

    @property
    def active(self) -> bool:
        return self.status not in INACTIVE_STATUSES

    @property
    def visible(self) -> bool:
        return self.active and self.status not in HIDDEN_STATUSES

    def in_view(self, view: str) -> bool:
        return self.visible if view == "visible" else self.active


@dataclass
class Outcome:
    result: str
    on_target: list
    off_target: list


# ---------------------------------------------------------------- helpers

def normalize_path(value: str) -> str:
    value = str(value).replace("\\", "/")
    while value.startswith("./"):
        value = value[2:]
    return value.lstrip("/")


def cwe_ids(values) -> set:
    found = set()
    for value in values or []:
        for match in CWE_RE.finditer(str(value)):
            found.add(int(match.group(1)))
    return found


def families_for(cwes: set, text: str) -> tuple:
    fams = {name for name, ids in FAMILIES.items() if cwes & ids}
    if fams:
        return fams, False
    fams = {name for name, rx in FAMILY_KEYWORDS.items() if rx.search(text or "")}
    return fams, bool(fams)


def to_int(value) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def as_list(value) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def read_json_documents(path: Path) -> list:
    """Parse a file containing one JSON document or several concatenated ones (gh api --paginate)."""
    text = path.read_text(encoding="utf-8")
    decoder = json.JSONDecoder()
    docs, idx = [], 0
    while True:
        while idx < len(text) and text[idx].isspace():
            idx += 1
        if idx >= len(text):
            break
        obj, idx = decoder.raw_decode(text, idx)
        docs.append(obj)
    return docs


def flatten_records(items):
    for item in items:
        if isinstance(item, list):
            yield from flatten_records(item)
        elif isinstance(item, dict):
            yield item


def sarif_severity(score) -> str:
    try:
        value = float(score)
    except (TypeError, ValueError):
        return ""
    if value >= 9.0:
        return "critical"
    if value >= 7.0:
        return "high"
    if value >= 4.0:
        return "medium"
    return "low" if value > 0 else ""


def is_security_rule(tags, security_severity) -> bool:
    return "security" in {str(t).lower() for t in tags} or bool(security_severity)


# ---------------------------------------------------------------- loaders

def load_codeql(path: Path) -> tuple:
    findings, skipped = [], Counter()
    for record in flatten_records(read_json_documents(path)):
        if "runs" in record:
            findings.extend(_codeql_from_sarif(record, skipped))
        elif "rule" in record and "most_recent_instance" in record:
            finding = _codeql_from_alert(record, skipped)
            if finding:
                findings.append(finding)
        else:
            skipped["unrecognized record"] += 1
    return findings, skipped


def _codeql_from_alert(alert: dict, skipped: Counter):
    rule = alert.get("rule") or {}
    tags = rule.get("tags") or []
    if not is_security_rule(tags, rule.get("security_severity_level")):
        skipped["non-security (quality) rule"] += 1
        return None
    instance = alert.get("most_recent_instance") or {}
    location = instance.get("location") or {}
    if not location.get("path"):
        skipped["no location"] += 1
        return None
    rule_id = rule.get("id") or ""
    rule_name = rule.get("description") or rule.get("name") or rule_id
    cwes = cwe_ids(tags)
    fams, inferred = families_for(cwes, f"{rule_id} {rule_name}")
    start = to_int(location.get("start_line"))
    return Finding(
        tool="CodeQL",
        rule_id=rule_id,
        rule_name=rule_name,
        path=normalize_path(location["path"]),
        start_line=start,
        end_line=to_int(location.get("end_line")) or start,
        cwes=cwes,
        families=fams,
        inferred=inferred,
        severity=rule.get("security_severity_level") or rule.get("severity") or "",
        status=str(alert.get("state") or "open").lower(),
        status_detail=alert.get("dismissed_reason") or "",
        message=(instance.get("message") or {}).get("text") or "",
    )


def _codeql_from_sarif(sarif: dict, skipped: Counter) -> list:
    out = []
    for run in sarif.get("runs") or []:
        tool = run.get("tool") or {}
        driver = tool.get("driver") or {}
        driver_rules = driver.get("rules") or []
        rules = {}
        for component in [driver, *(tool.get("extensions") or [])]:
            for rule in component.get("rules") or []:
                rules[rule.get("id")] = rule
        for result in run.get("results") or []:
            if result.get("baselineState") == "absent":
                continue
            rule_ref = result.get("rule") or {}
            rule_id = result.get("ruleId") or rule_ref.get("id") or ""
            rule = rules.get(rule_id)
            if rule is None:
                index = rule_ref.get("index", result.get("ruleIndex"))
                if isinstance(index, int) and 0 <= index < len(driver_rules):
                    rule = driver_rules[index]
            rule = rule or {}
            props = rule.get("properties") or {}
            tags = props.get("tags") or []
            security_severity = props.get("security-severity")
            if not is_security_rule(tags, security_severity):
                skipped["non-security (quality) rule"] += 1
                continue
            locations = result.get("locations") or []
            physical = (locations[0].get("physicalLocation") or {}) if locations else {}
            uri = (physical.get("artifactLocation") or {}).get("uri")
            if not uri:
                skipped["no location"] += 1
                continue
            region = physical.get("region") or {}
            start = to_int(region.get("startLine"))
            rule_name = (rule.get("shortDescription") or {}).get("text") or rule.get("name") or rule_id
            cwes = cwe_ids(tags)
            fams, inferred = families_for(cwes, f"{rule_id} {rule_name}")
            out.append(Finding(
                tool="CodeQL",
                rule_id=rule_id,
                rule_name=rule_name,
                path=normalize_path(uri),
                start_line=start,
                end_line=to_int(region.get("endLine")) or start,
                cwes=cwes,
                families=fams,
                inferred=inferred,
                severity=sarif_severity(security_severity) or props.get("problem.severity", ""),
                status="dismissed" if result.get("suppressions") else "open",
                status_detail="suppressed in SARIF" if result.get("suppressions") else "",
                message=(result.get("message") or {}).get("text") or "",
            ))
    return out


def _repo_matches(value: str, wanted: str) -> bool:
    return value == wanted or value.endswith("/" + wanted)


def load_aikido(path: Path, repo: str, branch: str) -> tuple:
    if path.suffix.lower() == ".csv":
        with path.open(encoding="utf-8-sig", newline="") as fh:
            records = list(csv.DictReader(fh))
    else:
        records = list(flatten_records(read_json_documents(path)))

    findings, skipped, scopes = [], Counter(), Counter()
    for rec in records:
        issue_type = str(rec.get("type") or "").strip().lower()
        if issue_type and issue_type != "sast":
            skipped[f"non-SAST issue type ({issue_type})"] += 1
            continue
        rec_repo = str(rec.get("code_repo_name") or "")
        rec_branch = str(rec.get("code_repo_branch_name") or "")
        scopes[(rec_repo, rec_branch)] += 1
        if repo and rec_repo and not _repo_matches(rec_repo, repo):
            skipped["other repository"] += 1
            continue
        if branch and rec_branch and rec_branch != branch:
            skipped["other branch"] += 1
            continue
        affected = rec.get("affected_file")
        if not affected:
            skipped["no affected_file"] += 1
            continue
        rule_id = str(rec.get("rule_id") or "")
        rule_name = str(rec.get("rule") or rule_id)
        cwes = cwe_ids(as_list(rec.get("cwe_classes")))
        fams, inferred = families_for(cwes, f"{rule_id} {rule_name}")
        status = str(rec.get("status") or "open").lower()
        ignored_by = str(rec.get("ignored_by") or "")
        start = to_int(rec.get("start_line"))
        findings.append(Finding(
            tool="Aikido",
            rule_id=rule_id,
            rule_name=rule_name,
            path=normalize_path(affected),
            start_line=start,
            end_line=to_int(rec.get("end_line")) or start,
            cwes=cwes,
            families=fams,
            inferred=inferred,
            severity=str(rec.get("severity") or ""),
            status=status,
            status_detail=f"ignored_by={ignored_by}" if status == "ignored" and ignored_by else "",
            message="",
        ))

    if not findings and scopes:
        present = ", ".join(f"{r or '?'}@{b or '?'}" for r, b in sorted(scopes))
        raise SystemExit(
            f"No Aikido SAST issues matched repo={repo!r} branch={branch!r}. "
            f"Repo@branch values in the export: {present}"
        )
    return findings, skipped


# ---------------------------------------------------------------- ground truth

def load_ground_truth(path: Path) -> list:
    cases = []
    with path.open(encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            case = Case(**{k: (row.get(k) or "").strip() for k in (
                "case_id", "suite", "language", "cwe", "file", "function", "expected", "pattern", "rationale")})
            if case.expected not in ("vuln", "safe"):
                raise SystemExit(f"{case.case_id}: expected must be 'vuln' or 'safe', got {case.expected!r}")
            if case.language not in DECL_PATTERNS:
                raise SystemExit(f"{case.case_id}: unsupported language {case.language!r}")
            fams, _ = families_for(cwe_ids([case.cwe]), "")
            if len(fams) != 1:
                raise SystemExit(f"{case.case_id}: CWE {case.cwe!r} does not map to exactly one family")
            case.family = fams.pop()
            case.file = normalize_path(case.file)
            cases.append(case)
    ids = Counter(c.case_id for c in cases)
    dupes = [cid for cid, n in ids.items() if n > 1]
    if dupes:
        raise SystemExit(f"Duplicate case_id(s): {', '.join(dupes)}")
    return cases


def _python_body_end(lines: list, decl: int) -> int:
    indent = len(lines[decl]) - len(lines[decl].lstrip())
    last = decl
    for i in range(decl + 1, len(lines)):
        stripped = lines[i].strip()
        if not stripped:
            continue
        if len(lines[i]) - len(lines[i].lstrip()) <= indent and not stripped.startswith((")", "]", "}")):
            break
        last = i
    return last


def _brace_body_end(lines: list, decl: int) -> int:
    depth, seen = 0, False
    for i in range(decl, len(lines)):
        for ch in lines[i]:
            if ch == "{":
                depth += 1
                seen = True
            elif ch == "}":
                depth -= 1
        if seen and depth <= 0:
            return i
    return len(lines) - 1


def resolve_spans(cases: list, root: Path) -> dict:
    sources = {}
    for case in cases:
        path = root / case.file
        if not path.is_file():
            raise SystemExit(f"{case.case_id}: file not found: {case.file}")
        lines = sources.setdefault(case.file, path.read_text(encoding="utf-8").splitlines())
        if not case.function:
            case.start, case.end = 1, len(lines)
            continue
        rx = re.compile(DECL_PATTERNS[case.language].format(fn=re.escape(case.function)))
        decl = next((i for i, line in enumerate(lines) if rx.search(line)), None)
        if decl is None:
            raise SystemExit(f"{case.case_id}: function {case.function!r} not found in {case.file}")
        start = decl
        while start > 0 and lines[start - 1].strip().startswith(("@", "[")):
            start -= 1
        end = _python_body_end(lines, decl) if case.language == "python" else _brace_body_end(lines, decl)
        case.start, case.end = start + 1, end + 1
    return sources


# ---------------------------------------------------------------- scoring

def assign_findings(findings: list, cases: list) -> None:
    by_file = defaultdict(list)
    for case in cases:
        by_file[case.file].append(case)
    for finding in findings:
        gt_file = next((f for f in by_file if finding.path == f or finding.path.endswith("/" + f)), None)
        if gt_file is None:
            finding.location_kind = "outside-ground-truth"
            continue
        finding.path = gt_file
        hits = [c.case_id for c in by_file[gt_file] if c.start <= finding.start_line <= c.end]
        if not hits and finding.start_line == 0:
            hits = [c.case_id for c in by_file[gt_file] if not c.function]
        finding.case_ids = hits
        finding.location_kind = "in-case" if hits else "bench-outside-case"


def evaluate(cases: list, findings: list, tools: list) -> dict:
    index = defaultdict(list)
    for finding in findings:
        for case_id in finding.case_ids:
            index[(case_id, finding.tool)].append(finding)
    outcomes = {}
    for case in cases:
        for tool in tools:
            for view in VIEWS:
                in_view = [f for f in index[(case.case_id, tool)] if f.in_view(view)]
                on = [f for f in in_view if case.family in f.families]
                off = [f for f in in_view if case.family not in f.families]
                if case.expected == "vuln":
                    result = "TP" if on else "FN"
                else:
                    result = "FP" if on else "TN"
                outcomes[(case.case_id, tool, view)] = Outcome(result, on, off)
    return outcomes


def compute_metrics(results: list) -> dict:
    counts = Counter(results)
    tp, fp, fn, tn = (counts[k] for k in ("TP", "FP", "FN", "TN"))
    precision = tp / (tp + fp) if tp + fp else None
    fp_rate = fp / (fp + tn) if fp + tn else None
    recall = tp / (tp + fn) if tp + fn else None
    if precision is None or recall is None:
        f1 = None
    elif precision + recall == 0:
        f1 = 0.0
    else:
        f1 = 2 * precision * recall / (precision + recall)
    return {"TP": tp, "FP": fp, "FN": fn, "TN": tn, "cases": len(results),
            "precision": precision, "fp_rate": fp_rate, "recall": recall, "f1": f1}


def metrics_for(cases, outcomes, tool, view) -> dict:
    return compute_metrics([outcomes[(c.case_id, tool, view)].result for c in cases])


# ---------------------------------------------------------------- HTML

def esc(value) -> str:
    return html.escape(str(value), quote=True)


def pct(value) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


CSS = """
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;margin:0;padding:24px 40px;color:#1f2328;background:#fff;line-height:1.45}
h1{margin-bottom:4px}h2{border-bottom:1px solid #d0d7de;padding-bottom:6px;margin-top:36px}
.meta{color:#57606a;font-size:13px}
table{border-collapse:collapse;margin:12px 0;font-size:13px}
th,td{border:1px solid #d0d7de;padding:4px 8px;text-align:left;vertical-align:top}
th{background:#f6f8fa}
td.num{text-align:right;font-variant-numeric:tabular-nums}
.cards{display:flex;flex-wrap:wrap;gap:16px;margin:16px 0}
.card{border:1px solid #d0d7de;border-radius:8px;padding:12px 16px;min-width:260px}
.card h3{margin:0 0 8px 0}
.card .big{font-size:28px;font-weight:600}
.TP{background:#d1f4d9}.TN{background:#eef6ee}.FP{background:#ffd7d5}.FN{background:#ffe8c2}
.badge{display:inline-block;padding:1px 6px;border-radius:10px;font-size:11px;background:#eaeef2;margin-left:4px}
pre.snippet{background:#f6f8fa;border:1px solid #d0d7de;padding:8px;overflow-x:auto;font-size:12px;margin:6px 0 16px 0}
pre.snippet .hl{background:#ffd7d5;display:block}
.muted{color:#57606a}
details{margin:8px 0}
"""


def svg_bar_chart(series: list) -> str:
    """series: list of (label, color, {metric: value})."""
    metrics = [("precision", "Precision"), ("fp_rate", "FP rate"), ("recall", "Recall"), ("f1", "F1")]
    bar_w, gap, group_gap, height, top, bottom, left = 26, 4, 36, 220, 20, 40, 40
    group_w = len(series) * (bar_w + gap)
    width = left + len(metrics) * (group_w + group_gap) + 20
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height + top + bottom}" role="img">']
    for tick in (0, 25, 50, 75, 100):
        y = top + height - tick / 100 * height
        parts.append(f'<line x1="{left}" x2="{width - 10}" y1="{y}" y2="{y}" stroke="#eaeef2"/>')
        parts.append(f'<text x="{left - 6}" y="{y + 4}" font-size="10" text-anchor="end" fill="#57606a">{tick}%</text>')
    for gi, (key, label) in enumerate(metrics):
        gx = left + gi * (group_w + group_gap) + group_gap / 2
        for si, (_, color, values) in enumerate(series):
            value = values.get(key)
            x = gx + si * (bar_w + gap)
            h = (value or 0) * height
            y = top + height - h
            parts.append(f'<rect x="{x}" y="{y}" width="{bar_w}" height="{h}" fill="{esc(color)}"/>')
            parts.append(f'<text x="{x + bar_w / 2}" y="{y - 3}" font-size="9" text-anchor="middle">{esc(pct(value))}</text>')
        parts.append(f'<text x="{gx + group_w / 2}" y="{top + height + 16}" font-size="12" text-anchor="middle">{esc(label)}</text>')
    lx = left
    for label, color, _ in series:
        parts.append(f'<rect x="{lx}" y="{top + height + 26}" width="10" height="10" fill="{esc(color)}"/>')
        parts.append(f'<text x="{lx + 14}" y="{top + height + 35}" font-size="11">{esc(label)}</text>')
        lx += 14 + len(label) * 6 + 20
    parts.append("</svg>")
    return "".join(parts)


def finding_label(f: Finding) -> str:
    status = f.status + (f" ({f.status_detail})" if f.status_detail else "")
    cwes = ", ".join(f"CWE-{c}" for c in sorted(f.cwes)) or "no CWE"
    inferred = " (family inferred from rule name)" if f.inferred else ""
    return f"{f.rule_id} — {f.rule_name} [{cwes}{inferred}] line {f.start_line}, {f.severity or 'n/a'}, {status}"


def snippet(lines: list, case: Case, highlight: set) -> str:
    rows = []
    for n in range(case.start, case.end + 1):
        text = lines[n - 1] if n - 1 < len(lines) else ""
        cls = ' class="hl"' if n in highlight else ""
        rows.append(f"<span{cls}>{n:4d}  {esc(text)}</span>")
    return '<pre class="snippet">' + "\n".join(rows) + "</pre>"


def render_html(ctx: dict) -> str:
    cases, outcomes, tools = ctx["cases"], ctx["outcomes"], ctx["tools"]
    findings, sources = ctx["findings"], ctx["sources"]
    case_by_id = {c.case_id: c for c in cases}
    bench = [c for c in cases if c.suite == "bench"]
    colors = {("CodeQL", "visible"): "#0969da", ("CodeQL", "raw"): "#80b3ff",
              ("Aikido", "visible"): "#8250df", ("Aikido", "raw"): "#c8a8ff"}
    out = []
    w = out.append

    w("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>")
    w(f"<title>{esc(ctx['title'])}</title><style>{CSS}</style></head><body>")
    w(f"<h1>{esc(ctx['title'])}</h1>")
    w(f"<div class='meta'>Generated {esc(ctx['generated'])} · branch <code>{esc(ctx['branch'] or 'n/a')}</code>"
      f" · commit <code>{esc(ctx['commit'])}</code> · {len(cases)} cases "
      f"({sum(c.expected == 'vuln' for c in cases)} vulnerable, {sum(c.expected == 'safe' for c in cases)} safe)</div>")

    # Summary cards (bench suite, after triage)
    w("<h2>1. Executive summary</h2>")
    w("<p>Headline numbers use the controlled <b>bench</b> suite and the <b>after-triage</b> view "
      "(what a developer actually sees). A <b>false positive</b> is a finding of the case's vulnerability class "
      "inside a function that the ground truth marks as safe.</p><div class='cards'>")
    for tool in tools:
        m = metrics_for(bench, outcomes, tool, "visible")
        w(f"<div class='card'><h3>{esc(tool)}</h3>"
          f"<div class='big'>{m['FP']} FP</div><div>out of {m['FP'] + m['TN']} safe cases "
          f"(FP rate {esc(pct(m['fp_rate']))})</div>"
          f"<div>Precision {esc(pct(m['precision']))} · Recall {esc(pct(m['recall']))} · F1 {esc(pct(m['f1']))}</div></div>")
    w("</div>")
    series = []
    for tool in tools:
        for view in VIEWS:
            series.append((f"{tool} {'triaged' if view == 'visible' else 'raw'}",
                           colors.get((tool, view), "#999"), metrics_for(bench, outcomes, tool, view)))
    w(svg_bar_chart(series))

    # Metrics table
    w("<h2>2. Metrics</h2>")
    w("<table><tr><th>Suite</th><th>Tool</th><th>View</th><th>Cases</th><th>TP</th><th>FP</th><th>FN</th><th>TN</th>"
      "<th>Precision</th><th>FP rate</th><th>Recall</th><th>F1</th></tr>")
    suites = [("bench", bench), ("existing-app", [c for c in cases if c.suite == "existing-app"]), ("all", cases)]
    for suite_name, suite_cases in suites:
        if not suite_cases:
            continue
        for tool in tools:
            for view in VIEWS:
                m = metrics_for(suite_cases, outcomes, tool, view)
                w(f"<tr><td>{esc(suite_name)}</td><td>{esc(tool)}</td><td>{esc(VIEW_LABELS[view])}</td>"
                  f"<td class='num'>{m['cases']}</td><td class='num TP'>{m['TP']}</td><td class='num FP'>{m['FP']}</td>"
                  f"<td class='num FN'>{m['FN']}</td><td class='num TN'>{m['TN']}</td>"
                  f"<td class='num'>{pct(m['precision'])}</td><td class='num'>{pct(m['fp_rate'])}</td>"
                  f"<td class='num'>{pct(m['recall'])}</td><td class='num'>{pct(m['f1'])}</td></tr>")
    w("</table><p class='muted'>Precision = TP/(TP+FP) · FP rate = FP/(FP+TN) · Recall = TP/(TP+FN).</p>")

    # Breakdown tables
    def breakdown(title, key_fn, subset, label_fn=lambda k: k):
        groups = defaultdict(list)
        for c in subset:
            groups[key_fn(c)].append(c)
        w(f"<h3>{esc(title)}</h3><table><tr><th>Group</th><th>Cases</th>")
        for tool in tools:
            w(f"<th>{esc(tool)} FP</th><th>{esc(tool)} FP rate</th><th>{esc(tool)} FN</th><th>{esc(tool)} recall</th>")
        w("</tr>")
        for key in sorted(groups):
            w(f"<tr><td>{esc(label_fn(key))}</td><td class='num'>{len(groups[key])}</td>")
            for tool in tools:
                m = metrics_for(groups[key], outcomes, tool, "visible")
                w(f"<td class='num'>{m['FP']}</td><td class='num'>{pct(m['fp_rate'])}</td>"
                  f"<td class='num'>{m['FN']}</td><td class='num'>{pct(m['recall'])}</td>")
            w("</tr>")
        w("</table>")

    w("<h2>3. Breakdowns (bench, after triage)</h2>")
    breakdown("By vulnerability class", lambda c: c.family, bench, lambda k: FAMILY_LABELS.get(k, k))
    breakdown("By language", lambda c: c.language, bench)
    breakdown("By safe pattern (safe cases only)", lambda c: c.pattern, [c for c in bench if c.expected == "safe"])

    # Per-case matrix
    w("<h2>4. Per-case results</h2><table><tr><th>Case</th><th>Suite</th><th>Lang</th><th>Class</th>"
      "<th>Expected</th><th>Pattern</th><th>Location</th>")
    for tool in tools:
        for view in VIEWS:
            w(f"<th>{esc(tool)}<br><span class='muted'>{'triaged' if view == 'visible' else 'raw'}</span></th>")
    w("</tr>")
    for c in cases:
        w(f"<tr><td>{esc(c.case_id)}</td><td>{esc(c.suite)}</td><td>{esc(c.language)}</td>"
          f"<td>{esc(FAMILY_LABELS[c.family])}</td><td>{esc(c.expected)}</td><td>{esc(c.pattern)}</td>"
          f"<td><code>{esc(c.file)}:{c.start}-{c.end}</code></td>")
        for tool in tools:
            for view in VIEWS:
                o = outcomes[(c.case_id, tool, view)]
                extra = f"<span class='badge' title='off-target findings'>+{len(o.off_target)}</span>" if o.off_target else ""
                w(f"<td class='{o.result}'>{o.result}{extra}</td>")
        w("</tr>")
    w("</table><p class='muted'>+N badge = findings of a different vulnerability class inside the case (see section 7).</p>")

    # FP details
    w("<h2>5. False positives (detail)</h2>")
    any_fp = False
    for tool in tools:
        fps = [c for c in cases if outcomes[(c.case_id, tool, "raw")].result == "FP"]
        w(f"<h3>{esc(tool)} — {len(fps)} false positive case(s) (raw view)</h3>")
        for c in fps:
            any_fp = True
            o = outcomes[(c.case_id, tool, "raw")]
            triaged = outcomes[(c.case_id, tool, "visible")].result
            w(f"<details open><summary><b>{esc(c.case_id)}</b> · {esc(c.pattern)} · "
              f"{'still visible after triage' if triaged == 'FP' else 'hidden by triage'}</summary>")
            w(f"<p>{esc(c.rationale)}</p><ul>")
            for f in o.on_target:
                w(f"<li>{esc(finding_label(f))}" + (f"<br><span class='muted'>{esc(f.message)}</span>" if f.message else "") + "</li>")
            w("</ul>")
            w(snippet(sources.get(c.file, []), c, {f.start_line for f in o.on_target}))
            w("</details>")
    if not any_fp:
        w("<p>No false positives.</p>")

    # FN
    w("<h2>6. False negatives (missed vulnerable cases, after triage)</h2><table><tr><th>Case</th><th>Pattern</th><th>Location</th>")
    for tool in tools:
        w(f"<th>{esc(tool)}</th>")
    w("</tr>")
    for c in cases:
        if c.expected != "vuln":
            continue
        row = [outcomes[(c.case_id, t, "visible")].result for t in tools]
        if "FN" not in row:
            continue
        w(f"<tr><td>{esc(c.case_id)}</td><td>{esc(c.pattern)}</td><td><code>{esc(c.file)}:{c.start}-{c.end}</code></td>")
        for r in row:
            w(f"<td class='{r}'>{r}</td>")
        w("</tr>")
    w("</table>")

    # Off-target / outside-case
    def findings_table(rows):
        w("<table><tr><th>Tool</th><th>Location</th><th>Case</th><th>Rule</th><th>Class</th><th>Severity</th><th>Status</th></tr>")
        for f, case_id in rows:
            fams = ", ".join(FAMILY_LABELS.get(x, x) for x in sorted(f.families)) or "unmapped"
            status = f.status + (f" ({f.status_detail})" if f.status_detail else "")
            w(f"<tr><td>{esc(f.tool)}</td><td><code>{esc(f.path)}:{f.start_line}</code></td><td>{esc(case_id)}</td>"
              f"<td>{esc(f.rule_id)}<br><span class='muted'>{esc(f.rule_name)}</span></td><td>{esc(fams)}</td>"
              f"<td>{esc(f.severity)}</td><td>{esc(status)}</td></tr>")
        w("</table>")

    w("<h2>7. Off-target findings inside cases</h2><p>Findings of a different vulnerability class than the case "
      "(e.g. missing rate limiting). Not counted in the headline metrics; review manually — those in safe cases "
      "may be additional false positives.</p>")
    off_rows = []
    for c in cases:
        for tool in tools:
            for f in outcomes[(c.case_id, tool, "raw")].off_target:
                off_rows.append((f, f"{c.case_id} ({c.expected})"))
    if off_rows:
        findings_table(off_rows)
    else:
        w("<p>None.</p>")

    w("<h2>8. Findings outside the scored cases (manual triage)</h2>")
    outside = [f for f in findings if f.active and f.location_kind != "in-case"]
    outside.sort(key=lambda f: (f.location_kind, f.path, f.start_line, f.tool))
    if outside:
        findings_table([(f, f.location_kind) for f in outside])
    else:
        w("<p>None.</p>")

    # Method
    w("<h2>9. Methodology</h2><ul>")
    w("<li>Ground truth: <code>sast-bench/ground-truth.csv</code>. Each case is one function (or a whole file); its "
      "line span is resolved from source at report time.</li>")
    w("<li>A finding matches a case when its start line lies in the case span and one of its CWEs (or, if absent, "
      "its rule name) maps to the case's vulnerability class.</li>")
    w("<li>Vulnerable case + matching finding = TP, otherwise FN. Safe case + matching finding = FP, otherwise TN.</li>")
    w("<li><b>After triage</b> counts only open findings; <b>raw</b> also counts dismissed (CodeQL) and "
      "ignored/snoozed (Aikido, incl. AutoTriage). Fixed/closed findings are always excluded.</li>")
    w("<li>CodeQL alerts are limited to rules tagged <code>security</code>; code-quality rules from "
      "<code>security-and-quality</code> are excluded. Aikido issues are limited to type <code>sast</code>.</li>")
    w("</ul><h3>Inputs</h3><table><tr><th>Tool</th><th>File</th><th>Findings loaded</th><th>Skipped</th></tr>")
    for tool, info in ctx["inputs"].items():
        skipped = "; ".join(f"{k}: {v}" for k, v in sorted(info["skipped"].items())) or "—"
        w(f"<tr><td>{esc(tool)}</td><td><code>{esc(info['path'])}</code></td><td class='num'>{info['count']}</td>"
          f"<td>{esc(skipped)}</td></tr>")
    w("</table><h3>Coverage gaps and limitations</h3><ul>")
    for where, note in COVERAGE_NOTES:
        w(f"<li><code>{esc(where)}</code>: {esc(note)}</li>")
    w("<li>The bench is synthetic and written by the evaluator; results show behaviour on these patterns, "
      "not overall product quality.</li>")
    w("<li>Results depend on tool versions, rule sets and settings on the scan date; rerun after changes.</li>")
    w("</ul></body></html>")
    return "\n".join(out)


def write_csv(path: Path, cases, outcomes, tools) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        header = ["case_id", "suite", "language", "cwe", "family", "expected", "pattern", "file", "start", "end"]
        for tool in tools:
            for view in VIEWS:
                header += [f"{tool.lower()}_{view}", f"{tool.lower()}_{view}_rules", f"{tool.lower()}_{view}_off_target"]
        writer.writerow(header)
        for c in cases:
            row = [c.case_id, c.suite, c.language, c.cwe, c.family, c.expected, c.pattern, c.file, c.start, c.end]
            for tool in tools:
                for view in VIEWS:
                    o = outcomes[(c.case_id, tool, view)]
                    row += [o.result,
                            ";".join(sorted({f"{f.rule_id}@{f.start_line}" for f in o.on_target})),
                            ";".join(sorted({f"{f.rule_id}@{f.start_line}" for f in o.off_target}))]
            writer.writerow(row)


def git_commit(root: Path) -> str:
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True,
                              text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def main() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ground-truth", type=Path, default=repo_root / "sast-bench" / "ground-truth.csv")
    parser.add_argument("--repo-root", type=Path, default=repo_root)
    parser.add_argument("--codeql", type=Path, help="CodeQL alerts JSON or SARIF")
    parser.add_argument("--aikido", type=Path, help="Aikido issues export (JSON or CSV)")
    parser.add_argument("--aikido-repo", default="", help="Only keep Aikido issues from this code_repo_name")
    parser.add_argument("--branch", default="", help="Branch name (Aikido filter and report metadata)")
    parser.add_argument("--out", type=Path, default=repo_root / "reports" / "sast-fp-report.html")
    parser.add_argument("--csv", type=Path, default=repo_root / "reports" / "sast-fp-results.csv")
    parser.add_argument("--title", default="False-positive benchmark: Aikido SAST vs GitHub CodeQL")
    args = parser.parse_args()

    if not args.codeql and not args.aikido:
        parser.error("provide at least one of --codeql / --aikido")

    cases = load_ground_truth(args.ground_truth)
    sources = resolve_spans(cases, args.repo_root)

    findings, tools, inputs = [], [], {}
    if args.codeql:
        loaded, skipped = load_codeql(args.codeql)
        findings += loaded
        tools.append("CodeQL")
        inputs["CodeQL"] = {"path": str(args.codeql), "count": len(loaded), "skipped": skipped}
    if args.aikido:
        loaded, skipped = load_aikido(args.aikido, args.aikido_repo, args.branch)
        findings += loaded
        tools.append("Aikido")
        inputs["Aikido"] = {"path": str(args.aikido), "count": len(loaded), "skipped": skipped}

    assign_findings(findings, cases)
    outcomes = evaluate(cases, findings, tools)

    report = render_html({
        "title": args.title,
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "branch": args.branch,
        "commit": git_commit(args.repo_root),
        "cases": cases,
        "outcomes": outcomes,
        "tools": tools,
        "findings": findings,
        "sources": sources,
        "inputs": inputs,
    })
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(report, encoding="utf-8")
    write_csv(args.csv, cases, outcomes, tools)

    bench = [c for c in cases if c.suite == "bench"]
    for tool in tools:
        m = metrics_for(bench, outcomes, tool, "visible")
        print(f"{tool:7s} bench/triaged  TP={m['TP']:3d} FP={m['FP']:3d} FN={m['FN']:3d} TN={m['TN']:3d}  "
              f"precision={pct(m['precision'])} fp_rate={pct(m['fp_rate'])} recall={pct(m['recall'])}")
    print(f"Report: {args.out}\nCSV:    {args.csv}")


if __name__ == "__main__":
    main()
