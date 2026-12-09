from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from . import __version__
from .model import SEVERITIES, Finding
from .timeline import iso

ICON = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "🟦", "info": "⬜"}


def _md(text: str) -> str:
    return text.replace("|", "\\|").replace("`", "'")


def write_json(findings: list[Finding], coverage: dict, path: Path, meta: dict) -> None:
    path.write_text(
        json.dumps({"meta": meta, "coverage": coverage, "findings": [f.to_dict() for f in findings]}, indent=2)
    )


def write_markdown(
    findings: list[Finding], coverage: dict, path: Path, meta: dict, timeline_rows: int | None = None
) -> None:
    counts = Counter(f.severity for f in findings)
    techniques = Counter(t for f in findings if f.severity != "info" for t in f.techniques)
    lines = [
        f"# cinder triage report: {meta.get('host') or meta.get('root')}",
        "",
        f"- Root examined: `{meta.get('root')}` ({meta.get('mode')})",
        f"- Generated: {iso(meta['generated'])} by cinder {__version__}",
    ]
    if meta.get("bundle"):
        lines.append(f"- Evidence bundle: `{meta['bundle']}` (SHA-256 `{meta.get('bundle_sha256', '?')}`)")
    if timeline_rows is not None:
        lines.append(f"- Timeline: {timeline_rows} events in `timeline.csv`")
    lines += ["", "## Summary", "", "| Severity | Findings |", "| --- | ---: |"]
    lines += [f"| {ICON[s]} {s} | {counts.get(s, 0)} |" for s in SEVERITIES]
    if techniques:
        lines += ["", "## ATT&CK techniques observed", "", "| Technique | Findings |", "| --- | ---: |"]
        lines += [
            f"| [{t}](https://attack.mitre.org/techniques/{t.replace('.', '/')}/) | {n} |"
            for t, n in sorted(techniques.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
    lines += ["", "## Findings", ""]
    if not findings:
        lines.append("Nothing found.")
    for f in findings:
        where = f"`{f.path}`" + (f":{f.line}" if f.line else "") if f.path else ""
        lines.append(f"### {ICON[f.severity]} {f.title}")
        lines.append("")
        lines.append(f"`{f.rule}` · {f.severity} · {', '.join(f.techniques)}" + (f" · {where}" if where else ""))
        if f.evidence:
            lines += ["", "```", f.evidence, "```"]
        if f.detail:
            lines += ["", _md(f.detail)]
        lines.append("")
    lines += [
        "## Coverage",
        "",
        "What each check looked at, and what it could not see.",
        "",
        "| Check | Coverage |",
        "| --- | --- |",
    ]
    lines += [f"| {k} | {_md(v)} |" for k, v in coverage.items()]
    path.write_text("\n".join(lines) + "\n")
