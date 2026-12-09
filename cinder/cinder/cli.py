from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

from . import __version__, collect, hunt, report, timeline
from .fs import Root
from .model import SEVERITIES


def _ts(value: str) -> float:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise argparse.ArgumentTypeError("give a timezone, e.g. 2026-12-01T00:00:00Z")
    return dt.timestamp()


def _private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def _meta(root: Root, **extra) -> dict:
    return {
        "root": root.base,
        "mode": "live" if root.live else "offline",
        "host": (root.read_text("/etc/hostname") or "").strip() or None,
        "generated": time.time(),
        **extra,
    }


def _exit_code(findings, fail_on: str | None) -> int:
    if not fail_on:
        return 0
    limit = SEVERITIES.index(fail_on)
    return 3 if any(SEVERITIES.index(f.severity) <= limit for f in findings) else 0


def _print_summary(findings) -> None:
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f.severity] += 1
    print("  " + "  ".join(f"{s}={n}" for s, n in counts.items()))
    for f in findings:
        if f.severity in ("critical", "high"):
            where = f"{f.path}:{f.line}" if f.line else (f.path or "")
            print(f"  [{f.severity:8}] {f.rule} {f.title}  {where}")


def cmd_collect(args) -> int:
    root = Root(args.root)
    custody = collect.collect(root, Path(args.output), args.case, args.examiner)
    print(json.dumps(custody, indent=2))
    return 0


def cmd_verify(args) -> int:
    problems = collect.verify(Path(args.bundle))
    for p in problems:
        print(f"FAIL  {p}")
    print("bundle intact" if not problems else f"{len(problems)} problem(s)")
    return 1 if problems else 0


def _resolve_root(args, stack) -> Root:
    if getattr(args, "bundle", None):
        tmp = stack.enter_context(tempfile.TemporaryDirectory(prefix="cinder-"))
        return collect.extract(Path(args.bundle), Path(tmp))
    return Root(args.root)


def cmd_hunt(args) -> int:
    from contextlib import ExitStack

    with ExitStack() as stack:
        root = _resolve_root(args, stack)
        result, _ = hunt.hunt(root)
        if args.bundle:
            result.coverage["source"] = (
                "evidence bundle: filesystem-wide checks (SUID, temp executables, package integrity)"
                " see only collected artifacts"
            )
        if args.json:
            print(
                json.dumps({"coverage": result.coverage, "findings": [f.to_dict() for f in result.findings]}, indent=2)
            )
        else:
            _print_summary(result.findings)
    return _exit_code(result.findings, args.fail_on)


def cmd_timeline(args) -> int:
    root = Root(args.root)
    result, records = hunt.hunt(root)
    events = timeline.window(timeline.build(root, result.findings, records), args.since, args.until)
    timeline.write_csv(events, args.output)
    print(f"{len(events)} events -> {args.output}")
    return 0


def cmd_triage(args) -> int:
    root = Root(args.root)
    out = _private_dir(Path(args.output))
    print(f"cinder {__version__}: triage of {root.base} -> {out}")
    custody = None
    if not args.no_collect:
        custody = collect.collect(root, out / "evidence.tar.gz", args.case, args.examiner)
        print(f"  collected {custody['artifact_count']} artifacts (sha256 {custody['bundle_sha256'][:16]}…)")
    result, records = hunt.hunt(root)
    events = timeline.window(timeline.build(root, result.findings, records), args.since, args.until)
    timeline.write_csv(events, out / "timeline.csv")
    meta = _meta(root, case=args.case)
    if custody:
        meta.update(bundle="evidence.tar.gz", bundle_sha256=custody["bundle_sha256"])
    report.write_json(result.findings, result.coverage, out / "findings.json", meta)
    report.write_markdown(result.findings, result.coverage, out / "report.md", meta, len(events))
    _print_summary(result.findings)
    print(f"  report: {out / 'report.md'}")
    return _exit_code(result.findings, args.fail_on)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cinder", description="Linux DFIR triage: collect, timeline, hunt.")
    parser.add_argument("--version", action="version", version=f"cinder {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def rooted(p):
        p.add_argument(
            "--root",
            default="/",
            help="filesystem root to examine: / for the live host, or a mounted image (default /)",
        )

    def window(p):
        p.add_argument("--since", type=_ts, help="only timeline events at or after this ISO time")
        p.add_argument("--until", type=_ts, help="only timeline events at or before this ISO time")

    def failing(p):
        p.add_argument("--fail-on", choices=SEVERITIES, help="exit 3 if any finding is at or above this severity")

    p = sub.add_parser("triage", help="collect evidence, hunt, build a timeline and write a report")
    rooted(p)
    window(p)
    failing(p)
    p.add_argument("-o", "--output", required=True, help="output directory (created 0700)")
    p.add_argument("--case", default="unnamed", help="case identifier for the custody record")
    p.add_argument("--examiner", help="examiner name for the custody record (default: current user)")
    p.add_argument("--no-collect", action="store_true", help="skip building the evidence bundle")
    p.set_defaults(func=cmd_triage)

    p = sub.add_parser("collect", help="acquire artifacts into a hashed evidence bundle")
    rooted(p)
    p.add_argument("-o", "--output", required=True, help="bundle path (.tar.gz); never overwritten")
    p.add_argument("--case", default="unnamed")
    p.add_argument("--examiner")
    p.set_defaults(func=cmd_collect)

    p = sub.add_parser("verify", help="check a bundle against its manifest and custody record")
    p.add_argument("bundle")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("hunt", help="run persistence and compromise checks")
    src = p.add_mutually_exclusive_group()
    src.add_argument("--root", default="/", help="filesystem root (default /)")
    src.add_argument("--bundle", help="hunt inside an evidence bundle instead of a filesystem")
    failing(p)
    p.add_argument("--json", action="store_true", help="print findings as JSON")
    p.set_defaults(func=cmd_hunt)

    p = sub.add_parser("timeline", help="write a merged filesystem, login and package timeline as CSV")
    rooted(p)
    window(p)
    p.add_argument("-o", "--output", required=True)
    p.set_defaults(func=cmd_timeline)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except FileExistsError as exc:
        print(f"cinder: refusing to overwrite {exc.filename}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
