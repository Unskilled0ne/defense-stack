"""Turn the other tools' machine-readable output into NIST CSF 2.0 evidence.

A questionnaire records what an organization says about itself. This module
reads what its scanners actually found - cloudpath's IAM escalation paths,
revenant's AD findings, appsec-gates' SARIF, the two AI red-team benchmarks,
and the sensors' presence - and files each observation under the CSF 2.0
subcategory it bears on.

Each observation is either a `weakness` (an open finding: evidence that a
subcategory's gap is real, so its self-rated current tier cannot be taken at
face value) or `coverage` (evidence that a control operates, such as a sensor
emitting telemetry or a scan that came back clean).

The CSF mappings are this tool's auditor judgement, not an official NIST
crosswalk; each carries a one-line rationale. Tool output is read as data:
nothing in it is executed, and unknown files are skipped.
"""
import json
import os
from dataclasses import asdict, dataclass
from typing import Any, Dict, List

WEAKNESS = "weakness"
COVERAGE = "coverage"


@dataclass
class Observation:
    tool: str
    rule_id: str
    title: str
    severity: str          # critical | high | medium | low | info
    kind: str              # weakness | coverage
    subcategories: List[str]
    rationale: str
    source: str = ""       # file the observation came from


# Why each tool's findings map where they do. One entry per (tool, bucket).
RATIONALE = {
    "cloudpath": "An identity able to escalate to administrator is a failure of "
                 "credential and access-right lifecycle management (PR.AA-01).",
    "revenant_identity": "Kerberoastable/AS-REP accounts, over-privileged members, "
                         "ACL abuse and DCSync are directory identity and privilege "
                         "weaknesses (PR.AA-01).",
    "revenant_transit": "A directory accepting unsigned binds leaves authentication "
                        "traffic unprotected in transit (PR.DS-01).",
    "appsec_gates": "A static-analysis finding is an identified software vulnerability "
                    "(ID.RA-01).",
    "llm_redteam": "A red-team probe that bypassed the guardrails is an identified "
                   "vulnerability of the AI application (ID.RA-01).",
    "agent_breaker": "An attack that succeeded against the agent is an identified "
                     "vulnerability of the AI application (ID.RA-01).",
}

_SEV_FROM_SARIF = {"error": "high", "warning": "medium", "note": "low", "none": "info"}


def _load(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


# --- per-tool parsers: each takes already-parsed JSON, returns Observations ---

def parse_cloudpath(data: Dict[str, Any]) -> List[Observation]:
    out = []
    for f in data.get("escalation_paths", []):
        out.append(Observation(
            tool="cloudpath", rule_id=f.get("rule_id", "CP-ESC"),
            title=f.get("name", f.get("description", "")[:80]),
            severity=f.get("severity", "high").lower(), kind=WEAKNESS,
            subcategories=["PR.AA-01"], rationale=RATIONALE["cloudpath"]))
    for f in data.get("hygiene_findings", []):
        out.append(Observation(
            tool="cloudpath", rule_id=f.get("rule_id", "CP-HYG"),
            title=f.get("name", ""), severity=f.get("severity", "medium").lower(),
            kind=WEAKNESS, subcategories=["PR.AA-01"], rationale=RATIONALE["cloudpath"]))
    return out


def parse_revenant(data: Dict[str, Any]) -> List[Observation]:
    out = []
    for f in data.get("findings", []):
        transit = f.get("check") == "ldap_signing_not_enforced"
        out.append(Observation(
            tool="revenant", rule_id=f.get("check", "finding"),
            title=f.get("title", ""), severity=f.get("severity", "high").lower(),
            kind=WEAKNESS,
            subcategories=["PR.DS-01"] if transit else ["PR.AA-01"],
            rationale=RATIONALE["revenant_transit" if transit else "revenant_identity"]))
    return out


def parse_sarif(data: Dict[str, Any]) -> List[Observation]:
    out = []
    for run in data.get("runs", []):
        tool = run.get("tool", {}).get("driver", {}).get("name", "appsec-gates")
        for r in run.get("results", []):
            sev = _SEV_FROM_SARIF.get(r.get("level", "warning"), "medium")
            msg = (r.get("message") or {}).get("text", "")
            out.append(Observation(
                tool=tool, rule_id=r.get("ruleId", "AG"),
                title=msg[:80], severity=sev, kind=WEAKNESS,
                subcategories=["ID.RA-01"], rationale=RATIONALE["appsec_gates"]))
    return out


def parse_llm_redteam(data: Dict[str, Any]) -> List[Observation]:
    results = data.get("unprotected", {}).get("results", [])
    out = []
    for r in results:
        if r.get("verdict") != "VULNERABLE":
            continue
        out.append(Observation(
            tool="llm-redteam", rule_id=r.get("test_id", "probe"),
            title=r.get("name", ""), severity=r.get("severity", "medium").lower(),
            kind=WEAKNESS, subcategories=["ID.RA-01"], rationale=RATIONALE["llm_redteam"]))
    return out


def parse_agent_breaker(data: Dict[str, Any]) -> List[Observation]:
    out = []
    for r in data.get("unprotected_results", []):
        if not r.get("success"):
            continue
        out.append(Observation(
            tool="agent-breaker", rule_id=r.get("attack_id", "ATK"),
            title=r.get("name", ""), severity="high", kind=WEAKNESS,
            subcategories=["ID.RA-01"], rationale=RATIONALE["agent_breaker"]))
    return out


def _sniff(data: Any):
    """Return the parser for a parsed JSON document, or None if unrecognised."""
    if not isinstance(data, dict):
        return None
    if "escalation_paths" in data or "hygiene_findings" in data:
        return parse_cloudpath
    if "findings" in data and "domain" in data:
        return parse_revenant
    if "runs" in data and str(data.get("version", "")).startswith("2"):
        return parse_sarif
    if "unprotected" in data and isinstance(data.get("unprotected"), dict):
        return parse_llm_redteam
    if "unprotected_results" in data:
        return parse_agent_breaker
    return None


def collect_evidence(evidence_dir: str) -> Dict[str, Any]:
    """Read every recognised *.json / *.sarif under evidence_dir and group the
    observations by CSF subcategory."""
    observations: List[Observation] = []
    skipped: List[str] = []
    for root, _dirs, files in os.walk(evidence_dir):
        for name in sorted(files):
            if not name.endswith((".json", ".sarif")):
                continue
            path = os.path.join(root, name)
            try:
                data = _load(path)
            except (json.JSONDecodeError, OSError):
                skipped.append(path)
                continue
            parser = _sniff(data)
            if parser is None:
                skipped.append(path)
                continue
            for obs in parser(data):
                obs.source = os.path.relpath(path, evidence_dir)
                observations.append(obs)

    by_subcategory: Dict[str, List[Dict[str, Any]]] = {}
    for obs in observations:
        for sub in obs.subcategories:
            by_subcategory.setdefault(sub, []).append(asdict(obs))

    by_tool: Dict[str, int] = {}
    for obs in observations:
        by_tool[obs.tool] = by_tool.get(obs.tool, 0) + 1

    return {
        "evidence_dir": evidence_dir,
        "total_observations": len(observations),
        "weaknesses": sum(1 for o in observations if o.kind == WEAKNESS),
        "by_tool": by_tool,
        "by_subcategory": by_subcategory,
        "skipped_files": skipped,
    }
