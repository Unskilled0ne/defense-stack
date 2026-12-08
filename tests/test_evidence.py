"""The evidence layer: each tool's real output shape is parsed, mapped to the
right CSF subcategory, and a subcategory with open findings has its self-rated
tier overridden."""
import json
import os

import pytest

from engine.analyzer import GRCAnalyzer
from engine.evidence import (collect_evidence, parse_agent_breaker, parse_cloudpath,
                             parse_llm_redteam, parse_revenant, parse_sarif)

ROOT = os.path.dirname(os.path.dirname(__file__))
SAMPLE = os.path.join(ROOT, "sample_evidence")


def load(name):
    with open(os.path.join(SAMPLE, name), encoding="utf-8") as f:
        return json.load(f)


def test_cloudpath_maps_iam_findings_to_pr_aa_01():
    obs = parse_cloudpath(load("cloudpath.json"))
    assert len(obs) == 3
    assert all(o.subcategories == ["PR.AA-01"] and o.kind == "weakness" for o in obs)
    assert {o.rule_id for o in obs} == {"CP-ESC-01", "CP-ESC-04", "CP-HYG-01"}


def test_revenant_splits_identity_from_in_transit():
    obs = {o.rule_id: o for o in parse_revenant(load("revenant.json"))}
    assert obs["kerberoastable"].subcategories == ["PR.AA-01"]
    assert obs["dcsync"].subcategories == ["PR.AA-01"]
    assert obs["ldap_signing_not_enforced"].subcategories == ["PR.DS-01"]


def test_sarif_results_become_id_ra_01_weaknesses():
    obs = parse_sarif(load("appsec-gates.sarif"))
    assert {o.rule_id for o in obs} == {"AG004", "AG017"}
    assert all(o.subcategories == ["ID.RA-01"] for o in obs)
    assert {o.severity for o in obs} == {"high", "medium"}


def test_red_team_only_counts_vulnerable_and_successful():
    red = parse_llm_redteam(load("llm-redteam.json"))
    assert {o.rule_id for o in red} == {"RAG-01", "LEAK-01"}  # INJ-01 was DEFENDED
    agent = parse_agent_breaker(load("agent-breaker.json"))
    assert {o.rule_id for o in agent} == {"ATK-05", "ATK-06"}  # ATK-02 did not succeed
    assert all(o.subcategories == ["ID.RA-01"] for o in red + agent)


def test_collect_groups_by_subcategory_and_skips_unknown():
    ev = collect_evidence(SAMPLE)
    assert ev["total_observations"] == 3 + 3 + 2 + 2 + 2
    assert ev["weaknesses"] == ev["total_observations"]
    assert set(ev["by_subcategory"]) == {"PR.AA-01", "PR.DS-01", "ID.RA-01"}
    assert len(ev["by_subcategory"]["PR.AA-01"]) == 5   # 3 cloudpath + 2 revenant identity
    assert len(ev["by_subcategory"]["ID.RA-01"]) == 6   # 2 sarif + 2 redteam + 2 agent
    assert any(p.endswith("unrelated.json") for p in ev["skipped_files"])
    assert set(ev["by_tool"]) == {"cloudpath", "revenant", "appsec-gates", "llm-redteam", "agent-breaker"}


def test_analyzer_overrides_self_rated_tier_where_findings_exist():
    base = GRCAnalyzer(os.path.join(ROOT, "data", "apexfin_assessment.json")).analyze()
    withev = GRCAnalyzer(os.path.join(ROOT, "data", "apexfin_assessment.json"),
                         evidence_dir=SAMPLE).analyze()
    subs = {s["id"]: s for s in withev["ranked_risks"]}
    # PR.AA-01 and ID.RA-01 are in the assessment and have live findings -> capped at 1.0
    for sid in ("PR.AA-01", "ID.RA-01", "PR.DS-01"):
        s = subs[sid]
        assert s["live_findings"] > 0
        assert s["substantiated_tier"] == min(s["current_tier"], 1.0)
    # a subcategory with no evidence is unchanged
    clean = subs["GV.OC-01"]
    assert clean["live_findings"] == 0 and clean["substantiated_tier"] == clean["current_tier"]
    assert "evidence" not in base


def test_evidence_is_absent_without_a_directory():
    out = GRCAnalyzer(os.path.join(ROOT, "data", "apexfin_assessment.json")).analyze()
    assert "evidence" not in out
    assert all(s["live_findings"] == 0 for s in out["ranked_risks"])
