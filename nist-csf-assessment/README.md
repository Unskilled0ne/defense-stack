# nist-csf-assessment

Scores an organisation against NIST CSF 2.0, ranks the gaps and plans the fixes.

It reads a JSON file with the current and target level of each control. It writes an executive summary, a remediation plan with costs, and a mapping to ISO 27001 and DORA.

## Example

The sample data describes Apex Financial Technologies, a fictional payment company with 210 people. It covers 9 of the 106 CSF subcategories. Risk is likelihood multiplied by impact.

| Subcategory | Current | Target | Risk (L×I) |
|---|---:|---:|---:|
| PR.AA-01 Identity and credential lifecycle | 2.0 | 4.0 | 25 |
| RS.MA-01 Incident response plan | 1.5 | 3.5 | 20 |
| GV.SC-04 Supplier due diligence | 1.5 | 3.5 | 16 |
| ID.RA-01 Vulnerability identification | 2.5 | 3.5 | 16 |
| DE.CM-01 Network and cloud monitoring | 2.0 | 3.5 | 16 |
| RC.RP-01 Restoring core services | 2.5 | 4.0 | 15 |
| ID.AM-01 Hardware and virtual inventory | 2.0 | 4.0 | 12 |
| PR.DS-01 Data at rest and in transit | 3.0 | 4.0 | 12 |
| GV.OC-01 Mission and regulatory stakeholders | 2.5 | 3.5 | 9 |

The result is an average score of 2.17 against a target of 3.72, on a scale of 1 to 4, and a remediation plan of €185,000.

## Run

```bash
git clone https://github.com/Unskilled0ne/defense-stack.git
cd defense-stack/nist-csf-assessment
python3 -m venv venv && . venv/bin/activate
pip install -r requirements.txt

./run_assessment.py                              # writes to reports/
./run_assessment.py --evidence sample_evidence   # include results from security tools
./run_assessment.py --serve                      # dashboard on 127.0.0.1:8081
pytest
```

| Report | For |
|---|---|
| `Executive_Briefing.md` | Management |
| `POAM_Remediation_Roadmap.md` | Engineering teams |
| `Compliance_Crosswalk.md` | Auditors |
| `Evidence_Backed_Findings.md` | Results from security tools, with `--evidence` |
| `assessment_summary.json` | Other tools |

`policies/` contains example policies for access control, incident response and supplier risk.

## Evidence from tools

`--evidence` reads a folder of scan results and links each finding to a control. A control with open findings is rated level 1 at most.

| Tool | Findings | Control |
|---|---|---|
| cloudpath | Escalation paths and hygiene | PR.AA-01 |
| revenant | Active Directory findings | PR.AA-01 |
| revenant | Unsigned LDAP | PR.DS-01 |
| appsec-gates | Code findings (SARIF) | ID.RA-01 |
| llm-redteam-suite | Attacks that passed the guardrails | ID.RA-01 |
| agent-breaker | Attacks that succeeded | ID.RA-01 |

To create the files:

```bash
python run_cloudpath.py --json evidence/cloudpath.json                 # cloudpath
python attacker/revenant_audit.py ... --json evidence/revenant.json    # revenant
gates scan -f sarif -o evidence/appsec.sarif src/                      # appsec-gates
python run_benchmark.py && cp reports/benchmark_results.json evidence/ # llm-redteam-suite
python run_agent_breaker.py --report-dir evidence                      # agent-breaker
```

## Assess your own organisation

Create a file in this format and run `./run_assessment.py -d my_assessment.json`.

```json
{
  "organization": {"name": "...", "industry": "...", "regulatory_scope": ["..."], "assessment_date": "YYYY-MM-DD"},
  "controls": [
    {
      "function_id": "PR", "category_id": "PR.AA", "name": "Identity Management, Authentication, and Access Control",
      "subcategories": [
        {
          "id": "PR.AA-01", "title": "...",
          "current_tier": 2.0, "target_tier": 4.0,
          "evidence": "what you saw", "gap": "what is missing",
          "likelihood": 5, "impact": 5,
          "remediation": "...", "owner": "...", "estimated_cost_eur": 22000, "target_qtr": "Q4 2026",
          "compliance_mappings": {"iso27001": "A.5.16", "dora": "Article 9"}
        }
      ]
    }
  ]
}
```

## Limits

- The sample covers only a few controls, so its scores do not describe a whole function.
- The links between findings and controls are my own judgement, not an official NIST mapping.
