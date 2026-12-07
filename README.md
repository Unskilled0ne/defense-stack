# nist-csf-assessment

Scores an organisation against NIST CSF 2.0 from a JSON file of assessed
subcategories, ranks the gaps by likelihood × impact, and writes the documents
an assessment ends with: an executive briefing, a costed remediation roadmap
(POA&M) and an ISO 27001 / DORA crosswalk.

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## The worked example

`data/apexfin_assessment.json` is a fictional case study: Apex Financial
Technologies, a 210-person payment provider in scope for DORA, PCI DSS and
GDPR. It assesses 9 of the 106 CSF 2.0 subcategories, at least one in each
function, chosen as the ones a fintech auditor would look at first:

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

`./run_assessment.py` turns that into function-level scores (current 2.17,
target 3.72 on the 1 to 4 tier scale), a €185,000 remediation plan across Q4
2026 and Q1 2027, and the documents in `reports/`. Function scores are the
mean of the assessed subcategories in that function, so with one or two
subcategories each they describe this sample, not the whole function.

CI regenerates `reports/` and fails if anything differs from what is
committed, so the published documents always match the engine and data.

## Assess your own organisation

Write a file in the same shape and pass it with `-d`:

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

```bash
./run_assessment.py -d my_assessment.json
```

## Run it

```bash
git clone https://github.com/Unskilled0ne/nist-csf-assessment.git
cd nist-csf-assessment
python3 -m venv venv && . venv/bin/activate
pip install -r requirements.txt

./run_assessment.py                   # terminal summary and reports/
./run_assessment.py --serve           # dashboard on 127.0.0.1:8081
```

## What it produces

| File | For |
|---|---|
| `reports/Executive_Briefing.md` | board and CISO: posture, top risks, budget |
| `reports/POAM_Remediation_Roadmap.md` | engineering: actions grouped by owner and quarter, with costs |
| `reports/Compliance_Crosswalk.md` | auditors: each subcategory mapped to ISO 27001:2022 and DORA |
| `reports/assessment_summary.json` | anything downstream |

`policies/` has three policies written for the example's top gaps: access
control and identity (PR.AA), incident response with DORA reporting deadlines
(RS.MA), and third-party risk (GV.SC).

## Layout

```
run_assessment.py      CLI and dashboard server
engine/analyzer.py     function scores, risk ranking, roadmap grouping
engine/reporter.py     Markdown and JSON documents
data/                  the example assessment and the six CSF 2.0 functions
policies/              policies for the example's top gaps
reports/               generated documents
static/index.html      dashboard
```

## Author

Vasilis Tsiamouras · [LinkedIn](https://www.linkedin.com/in/vasilis-tsiamouras/)
