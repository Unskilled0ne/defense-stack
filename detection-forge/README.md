# detection-forge

Converts [Sigma](https://sigmahq.io) detection rules to Wazuh rules and tests them in a real Wazuh server.

| | |
|---|---:|
| Sigma rules converted | 114 |
| Wazuh rules created | 179 |
| Tested in Wazuh | 166 of 179 |
| Hand-written test cases | 26 |
| Normal commands that must not raise a medium or higher alert | 49 |
| Sigma rules skipped, with a reason | 14 |

109 of the rules come from [SigmaHQ](https://github.com/SigmaHQ/sigma) and 5 are my own. The 13 untested rules use patterns that the test generator cannot reproduce. They are listed in the report.

The rules run on commands recorded by the [ShadowPot](https://github.com/Unskilled0ne/defense-stack/tree/main/shadowpot) honeypot.

## How it works

1. Read the Sigma rule with pySigma.
2. Rewrite its condition as a list of alternatives.
3. Create one Wazuh rule for each alternative.
4. Combine all checks on the same field into one pattern, because Wazuh checks each field once.
5. Give each rule a fixed ID, so IDs do not change when rules are added.

## My rules

| Rule | Level | ATT&CK |
|---|---|---|
| Bot download commands (`cd /tmp; wget ...; chmod 777 ...`) | High | T1105, T1059.004 |
| Outlaw SSH key persistence | Critical | T1098.004, T1222.002 |
| Password change on a compromised account | High | T1098, T1531 |
| Killing other cryptominers | High | T1489, T1496 |
| System information collected in one command | Medium | T1082, T1497.001 |

## Run

`forge test` requires Docker.

```bash
pip install -e '.[dev]'
forge fetch      # download the SigmaHQ rules
forge compile    # create dist/shadowpot_sigma_rules.xml
forge test       # test in Wazuh
```

To use the rules, copy `dist/shadowpot_sigma_rules.xml` to `etc/rules/` on the Wazuh manager and collect ShadowPot's log with `log_format json`.

For another log source, add a file to `targets/` with its fields, base rules, ID range and sample event.

## What I learned

- Wazuh does not decode XML entities in patterns. `&amp;` caused a false match that Python tests did not show.
- Wazuh's built-in rule 86600 catches any JSON event with a `timestamp`, so custom rules must also build on it.
- `wazuh-logtest` writes its results to stderr when used in a script.

## Limits

The honeypot records what was typed, not which program ran. Program names are taken from the command line, which is an approximation.

## License

[MIT](LICENSE). SigmaHQ rules use the [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License) and are downloaded, not stored here.
