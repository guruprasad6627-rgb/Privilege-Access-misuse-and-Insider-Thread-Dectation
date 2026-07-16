# SentinelPAM — Privileged Access Misuse & Insider Threat Detection (Prototype)

A working hackathon prototype demonstrating a hybrid **rule-based + AI behavioral
analysis** engine for detecting privileged-access misuse and insider threats
in a banking environment, plus a SOC analyst dashboard.

## What's included

| File | Purpose |
|---|---|
| `generate_logs.py` | Generates synthetic privileged-access session logs — normal behavior for 5 users across 14 days, plus 4 injected insider-misuse scenarios |
| `detect.py` | Core detection engine: feature extraction → Isolation Forest anomaly scoring → explainable rule-based risk factors → final 0–100 risk score |
| `dashboard.html` | Self-contained SOC analyst dashboard (open directly in any browser) — alert queue, risk distribution chart, session drill-down with "why flagged" reasoning |
| `alerts.json` | Output of the detection engine (risk-scored sessions), consumed by the dashboard |
| `screenshot_dashboard_overview.png` | Screenshot: SOC dashboard with the alert queue and a drilled-down high-risk session |
| `screenshot_drilldown.png` | Screenshot: drill-down view for a different flagged session |
| `screenshot_terminal_run.png` | Screenshot: the detection engine running end-to-end on synthetic data |

## How to run it yourself

```bash
pip install scikit-learn numpy

python3 generate_logs.py   # creates privileged_access_logs.json
python3 detect.py          # creates alerts.json + prints a summary to the console

# then just open dashboard.html in any browser
```

## How detection works

1. **Log generation** — simulates realistic privileged sessions (DB admins,
   sys admins, vendors, support staff) across core banking, IAM/PAM, payment
   gateway and customer-data systems, with 4 injected insider-misuse patterns:
   an off-hours mass data export, a vendor account escalating its own
   privileges, a rapid password-reset / credential-harvesting burst, and an
   admin logging in from an unfamiliar external IP.
2. **Feature extraction** — each session is converted into behavioral
   features: off-hours activity, systems accessed outside the user's normal
   scope, count of sensitive actions (export/download/config-change/
   privilege-escalation), records touched, session duration, and distinct
   source IPs.
3. **ML anomaly scoring** — an Isolation Forest is trained on the full
   population of sessions and produces a 0–100 anomaly score per session
   (this is the "AI-driven behavioral analysis" layer — it needs no labeled
   attack data, only what's actually observed).
4. **Explainable rule-based risk factors** — on top of the ML score, clear
   rules add risk points and a human-readable reason (e.g. *"Accessed 1
   system(s) outside this user's normal scope"*). This is what makes every
   alert explainable instead of a black-box number.
5. **Final risk score & band** — ML score (70%) + rule bonus, capped at 100,
   bucketed into Low / Medium / High for the analyst.

**Result on the synthetic dataset:** all 4 injected insider-misuse sessions
were correctly surfaced as the top 4 highest-risk alerts (100/100), out of
162 total sessions — with 8 High, 25 Medium and 129 Low risk sessions overall.

## Next steps for a production version

- Replace the synthetic log generator with real IAM/PAM, database and VPN
  log connectors (see Pre-Requisites & Tools slides in the deck)
- Persist alerts to Postgres/Elasticsearch instead of a flat JSON file
- Add the quantum-proof cryptography layer (liboqs / Kyber+Dilithium) to
  encrypt stored credentials, session tokens and alert data
- Add a feedback loop so analyst decisions (true/false positive) retrain the
  model over time
