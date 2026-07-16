"""
detect.py
Hybrid rule-based + AI behavioral-analysis engine for privileged-access
misuse / insider-threat detection.

Pipeline:
  1. Load raw session logs
  2. Aggregate per-session behavioral features
  3. Score each session with an unsupervised ML model (Isolation Forest)
     trained on the user's/role's historical normal behavior
  4. Apply explainable rule-based risk factors on top of the ML score
  5. Combine into a final 0-100 risk score + Low/Medium/High band
  6. Emit an explanation ("why flagged") for every session
  7. Write results to alerts.json for the dashboard to render
"""

import json
from collections import defaultdict
from datetime import datetime

import numpy as np
from sklearn.ensemble import IsolationForest

NORMAL_HOURS = {
    "DB_Admin": (9, 18), "Sys_Admin": (8, 17),
    "Vendor": (10, 16), "Support": (9, 19),
}

NORMAL_SYSTEMS = {
    "u_dba_1": {"CoreBanking_DB", "Backup_Server"},
    "u_dba_2": {"CoreBanking_DB", "Customer_Data_Store"},
    "u_sysadmin_1": {"IAM_PAM_Console", "VPN_Gateway"},
    "u_vendor_1": {"Payment_Gateway"},
    "u_support_1": {"Customer_Data_Store"},
}

SENSITIVE_ACTIONS = {"QUERY_EXPORT", "FILE_DOWNLOAD", "PRIVILEGE_ESCALATION",
                      "CONFIG_CHANGE", "PASSWORD_RESET"}


def load_logs(path="privileged_access_logs.json"):
    with open(path) as f:
        return json.load(f)


def build_sessions(logs):
    """Group raw log events into sessions and extract behavioral features."""
    sessions = defaultdict(list)
    for row in logs:
        sessions[row["session_id"]].append(row)

    feature_rows = []
    for sid, events in sessions.items():
        events.sort(key=lambda e: e["timestamp"])
        first = events[0]
        user, role, system = first["user_id"], first["role"], first["system"]
        systems_touched = {e["system"] for e in events}
        hour = datetime.fromisoformat(first["timestamp"]).hour
        total_records = sum(e["records_touched"] for e in events)
        sensitive_count = sum(1 for e in events if e["action"] in SENSITIVE_ACTIONS)
        n_actions = len(events)
        duration_min = (datetime.fromisoformat(events[-1]["timestamp"]) -
                         datetime.fromisoformat(events[0]["timestamp"])).total_seconds() / 60.0
        distinct_ips = {e["source_ip"] for e in events}

        lo, hi = NORMAL_HOURS.get(role, (8, 18))
        off_hours = 1 if (hour < lo or hour >= hi) else 0
        off_scope_systems = len(systems_touched - NORMAL_SYSTEMS.get(user, systems_touched))

        feature_rows.append({
            "session_id": sid, "user_id": user, "role": role,
            "system": system, "timestamp": first["timestamp"],
            "n_actions": n_actions, "total_records": total_records,
            "sensitive_count": sensitive_count, "off_hours": off_hours,
            "off_scope_systems": off_scope_systems,
            "duration_min": max(duration_min, 0.5),
            "n_distinct_ips": len(distinct_ips),
            "source_ip": first["source_ip"],
            "actions": [e["action"] for e in events],
        })
    return feature_rows


FEATURE_KEYS = ["n_actions", "total_records", "sensitive_count",
                "off_hours", "off_scope_systems", "duration_min", "n_distinct_ips"]


def run_ml_scoring(sessions):
    X = np.array([[s[k] for k in FEATURE_KEYS] for s in sessions], dtype=float)
    # log-scale the heavy-tailed count features to stabilise the model
    for col in (1, 2):
        X[:, col] = np.log1p(X[:, col])

    model = IsolationForest(n_estimators=200, contamination=0.08, random_state=42)
    model.fit(X)
    raw_scores = model.decision_function(X)  # higher = more normal
    # normalize to 0-100 "ML anomaly score" where 100 = most anomalous
    ml_anomaly = 100 * (raw_scores.max() - raw_scores) / (raw_scores.max() - raw_scores.min() + 1e-9)

    for s, score in zip(sessions, ml_anomaly):
        s["ml_anomaly_score"] = round(float(score), 1)
    return sessions


def apply_rule_factors(session):
    """Explainable rule-based risk factors layered on top of the ML score."""
    reasons = []
    bonus = 0

    if session["off_hours"]:
        bonus += 20
        reasons.append("Activity occurred outside normal working hours for this role")
    if session["off_scope_systems"] > 0:
        bonus += 25
        reasons.append(f"Accessed {session['off_scope_systems']} system(s) outside this user's normal scope")
    if session["sensitive_count"] >= 2:
        bonus += 20
        reasons.append(f"Performed {session['sensitive_count']} sensitive actions (export/download/config/escalation) in one session")
    if session["total_records"] > 1000:
        bonus += 20
        reasons.append(f"Touched an unusually high volume of records ({session['total_records']:,})")
    if "PRIVILEGE_ESCALATION" in session["actions"]:
        bonus += 15
        reasons.append("Privilege escalation action detected in session")
    if session["n_actions"] >= 6 and "PASSWORD_RESET" in session["actions"]:
        bonus += 15
        reasons.append("Rapid, repeated password-reset pattern consistent with credential harvesting")

    session["rule_bonus"] = min(bonus, 60)
    session["reasons"] = reasons if reasons else ["No unusual behavioral or rule-based signals detected"]
    return session


def finalize_risk(session):
    combined = 0.7 * session["ml_anomaly_score"] + session["rule_bonus"]
    combined = min(round(combined, 1), 100.0)
    session["risk_score"] = combined
    if combined >= 65:
        session["risk_band"] = "High"
    elif combined >= 35:
        session["risk_band"] = "Medium"
    else:
        session["risk_band"] = "Low"
    return session


def main():
    logs = load_logs()
    sessions = build_sessions(logs)
    sessions = run_ml_scoring(sessions)
    sessions = [apply_rule_factors(s) for s in sessions]
    sessions = [finalize_risk(s) for s in sessions]
    sessions.sort(key=lambda s: -s["risk_score"])

    with open("alerts.json", "w") as f:
        json.dump(sessions, f, indent=2)

    high = sum(1 for s in sessions if s["risk_band"] == "High")
    med = sum(1 for s in sessions if s["risk_band"] == "Medium")
    low = sum(1 for s in sessions if s["risk_band"] == "Low")
    print(f"Scored {len(sessions)} sessions -> alerts.json")
    print(f"  High: {high}  Medium: {med}  Low: {low}")
    print("\nTop 5 flagged sessions:")
    for s in sessions[:5]:
        print(f"  [{s['risk_band']:>6}] {s['risk_score']:>5} | {s['user_id']:<14} {s['system']:<20} {s['reasons'][0]}")


if __name__ == "__main__":
    main()
