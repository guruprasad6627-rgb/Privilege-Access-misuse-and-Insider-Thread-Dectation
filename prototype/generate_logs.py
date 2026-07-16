"""
generate_logs.py
Generates synthetic privileged-access activity logs for the prototype.

Simulates a set of privileged users (DB Admins, System Admins, Vendors,
Support staff) performing routine actions across banking systems, plus a
handful of injected anomalous / insider-misuse sessions used to validate
the detection engine.
"""

import json
import random
from datetime import datetime, timedelta

random.seed(42)

ROLES = ["DB_Admin", "Sys_Admin", "Vendor", "Support"]
SYSTEMS = ["CoreBanking_DB", "IAM_PAM_Console", "Customer_Data_Store",
           "Payment_Gateway", "VPN_Gateway", "Backup_Server"]
ACTIONS = ["LOGIN", "QUERY_READ", "QUERY_EXPORT", "CONFIG_CHANGE",
           "PASSWORD_RESET", "FILE_DOWNLOAD", "PRIVILEGE_ESCALATION",
           "LOGOUT"]

USERS = {
    "u_dba_1":     {"role": "DB_Admin", "normal_hours": (9, 18), "normal_systems": ["CoreBanking_DB", "Backup_Server"]},
    "u_dba_2":     {"role": "DB_Admin", "normal_hours": (9, 18), "normal_systems": ["CoreBanking_DB", "Customer_Data_Store"]},
    "u_sysadmin_1":{"role": "Sys_Admin", "normal_hours": (8, 17), "normal_systems": ["IAM_PAM_Console", "VPN_Gateway"]},
    "u_vendor_1":  {"role": "Vendor", "normal_hours": (10, 16), "normal_systems": ["Payment_Gateway"]},
    "u_support_1": {"role": "Support", "normal_hours": (9, 19), "normal_systems": ["Customer_Data_Store"]},
}

def _ts(day_offset, hour, minute=0):
    base = datetime(2026, 7, 1)
    return base + timedelta(days=day_offset, hours=hour, minutes=minute)

def generate_normal_sessions(n_days=14):
    logs = []
    for day in range(n_days):
        for uid, profile in USERS.items():
            # 1-3 normal sessions per user per day
            for _ in range(random.randint(1, 3)):
                hour = random.randint(*profile["normal_hours"])
                minute = random.randint(0, 59)
                system = random.choice(profile["normal_systems"])
                n_actions = random.randint(2, 5)
                for a in range(n_actions):
                    action = random.choice(["LOGIN", "QUERY_READ", "LOGOUT"]) if a in (0, n_actions-1) else random.choice(ACTIONS[:5])
                    logs.append({
                        "timestamp": _ts(day, hour, minute + a).isoformat(),
                        "user_id": uid,
                        "role": profile["role"],
                        "system": system,
                        "action": action,
                        "records_touched": random.randint(1, 20),
                        "source_ip": "10.0.%d.%d" % (random.randint(1, 5), random.randint(1, 254)),
                        "session_id": f"{uid}_{day}_{hour}_{minute}"
                    })
    return logs

def generate_anomalous_sessions():
    """Injects known insider-misuse patterns for validation."""
    anomalies = []

    # 1. Off-hours mass data export by a DB admin (2 AM bulk export)
    sid = "u_dba_1_anom_1"
    for i, action in enumerate(["LOGIN", "QUERY_EXPORT", "QUERY_EXPORT", "FILE_DOWNLOAD", "LOGOUT"]):
        anomalies.append({
            "timestamp": _ts(10, 2, i * 5).isoformat(),
            "user_id": "u_dba_1", "role": "DB_Admin", "system": "Customer_Data_Store",
            "action": action, "records_touched": random.randint(5000, 20000),
            "source_ip": "203.0.113.44", "session_id": sid
        })

    # 2. Vendor account accessing a system outside its normal scope + privilege escalation
    sid = "u_vendor_1_anom_1"
    for i, action in enumerate(["LOGIN", "PRIVILEGE_ESCALATION", "CONFIG_CHANGE", "LOGOUT"]):
        anomalies.append({
            "timestamp": _ts(11, 13, i * 3).isoformat(),
            "user_id": "u_vendor_1", "role": "Vendor", "system": "IAM_PAM_Console",
            "action": action, "records_touched": random.randint(1, 5),
            "source_ip": "198.51.100.9", "session_id": sid
        })

    # 3. Support staff performing a large, rapid sequence of password resets (credential harvesting pattern)
    sid = "u_support_1_anom_1"
    for i in range(8):
        anomalies.append({
            "timestamp": _ts(12, 23, i).isoformat(),
            "user_id": "u_support_1", "role": "Support", "system": "IAM_PAM_Console",
            "action": "PASSWORD_RESET", "records_touched": 1,
            "source_ip": "10.0.9.201", "session_id": sid
        })

    # 4. Sys admin logging in from an unfamiliar external IP and touching payment gateway
    sid = "u_sysadmin_1_anom_1"
    for i, action in enumerate(["LOGIN", "CONFIG_CHANGE", "QUERY_EXPORT", "LOGOUT"]):
        anomalies.append({
            "timestamp": _ts(13, 3, i * 4).isoformat(),
            "user_id": "u_sysadmin_1", "role": "Sys_Admin", "system": "Payment_Gateway",
            "action": action, "records_touched": random.randint(500, 3000),
            "source_ip": "45.33.22.11", "session_id": sid
        })

    return anomalies

def main():
    logs = generate_normal_sessions() + generate_anomalous_sessions()
    logs.sort(key=lambda x: x["timestamp"])
    with open("privileged_access_logs.json", "w") as f:
        json.dump(logs, f, indent=2)
    print(f"Generated {len(logs)} log events -> privileged_access_logs.json")

if __name__ == "__main__":
    main()
