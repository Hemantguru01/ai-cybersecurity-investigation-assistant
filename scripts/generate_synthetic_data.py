"""Generate the project's SYNTHETIC, LABELLED security log datasets.

Everything produced by this script is synthetic. No record describes a real
person, organisation or incident. External IP addresses come from the IETF
documentation ranges (RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
so they can never collide with real infrastructure.

Outputs (deterministic for a given --seed):
  data/synthetic/synthetic_auth_full.csv        28 days of labelled auth events (ML train/eval)
  data/synthetic/synthetic_network_system.jsonl 28 days of labelled network + system events
  data/synthetic/scenario_manifest.json          every injected scenario with time window & entities
  data/samples/demo_auth_logs.csv                last 11 days of auth events + injected malformed rows
  data/samples/demo_network_system_events.json   last 11 days of network/system events (nested JSON)
  data/samples/windows_security_sample.json      small Windows-Security-style sample (EventID 4624/4625)
  evaluation/datasets/ingestion_expected.json    expected ingestion outcome for the demo CSV

Usage: python scripts/generate_synthetic_data.py [--seed 42]
"""

from __future__ import annotations

import argparse
import csv
import json
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
START = datetime(2026, 10, 1, tzinfo=timezone.utc)
DAYS = 28
DEMO_START_DAY = 17  # demo sample = days 17..27 (after the ML training period)


@dataclass
class User:
    name: str
    office_ip: str
    vpn_ip: str
    host: str
    shift: str  # "day" | "night"
    weekend_worker: bool


@dataclass
class Gen:
    rng: random.Random
    auth: list[dict] = field(default_factory=list)
    other: list[dict] = field(default_factory=list)
    scenarios: list[dict] = field(default_factory=list)

    def a(self, ts, user, ip, host, outcome, label="benign", scenario="normal", method="password", etype="login"):
        self.auth.append({
            "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"), "user": user, "src_ip": ip, "host": host,
            "event_type": etype, "outcome": outcome, "auth_method": method, "label": label, "scenario": scenario,
        })

    def net(self, ts, src, dst, dport, proto="tcp", label="benign", scenario="normal", sport=None):
        self.other.append({
            "category": "network", "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"), "src_ip": src, "dst_ip": dst,
            "src_port": sport or self.rng.randint(49152, 65535), "dst_port": dport, "protocol": proto,
            "event_type": "connection", "label": label, "scenario": scenario,
        })

    def sys(self, ts, host, user, etype, msg, label="benign", scenario="normal"):
        self.other.append({
            "category": "system", "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"), "host": host, "user": user,
            "event_type": etype, "message": msg, "label": label, "scenario": scenario,
        })


def make_users(rng: random.Random) -> list[User]:
    users = []
    for i in range(1, 41):
        users.append(User(
            name=f"user{i:02d}",
            office_ip=f"10.0.{1 + i // 20}.{10 + i}",
            vpn_ip=f"198.51.100.{10 + i}",
            host=f"ws-{i:02d}",
            shift="night" if i in (35, 36, 37, 38) else "day",
            weekend_worker=i % 9 == 0,
        ))
    return users


def benign_activity(g: Gen, users: list[User]) -> None:
    rng = g.rng
    servers = [("10.0.10.5", 443), ("10.0.10.6", 445), ("10.0.10.7", 22), ("10.0.10.8", 3389)]
    for d in range(DAYS):
        day = START + timedelta(days=d)
        weekend = day.weekday() >= 5
        for u in users:
            if weekend and not u.weekend_worker:
                continue
            if rng.random() < 0.07:  # leave / sick day
                continue
            n_sessions = rng.randint(1, 3)
            for _ in range(n_sessions):
                if u.shift == "day":
                    start_min = rng.randint(7 * 60 + 30, 17 * 60)
                else:
                    start_min = (rng.randint(21 * 60 + 30, 29 * 60)) % (24 * 60)
                ts = day + timedelta(minutes=start_min, seconds=rng.randint(0, 59))
                remote = rng.random() < 0.3
                ip = u.vpn_ip if remote else u.office_ip
                if rng.random() < 0.03:  # benign travel / hotel network
                    ip = f"203.0.113.{rng.randint(1, 254)}"
                r = rng.random()
                if r < 0.08:  # typo
                    for k in range(rng.randint(1, 2)):
                        g.a(ts, u.name, ip, u.host, "failure")
                        ts += timedelta(seconds=rng.randint(5, 40))
                elif r < 0.085:  # forgot password: benign burst (expected false-positive source)
                    for k in range(rng.randint(5, 8)):
                        g.a(ts, u.name, ip, u.host, "failure", scenario="benign_forgotten_password")
                        ts += timedelta(seconds=rng.randint(10, 50))
                g.a(ts, u.name, ip, u.host, "success", method=rng.choice(["password", "password", "mfa"]))
                if rng.random() < 0.5:
                    for _ in range(rng.randint(1, 3)):
                        sip, port = rng.choice(servers)
                        g.net(ts + timedelta(minutes=rng.randint(1, 120)), ip, sip, port)
                g.a(ts + timedelta(minutes=rng.randint(30, 300)), u.name, ip, u.host, "success", etype="logout")
        # service accounts: very regular, high frequency
        for svc, ip in (("svc_backup", "10.0.5.10"), ("svc_monitor", "10.0.5.11")):
            for q in range(0, 24 * 60, 15):
                ts = day + timedelta(minutes=q, seconds=rng.randint(0, 20))
                g.a(ts, svc, ip, "srv-ops01", "success", method="kerberos")
        # benign system events
        if rng.random() < 0.15:
            g.sys(day + timedelta(hours=10, minutes=rng.randint(0, 59)), "srv-dc01", "admin01",
                  "user_account_created", "Helpdesk created a new user account (onboarding ticket)",
                  scenario="benign_admin_change")
        if rng.random() < 0.07:
            g.sys(day + timedelta(hours=11, minutes=rng.randint(0, 59)), "srv-dc01", "admin01",
                  "user_added_to_privileged_group", "Approved change: account added to backup operators",
                  scenario="benign_admin_change")
        for h in ("srv-app01", "srv-ops01"):
            g.sys(day + timedelta(hours=3, minutes=rng.randint(0, 59)), h, "system", "service_started",
                  "Scheduled maintenance service started")


def ts_on(day: int, hour: int, minute: int = 0) -> datetime:
    return START + timedelta(days=day, hours=hour, minutes=minute)


def scenario(g: Gen, name: str, start: datetime, end: datetime, entities: dict, expected_rules: list[str],
             description: str) -> None:
    g.scenarios.append({
        "scenario": name, "start": start.strftime("%Y-%m-%dT%H:%M:%SZ"), "end": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "entities": entities, "expected_rules": expected_rules, "description": description,
    })


def brute_force(g: Gen, day, hour, user: User, attacker_ip, n, success=False, minutes=8):
    t0 = ts_on(day, hour, g.rng.randint(0, 50))
    ts = t0
    name = "brute_force_success" if success else "brute_force"
    for _ in range(n):
        g.a(ts, user.name, attacker_ip, user.host, "failure", "malicious", name)
        ts += timedelta(seconds=max(2, int(minutes * 60 / n) + g.rng.randint(-3, 3)))
    if success:
        g.a(ts, user.name, attacker_ip, user.host, "success", "malicious", name)
    scenario(g, name, t0, ts, {"user": user.name, "src_ip": attacker_ip},
             ["AUTH-001"] + (["AUTH-005"] if success else []),
             f"{n} failed logins against {user.name} from {attacker_ip}" + (" followed by a success" if success else ""))
    return ts


def password_spray(g: Gen, day, hour, users: list[User], attacker_ip, success_user: str | None):
    t0 = ts_on(day, hour, g.rng.randint(0, 30))
    ts = t0
    for u in users:
        g.a(ts, u.name, attacker_ip, u.host, "failure", "malicious", "password_spray")
        ts += timedelta(seconds=g.rng.randint(15, 45))
    if success_user:
        g.a(ts, success_user, attacker_ip, "unknown-host", "success", "malicious", "password_spray")
    scenario(g, "password_spray", t0, ts, {"src_ip": attacker_ip, "users": [u.name for u in users]},
             ["AUTH-002"], f"One source IP attempted {len(users)} accounts once each")


def multi_ip_stuffing(g: Gen, day, hour, user: User, ips: list[str]):
    t0 = ts_on(day, hour, g.rng.randint(0, 20))
    ts = t0
    for ip in ips:
        for _ in range(g.rng.randint(1, 2)):
            g.a(ts, user.name, ip, user.host, "failure", "malicious", "distributed_credential_attack")
            ts += timedelta(minutes=g.rng.randint(1, 4))
    g.a(ts, user.name, ips[-1], user.host, "success", "malicious", "distributed_credential_attack")
    scenario(g, "distributed_credential_attack", t0, ts, {"user": user.name, "src_ips": ips}, ["AUTH-003"],
             f"{user.name} targeted from {len(ips)} distinct IPs within ~{int((ts - t0).total_seconds() // 60)} min")


def low_and_slow(g: Gen, day, user: User, ip):
    t0 = ts_on(day, 8, 5)
    ts = t0
    for _ in range(24):
        g.a(ts, user.name, ip, user.host, "failure", "malicious", "low_and_slow_bruteforce")
        ts += timedelta(minutes=25, seconds=g.rng.randint(0, 59))
    scenario(g, "low_and_slow_bruteforce", t0, ts, {"user": user.name, "src_ip": ip}, [],
             "24 failures spaced ~25 min apart (designed to stay under rule thresholds)")


def off_hours_new_ip(g: Gen, day, user: User, ip):
    t0 = ts_on(day, 2, 37)
    g.a(t0, user.name, ip, user.host, "success", "malicious", "off_hours_new_ip_login")
    g.a(t0 + timedelta(minutes=50), user.name, ip, user.host, "success", "malicious", "off_hours_new_ip_login",
        etype="logout")
    scenario(g, "off_hours_new_ip_login", t0, t0 + timedelta(minutes=50), {"user": user.name, "src_ip": ip},
             ["AUTH-004"], "Successful login at 02:37 UTC from a never-seen IP for a day-shift user")


def port_scan(g: Gen, day, hour, src, dst):
    t0 = ts_on(day, hour, 12)
    ts = t0
    for port in range(20, 160):
        g.net(ts, src, dst, port, label="malicious", scenario="internal_port_scan")
        ts += timedelta(seconds=1)
    scenario(g, "internal_port_scan", t0, ts, {"src_ip": src, "dst_ip": dst}, ["NET-001"],
             f"{src} connected to 140 distinct ports on {dst} in ~2.5 minutes")


def compromise_chain(g: Gen, day, user: User):
    """Multi-stage scenario: brute force -> success -> off-hours access -> privilege change -> log clearing."""
    attacker = "192.0.2.23"
    end = brute_force(g, day, 13, user, attacker, 22, success=True, minutes=9)
    t = ts_on(day + 1, 3, 5)
    g.a(t, user.name, attacker, user.host, "success", "malicious", "compromise_chain")
    g.sys(t + timedelta(minutes=9), "srv-dc01", user.name, "user_added_to_privileged_group",
          f"Account {user.name} added to Domain Admins", "malicious", "compromise_chain")
    g.sys(t + timedelta(minutes=21), "srv-app01", user.name, "audit_log_cleared",
          "The security audit log was cleared", "malicious", "compromise_chain")
    scenario(g, "compromise_chain", end, t + timedelta(minutes=21), {"user": user.name, "src_ip": attacker},
             ["AUTH-001", "AUTH-005", "AUTH-004", "SYS-001"],
             "Brute force, successful login, next-day 03:05 access, privileged-group change and audit log clearing")


def inject_attacks(g: Gen, users: list[User]) -> None:
    u = {x.name: x for x in users}
    # Spread across the full period so the chronological train / validation / test splits all contain positives.
    brute_force(g, 3, 14, u["user07"], "192.0.2.10", 30)
    password_spray(g, 5, 10, users[0:18], "192.0.2.45", None)
    low_and_slow(g, 6, u["user30"], "192.0.2.90")
    multi_ip_stuffing(g, 8, 15, u["user20"], [f"192.0.2.{x}" for x in (101, 102, 103, 104, 105, 106)])
    brute_force(g, 10, 9, u["user15"], "192.0.2.11", 18)
    port_scan(g, 11, 16, "10.0.9.99", "10.0.10.5")
    password_spray(g, 13, 11, users[10:30], "192.0.2.46", None)
    off_hours_new_ip(g, 14, u["user05"], "192.0.2.150")
    multi_ip_stuffing(g, 16, 14, u["user22"], [f"192.0.2.{x}" for x in (111, 112, 113, 114, 115)])
    low_and_slow(g, 18, u["user31"], "192.0.2.91")
    brute_force(g, 19, 11, u["user09"], "192.0.2.12", 26)
    compromise_chain(g, 20, u["user12"])
    password_spray(g, 22, 10, users[20:40], "192.0.2.47", "user33")
    off_hours_new_ip(g, 23, u["user25"], "192.0.2.77")
    multi_ip_stuffing(g, 24, 13, u["user18"], [f"192.0.2.{x}" for x in (121, 122, 123, 124)])
    port_scan(g, 25, 15, "10.0.9.98", "10.0.10.6")
    low_and_slow(g, 26, u["user32"], "192.0.2.92")
    brute_force(g, 26, 16, u["user27"], "192.0.2.13", 35, success=True)


def write_csv(path: Path, rows: list[dict], cols: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def main(seed: int) -> None:
    rng = random.Random(seed)
    g = Gen(rng)
    users = make_users(rng)
    benign_activity(g, users)
    inject_attacks(g, users)
    g.auth.sort(key=lambda r: (r["timestamp"], r["user"], r["outcome"]))
    g.other.sort(key=lambda r: r["timestamp"])

    syn = ROOT / "data" / "synthetic"
    auth_cols = ["timestamp", "user", "src_ip", "host", "event_type", "outcome", "auth_method", "label", "scenario"]
    write_csv(syn / "synthetic_auth_full.csv", g.auth, auth_cols)
    with open(syn / "synthetic_network_system.jsonl", "w", encoding="utf-8") as fh:
        for r in g.other:
            fh.write(json.dumps(r) + "\n")
    with open(syn / "scenario_manifest.json", "w", encoding="utf-8") as fh:
        json.dump({"generator": "scripts/generate_synthetic_data.py", "seed": seed, "synthetic": True,
                   "start": START.isoformat(), "days": DAYS, "scenarios": g.scenarios}, fh, indent=2)

    # ---------------- demo auth CSV with deliberately malformed rows
    demo_cut = (START + timedelta(days=DEMO_START_DAY)).strftime("%Y-%m-%dT%H:%M:%SZ")
    demo = [dict(r) for r in g.auth if r["timestamp"] >= demo_cut]
    demo_cols = ["timestamp", "username", "source_ip", "hostname", "event_type", "status", "auth_method", "label",
                 "scenario"]
    renamed = [{"timestamp": r["timestamp"], "username": r["user"], "source_ip": r["src_ip"], "hostname": r["host"],
                "event_type": r["event_type"], "status": r["outcome"], "auth_method": r["auth_method"],
                "label": r["label"], "scenario": r["scenario"]} for r in demo]
    malformed = [
        {"timestamp": "not-a-date", "username": "user01", "source_ip": "10.0.1.11", "hostname": "ws-01",
         "event_type": "login", "status": "success", "auth_method": "password", "label": "benign",
         "scenario": "malformed_test"},
        {"timestamp": demo_cut, "username": "", "source_ip": "10.0.1.12", "hostname": "ws-02",
         "event_type": "login", "status": "failure", "auth_method": "password", "label": "benign",
         "scenario": "malformed_test"},
        {"timestamp": "", "username": "user03", "source_ip": "10.0.1.13", "hostname": "ws-03",
         "event_type": "login", "status": "success", "auth_method": "password", "label": "benign",
         "scenario": "malformed_test"},
    ]
    invalid_ip_row = {"timestamp": "2026-10-20T12:00:00Z", "username": "user04", "source_ip": "999.1.1.1",
                      "hostname": "ws-04", "event_type": "login", "status": "success", "auth_method": "password",
                      "label": "benign", "scenario": "malformed_test"}
    rows = renamed[:50] + malformed + [renamed[10], renamed[11]] + [invalid_ip_row] + renamed[50:]
    path = ROOT / "data" / "samples" / "demo_auth_logs.csv"
    write_csv(path, rows, demo_cols)
    # one row with a wrong column count appended raw
    with open(path, "a", encoding="utf-8", newline="") as fh:
        fh.write("2026-10-21T09:00:00Z,user05,10.0.1.15\n")
    expected = {
        "file": "data/samples/demo_auth_logs.csv",
        "total_records": len(rows) + 1,
        "expected_rejected": 4,
        "expected_rejections": {"unparseable_timestamp": 1, "missing_user": 1, "missing_timestamp": 1,
                                "column_count_mismatch": 1},
        "expected_duplicates_in_file": 2,
        "expected_accepted_on_empty_db": len(rows) - 3 - 2,
        "expected_flags": {"invalid_src_ip": 1},
        "note": "Synthetic file. Malformed rows were injected deliberately to exercise validation.",
    }
    with open(ROOT / "evaluation" / "datasets" / "ingestion_expected.json", "w", encoding="utf-8") as fh:
        json.dump(expected, fh, indent=2)

    # ---------------- demo network/system JSON in a different (nested) field layout
    nested = []
    for r in g.other:
        if r["timestamp"] < demo_cut:
            continue
        if r["category"] == "network":
            nested.append({"@timestamp": r["timestamp"], "log_type": "network",
                           "source": {"ip": r["src_ip"], "port": r["src_port"]},
                           "destination": {"ip": r["dst_ip"], "port": r["dst_port"]},
                           "proto": r["protocol"], "action": "connection", "label": r["label"],
                           "scenario": r["scenario"]})
        else:
            nested.append({"@timestamp": r["timestamp"], "log_type": "system", "hostname": r["host"],
                           "account": r["user"], "event_type": r["event_type"], "message": r["message"],
                           "label": r["label"], "scenario": r["scenario"]})
    with open(ROOT / "data" / "samples" / "demo_network_system_events.json", "w", encoding="utf-8") as fh:
        json.dump({"events": nested}, fh, indent=1)

    # ---------------- tiny Windows-Security-style sample
    win = []
    base = START + timedelta(days=27, hours=1)
    for i in range(8):
        win.append({"TimeCreated": (base + timedelta(seconds=20 * i)).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                    "EventID": 4625, "TargetUserName": "user40", "IpAddress": "192.0.2.200",
                    "Computer": "ws-40", "LogonType": 3})
    win.append({"TimeCreated": (base + timedelta(seconds=200)).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "EventID": 4624, "TargetUserName": "user40", "IpAddress": "192.0.2.200",
                "Computer": "ws-40", "LogonType": 3})
    with open(ROOT / "data" / "samples" / "windows_security_sample.json", "w", encoding="utf-8") as fh:
        json.dump(win, fh, indent=1)

    print(f"auth events: {len(g.auth)}  network/system events: {len(g.other)}  scenarios: {len(g.scenarios)}")
    print(f"demo auth rows: {len(rows) + 1}  demo network/system rows: {len(nested)}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=42)
    main(ap.parse_args().seed)
