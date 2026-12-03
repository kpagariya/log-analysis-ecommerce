#!/usr/bin/env python3
"""Rule-based threat detection over the lab shop logs (standard library only).

Usage:
  python3 tools/log_analyzer.py                      # reads ./logs
  python3 tools/log_analyzer.py --logs /path/logs --json reports/alerts.json
"""
import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote_plus

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# Signatures run against the URL-decoded path, query and request body.
SIGNATURES = [
    ("SQL_INJECTION", "high", "T1190", re.compile(
        r"(\bunion\b[\s\S]{0,40}\bselect\b|'\s*(or|and)\s+['\d]|\bsqlite_(master|schema)\b"
        r"|\b(sleep|randomblob|benchmark)\s*\(|'\s*--|\border\s+by\s+\d+)", re.I)),
    ("XSS_PROBE", "medium", "T1190", re.compile(
        r"(<\s*script|javascript:|<[^>]+\bon(error|load|mouseover)\s*=)", re.I)),
    ("PATH_TRAVERSAL", "high", "T1083", re.compile(r"(\.\./|\.\.\\|/etc/passwd|win\.ini)", re.I)),
]
SCANNER_AGENTS = re.compile(
    r"(sqlmap|nikto|nmap|zap|zaproxy|ffuf|gobuster|dirbuster|wfuzz|nuclei|hydra|masscan)", re.I)


def load_jsonl(directory, name):
    """Read a log and its rotated copies, oldest first. Bad lines are counted, not fatal."""
    records, bad = [], 0
    files = [directory / f"{name}.{i}" for i in (3, 2, 1)] + [directory / name]
    for path in files:
        if not path.exists():
            continue
        with path.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                try:
                    record = json.loads(line)
                    record["_time"] = datetime.fromisoformat(record["ts"]).timestamp()
                    records.append(record)
                except (ValueError, KeyError, TypeError):
                    bad += 1
    records.sort(key=lambda r: r["_time"])
    return records, bad


def peak_in_window(records, seconds):
    """Largest number of records that fall inside any window of the given length."""
    best, start = 0, 0
    for end, record in enumerate(records):
        while record["_time"] - records[start]["_time"] > seconds:
            start += 1
        best = max(best, end - start + 1)
    return best


def group(records, key):
    grouped = defaultdict(list)
    for record in records:
        grouped[record.get(key)].append(record)
    return grouped


def make_alert(rule, severity, technique, ip, records, detail):
    return {
        "rule": rule, "severity": severity, "mitre_attack": technique, "src_ip": ip,
        "count": len(records), "first_seen": records[0]["ts"], "last_seen": records[-1]["ts"],
        "detail": detail,
        "request_ids": [r.get("request_id") for r in records[:5]],
    }


def printable(text):
    """Strip control characters so hostile log content cannot rewrite the terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def analyze(access, events):
    alerts = []

    for ip, rows in group(access, "src_ip").items():
        for rule, severity, technique, pattern in SIGNATURES:
            hits = []
            for r in rows:
                text = unquote_plus(f"{r.get('path', '')} {r.get('query', '')} {r.get('body', '')}")
                if pattern.search(text):
                    hits.append(r)
            if hits:
                sample = unquote_plus(hits[0].get("query") or hits[0].get("body") or hits[0]["path"])
                succeeded = sum(1 for r in hits if r.get("status", 0) < 400)
                alerts.append(make_alert(rule, severity, technique, ip, hits,
                                         f"{succeeded} got HTTP < 400 (inspect responses to confirm "
                                         f"impact); sample: {sample[:100]}"))

        scanner = [r for r in rows if SCANNER_AGENTS.search(r.get("user_agent", ""))]
        if scanner:
            agents = sorted({r["user_agent"][:60] for r in scanner})
            alerts.append(make_alert("SCANNER_USER_AGENT", "medium", "T1595", ip, scanner,
                                     ", ".join(agents[:3])))

        not_found = [r for r in rows if r.get("status") == 404]
        if peak_in_window(not_found, 60) >= 15:
            paths = {r["path"] for r in not_found}
            alerts.append(make_alert("ENDPOINT_ENUMERATION", "medium", "T1595.003", ip, not_found,
                                     f"{len(paths)} distinct missing paths"))

        peak = peak_in_window(rows, 60)
        if peak >= 100:
            alerts.append(make_alert("HIGH_REQUEST_RATE", "low", "T1498", ip, rows,
                                     f"peak {peak} requests in 60 seconds"))

        errors = [r for r in rows if r.get("status", 0) >= 500]
        if len(errors) >= 3:
            alerts.append(make_alert("SERVER_ERROR_SPIKE", "medium", "T1190", ip, errors,
                                     "repeated 5xx responses, often a sign of fuzzing"))

        spoofed = [r for r in rows if r.get("x_forwarded_for")]
        if spoofed:
            alerts.append(make_alert("CLIENT_SENT_X_FORWARDED_FOR", "low", "T1036", ip, spoofed,
                                     f"claimed: {spoofed[0]['x_forwarded_for'][:60]}"))

    for ip, rows in group(events, "src_ip").items():
        by_event = group(rows, "event")
        failures = by_event.get("login_failed", [])
        if peak_in_window(failures, 60) >= 5:
            users = Counter(r.get("username") for r in failures)
            if len(users) >= 5:
                alerts.append(make_alert("CREDENTIAL_STUFFING", "high", "T1110.004", ip, failures,
                                         f"{len(users)} different usernames tried"))
            target, tries = users.most_common(1)[0]
            if tries >= 5:
                alerts.append(make_alert("BRUTE_FORCE_LOGIN", "high", "T1110.001", ip, failures,
                                         f"{tries} failures for user '{target}'"))

        for success in by_event.get("login_success", []):
            before = [f for f in failures if f.get("username") == success.get("username")
                      and 0 <= success["_time"] - f["_time"] <= 300]
            if len(before) >= 5:
                alerts.append(make_alert(
                    "LOGIN_SUCCESS_AFTER_BRUTE_FORCE", "critical", "T1078", ip, before + [success],
                    f"account '{success.get('username')}' is probably compromised"))
                break

        rules = [
            ("object_owner_mismatch", "BOLA_IDOR_ATTEMPT", "high", "T1190",
             "access to another user's object"),
            ("admin_access_by_non_admin", "ADMIN_FUNCTION_ABUSE", "critical", "T1068",
             "non-admin called an admin endpoint"),
            ("privileged_field_submitted", "PRIVILEGE_ESCALATION_ATTEMPT", "high", "T1068",
             "client tried to set a privileged field"),
            ("client_supplied_total", "PRICE_TAMPERING", "high", "T1565", "client sent its own price"),
            ("suspicious_quantity", "QUANTITY_TAMPERING", "high", "T1565",
             "quantity outside the allowed range"),
            ("login_rate_limited", "RATE_LIMIT_TRIGGERED", "medium", "T1110",
             "login attempts were throttled"),
            ("csrf_failed", "CSRF_TOKEN_FAILURE", "low", "T1190", "form posted without a valid token"),
        ]
        for event, rule, severity, technique, description in rules:
            hits = by_event.get(event, [])
            if not hits:
                continue
            allowed = sum(1 for r in hits if r.get("allowed") or r.get("accepted"))
            if any("allowed" in r or "accepted" in r for r in hits):
                description += f"; {allowed} SUCCEEDED, {len(hits) - allowed} blocked"
            alerts.append(make_alert(rule, severity, technique, ip, hits, description))

        unauth = by_event.get("auth_required_failed", [])
        if peak_in_window(unauth, 60) >= 10:
            alerts.append(make_alert("UNAUTHENTICATED_PROBING", "medium", "T1595", ip, unauth,
                                     "many API calls without a valid token"))

    alerts.sort(key=lambda a: (SEVERITY_ORDER[a["severity"]], a["first_seen"]))
    return alerts


def main():
    default_logs = Path(__file__).resolve().parent.parent / "logs"
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--logs", type=Path, default=default_logs)
    parser.add_argument("--json", type=Path, help="also write alerts to this JSON file")
    args = parser.parse_args()

    access, bad_access = load_jsonl(args.logs, "access.log")
    events, bad_events = load_jsonl(args.logs, "security.log")
    if not access:
        sys.exit(f"No access records found in {args.logs}")
    alerts = analyze(access, events)

    print("=" * 70)
    print("LAB SHOP THREAT REPORT")
    print("=" * 70)
    print(f"Requests: {len(access)}   Security events: {len(events)}   "
          f"Unreadable lines: {bad_access + bad_events}")
    print(f"Period  : {access[0]['ts']}  to  {access[-1]['ts']}")
    for title, counter in (
        ("Top source IPs", Counter(r.get("src_ip") for r in access)),
        ("Status codes", Counter(r.get("status") for r in access)),
        ("Top paths", Counter(r.get("path") for r in access)),
    ):
        print(f"\n{title}:")
        for value, count in counter.most_common(5):
            print(f"  {count:6d}  {printable(value)}")

    print(f"\nALERTS ({len(alerts)}):")
    if not alerts:
        print("  No suspicious activity matched the rules.")
    for a in alerts:
        print(f"\n  [{a['severity'].upper():8}] {a['rule']}  (ATT&CK {a['mitre_attack']})")
        print(f"     source={printable(a['src_ip'])} events={a['count']}  {a['first_seen']}")
        print(f"     {printable(a['detail'])}")
        print(f"     request_ids: {', '.join(printable(i) for i in a['request_ids'])}")

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(alerts, indent=2), encoding="utf-8")
        print(f"\nJSON written to {args.json}")


if __name__ == "__main__":
    main()
