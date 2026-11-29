from datetime import datetime, timedelta
from pathlib import Path

import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = PROJECT_ROOT / "rules"

GROUPABLE_FIELDS = {"src_ip", "user", "host"}


def load_rules(rules_dir=RULES_DIR):
    rules = []
    for path in sorted(Path(rules_dir).glob("*.yml")):
        with open(path, encoding="utf-8") as f:
            rule = yaml.safe_load(f)
        if rule.get("group_by") not in GROUPABLE_FIELDS:
            raise ValueError(f"{path.name}: group_by must be one of {sorted(GROUPABLE_FIELDS)}")
        rules.append(rule)
    return rules


def window_start(received_at, seconds):
    start = datetime.fromisoformat(received_at) - timedelta(seconds=seconds)
    return start.isoformat(timespec="seconds")


def check_event(conn, rules, event, received_at, host):
    alerts = []
    fields = {**event, "host": host}

    for rule in rules:
        if rule["event"] != event["event"]:
            continue

        group_by = rule["group_by"]
        group_value = fields.get(group_by)
        if group_value is None:
            continue

        since = window_start(received_at, rule["window_seconds"])

        count = conn.execute(
            f"SELECT COUNT(*) FROM events WHERE event = ? AND {group_by} = ? "
            f"AND received_at >= ?",
            (rule["event"], group_value, since),
        ).fetchone()[0]

        if count < rule["threshold"]:
            continue

        already_alerted = conn.execute(
            "SELECT 1 FROM alerts WHERE rule_id = ? AND group_value = ? "
            "AND created_at >= ?",
            (rule["id"], group_value, since),
        ).fetchone()
        if already_alerted:
            continue

        alerts.append({
            "created_at": received_at,
            "rule_id": rule["id"],
            "rule_name": rule["name"],
            "mitre": rule.get("mitre"),
            "severity": rule.get("severity"),
            "group_value": group_value,
            "count": count,
            "message": (f"{rule['name']} from {group_value}: {count} {rule['event']} "
                        f"in {rule['window_seconds']}s"),
        })

    return alerts


if __name__ == "__main__":
    for rule in load_rules():
        print(f"[*] {rule['id']:<16} {rule.get('mitre', '-'):<6} {rule['name']}: "
              f"{rule['threshold']}x {rule['event']} per {rule['group_by']} "
              f"in {rule['window_seconds']}s")
