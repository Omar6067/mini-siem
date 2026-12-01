from datetime import datetime, timedelta
from pathlib import Path

import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = PROJECT_ROOT / "rules"

GROUPABLE_FIELDS = {"src_ip", "user", "host"}
COUNTABLE_FIELDS = {"port", "user", "host"}
RULE_TYPES = {"threshold", "sequence"}


def load_rules(rules_dir=RULES_DIR):
    rules = []
    for path in sorted(Path(rules_dir).glob("*.yml")):
        with open(path, encoding="utf-8") as f:
            rule = yaml.safe_load(f)
        if rule.get("group_by") not in GROUPABLE_FIELDS:
            raise ValueError(f"{path.name}: group_by must be one of {sorted(GROUPABLE_FIELDS)}")
        if rule.get("type", "threshold") not in RULE_TYPES:
            raise ValueError(f"{path.name}: type must be one of {sorted(RULE_TYPES)}")
        if rule.get("type") == "sequence" and "preceded_by" not in rule:
            raise ValueError(f"{path.name}: a sequence rule needs preceded_by")
        if "count_distinct" in rule and rule["count_distinct"] not in COUNTABLE_FIELDS:
            raise ValueError(f"{path.name}: count_distinct must be one of {sorted(COUNTABLE_FIELDS)}")
        rules.append(rule)
    return rules


def counted_event(rule):
    if rule.get("type") == "sequence":
        return rule["preceded_by"]
    return rule["event"]


def describe(rule, count):
    window = rule["window_seconds"]
    if rule.get("type") == "sequence":
        return f"{count} {rule['preceded_by']} then {rule['event']} within {window}s"
    if "count_distinct" in rule:
        return f"{count} different {rule['count_distinct']}s in {window}s"
    return f"{count} {rule['event']} in {window}s"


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

        distinct = rule.get("count_distinct")
        counter = f"COUNT(DISTINCT {distinct})" if distinct else "COUNT(*)"
        count = conn.execute(
            f"SELECT {counter} FROM events WHERE event = ? AND {group_by} = ? "
            f"AND received_at >= ?",
            (counted_event(rule), group_value, since),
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
            "message": f"{rule['name']} from {group_value}: {describe(rule, count)}",
        })

    return alerts


if __name__ == "__main__":
    for rule in load_rules():
        print(f"[*] {rule['id']:<22} {rule.get('mitre', '-'):<13} {rule['name']}: "
              f"{describe(rule, rule['threshold'])} per {rule['group_by']}")
