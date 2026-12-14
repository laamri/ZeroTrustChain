"""US-042: compare authenticated producer snapshots, never the recipient's local analysis."""
from __future__ import annotations

FIELDS = ("info", "date", "threat_level_id", "analysis")


def compare_snapshots(before: dict, after: dict) -> dict:
    old, new = before["content"], after["content"]
    left, right = old["Event"], new["Event"]
    fields = [{"field": name, "before": left.get(name), "after": right.get(name)}
              for name in FIELDS if left.get(name) != right.get(name)]
    for name, a, b in (
        ("tags", sorted(t["name"] for t in left.get("Tag", [])), sorted(t["name"] for t in right.get("Tag", []))),
        ("attack_techniques", sorted(old.get("attack_techniques", [])), sorted(new.get("attack_techniques", []))),
        ("restrictions", old.get("restrictions"), new.get("restrictions")),
    ):
        if a != b:
            fields.append({"field": name, "before": a, "after": b})
    a = {item["uuid"]: item for item in left.get("Attribute", [])}
    b = {item["uuid"]: item for item in right.get("Attribute", [])}
    return {"fields": fields, "attributes": {
        "added": [b[key] for key in sorted(b.keys() - a.keys())],
        "removed": [a[key] for key in sorted(a.keys() - b.keys())],
        "changed": [{"uuid": key, "before": a[key], "after": b[key]}
                    for key in sorted(a.keys() & b.keys()) if a[key] != b[key]],
    }}
