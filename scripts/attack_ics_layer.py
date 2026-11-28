"""Export Navigator coverage from measured positive-capture rule matches."""
import argparse
import json
from pathlib import Path

from scripts.validate_topology import ROOT, load_yaml


NAMES = {
    "T0836": "Modify Parameter",
    "T0848": "Rogue Master",
    "T0888": "Remote System Information Discovery",
    "T1692.001": "Unauthorized Message: Command Message",
}
ATTACK_RELEASE = "20.1"


def technique_results(report, rules):
    rows = {}
    for rule, definition in rules.items():
        technique = definition["technique"]
        rows.setdefault(technique, {"id": technique, "name": NAMES[technique],
                                    "rules": [], "captures": {}, "matches": 0})["rules"].append(rule)
    for capture in report["captures"]:
        if capture["role"] != "positive":
            continue
        for rule, count in capture["rule_counts"].items():
            if count:
                row = rows[rules[rule]["technique"]]
                row["matches"] += count
                hits = row["captures"]
                hits[capture["id"]] = hits.get(capture["id"], 0) + count
    return [rows[key] for key in sorted(rows)]


def navigator_layer(rows):
    entries = []
    for row in rows:
        detail = ", ".join(f"{name} ({count})" for name, count in row["captures"].items())
        entries.append({"techniqueID": row["id"], "score": int(row["matches"] > 0),
                        "comment": f"Configured rules: {', '.join(row['rules'])}. "
                                   + (f"Positive-capture rule matches: {detail}." if detail
                                      else "No observed matches in the positive replay set.")})
    parents = {row["id"].split(".")[0] for row in rows if "." in row["id"]}
    for parent in sorted(parents):
        item = next((entry for entry in entries if entry["techniqueID"] == parent), None)
        if item is None:
            entries.append({"techniqueID": parent, "showSubtechniques": True})
        else:
            item["showSubtechniques"] = True
    return {"name": "GridScope | ICS replay coverage", "domain": "ics-attack",
            "versions": {"attack": "20", "navigator": "5.3.2", "layer": "4.5"},
            "description": "Scores describe configured protocol rules on the included labeled testbed captures.",
            "metadata": [{"name": "ATT&CK data release", "value": ATTACK_RELEASE}],
            "gradient": {"colors": ["#d7dedb", "#167366"], "minValue": 0, "maxValue": 1},
            "legendItems": [{"label": "Observed in a labeled capture", "color": "#167366"},
                            {"label": "Configured, no replay match", "color": "#d7dedb"}],
            "techniques": entries}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    rules = load_yaml(ROOT / "detections/rules/protocol_rules.yml")
    results = technique_results(json.loads(args.report.read_text(encoding="utf-8")), rules)
    args.output.write_text(json.dumps(navigator_layer(results), indent=2) + "\n", encoding="utf-8")
