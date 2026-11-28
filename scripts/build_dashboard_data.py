"""Build the public site using the replay, evaluated lab topology and published receipts."""
import argparse
import json
import os
from pathlib import Path
import shutil

from scripts.attack_ics_layer import ATTACK_RELEASE, navigator_layer, technique_results
from scripts.validate_topology import REFERENCE, ROOT, YEARS, evaluate, load_yaml


DOCS = ROOT / "docs"
ASSETS = ("index.html", "styles.css", "app.js", "coverage.css", "coverage.js")
RECEIPTS = ("ollama-cold-restart", "ollama-packet-note", "cloudflare-cold-restart",
            "cloudflare-sensor-repair", "cloudflare-gateway-controls")


def public_data(report, model, rules):
    if report["status"] != "PASS" or report["problems"]:
        raise ValueError("Publication requires a passing packet replay")
    milestones = []
    for year in YEARS:
        topology = evaluate(model, year)
        if topology["status"] != "PASS":
            raise ValueError(f"Topology check failed for {year}")
        milestones.append({"year": year, "covered": topology["covered"], "total": topology["in_scope"],
                           "newly_due": sum(link["milestone"] == year for link in topology["links"])})
    captures = report["captures"]
    if not captures or any(c["problems"] for c in captures):
        raise ValueError("Publication requires evaluated captures without benchmark errors")
    positive = [c for c in captures if c["role"] == "positive"]
    benign = [c for c in captures if c["role"] == "benign"]
    fields = ("id", "role", "sha256", "decoded_events", "rule_counts", "distinct_rule_frames",
              "scored_windows", "raw_outlier_windows", "confirmed_windows", "confirmed_rate_windows", "cases")
    techniques = technique_results(report, rules)
    data = {"schema_version": 1, "attack_release": ATTACK_RELEASE, "techniques": techniques,
            "topology": {"assets": model["assets"], "milestones": milestones, "links": topology["links"],
                         "covered": topology["covered"], "total": topology["in_scope"]},
            "replay": {"captures": [{key: c[key] for key in fields} for c in captures],
                       "positives": len(positive), "detected": sum(bool(c["cases"]) for c in positive),
                       "benign": len(benign), "false_alerts": sum(len(c["cases"]) for c in benign),
                       "benign_windows": sum(c["scored_windows"] for c in benign),
                       "case_count": report["case_count"]}}
    return data, navigator_layer(techniques)


def build(report_path, destination):
    report = json.loads(report_path.read_text(encoding="utf-8"))
    data, layer = public_data(report, load_yaml(REFERENCE), load_yaml(ROOT / "detections/rules/protocol_rules.yml"))
    receipts = {key: json.loads((DOCS / "evidence" / (key + ".json")).read_text(encoding="utf-8"))
                for key in RECEIPTS}
    local = receipts["ollama-cold-restart"]
    cloud = receipts["cloudflare-cold-restart"]
    cases = {case["case_id"] for c in report["captures"] for case in c["cases"]}
    if local["case_id"] not in cases or local["case_id"] != cloud["case_id"] or local["brief"]["evidence_sha256"] != cloud["brief"]["evidence_sha256"]:
        raise ValueError("Copilot examples must refer to the same retained replay evidence")
    repair = receipts["cloudflare-sensor-repair"]
    data["evidence"] = {"local_model": local["model"], "transport": local["transport"],
                        "review_rule": local["rule_id"], "review_frame": local["first_frame"],
                        "case_digest": local["brief"]["evidence_sha256"], "repair_before": repair["before"],
                        "repair_after": repair["after"], "repair_total": repair["in_scope"]}
    if os.getenv("GITHUB_ACTIONS") == "true":
        data["build"] = {"commit": os.environ["GITHUB_SHA"], "run": os.environ["GITHUB_RUN_ID"]}
    destination.mkdir(parents=True, exist_ok=True)
    if destination.resolve() != DOCS.resolve():
        for name in ASSETS:
            shutil.copyfile(DOCS / name, destination / name)
        (destination / "evidence").mkdir(exist_ok=True)
        for key in RECEIPTS:
            name = key + ".json"
            shutil.copyfile(DOCS / "evidence" / name, destination / "evidence" / name)
    for name, content in (("status.json", data), ("attack-ics-layer.json", layer)):
        (destination / name).write_text(json.dumps(content, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=DOCS)
    args = parser.parse_args()
    build(args.report, args.output)
