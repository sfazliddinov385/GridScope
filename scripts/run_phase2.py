"""Replay the recorded testbed traffic offline and keep the evidence behind alerts."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import evidence_locker, ml_anomaly_scorer, replay_ics_pcap
from scripts.validate_topology import ROOT, load_yaml

MANIFEST = ROOT / "detections" / "manifest.yml"
FIXTURES = ROOT / "tests" / "fixtures" / "research"
RULES = ROOT / "detections" / "rules"
PROTOCOLS = ("modbus", "dnp3")
SOURCE_ROLES = {"train": "train", "benign_train": "train", "benign_test": "benign",
                "benign_holdout": "benign", "positive": "positive"}


def source_ranges(record):
    ranges = record.get("source_ranges")
    if ranges is None:
        ranges = [record["source_frames"]]
    last = 0
    for start, end in ranges:
        if type(start) is not int or type(end) is not int or not last < start <= end:
            raise ValueError(f"Invalid source frame range for {record['file']}")
        last = end
    if not last:
        raise ValueError(f"No original frames recorded for {record['file']}")
    return ranges


def load_inputs(manifest):
    config = load_yaml(manifest)
    if config["version"] != 1:
        raise ValueError("Unsupported replay manifest version")
    samples = []
    by_source = defaultdict(list)
    digests = set()
    for protocol in PROTOCOLS:
        directory = FIXTURES / protocol
        entries = json.loads((directory / "provenance.json").read_text(encoding="utf-8"))
        provenance = {r["file"]: r for r in entries["fixtures"]}
        if len(provenance) != len(entries["fixtures"]):
            raise ValueError(f"Duplicate filename in {protocol} provenance")
        suite = config["protocols"][protocol]
        if set(suite["fixtures"]) != set(provenance):
            raise ValueError(f"{protocol}: manifest and provenance list different fixtures")
        policy_file = Path(suite["policy"])
        if policy_file.name != suite["policy"]:
            raise ValueError(f"{protocol}: expected a policy filename")
        policy = replay_ics_pcap.load_policy(RULES / policy_file)
        for name, spec in suite["fixtures"].items():
            if name != Path(name).name:
                raise ValueError(f"Invalid capture filename: {name}")
            role = spec["role"]
            if role not in {"train", "benign", "positive"}:
                raise ValueError(f"{name}: unrecognized role {role}")
            path = directory / name
            record = provenance[name]
            if SOURCE_ROLES.get(record.get("role")) != role:
                raise ValueError(f"{name}: benchmark role disagrees with the source selection")
            fingerprint = sha256(path.read_bytes()).hexdigest()
            if fingerprint != record["sha256"] or fingerprint in digests:
                raise ValueError(f"{name}: changed or duplicate capture bytes")
            digests.add(fingerprint)
            original = record["source_sha256"]
            if not re.fullmatch("[0-9a-f]{64}", original):
                raise ValueError(f"{name}: invalid original capture digest")
            for start, end in source_ranges(record):
                by_source[original].append((start, end, name))
            samples.append({"id": f"{protocol}/{name}", "protocol": protocol, "path": path,
                            "sha256": fingerprint, "role": role, "policy": policy, "spec": spec})
        if {s["role"] for s in samples if s["protocol"] == protocol} != {"train", "benign", "positive"}:
            raise ValueError(f"{protocol} needs training, held-out benign and positive captures")
    for intervals in by_source.values():
        ordered = sorted(intervals)
        for first, second in zip(ordered, ordered[1:]):
            if second[0] <= first[1]:
                raise ValueError(f"Overlapping original frames in {first[2]} and {second[2]}")
    return config, samples


def preserve_findings(sample, hits, windows, locker):
    groups = defaultdict(list)
    for hit in hits:
        groups[(hit["rule_id"], hit["src"], hit["dst"])].append(hit)
    for window in windows:
        if window["confirmed"]:
            groups[("ISOLATION-FOREST", "", "")].append(window)
        if window["rate_confirmed"]:
            groups[("SUSTAINED-REQUEST-RATE", "", "")].append(window)
    cases = []
    for (rule, src, dst), records in sorted(groups.items()):
        frame_key = {"ISOLATION-FOREST": "confirmation_packet_indices",
                     "SUSTAINED-REQUEST-RATE": "rate_confirmation_packet_indices"}.get(rule, "packet_indices")
        indices = sorted({i for entry in records for i in entry[frame_key]})
        meta = {"capture": sample["id"], "protocol": sample["protocol"], "rule_id": rule,
                "capture_sha256": sample["sha256"], "observations": len(records)}
        if src or dst:
            meta.update({"src": src, "dst": dst, "severity": records[0]["severity"],
                         "technique": records[0]["technique"]})
        elif rule == "ISOLATION-FOREST":
            meta.update({"threshold": records[0]["threshold"],
                         "max_score": max(row["score"] for row in records)})
        else:
            meta.update({"requests_per_second_limit": records[0]["request_rate_limit"],
                         "peak_total_requests_per_second": max(row["features"]["requests_per_second"] for row in records)})
        case_id = evidence_locker.create_case(locker, sample["path"], indices, meta,
                                              expected_source_sha256=sample["sha256"])
        cases.append({"case_id": case_id, "rule_id": rule, "frames": len(indices)})
    return cases


def check_result(sample, hits, windows):
    problems = []
    if sample["role"] == "benign":
        if not windows:
            problems.append("no scorable held-out benign windows")
        if hits or any(w["confirmed"] or w["rate_confirmed"] for w in windows):
            problems.append("false alert on held-out benign traffic")
    if sample["role"] == "positive":
        if not hits and not any(w["confirmed"] or w["rate_confirmed"] for w in windows):
            problems.append("missed labeled scenario")
        for rule, expected in sample["spec"].get("required_hits", {}).items():
            observed = sorted({h["packet_index"] for h in hits if h["rule_id"] == rule})
            if not observed or not set(expected).issubset(observed):
                problems.append(f"missing expected {rule} detection at {expected}")
        for rule, expected in sample["spec"].get("frame_digests", {}).items():
            observed = sorted({h["packet_index"] for h in hits if h["rule_id"] == rule})
            frame_list = ",".join(map(str, observed)).encode("ascii")
            if sha256(frame_list).hexdigest() != expected:
                problems.append(f"unexpected set of matching frames for {rule}")
        if sample["spec"].get("require_rate") and not any(w["rate_confirmed"] for w in windows):
            problems.append("missing expected sustained request-rate detection")
    return problems


def benchmark(manifest, locker):
    config, samples = load_inputs(manifest)
    events = {}
    for sample in samples:
        decoded = replay_ics_pcap.read_events(sample["path"])
        events[sample["id"]] = [ev for ev in decoded if ev["protocol"] == sample["protocol"]]
        if not events[sample["id"]]:
            raise ValueError(f"{sample['id']}: no usable application records")

    report = {"status": "PASS", "baselines": {}, "captures": [], "problems": []}
    for protocol in PROTOCOLS:
        dataset = [s for s in samples if s["protocol"] == protocol]
        training = {s["id"]: events[s["id"]] for s in dataset if s["role"] == "train"}
        model = ml_anomaly_scorer.fit_baseline(training, protocol=protocol,
                                               window_seconds=config["protocols"][protocol]["window_seconds"])
        report["baselines"][protocol] = {"training_captures": sorted(training),
                                         "training_windows": model.training_windows,
                                         "threshold": model.threshold, "window_seconds": model.window_seconds,
                                         "requests_per_second_limit": model.request_rate_limit}
        for sample in dataset:
            if sample["role"] == "train":
                continue
            readings = events[sample["id"]]
            hits = replay_ics_pcap.detect(readings, sample["policy"])
            windows = ml_anomaly_scorer.score_capture(model, readings, capture_id=sample["id"])
            windows = ml_anomaly_scorer.confirm_sustained_windows(windows)
            cases = preserve_findings(sample, hits, windows, locker)
            problems = check_result(sample, hits, windows)
            report["problems"].extend(f"{sample['id']}: {p}" for p in problems)
            report["captures"].append({"id": sample["id"], "role": sample["role"], "sha256": sample["sha256"],
                                       "decoded_events": len(readings), "rule_hits": len(hits),
                                       "rule_counts": dict(sorted(Counter(h["rule_id"] for h in hits).items())),
                                       "distinct_rule_frames": len({h["packet_index"] for h in hits}),
                                       "scored_windows": len(windows),
                                       "raw_outlier_windows": sum(bool(w["anomalous"]) for w in windows),
                                       "confirmed_windows": sum(bool(w["confirmed"]) for w in windows),
                                       "rate_outlier_windows": sum(bool(w["rate_outlier"]) for w in windows),
                                       "confirmed_rate_windows": sum(bool(w["rate_confirmed"]) for w in windows),
                                       "cases": cases, "problems": problems})
    case_count = sum(len(row["cases"]) for row in report["captures"])
    report["case_count"] = case_count
    report["locker_checkpoint"] = evidence_locker.verify_locker(locker)["checkpoint"] if case_count else None
    if report["problems"]:
        report["status"] = "FAIL"
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--locker", type=Path, default=ROOT / ".gridscope" / "evidence")
    parser.add_argument("--report", type=Path, help="write machine-readable results")
    args = parser.parse_args(argv)
    report = benchmark(MANIFEST, args.locker)
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for case in report["captures"]:
        behavior = "no complete windows (ML not evaluated)"
        if case["scored_windows"]:
            behavior = (f"{case['raw_outlier_windows']}/{case['scored_windows']} raw forest outliers, "
                        f"{case['confirmed_windows']} confirmed forest windows, "
                        f"{case['confirmed_rate_windows']} confirmed rate windows")
        print(f"{case['id']} ({case['role']}): {case['rule_hits']} rule hits, {behavior}")
    for problem in report["problems"]:
        print(f"  {problem}")
    print(report["status"])
    return int(report["status"] != "PASS")


if __name__ == "__main__":
    sys.exit(main())
