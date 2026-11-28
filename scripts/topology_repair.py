"""Limit the copilot to reviewed sensor edits and check the entire resulting graph."""
from copy import deepcopy
import json

import yaml

from scripts.ai_copilot import TopologyRepairPatch
from scripts.bcsi_sanitizer import Sanitizer
from scripts.validate_topology import REFERENCE, evaluate, load_yaml

ROOT_CAUSE = "A modeled connection has no enabled sensor at its observation point."


def candidates(model, point, privacy):
    known = load_yaml(REFERENCE)["sensors"]
    edits = []
    for name, sensor in model["sensors"].items():
        if sensor.get("point") == point and sensor["enabled"] is False:
            edits.append((name, {**sensor, "enabled": True}))
    if not edits:
        kind = "virtual_tap" if model["observation_points"][point]["medium"] == "virtual" else "physical_tap"
        name = next((n for n, sensor in known.items()
                     if n not in model["sensors"] and sensor.get("point") == point), None)
        if name is not None:
            kind = known[name]["type"]
        else:
            name = "proposed-" + point
            if name in model["sensors"]:
                raise ValueError("sensor name collision requires human review")
        edits.append((name, {"type": kind, "point": point, "enabled": True}))
    options = {}
    for name, sensor in edits:
        # JSON is valid YAML. Only the aliased sensor subsection is sent.
        alias = privacy.alias("SENSOR", name)
        safe = {"sensors": {alias: {"type": sensor["type"], "point": privacy.alias("POINT", point),
                                    "enabled": True}}}
        fragment = json.dumps(safe, separators=(",", ":"))
        options[fragment] = (name, sensor)
    return options


def render_sensors(original, model):
    # Retain the recorded assets, links, and surrounding comments verbatim.
    tree = yaml.compose(original)
    key, node = next((k, v) for k, v in tree.value if k.value == "sensors")
    if {k.value for k, _ in node.value} == set(model["sensors"]):
        edits = []
        for sensor, mapping in node.value:
            if model["sensors"][sensor.value]["enabled"]:
                value = next(v for k, v in mapping.value if k.value == "enabled")
                if value.value.lower() in {"false", "no", "off"}:
                    edits.append((value.start_mark.index, value.end_mark.index))
        for start, stop in sorted(edits, reverse=True):
            original = original[:start] + "true" + original[stop:]
        return original
    first = key.start_mark.index
    end = node.end_mark.index
    # A block mapping can end at the next top-level key after intervening comments.
    if node.value:
        end = max(val.end_mark.index for _, val in node.value)
    rendered = yaml.safe_dump({"sensors": model["sensors"]}, sort_keys=False).rstrip()
    return original[:first] + rendered + "\n" + original[end:].lstrip("\r\n")


def propose(path, destination, backend):
    model = load_yaml(path)
    original = deepcopy(model)
    before = evaluate(model)
    if before["status"] == "PASS":
        return {"outcome": "healthy", "covered": before["covered"]}
    if any(f["code"] != "MISSING_COVERAGE" for f in before["findings"]):
        raise ValueError("segmentation and inventory changes require human review")
    uncovered = [r for r in before["links"] if not r["sensors"]]
    points = {r["point"] for r in uncovered}
    if len(points) > 3:
        raise ValueError("too many observation points for one advisory repair")
    applied = []
    for point in sorted(points):
        rows = [r for r in uncovered if r["point"] == point]
        target = model["assets"][rows[0]["target"]]
        scope = "ESP" if target["esp"] else target["category"]
        if scope not in {"ESP", "EACMS", "PACS", "PCA", "SCI"}:
            raise ValueError("unmapped repair scope")
        privacy = Sanitizer()
        options = candidates(model, point, privacy)
        kinds = sorted({sensor["type"] for _, sensor in options.values()})
        facts = {"missing_scope_category": scope, "uncovered_links": len(rows),
                 "observation_point": privacy.alias("POINT", point),
                 "medium": model["observation_points"][point]["medium"],
                 "sensor_candidates": list(options), "root_cause_summary": ROOT_CAUSE}
        choices = {"updated_topology_yaml": list(options), "missing_scope_category": [scope],
                   "recommended_sensor_type": kinds}
        answer = backend.ask(TopologyRepairPatch, facts, choices, privacy)
        if answer.updated_topology_yaml not in options or answer.missing_scope_category != scope:
            raise ValueError("model proposed an unreviewed topology edit")
        name, sensor = options[answer.updated_topology_yaml]
        if sensor["type"] != answer.recommended_sensor_type or answer.confidence_level == "low":
            raise ValueError("repair needs manual review")
        model["sensors"][name] = sensor
        applied.append({"scope": scope, "sensor_type": sensor["type"], "confidence": answer.confidence_level})
    after = evaluate(model)
    if after["status"] != "PASS" or before["in_scope"] != after["in_scope"]:
        raise ValueError("complete topology failed independent validation")
    output = render_sensors(path.read_text(encoding="utf-8-sig"), model)
    if yaml.safe_load(output) != model or any(original[k] != model[k] for k in model if k != "sensors"):
        raise ValueError("serialized candidate changed unrelated data")
    if destination.resolve() == path.resolve():
        raise ValueError("candidate needs a separate output file")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(output, encoding="utf-8")
    return {"outcome": "verified_candidate", "before": before["covered"], "after": after["covered"],
            "in_scope": after["in_scope"], "repairs": applied}
