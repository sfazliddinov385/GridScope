"""Regression tests for the fictional Phase 1 network and its command-line gate."""
import json
import subprocess
import sys

import pytest
import yaml
from jsonschema import Draft202012Validator

from scripts.validate_topology import POLICIES, REFERENCE, ROOT, evaluate, load_yaml


@pytest.fixture
def model():
    return load_yaml(REFERENCE)


def add_link(model, name, source, target, point):
    model["links"][name] = {"source": source, "target": target, "point": point,
                            "rationale": "Model a topology change for the policy check."}


def run_cli(*args):
    return subprocess.run([sys.executable, str(ROOT / "scripts/validate_topology.py"), *map(str, args)],
                          capture_output=True, text=True, check=False)


def test_schema_is_valid():
    Draft202012Validator.check_schema(load_yaml(POLICIES / "topology.schema.yml"))


@pytest.mark.parametrize("year,count", [(2028, 3), (2029, 8), (2030, 10), (2031, 12)])
def test_reference_coverage(model, year, count):
    report = evaluate(model, year)
    assert report["status"] == "PASS"
    assert report["covered"] == report["in_scope"] == count
    assert len(report["links"]) == count
    assert all(row["sensors"] and row["rationale"] for row in report["links"])


def test_same_host_gap_names_the_exact_link_and_switch(model):
    del model["sensors"]["cc-ot-vtap"]
    report = evaluate(model)
    assert report["covered"] == 11
    assert [(f["code"], f["link"]) for f in report["findings"]] == [("MISSING_COVERAGE", "history-feed")]
    row = next(row for row in report["links"] if row["id"] == "history-feed")
    assert (row["medium"], row["point"], row["sensors"]) == ("virtual", "cc-ot-vswitch", [])


def test_tap_attached_to_other_host_gets_no_credit(model):
    model["sensors"]["cc-ot-vtap"]["point"] = "cc-access-vswitch"
    assert [f["link"] for f in evaluate(model)["findings"]] == ["history-feed"]


def test_disabled_physical_tap_and_parallel_links(model):
    model["observation_points"]["alternate-wire"] = {"medium": "physical"}
    add_link(model, "alternate-feed", "sub-rtu", "sub-plc", "alternate-wire")
    model["sensors"]["sub-ot-sensor"]["enabled"] = False
    assert {f["link"] for f in evaluate(model)["findings"]} == {"station-poll", "station-service", "alternate-feed"}
    model["sensors"]["sub-ot-sensor"]["enabled"] = True
    assert [f["link"] for f in evaluate(model)["findings"]] == ["alternate-feed"]


def test_empty_sensor_inventory_reports_every_connection(model):
    model["sensors"].clear()
    report = evaluate(model)
    assert report["covered"] == 0
    assert len(report["findings"]) == report["in_scope"] == 12


def test_endpoint_telemetry_only_covers_incident_links(model):
    del model["sensors"]["cc-ot-vtap"]
    model["sensors"]["agent"] = {"type": "host_telemetry", "asset": "cc-engineer", "enabled": True}
    assert evaluate(model)["status"] == "FAIL"
    model["sensors"]["agent"]["asset"] = "cc-historian"
    report = evaluate(model)
    assert report["status"] == "PASS"
    assert next(row["sensors"] for row in report["links"] if row["id"] == "history-feed") == ["agent"]


def test_brokered_access_and_unbrokered_alternate_path(model):
    assert evaluate(model)["status"] == "PASS"
    add_link(model, "office-auth", "office-pc", "cc-auth", "cc-access-span")
    add_link(model, "auth-engineer", "cc-auth", "cc-engineer", "cc-ot-span")
    findings = evaluate(model)["findings"]
    assert [(f["code"], f["path"]) for f in findings] == [
        ("FORBIDDEN_PATH", ["office-pc", "cc-auth", "cc-engineer"]),
        ("FORBIDDEN_PATH", ["office-pc", "cc-auth", "cc-engineer", "cc-ot-hv"])]


def test_direct_monitored_path_is_blocked_at_every_milestone(model):
    add_link(model, "shortcut", "office-pc", "sub-plc", "sub-ot-tap")
    for year in (2028, 2031):
        findings = evaluate(model, year)["findings"]
        assert [(f["code"], f["path"]) for f in findings] == [("FORBIDDEN_PATH", ["office-pc", "sub-plc"])]


def test_graph_respects_direction(model):
    add_link(model, "outbound-only", "cc-engineer", "office-pc", "cc-ot-span")
    assert evaluate(model)["status"] == "PASS"


def test_later_collection_and_sci_inheritance(model):
    model["sensors"]["sub-access-mirror"]["enabled"] = False
    assert evaluate(model, 2030)["status"] == "PASS"
    assert [(f["link"], f["milestone"]) for f in evaluate(model)["findings"]] == [("station-host-admin", 2031)]
    model["assets"]["sub-access-hv"]["supports"].append("BCS")
    add_link(model, "station-mgmt", "sub-engineer", "sub-access-hv", "sub-access-span")
    assert [(f["link"], f["milestone"]) for f in evaluate(model, 2030)["findings"]] == [("station-mgmt", 2030)]


def test_boundary_and_internal_collection_are_distinguished(model):
    report = evaluate(model)
    rows = {row["id"]: row for row in report["links"]}
    assert rows["office-session"]["collection_basis"] == "additional_lab_boundary"
    assert rows["control-poll"]["collection_basis"] == "additional_lab_boundary"
    assert rows["badge-auth"]["collection_basis"] == "internal_lab_feed"
    assert rows["mediated-maintenance"]["milestone"] == 2029


def test_reviewed_flow_cannot_disappear(model):
    del model["links"]["access-auth"]
    assert [f["code"] for f in evaluate(model)["findings"]] == ["MISSING_FLOW"]


def test_new_in_scope_asset_without_traffic(model):
    model["assets"]["spare-rtu"] = {"site": "substation", "category": "BCS", "esp": True}
    assert evaluate(model, 2029)["status"] == "PASS"
    assert [f["asset"] for f in evaluate(model)["findings"]] == ["spare-rtu"]


@pytest.mark.parametrize("section,item,key,value", [
    ("links", "history-feed", "point", "cc-ot-span"),
    ("links", "history-feed", "point", "cc-access-vswitch"),
    ("links", "station-poll", "point", "cc-ot-vswitch"),
    ("links", "station-poll", "target", "typo-plc"),
    ("links", "station-poll", "rationale", "   "),
    ("links", "station-poll", "in_scope", False),
    ("sensors", "cc-ot-vtap", "type", "span"),
    ("sensors", "cc-ot-vtap", "enabled", "yes"),
    ("assets", "cc-hmi", "host", "sub-access-hv"),
    ("assets", "cc-hmi", "esp", False),
    ("assets", "cc-access", "category", "PACS"),
    ("assets", "cc-historian", "category", "UNKNOWN"),
])
def test_invalid_inventory_is_rejected(model, section, item, key, value):
    model[section][item][key] = value
    with pytest.raises(ValueError):
        evaluate(model)


def test_cli_success_and_machine_readable_evidence():
    result = run_cli("--json", "--through", "2028")
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["in_scope"] == 3
    assert any(row["sensors"] == ["cc-ot-vtap"] for row in report["links"])


def test_cli_reports_both_policy_failures(model, tmp_path):
    model["sensors"]["cc-ot-vtap"]["enabled"] = False
    add_link(model, "shortcut", "office-pc", "sub-plc", "sub-ot-tap")
    path = tmp_path / "changed.yml"
    path.write_text(yaml.safe_dump(model), encoding="utf-8")
    result = run_cli(path, "--json")
    assert result.returncode == 1, result.stderr
    report = json.loads(result.stdout)
    assert {(f["code"], f.get("link")) for f in report["findings"]} == {
        ("FORBIDDEN_PATH", None), ("MISSING_COVERAGE", "history-feed")}


@pytest.mark.parametrize("contents", ["version: 1\nversion: 2", "links: [", "assets: []"])
def test_malformed_cli_inputs_fail_closed(tmp_path, contents):
    path = tmp_path / "bad.yml"
    path.write_text(contents, encoding="utf-8")
    result = run_cli(path, "--json")
    assert result.returncode == 2
    assert json.loads(result.stdout)["status"] == "INVALID"
