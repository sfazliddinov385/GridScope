"""Rule behavior tests use decoded records. The fixture replay tests read recorded packets."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET

import pytest
import yaml

from scripts.replay_ics_pcap import CaptureError, _decode_packet, _tshark, detect, load_policy, read_events


KNOWN = "192.0.2.10"
OTHER = "192.0.2.20"
SERVER = "192.0.2.30"


def sample(protocol="modbus", function=3, **changes):
    event = {"protocol": protocol, "function": function, "direction": "request", "src": KNOWN,
             "dst": SERVER, "unit_id": 1, "pdu_index": 1, "timestamp": 10.0,
             "packet_index": 7, "packet_indices": [4, 7]}
    return {**event, **changes}


def rules_for(proto, *, writers=()):
    return {proto: {"masters": [KNOWN], "writers": list(writers)}}


def rule_ids(events, policy):
    return [alert["rule_id"] for alert in detect(events, policy)]


@pytest.mark.parametrize("fn", [5, 6, 15, 16])
def test_unknown_modbus_writer_and_exact_evidence(fn):
    event = sample(function=fn, src=OTHER, register=10, values=[300])
    alerts = detect([event], rules_for("modbus"))
    assert [a["rule_id"] for a in alerts] == ["MB-UNKNOWN-MASTER", "MB-UNAUTHORIZED-WRITE"]
    assert [a["severity"] for a in alerts] == ["medium", "high"]
    assert alerts[-1]["technique"] == "T1692.001"
    assert all(a["packet_indices"] == [4, 7] and a["packet_index"] == 7 for a in alerts)


@pytest.mark.parametrize("fn", [3, 4, 5, 6, 13, 14])
def test_dnp3_control_requires_permission(fn):
    event = sample("dnp3", fn)
    assert rule_ids([event], rules_for("dnp3")) == ["DNP3-UNAUTHORIZED-CONTROL"]
    assert not detect([event], rules_for("dnp3", writers=[KNOWN]))


@pytest.mark.parametrize("proto,fn", [("modbus", 6), ("dnp3", 129), ("dnp3", 130), ("dnp3", 0)])
def test_responses_do_not_trigger_master_or_command_findings(proto, fn):
    assert not detect([sample(proto, fn, src=OTHER, direction="response")], rules_for(proto))


def test_approved_poll_device_identification_and_unknown_master():
    assert not detect([sample()], rules_for("modbus"))
    assert rule_ids([sample(function=43, src=OTHER, mei=14)], rules_for("modbus")) == [
        "MB-UNKNOWN-MASTER", "MB-DEVICE-ID"]
    assert rule_ids([sample(function=43, src=OTHER, mei=13)], rules_for("modbus")) == ["MB-UNKNOWN-MASTER"]
    assert rule_ids([sample("dnp3", 1, src=OTHER)], rules_for("dnp3")) == ["DNP3-UNKNOWN-MASTER"]


def test_limit_specific_to_site_unit_and_register():
    event = sample(function=16, register=11, values=[9, 175])
    policy = rules_for("modbus", writers=[KNOWN])
    policy["modbus"]["register_limits"] = [{"server": SERVER, "unit": 1, "register": 12, "min": 20, "max": 150}]
    assert rule_ids([event], policy) == ["MB-SETPOINT-RANGE"]
    for change in ({"unit_id": 2}, {"dst": OTHER}, {"register": 20}, {"values": [9, 150]}, {"values": [9, 20]}):
        assert not detect([{**event, **change}], policy)


def test_protocol_coverage_cannot_silently_skip_a_capture():
    with pytest.raises(ValueError, match="missing dnp3 policy"):
        detect([sample("dnp3", 1)], rules_for("modbus"))


@pytest.mark.parametrize("invalid", [
    {"modbus": {"masters": [KNOWN], "writers": [OTHER]}},
    {"modbus": {"masters": ["bad"], "writers": []}},
    {"dnp3": {"masters": [], "writers": [], "extra": True}},
    {"modbus": {"masters": [], "writers": [], "register_limits": [
        {"server": SERVER, "unit": 1, "register": 0, "min": 20, "max": 5}]}},
])
def test_invalid_policy_is_rejected(tmp_path, invalid):
    path = tmp_path / "policy.yml"
    path.write_text(yaml.safe_dump(invalid), encoding="utf-8")
    with pytest.raises(ValueError):
        load_policy(path)


def test_duplicate_site_approval_key_is_rejected(tmp_path):
    path = tmp_path / "policy.yml"
    path.write_text("modbus:\n  masters: []\n  writers: []\n  writers: []\n", encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate"):
        load_policy(path)


def test_replay_errors_for_missing_and_invalid_capture(tmp_path):
    missing = tmp_path / "absent.pcap"
    with pytest.raises(CaptureError, match="missing"):
        read_events(missing)
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"not a packet capture")
    with pytest.raises(CaptureError):
        read_events(bad)

def test_empty_capture_is_rejected_as_unusable_evidence(tmp_path):
    # Valid classic PCAP header; zero packet records.
    path = tmp_path / "empty.pcap"
    path.write_bytes(bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000"))
    with pytest.raises(CaptureError, match="no complete"):
        read_events(path)


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "research"
RULES = ROOT / "detections" / "rules"


def frame_digest(frames):
    return sha256(json.dumps(frames, separators=(",", ":")).encode("ascii")).hexdigest()


@pytest.mark.parametrize("filename,requests,digest,is_flood", [
    ("train.pcap", 288, "042f7f0c60f8e1dbd6f17b3dc4da55c38cce65c65d08f1fdd84703002c5111fc", False),
    ("holdout.pcap", 143, "8b006de54cd31ecceaa27cf2c0f6ee55ce230465dc41a551a51378167d1540d0", False),
    ("query-flood.pcap", 381, "d455e5d2cbb4229cde10fb2070bd6ec6160694afbd0bde687b070485eff586df", True),
])
def test_recorded_coimbra_captures(filename, requests, digest, is_flood):
    events = read_events(FIXTURES / "modbus" / filename)
    assert {e["protocol"] for e in events} == {"modbus"}
    queries = [e for e in events if e["direction"] == "request"]
    assert len(queries) == requests
    # These hashes come from an independent MBAP header/port reader over the published slices.
    assert frame_digest(sorted(e["packet_index"] for e in queries)) == digest
    alerts = detect(events, load_policy(RULES / "coimbra-modbus.yml"))
    if is_flood:
        assert all(e["function"] == 6 for e in queries)
        assert {a["rule_id"] for a in alerts} == {"MB-UNKNOWN-MASTER", "MB-UNAUTHORIZED-WRITE"}
        for rule in ("MB-UNKNOWN-MASTER", "MB-UNAUTHORIZED-WRITE"):
            assert frame_digest(sorted(a["packet_index"] for a in alerts if a["rule_id"] == rule)) == digest
    else:
        assert all(e["function"] == 3 for e in queries)
        assert not alerts


@pytest.mark.parametrize("filename,function,target", [
    ("dnp3-cold-restart.pcap", 13, "192.168.1.5"),
    ("dnp3-disable-unsolicited.pcap", 21, "192.168.1.3"),
])
def test_zenodo_research_command_and_response(filename, function, target):
    events = read_events(FIXTURES / "dnp3" / filename)
    assert [(e["packet_index"], e["function"], e["direction"]) for e in events] == [
        (1, function, "request"), (2, 129, "response")]
    assert (events[0]["src"], events[0]["dst"]) == ("192.168.1.1", target)
    alerts = detect(events, load_policy(RULES / "zenodo-dnp3.yml"))
    assert [(a["rule_id"], a["packet_indices"]) for a in alerts] == [
        ("DNP3-UNKNOWN-MASTER", [1]), ("DNP3-UNAUTHORIZED-CONTROL", [1])]


@pytest.mark.parametrize("filename,requests,reassembled,first_pair", [
    ("dnp3-normal-train.pcap", 744, 24, [290, 291]),
    ("dnp3-normal-holdout.pcap", 248, 8, [354, 355]),
])
def test_zenodo_normal_polling_baselines(filename, requests, reassembled, first_pair):
    events = read_events(FIXTURES / "dnp3" / filename)
    assert len(events) == requests * 2
    # Complete capture slices include non-application and reassembly frames.
    frames = [e["packet_index"] for e in events]
    assert frames == sorted(frames)
    assert all(e["packet_index"] in e["packet_indices"] for e in events)
    queries = [e for e in events if e["direction"] == "request"]
    assert len(queries) == requests
    assert all(e["function"] == 1 and e["src"] == "192.168.1.2" for e in queries)
    assert all(e["function"] == 129 for e in events if e["direction"] == "response")
    long_replies = [e for e in events if len(e["packet_indices"]) > 1]
    assert len(long_replies) == reassembled
    assert long_replies[0]["packet_indices"] == first_pair
    for event in events:
        if event.get("payload_status") == "opaque_unknown_object":
            assert event["direction"] == "response" and len(event["packet_indices"]) == 2
    assert not detect(events, load_policy(RULES / "zenodo-dnp3.yml"))


def test_opaque_object_exception_requires_an_intact_response_envelope():
    capture = FIXTURES / "dnp3" / "dnp3-normal-holdout.pcap"
    xml = subprocess.check_output([_tshark(), "-n", "-2", "-r", str(capture), "-Y",
                                   "frame.number == 355", "-T", "pdml"])
    packet = ET.fromstring(xml).find("packet")
    assert packet is not None
    # Exercise the decision on dissected metadata without altering or generating any packet.
    dnp = packet.find(".//proto[@name='dnp3']")
    if dnp.find(".//field[@name='dnp3.unknown_object']") is None:
        ET.SubElement(dnp, "field", name="dnp3.unknown_object", show="")
    crc = dnp.find(".//field[@name='dnp.hdr.CRC.status']")
    crc.set("show", "0")
    with pytest.raises(CaptureError):
        _decode_packet(packet, {})
    crc.set("show", "1")
    dnp.find(".//field[@name='dnp3.al.func']").set("show", "5")
    with pytest.raises(CaptureError):
        _decode_packet(packet, {})
