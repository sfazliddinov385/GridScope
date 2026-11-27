"""Normalize recorded Modbus/TCP and DNP3 application messages with offline TShark."""
import argparse
from ipaddress import ip_address
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryFile
import xml.etree.ElementTree as ET

import yaml


class CaptureError(ValueError):
    """Incomplete or unsupported capture data."""


def _tshark():
    executable = os.environ.get("TSHARK_PATH") or shutil.which("tshark")
    if not executable and os.name == "nt":
        executable = Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Wireshark/tshark.exe"
    if not executable or not Path(executable).is_file():
        raise CaptureError("Install Wireshark/TShark or set TSHARK_PATH.")
    return str(executable)


def _values(node, name):
    return [f.get("show", "") for f in node.iter("field") if f.get("name") == name]


def _value(node, name):
    field = node.find(f".//field[@name='{name}']")
    if field is None or field.get("show") is None:
        raise CaptureError(f"missing TShark field {name}")
    return field.get("show")


def _number(value):
    if value.lower() in {"true", "false"}:
        return int(value.lower() == "true")
    return int(value, 16) if value.lower().startswith("0x") else int(value)


def _integer(node, name):
    return _number(_value(node, name))


def _modbus_events(packet, protos):
    headers = [p for p in protos if p.get("name") == "mbtcp"]
    pdus = [p for p in protos if p.get("name") == "modbus"]
    if len(pdus) != len(headers):
        raise CaptureError("incomplete Modbus/TCP header or PDU")
    for header, pdu in zip(headers, pdus):
        length = _integer(header, "mbtcp.len")
        if _integer(header, "mbtcp.prot_id") != 0 or not 2 <= length <= 254:
            raise CaptureError("invalid Modbus/TCP header")
        if int(header.attrib["size"]) != length + 6 or int(pdu.attrib["size"]) != length - 1:
            raise CaptureError("Modbus/TCP length disagrees with decoded data")
        src_port, dst_port = _integer(packet, "tcp.srcport"), _integer(packet, "tcp.dstport")
        if (src_port == 502) == (dst_port == 502):
            raise CaptureError("expected exactly one Modbus/TCP endpoint on port 502")
        direction = "request" if dst_port == 502 else "response"
        fn = _integer(pdu, "modbus.func_code")
        event = {"protocol": "modbus", "direction": direction, "function": fn,
                 "unit_id": _integer(header, "mbtcp.unit_id")}
        if direction == "request" and fn in {6, 16}:
            start = _integer(pdu, "modbus.reference_num")
            values = [_number(v) for v in _values(pdu, "modbus.regval_uint16")]
            count = 1 if fn == 6 else _integer(pdu, "modbus.word_cnt")
            # TShark 4.0 may expose register bytes without a typed UINT16 subtree.
            if not values:
                raw_field = pdu.find(".//field[@name='modbus.data']")
                if raw_field is not None:
                    data = bytes.fromhex(raw_field.get("value", ""))
                    if len(data) == count * 2:
                        values = [int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2)]
            if len(values) != count or not 1 <= count <= 123 or start + count > 65536:
                raise CaptureError("incomplete or invalid Modbus register write")
            event.update(register=start, values=values)
        if fn == 43 and _values(pdu, "modbus.mei"):
            event["mei"] = _integer(pdu, "modbus.mei")
        yield event


def _dnp3_events(protos):
    for pdu in (p for p in protos if p.get("name") == "dnp3"):
        for function in _values(pdu, "dnp3.al.func"):
            fn = _number(function)
            # An application confirmation can travel in either direction.
            response = fn >= 128 or (fn == 0 and not _integer(pdu, "dnp3.ctl.dir"))
            yield {"protocol": "dnp3", "function": fn, "direction": "response" if response else "request",
                   "link_src": _integer(pdu, "dnp3.src"), "link_dst": _integer(pdu, "dnp3.dst")}


def _opaque_dnp3_response(protos):
    """Accept only an intact reply envelope when Wireshark cannot unpack its objects."""
    dnps = [p for p in protos if p.get("name") == "dnp3"]
    if len(dnps) != 1 or any(p.get("name") == "mbtcp" for p in protos):
        return False
    pdu = dnps[0]
    if _values(pdu, "dnp3.al.func") not in (["129"], ["130"], ["0x81"], ["0x82"]):
        return False
    if not (_values(pdu, "dnp3.unknown_object") and _values(pdu, "dnp3.al.unknown_data_chunk")):
        return False
    # The DNP3 link length counts five bytes of addressing/control plus user data.
    data_bytes = _integer(pdu, "dnp3.len") - 5
    chunks = (data_bytes + 15) // 16
    return (data_bytes > 0 and int(pdu.attrib["size"]) == 10 + data_bytes + chunks * 2
            and _values(pdu, "dnp.hdr.CRC.status") == ["1"]
            and _values(pdu, "dnp.data_chunk.CRC.status") == ["1"] * chunks)


def _decode_packet(packet, fragments):
    index = _integer(packet, "frame.number")
    protos = list(packet.iter("proto"))
    network = [p for p in protos if p.get("name") in {"ip", "ipv6"}]
    if not network:
        return []
    if _integer(packet, "frame.cap_len") < _integer(packet, "frame.len"):
        raise CaptureError(f"frame {index}: truncated ICS packet")
    names = {el.get("name") for el in packet.iter()}
    bad = {"mbtcp.invalid_len", "mbtcp.invalid_prot_id", "dnp3.invalid_length",
           "dnp3.hdr.CRC.incorrect", "dnp3.data_chunk.CRC.incorrect", "dnp3.num_items_invalid",
           "tcp.segment.overlap.conflict", "tcp.segment.error", "dnp3.al.fragment.error",
           "dnp3.al.fragment.overlap.conflict", "dnp3.al.fragment.toolongfragment"}
    if names & bad:
        raise CaptureError(f"frame {index}: bad length, checksum or fragment metadata")
    opaque = "dnp3.unknown_object" in names
    if (opaque or "_ws.malformed" in names or "_ws.malformed.expert" in names) and not _opaque_dnp3_response(protos):
        raise CaptureError(f"frame {index}: malformed or unsupported protocol data")
    family = network[-1].get("name")
    timestamp = packet.find("proto[@name='geninfo']/field[@name='timestamp']")
    if timestamp is None:
        raise CaptureError(f"frame {index}: missing original capture timestamp")
    related = {index}
    for name in ("tcp.segment", "dnp3.al.fragment", "ip.fragment", "ipv6.fragment"):
        for value in _values(packet, name):
            frame = _number(value)
            related.add(frame)
            related.update(fragments.get(frame, ()))
    if len(related) > 1:
        fragments[index] = sorted(related)
    common = {"packet_index": index, "packet_indices": sorted(related),
              "timestamp": float(timestamp.attrib["value"]),
              "src": str(ip_address(_value(network[-1], family + ".src"))),
              "dst": str(ip_address(_value(network[-1], family + ".dst")))}
    if opaque:
        common["payload_status"] = "opaque_unknown_object"
    events = [*_modbus_events(packet, protos), *_dnp3_events(protos)]
    return [{**common, **event, "pdu_index": n} for n, event in enumerate(events, 1)]


def read_events(path):
    """Complete application PDUs in capture order with one-based evidence frame indices."""
    path = Path(path)
    if not path.is_file():
        raise CaptureError(f"missing capture file: {path}")
    # The Zenodo testbed records a second DNP3 service on TCP/20001.
    args = [_tshark(), "-n", "-2", "-r", str(path.resolve()), "-d", "tcp.port==20001,dnp3",
            "-o", "tcp.desegment_tcp_streams:TRUE", "-o", "mbtcp.desegment:TRUE",
            "-o", "dnp3.desegment:TRUE", "-o", "modbus.mbus_register_format:UINT16",
            "-Y", "(mbtcp || dnp3) && !tcp.analysis.retransmission", "-T", "pdml"]
    events = []
    fragments = {}
    with TemporaryFile() as errors, subprocess.Popen(args, stdout=subprocess.PIPE, stderr=errors) as proc:
        try:
            stream = ET.iterparse(proc.stdout, events=("start", "end"))
            _, root = next(stream)
            for state, node in stream:
                if state == "end" and node.tag == "packet":
                    events.extend(_decode_packet(node, fragments))
                    root.remove(node)
        except (ET.ParseError, ValueError, KeyError, StopIteration) as error:
            proc.kill()
            proc.wait()
            errors.seek(0)
            detail = errors.read(2000).decode(errors="replace").strip()
            raise CaptureError(f"{path.name}: {error}" + (f" ({detail})" if detail else "")) from error
        if proc.wait():
            errors.seek(0)
            raise CaptureError(errors.read(2000).decode(errors="replace").strip())
    if not events:
        raise CaptureError(f"{path.name}: no complete Modbus/TCP or DNP3 application messages")
    return events

class PolicyLoader(yaml.SafeLoader):
    """Fail closed if an approval, rule name, or condition is declared twice."""

    def construct_mapping(self, node, deep=False):
        pairs = self.construct_pairs(node, deep=deep)
        if any(not isinstance(key, str) for key, _ in pairs):
            raise ValueError("policy keys must be strings")
        mapping = dict(pairs)
        if len(mapping) != len(pairs):
            raise ValueError(f"duplicate policy key near line {node.start_mark.line + 1}")
        return mapping


def _read_yaml(path):
    with Path(path).open(encoding="utf-8") as stream:
        return yaml.load(stream, Loader=PolicyLoader)


def load_policy(path):
    """Load site approvals. An empty writer list explicitly denies all writes."""
    policy = _read_yaml(path)
    if not isinstance(policy, dict) or not policy or not set(policy) <= {"modbus", "dnp3"}:
        raise ValueError("policy must specify modbus and/or dnp3")
    for proto, section in policy.items():
        optional = {"register_limits"} if proto == "modbus" else set()
        required = {"masters", "writers"}
        if not isinstance(section, dict) or not required <= set(section) <= required | optional:
            raise ValueError(f"{proto}: expected masters and writers")
        for role in required:
            if not isinstance(section[role], list) or not all(isinstance(ip, str) for ip in section[role]):
                raise ValueError(f"{proto}.{role}: expected a list of IP addresses")
            section[role] = [str(ip_address(ip)) for ip in section[role]]
        if not set(section["writers"]) <= set(section["masters"]):
            raise ValueError(f"{proto}: each authorized writer must be a known master")
        limits = section.get("register_limits", [])
        if not isinstance(limits, list):
            raise ValueError("register_limits must be a list")
        keys = set()
        for limit in limits:
            if not isinstance(limit, dict) or set(limit) != {"server", "unit", "register", "min", "max"}:
                raise ValueError("register limit requires server, unit, register, min and max")
            if not isinstance(limit["server"], str):
                raise ValueError("register limit requires a server IP")
            limit["server"] = str(ip_address(limit["server"]))
            if not all(type(limit[k]) is int for k in ("unit", "register", "min", "max")):
                raise ValueError("register limits use integer fields")
            if not (0 <= limit["unit"] <= 255 and 0 <= limit["register"] <= 65535
                    and 0 <= limit["min"] <= limit["max"] <= 65535):
                raise ValueError("invalid unsigned 16-bit register bounds or unit ID")
            key = (limit["server"], limit["unit"], limit["register"])
            if key in keys:
                raise ValueError("duplicate register limit")
            keys.add(key)
    return policy


def _outside_limits(event, limits):
    for limit in limits:
        if limit["server"] != event["dst"] or limit["unit"] != event["unit_id"]:
            continue
        offset = limit["register"] - event["register"]
        if 0 <= offset < len(event["values"]):
            if not limit["min"] <= event["values"][offset] <= limit["max"]:
                return True
    return False


RULEBOOK = Path(__file__).resolve().parents[1] / "detections" / "rules" / "protocol_rules.yml"


def load_rules(path=RULEBOOK):
    rules = _read_yaml(path)
    required = {"protocol", "condition", "technique", "severity"}
    if not isinstance(rules, dict) or not rules:
        raise ValueError("expected one or more detection rules")
    for name, rule in rules.items():
        if not isinstance(rule, dict) or not required <= set(rule) <= required | {"functions", "mei"}:
            raise ValueError(f"{name}: invalid rule fields")
        if rule["protocol"] not in {"modbus", "dnp3"} or rule["severity"] not in {"medium", "high"}:
            raise ValueError(f"{name}: unsupported protocol or severity")
        if rule["condition"] not in {"unapproved_master", "unapproved_writer", "outside_register_limit"}:
            raise ValueError(f"{name}: unsupported rule condition")
        if "functions" in rule and (not isinstance(rule["functions"], list) or not rule["functions"]
                                   or not all(type(v) is int and 0 <= v <= 255 for v in rule["functions"])):
            raise ValueError(f"{name}: invalid application function list")
        if "mei" in rule and (rule["protocol"] != "modbus" or rule.get("functions") != [43]):
            raise ValueError(f"{name}: MEI filter requires Modbus function 43")
        if rule["condition"] == "outside_register_limit" and (
                rule["protocol"] != "modbus" or not set(rule.get("functions", [])) <= {6, 16}
                or not rule.get("functions")):
            raise ValueError(f"{name}: register check requires Modbus register write functions")
    return rules


def detect(events, policy):
    """One deterministic finding per rule and matching application PDU."""
    rules = load_rules()
    alerts = []
    for event in events:
        proto = event["protocol"]
        if proto not in policy:
            raise ValueError(f"missing {proto} policy for the recorded traffic")
        if event["direction"] != "request":
            continue
        config = policy[proto]
        for rule_id, rule in rules.items():
            if rule["protocol"] != proto or ("functions" in rule and event["function"] not in rule["functions"]):
                continue
            if "mei" in rule and rule["mei"] != event.get("mei"):
                continue
            condition = rule["condition"]
            if condition == "unapproved_master":
                matched = event["src"] not in config["masters"]
            elif condition == "unapproved_writer":
                matched = event["src"] not in config["writers"]
            else:
                matched = _outside_limits(event, config.get("register_limits", []))
            if matched:
                alerts.append({**event, "rule_id": rule_id, "technique": rule["technique"],
                               "severity": rule["severity"]})
    return alerts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--policy", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        events = read_events(args.capture)
        alerts = detect(events, load_policy(args.policy))
    except (OSError, ValueError, yaml.YAMLError) as error:
        print(str(error), file=sys.stderr)
        return 2
    print(json.dumps({"application_messages": len(events), "alerts": alerts}, indent=2))
    return int(bool(alerts))


if __name__ == "__main__":
    sys.exit(main())
