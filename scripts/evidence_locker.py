"""Persist packet evidence and evaluation history together in a local SQLite locker.

Pin a verify command's checkpoint in a separate trusted location to detect
rollback of the entire locker. Host access controls protect the database file.
"""
import argparse
from contextlib import closing, contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import struct
import sys
from tempfile import TemporaryDirectory


class EvidenceError(ValueError):
    """Invalid capture, manifest, lifecycle or external receipt."""


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _read(stream, digest, size, *, eof=False):
    if size > 1_048_576 and size > os.fstat(stream.fileno()).st_size - stream.tell():
        raise EvidenceError("truncated capture")
    data = stream.read(size)
    if len(data) != size and not (eof and not data):
        raise EvidenceError("truncated capture")
    digest.update(data)
    return data


PCAP = {
    bytes.fromhex("d4c3b2a1"): ("<", 10**6), bytes.fromhex("a1b2c3d4"): (">", 10**6),
    bytes.fromhex("4d3cb2a1"): ("<", 10**9), bytes.fromhex("a1b23c4d"): (">", 10**9),
}
SECTION = bytes.fromhex("0a0d0d0a")


def _classic(stream, digest, magic, selected):
    order, resolution = PCAP[magic]
    header = _read(stream, digest, 20)
    major, minor, _, _, snaplen, _ = struct.unpack(order + "HHIIII", header)
    if (major, minor) != (2, 4) or not snaplen:
        raise EvidenceError("invalid classic PCAP header")
    output = bytearray(magic + header)
    count = 0
    while record := _read(stream, digest, 16, eof=True):
        _, fraction, caplen, wirelen = struct.unpack(order + "IIII", record)
        if fraction >= resolution or caplen > min(snaplen, wirelen):
            raise EvidenceError(f"invalid PCAP record {count + 1}")
        data = _read(stream, digest, caplen)
        count += 1
        if count in selected:
            output.extend(record)
            output.extend(data)
    return bytes(output), count


def _pcapng(stream, digest, selected):
    output = bytearray()
    order = None
    interfaces = []
    count = 0
    kind = SECTION
    while kind:
        length = _read(stream, digest, 4)
        preamble = b""
        if kind == SECTION:
            preamble = _read(stream, digest, 4)
            order = {bytes.fromhex("4d3c2b1a"): "<", bytes.fromhex("1a2b3c4d"): ">"}.get(preamble)
            if not order:
                raise EvidenceError("invalid PCAPNG byte order")
            interfaces = []
        size = struct.unpack(order + "I", length)[0]
        if size < 12 + len(preamble) or size % 4:
            raise EvidenceError("invalid PCAPNG block length")
        block = kind + length + preamble + _read(stream, digest, size - 8 - len(preamble))
        if block[-4:] != length:
            raise EvidenceError("PCAPNG block lengths disagree")
        block_type = struct.unpack(order + "I", kind)[0]
        if kind == SECTION:
            if size < 28 or struct.unpack_from(order + "H", block, 12)[0] != 1:
                raise EvidenceError("unsupported PCAPNG section")
            # Section length changes in a slice. Mark it unspecified and preserve all other fields.
            output.extend(block[:16] + b"\xff" * 8 + block[24:])
        elif block_type == 1:
            if size < 20:
                raise EvidenceError("invalid PCAPNG interface")
            interfaces.append(struct.unpack_from(order + "I", block, 12)[0])
            output.extend(block)
        elif block_type in (2, 3, 6):
            if not interfaces or size < (16 if block_type == 3 else 32):
                raise EvidenceError("invalid PCAPNG packet block")
            if block_type == 3:
                wirelen = struct.unpack_from(order + "I", block, 8)[0]
                caplen = min(wirelen, interfaces[0] or wirelen)
                if size != 16 + ((caplen + 3) // 4) * 4:
                    raise EvidenceError("invalid PCAPNG simple packet length")
            else:
                id_format = "H" if block_type == 2 else "I"
                iface = struct.unpack_from(order + id_format, block, 8)[0]
                caplen, wirelen = struct.unpack_from(order + "II", block, 20)
                if (iface >= len(interfaces) or caplen > wirelen or
                        (interfaces[iface] and caplen > interfaces[iface]) or
                        size < 32 + ((caplen + 3) // 4) * 4):
                    raise EvidenceError("invalid PCAPNG interface or packet length")
            count += 1
            if count in selected:
                output.extend(block)
        elif block_type not in {4, 5, 10}:
            # Other block types can represent events counted as frames by a dissector.
            raise EvidenceError(f"unsupported PCAPNG block type {block_type:#x}")
        kind = _read(stream, digest, 4, eof=True)
    return bytes(output), count


def _slice(source, indices):
    indices = list(indices)
    if not indices or any(type(index) is not int or index < 1 for index in indices):
        raise EvidenceError("packet indices must be positive 1-based integers")
    indices = sorted(set(indices))
    digest = hashlib.sha256()
    with Path(source).open("rb") as stream:
        magic = _read(stream, digest, 4)
        if magic in PCAP:
            form = "pcap"
            data, count = _classic(stream, digest, magic, set(indices))
        elif magic == SECTION:
            form = "pcapng"
            data, count = _pcapng(stream, digest, set(indices))
        else:
            raise EvidenceError("unrecognized PCAP or PCAPNG capture")
    if indices[-1] > count:
        raise EvidenceError(f"frame {indices[-1]} does not exist in a {count}-frame capture")
    return data, {"format": form, "source_sha256": digest.hexdigest(), "source_frames": count,
                  "packet_indices": indices, "evidence_sha256": _sha(data)}


@contextmanager
def _database(locker, *, write=False, create=False):
    root = Path(locker).resolve()
    if create:
        root.mkdir(parents=True, exist_ok=True)
    mode = "rwc" if create else ("rw" if write else "ro")
    uri = (root / "evidence.sqlite3").as_uri() + "?mode=" + mode
    with closing(sqlite3.connect(uri, uri=True, timeout=30)) as db, db:
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        version, = db.execute("PRAGMA user_version").fetchone()
        if version == 0 and create and not db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
            db.execute("CREATE TABLE cases (id TEXT PRIMARY KEY, manifest TEXT NOT NULL, packets BLOB NOT NULL)")
            db.execute("CREATE TABLE events (seq INTEGER PRIMARY KEY, event TEXT NOT NULL, digest TEXT NOT NULL)")
            db.execute("PRAGMA user_version=1")
        elif version != 1:
            raise EvidenceError("unrecognized evidence locker")
        yield db


def _journal(db):
    states = {}
    previous = "0" * 64
    rows = db.execute("SELECT seq, event, digest FROM events ORDER BY seq")
    for expected, (seq, raw, digest) in enumerate(rows, 1):
        if seq != expected or _sha(raw.encode()) != digest:
            raise EvidenceError("invalid evaluation journal hash or sequence")
        event = json.loads(raw)
        if event["previous"] != previous or event["sequence"] != expected:
            raise EvidenceError("broken evaluation journal chain")
        case = event["case_id"]
        if event["action"] == "open" and case not in states:
            states[case] = {"status": "open"}
        elif event["action"] == "close" and states.get(case, {}).get("status") == "open":
            states[case] = {"status": "closed", "evaluation": event["evaluation"]}
        else:
            raise EvidenceError(f"invalid evaluation lifecycle for {case}")
        previous = digest
    if {row[0] for row in db.execute("SELECT id FROM cases")} != set(states):
        raise EvidenceError("case inventory and evaluation journal disagree")
    return states, previous


def _append(db, previous, case_id, action, **details):
    seq, = db.execute("SELECT coalesce(max(seq), 0) + 1 FROM events").fetchone()
    event = _json({"sequence": seq, "previous": previous, "case_id": case_id, "action": action,
                   "utc": datetime.now(timezone.utc).isoformat(), **details})
    db.execute("INSERT INTO events VALUES (?, ?, ?)", (seq, event, _sha(event.encode())))


def _checked_case(db, case_id):
    row = db.execute("SELECT manifest, packets FROM cases WHERE id=?", (case_id,)).fetchone()
    if row is None:
        raise EvidenceError(f"unknown or missing evidence case {case_id}")
    raw, packets = row
    if _sha(raw.encode()) != case_id:
        raise EvidenceError(f"manifest digest mismatch for {case_id}")
    manifest = json.loads(raw)
    if _sha(packets) != manifest["evidence_sha256"]:
        raise EvidenceError(f"packet digest mismatch for {case_id}")
    return manifest, packets


def create_case(locker, source, packet_indices, metadata, *, expected_source_sha256=None):
    """Atomically record a case. Repeated calls for identical evidence return its ID."""
    if not isinstance(metadata, dict) or not metadata:
        raise EvidenceError("case requires detection metadata")
    packets, manifest = _slice(source, packet_indices)
    if expected_source_sha256 is not None and manifest["source_sha256"] != expected_source_sha256:
        raise EvidenceError("source capture changed since verification")
    manifest.update({"schema_version": 1, "detection": metadata})
    raw = _json(manifest)
    case_id = _sha(raw.encode())
    with _database(locker, write=True, create=True) as db:
        states, previous = _journal(db)
        if case_id in states:
            _checked_case(db, case_id)
        else:
            db.execute("INSERT INTO cases VALUES (?, ?, ?)", (case_id, raw, packets))
            _append(db, previous, case_id, "open")
    return case_id


def verify_case(locker, case_id, *, source=None):
    """Check stored evidence. Providing the original capture also verifies frame provenance."""
    with _database(locker) as db:
        _journal(db)
        manifest, packets = _checked_case(db, case_id)
    if source is not None:
        extracted, fields = _slice(source, manifest["packet_indices"])
        if extracted != packets or any(manifest[key] != value for key, value in fields.items()):
            raise EvidenceError("supplied source or frame selection disagrees with the manifest")
    return manifest


def verify_locker(locker, *, expected_checkpoint=None):
    """Verify all case bytes and lifecycle events. Optionally check an external receipt."""
    with _database(locker) as db:
        states, checkpoint = _journal(db)
        if expected_checkpoint is not None and checkpoint != expected_checkpoint:
            # An authorized append preserves every earlier event and its digest.
            pinned = db.execute("SELECT 1 FROM events WHERE digest=?", (expected_checkpoint,)).fetchone()
            if not pinned:
                raise EvidenceError("locker checkpoint mismatch")
        for case_id in states:
            _checked_case(db, case_id)
    return {"checkpoint": checkpoint, "cases": states}


def close_case(locker, case_id, evaluation):
    """Append a reviewed outcome while retaining the complete case. Exact retries are safe."""
    fields = ("reviewer", "disposition", "action")
    if not isinstance(evaluation, dict) or any(
            not isinstance(evaluation.get(k), str) or not evaluation[k].strip() for k in fields):
        raise EvidenceError("evaluation requires reviewer, disposition, and action")
    with _database(locker, write=True) as db:
        states, previous = _journal(db)
        _checked_case(db, case_id)
        state = states[case_id]
        if state["status"] == "closed":
            if state["evaluation"] != evaluation:
                raise EvidenceError("case already closed with a different evaluation")
            return state
        _append(db, previous, case_id, "close", evaluation=evaluation)
    return {"status": "closed", "evaluation": evaluation}


def verify_export(directory, case_id):
    """Verify a portable export against an independently supplied case ID."""
    directory = Path(directory)
    raw = (directory / "manifest.json").read_bytes()
    if _sha(raw) != case_id:
        raise EvidenceError("export manifest digest mismatch")
    manifest = json.loads(raw)
    if manifest["format"] not in {"pcap", "pcapng"}:
        raise EvidenceError("unknown export format")
    packets = (directory / ("packets." + manifest["format"])).read_bytes()
    if _sha(packets) != manifest["evidence_sha256"]:
        raise EvidenceError("export packet digest mismatch")
    return manifest


def export_case(locker, case_id, destination):
    """Publish a complete portable directory and refuse to overwrite a damaged export."""
    with _database(locker) as db:
        _journal(db)
        manifest, packets = _checked_case(db, case_id)
    dest = Path(destination)
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.exists():
        with TemporaryDirectory(dir=dest.parent) as temp:
            staged = Path(temp) / "case"
            staged.mkdir()
            (staged / "manifest.json").write_bytes(_json(manifest).encode())
            (staged / ("packets." + manifest["format"])).write_bytes(packets)
            try:
                staged.rename(dest)
            except OSError:
                if not dest.is_dir():
                    raise
    verify_export(dest, case_id)
    return dest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    capture = commands.add_parser("capture", help="save evidence and open a case")
    capture.add_argument("locker")
    capture.add_argument("source")
    capture.add_argument("--frames", required=True, type=int, nargs="+")
    capture.add_argument("--metadata", required=True, type=Path, help="JSON detection metadata file")
    audit = commands.add_parser("verify", help="verify all evidence and the evaluation journal")
    audit.add_argument("locker")
    audit.add_argument("--checkpoint")
    close = commands.add_parser("close", help="record a reviewed outcome and retain evidence")
    close.add_argument("locker")
    close.add_argument("case_id")
    for field in ("reviewer", "disposition", "action"):
        close.add_argument("--" + field, required=True)
    export = commands.add_parser("export", help="write an exact slice and its canonical manifest")
    export.add_argument("locker")
    export.add_argument("case_id")
    export.add_argument("destination")
    check = commands.add_parser("verify-export", help="check an export against a trusted case ID")
    check.add_argument("directory")
    check.add_argument("case_id")
    args = parser.parse_args(argv)
    try:
        if args.command == "capture":
            metadata = json.loads(args.metadata.read_text(encoding="utf-8-sig"))
            result = {"case_id": create_case(args.locker, args.source, args.frames, metadata)}
        elif args.command == "verify":
            result = verify_locker(args.locker, expected_checkpoint=args.checkpoint)
        elif args.command == "close":
            evaluation = {k: getattr(args, k) for k in ("reviewer", "disposition", "action")}
            result = close_case(args.locker, args.case_id, evaluation)
        elif args.command == "export":
            result = {"directory": str(export_case(args.locker, args.case_id, args.destination))}
        else:
            result = verify_export(args.directory, args.case_id)
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError) as exc:
        print(f"Evidence check failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
