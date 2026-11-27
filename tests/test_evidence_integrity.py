"""Evidence tests use opaque capture-container records and never send traffic."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import sqlite3
import struct

import pytest

from scripts import evidence_locker as locker


META = {"rule": "test-container", "severity": "high"}
REVIEW = {"reviewer": "lab analyst", "disposition": "confirmed", "action": "documented in case"}


def classic(order="<", nano=False):
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    header = struct.pack(order + "IHHIIII", magic, 2, 4, 0, 0, 65535, 147)
    payloads = [b"first", b"second", b"third"]
    frames = [struct.pack(order + "IIII", 27, n + 1, len(p), len(p) + n) + p
              for n, p in enumerate(payloads)]
    return header, frames


def block(order, kind, body):
    size = len(body) + 12
    return struct.pack(order + "II", kind, size) + body + struct.pack(order + "I", size)


def pcapng_section(order):
    shb = block(order, 0x0A0D0D0A, struct.pack(order + "IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = block(order, 1, struct.pack(order + "HHI", 147, 0, 100))
    payloads = [b"one", b"two", b"3"]
    fixed = [struct.pack(order + "IIIII", 0, 0, 1, 3, 3),
             struct.pack(order + "HHIIII", 1, 0, 0, 2, 3, 3), struct.pack(order + "I", 1)]
    frames = [block(order, kind, prefix + payload.ljust(4, b"\x00"))
              for kind, prefix, payload in zip((6, 2, 3), fixed, payloads)]
    return shb + idb * 2, frames


@pytest.fixture
def case_files(tmp_path):
    header, frames = classic()
    capture = tmp_path / "source.pcap"
    capture.write_bytes(header + b"".join(frames))
    return tmp_path / "locker", capture


def test_source_substitution_rejected_before_case_created(case_files):
    directory, capture = case_files
    with pytest.raises(locker.EvidenceError, match="source capture changed"):
        locker.create_case(directory, capture, [1], META, expected_source_sha256="0" * 64)
    assert not directory.exists()


@pytest.mark.parametrize("order", ["<", ">"])
@pytest.mark.parametrize("nano", [False, True])
def test_exact_portable_slice(tmp_path, order, nano):
    header, frames = classic(order, nano)
    source = tmp_path / "source.pcap"
    source.write_bytes(header + b"".join(frames))
    root = tmp_path / "evidence"
    case = locker.create_case(root, source, [3, 1, 1], META)
    manifest = locker.verify_case(root, case, source=source)
    assert manifest["packet_indices"] == [1, 3]
    assert manifest["source_frames"] == 3
    assert manifest["source_sha256"] == hashlib.sha256(source.read_bytes()).hexdigest()
    export = locker.export_case(root, case, tmp_path / "export")
    assert (export / "packets.pcap").read_bytes() == header + frames[0] + frames[2]
    assert hashlib.sha256((export / "manifest.json").read_bytes()).hexdigest() == case
    assert locker.verify_export(export, case) == manifest


def test_pcapng_preserves_sections_interfaces_and_packet_blocks(tmp_path):
    first, a = pcapng_section("<")
    second, b = pcapng_section(">")
    source = tmp_path / "in.pcapng"
    source.write_bytes(first + b"".join(a) + second + b"".join(b))
    root = tmp_path / "locker"
    case = locker.create_case(root, source, [2, 4, 6], META)
    export = locker.export_case(root, case, tmp_path / "export")
    assert (export / "packets.pcapng").read_bytes() == first + a[1] + second + b[0] + b[2]
    assert locker.verify_case(root, case, source=source)["source_frames"] == 6


def test_retries_concurrent_open_close_and_retention(case_files):
    root, capture = case_files
    with ThreadPoolExecutor(max_workers=4) as pool:
        ids = list(pool.map(lambda _: locker.create_case(root, capture, [1, 2], META), range(6)))
    case, = set(ids)
    before = locker.verify_locker(root)
    assert before["cases"] == {case: {"status": "open"}}
    assert locker.create_case(root, capture, [2, 1], META) == case
    assert locker.verify_locker(root) == before
    with ThreadPoolExecutor(max_workers=3) as pool:
        states = list(pool.map(lambda _: locker.close_case(root, case, REVIEW), range(4)))
    assert all(s == {"status": "closed", "evaluation": REVIEW} for s in states)
    assert locker.verify_case(root, case, source=capture)["detection"] == META
    after = locker.verify_locker(root)
    assert after["cases"][case] == states[0] and after["checkpoint"] != before["checkpoint"]
    with pytest.raises(locker.EvidenceError, match="different evaluation"):
        locker.close_case(root, case, {**REVIEW, "disposition": "changed"})
    assert locker.verify_locker(root, expected_checkpoint=after["checkpoint"]) == after
    assert locker.verify_locker(root, expected_checkpoint=before["checkpoint"]) == after


@pytest.mark.parametrize("update,expected", [
    ("UPDATE cases SET packets=x'1234'", "packet digest"),
    ("UPDATE cases SET manifest='{}'", "manifest digest"),
    ("DELETE FROM cases", "inventory"),
    ("DELETE FROM events", "inventory"),
    ("UPDATE events SET event='{}'", "journal hash"),
])
def test_tamper_or_partial_deletion_detected(case_files, update, expected):
    root, capture = case_files
    case = locker.create_case(root, capture, [1], META)
    with sqlite3.connect(root / "evidence.sqlite3") as db:
        db.execute(update)
    with pytest.raises(locker.EvidenceError, match=expected):
        locker.verify_locker(root)
    with pytest.raises(locker.EvidenceError, match=expected):
        locker.close_case(root, case, REVIEW)


def test_separately_held_checkpoint_detects_rollback(case_files):
    root, capture = case_files
    case = locker.create_case(root, capture, [1], META)
    locker.close_case(root, case, REVIEW)
    checkpoint = locker.verify_locker(root)["checkpoint"]
    with sqlite3.connect(root / "evidence.sqlite3") as db:
        db.execute("DELETE FROM events WHERE seq=2")
    with pytest.raises(locker.EvidenceError, match="checkpoint"):
        locker.verify_locker(root, expected_checkpoint=checkpoint)


def test_failed_capture_and_invalid_close_do_not_change_inventory(case_files):
    root, capture = case_files
    with pytest.raises(locker.EvidenceError, match="does not exist"):
        locker.create_case(root, capture, [4], META)
    assert not root.exists()
    case = locker.create_case(root, capture, [1], META)
    before = locker.verify_locker(root)
    with pytest.raises(locker.EvidenceError, match="reviewer"):
        locker.close_case(root, case, {**REVIEW, "reviewer": ""})
    capture.write_bytes(capture.read_bytes()[:-1])
    with pytest.raises(locker.EvidenceError, match="truncated"):
        locker.create_case(root, capture, [1], META)
    assert locker.verify_locker(root) == before


def test_different_source_and_damaged_export_rejected(case_files, tmp_path):
    root, source = case_files
    case = locker.create_case(root, source, [1], META)
    changed = bytearray(source.read_bytes())
    changed[-1] ^= 1
    source.write_bytes(changed)
    with pytest.raises(locker.EvidenceError, match="source"):
        locker.verify_case(root, case, source=source)
    dest = locker.export_case(root, case, tmp_path / "export")
    (dest / "packets.pcap").write_bytes(b"altered")
    with pytest.raises(locker.EvidenceError, match="packet digest"):
        locker.export_case(root, case, dest)
    assert (dest / "packets.pcap").read_bytes() == b"altered"
    (dest / "manifest.json").unlink()
    with pytest.raises(FileNotFoundError):
        locker.verify_export(dest, case)


def test_cli_capture_export_verify(case_files, tmp_path, capsys):
    root, capture = case_files
    metadata = tmp_path / "meta.json"
    metadata.write_text(json.dumps(META), encoding="utf-8")
    assert locker.main(["capture", str(root), str(capture), "--frames", "2", "--metadata", str(metadata)]) == 0
    case = json.loads(capsys.readouterr().out)["case_id"]
    export = tmp_path / "export"
    assert locker.main(["export", str(root), case, str(export)]) == 0
    assert locker.main(["verify-export", str(export), case]) == 0
    assert locker.main(["verify", str(root), "--checkpoint", "0"*64]) == 1
    assert "checkpoint mismatch" in capsys.readouterr().err


def test_event_bearing_pcapng_block_rejected_to_preserve_frame_numbering(tmp_path):
    header, frames = pcapng_section("<")
    source = tmp_path / "events.pcapng"
    source.write_bytes(header + block("<", 9, b"test") + frames[0])
    with pytest.raises(locker.EvidenceError, match="unsupported PCAPNG block"):
        locker.create_case(tmp_path / "db", source, [1], META)


def test_verification_of_missing_database_does_not_initialize_it(case_files):
    root, source = case_files
    locker.create_case(root, source, [1], META)
    (root / "evidence.sqlite3").unlink()
    with pytest.raises(sqlite3.Error):
        locker.verify_locker(root)
    assert not (root / "evidence.sqlite3").exists()
