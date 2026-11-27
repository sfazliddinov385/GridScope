"""Recreate the Modbus fixtures from the official Coimbra captures1_v2.zip."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import zipfile

ARCHIVE_SHA256 = "a34eaefa9f2afb51ae1854a6d8e01743ae5a34995035c35112dc34a84daf5c7d"
BASE_URL = "https://github.com/tjcruz-dei/ICS_PCAPS"
RELEASE_URL = BASE_URL + "/releases/tag/MODBUSTCP%231"
DOWNLOAD_URL = BASE_URL + "/releases/download/MODBUSTCP%231/captures1_v2.zip"
# Seconds relative to the first captured frame of each original recording, [start, stop).
WINDOWS = [
    ("train.pcap", "benign_train", "clean/eth2dump-clean-0,5h_1.pcap", 60, 150),
    ("holdout.pcap", "benign_holdout", "clean/eth2dump-clean-1h_1.pcap", 60, 105),
    ("query-flood.pcap", "positive", "modbusQueryFlooding/eth2dump-modbusQueryFlooding1m-0,5h_1.pcap", 305, 311),
    ("holdout-replication.pcap", "benign_holdout", "clean/eth2dump-clean-6h_1.pcap", 60, 90),
    ("query-flood-replication.pcap", "positive", "modbusQuery2Flooding/eth2dump-modbusQuery2Flooding5m-0,5h_1.pcap", 330, 334),
]


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def hash_file(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def slice_window(source, start, stop):
    # The publisher documents classic Ethernet PCAP 2.4 with microsecond timestamps.
    if source[:8] != bytes.fromhex("d4c3b2a102000400"):
        raise ValueError("Unexpected upstream PCAP header")
    position = 24
    frame = 0
    first_time = first_frame = last_frame = None
    selected = bytearray(source[:24])
    previous = None
    while position < len(source):
        sec, usec, captured, _ = struct.unpack_from("<IIII", source, position)
        timestamp = sec * 1_000_000 + usec
        end = position + 16 + captured
        frame += 1
        if end > len(source):
            raise ValueError("Truncated upstream PCAP")
        if first_time is None:
            first_time = timestamp
        elapsed = timestamp - first_time
        if start * 1_000_000 <= elapsed < stop * 1_000_000:
            if last_frame is not None and frame != last_frame + 1:
                raise ValueError("Selection is not contiguous in original frame order")
            if previous is not None and timestamp < previous:
                raise ValueError("Nonmonotonic timestamps in selected window")
            previous = timestamp
            if first_frame is None:
                first_frame = frame
            last_frame = frame
            selected.extend(source[position:end])
        position = end
    if first_frame is None or not (24 < len(selected) <= 500_000):
        raise ValueError("Fixture is empty or exceeds the release size budget")
    return bytes(selected), [first_frame, last_frame]


def extract(archive, output):
    if hash_file(archive) != ARCHIVE_SHA256:
        raise ValueError("Archive SHA-256 differs from the recorded upstream release")
    fixtures = []
    outputs = {}
    with zipfile.ZipFile(archive) as dataset:
        for filename, role, member, start, stop in WINDOWS:
            full_name = "captures1_v2/" + member
            original = dataset.read(full_name)
            sliced, frames = slice_window(original, start, stop)
            outputs[filename] = sliced
            fixtures.append({
                "file": filename, "protocol": "modbus", "role": role,
                "source_member": full_name, "source_sha256": sha256(original),
                "source_frames": frames, "elapsed_seconds": [start, stop],
                "packet_count": frames[1] - frames[0] + 1, "size_bytes": len(sliced),
                "sha256": sha256(sliced),
            })
    metadata = {
        "dataset": "University of Coimbra Modbus TCP SCADA #1 (ATENA H2020 testbed)",
        "authors": "Ivo Frazão, Pedro Henriques Abreu, Tiago Cruz, Hélder Araújo, Paulo Simões",
        "publication": "Denial of Service Attacks: Detecting the Frailties of Machine Learning Algorithms in the Classification Process",
        "doi": "https://doi.org/10.1007/978-3-030-05849-4_19",
        "source_url": RELEASE_URL, "download_url": DOWNLOAD_URL,
        "license": "CC BY 3.0", "license_url": "https://creativecommons.org/licenses/by/3.0/",
        "license_declaration": BASE_URL + "#license", "archive_sha256": ARCHIVE_SHA256,
        "extraction": "Classic PCAP global header and contiguous original records copied byte for byte. One-based inclusive source frame indices. Elapsed windows are seconds since that recording's first frame, start inclusive and stop exclusive.",
        "label_basis": "The clean members are distinct, publisher-labeled nominal recordings. The two positive members come from the publisher's one-minute Modbus query-flood and five-minute Query2 flooding exercises. The GridScope allowlist is a lab policy derived from the nominal master inventory. The publication does not give per-packet authorization decisions.",
        "replication_selection": "Before examining either additional recording or scoring it, select the unused six-hour clean recording at [60, 90) elapsed seconds and the separate five-minute Query2 exercise in a half-hour capture at [330, 334). The positive time is based on an approximately five-minute warmup in the earlier, different exercise. Keep the fixed windows regardless of detector outcome.",
        "fixtures": fixtures,
    }
    output.mkdir(parents=True, exist_ok=True)
    for filename, data in outputs.items():
        (output / filename).write_bytes(data)
    (output / "provenance.json").write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="Path to the upstream captures1_v2.zip")
    parser.add_argument("output", type=Path, help="Output directory for fixtures and provenance.json")
    options = parser.parse_args()
    extract(options.archive, options.output)
