"""Reproduce DNP3 fixtures from the original CC BY 4.0 Zenodo archive.

Requires Python 3.11 or later and py7zr. The archive and outputs stay local.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import tempfile

ARCHIVE_SHA256 = "ea27c6c4b044fcee6e25cd8a68dd2a08f64acd39f2938af77723646aee5bf5a9"


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_slice(source, ranges, out):
    with source.open("rb") as src, out.open("wb") as dest:
        header = src.read(24)
        if len(header) != 24 or header[:4] != bytes.fromhex("d4c3b2a1"):
            raise ValueError("Expected the publisher's little-endian microsecond PCAP")
        dest.write(header)
        span = iter(ranges)
        first, last = next(span)
        n = 0
        while True:
            n += 1
            packet_header = src.read(16)
            if len(packet_header) != 16:
                raise ValueError(f"Original capture ended before frame {n}")
            caplen = struct.unpack_from("<I", packet_header, 8)[0]
            packet = src.read(caplen)
            if len(packet) != caplen:
                raise ValueError(f"Truncated original frame {n}")
            if first <= n <= last:
                dest.write(packet_header)
                dest.write(packet)
            if n == last:
                item = next(span, None)
                if item is None:
                    return
                first, last = item


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="DNP3_Intrusion_Detection_Dataset_Final.7z")
    parser.add_argument("provenance", type=Path)
    parser.add_argument("out", type=Path, help="directory for the reproduced PCAPs")
    args = parser.parse_args()
    if sha256(args.archive) != ARCHIVE_SHA256:
        parser.error("Archive differs from Zenodo record 7348493")
    spec = json.loads(args.provenance.read_text(encoding="utf-8"))
    import py7zr  # Only required to reproduce fixtures, never required to run a detector.
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        members = sorted({f["source_member"] for f in spec["fixtures"]})
        if any(not (scratch / name).resolve().is_relative_to(scratch) for name in members):
            raise ValueError("Unexpected source member path")
        with py7zr.SevenZipFile(args.archive) as archive:
            archive.extract(path=scratch, targets=members)
        args.out.mkdir(parents=True, exist_ok=True)
        for f in spec["fixtures"]:
            source = scratch / f["source_member"]
            if sha256(source) != f["source_sha256"]:
                raise ValueError(f"Original capture checksum mismatch: {source.name}")
            filename = f["file"]
            if Path(filename).name != filename or not filename.endswith(".pcap"):
                raise ValueError("Expected a PCAP basename")
            temp = scratch / (filename + ".slice")
            ranges = f.get("source_ranges") or [f["source_frames"]]
            write_slice(source, ranges, temp)
            if sha256(temp) != f["sha256"]:
                raise ValueError(f"Slice checksum mismatch: {filename}")
            (args.out / filename).write_bytes(temp.read_bytes())


if __name__ == "__main__":
    main()
