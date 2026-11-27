import json
import shutil

import pytest

from scripts import run_phase2


def test_source_frames_must_be_positive_disjoint_and_ordered():
    base = {"file": "sample.pcap", "source_ranges": [[10, 18], [22, 27]]}
    assert run_phase2.source_ranges(base) == [[10, 18], [22, 27]]
    for ranges in ([], [[0, 4]], [[3, 2]], [[1, 8], [8, 10]]):
        with pytest.raises(ValueError):
            run_phase2.source_ranges({**base, "source_ranges": ranges})


def test_held_out_benign_requires_scorable_windows_and_silence():
    sample = {"role": "benign", "spec": {}}
    assert run_phase2.check_result(sample, [], [])
    assert run_phase2.check_result(sample, [], [{"anomalous": True, "confirmed": True}])
    assert run_phase2.check_result(sample, [{"rule_id": "unexpected"}], [{"anomalous": False, "confirmed": False}])
    assert run_phase2.check_result(sample, [], [{"confirmed": False, "rate_confirmed": True}])
    assert run_phase2.check_result(sample, [], [{"confirmed": False, "rate_confirmed": False}]) == []


def test_wrong_rule_or_wrong_frame_cannot_satisfy_positive_oracle():
    sample = {"role": "positive", "spec": {"required_hits": {"control": [42]}}}
    assert run_phase2.check_result(sample, [{"rule_id": "other", "packet_index": 42}], [])
    assert run_phase2.check_result(sample, [{"rule_id": "control", "packet_index": 17}], [])
    assert run_phase2.check_result(sample, [{"rule_id": "control", "packet_index": 42}], []) == []


def test_modified_research_slice_is_rejected(tmp_path, monkeypatch):
    fixtures = tmp_path / "fixtures"
    shutil.copytree(run_phase2.FIXTURES, fixtures)
    monkeypatch.setattr(run_phase2, "FIXTURES", fixtures)
    path = fixtures / "modbus" / "train.pcap"
    raw = bytearray(path.read_bytes())
    raw[-1] ^= 1
    path.write_bytes(raw)
    with pytest.raises(ValueError, match="changed or duplicate"):
        run_phase2.load_inputs(run_phase2.MANIFEST)


def test_train_holdout_source_overlap_is_rejected(tmp_path, monkeypatch):
    fixtures = tmp_path / "fixtures"
    shutil.copytree(run_phase2.FIXTURES, fixtures)
    monkeypatch.setattr(run_phase2, "FIXTURES", fixtures)
    path = fixtures / "modbus" / "provenance.json"
    provenance = json.loads(path.read_text(encoding="utf-8"))
    rows = {row["file"]: row for row in provenance["fixtures"]}
    first = run_phase2.source_ranges(rows["train.pcap"])[0][0]
    row = rows["holdout.pcap"]
    row["source_sha256"] = rows["train.pcap"]["source_sha256"]
    row["source_ranges"] = [[first, first]]
    path.write_text(json.dumps(provenance), encoding="utf-8")
    with pytest.raises(ValueError, match="Overlapping original frames"):
        run_phase2.load_inputs(run_phase2.MANIFEST)
