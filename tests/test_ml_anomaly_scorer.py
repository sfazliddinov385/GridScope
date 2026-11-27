"""Numerical unit tests. Production replay and acceptance use captured packets."""
from copy import deepcopy

import pytest
from sklearn.ensemble import IsolationForest

from scripts.ml_anomaly_scorer import FEATURE_NAMES, confirm_sustained_windows, fit_baseline, score_capture


def event(at, frame, protocol="modbus", direction="request"):
    return {"packet_index": frame, "packet_indices": [frame], "timestamp": float(at),
            "protocol": protocol, "src": "fixture-a", "dst": "fixture-b",
            "direction": direction, "function": 3 if protocol == "modbus" else 1}


def example_series(start, n=40, protocol="modbus", *, constant=False):
    # Exact binary fractions preserve feature values when the series shifts in time.
    series = []
    for sec in range(n):
        count = 2 if constant else 2 + sec % 4
        for offset in range(count):
            frame = len(series) + 1
            direction = "response" if offset % 2 else "request"
            series.append(event(start + sec + offset / 16, frame, protocol, direction))
    series.append(event(start + n, len(series) + 1, protocol))
    return series


@pytest.fixture(scope="module")
def baseline():
    return fit_baseline({"normal-train": example_series(100)}, protocol="modbus")


def test_seeded_forest_and_threshold_are_reproducible(baseline):
    second = fit_baseline({"normal-train": list(reversed(example_series(100)))}, protocol="modbus")
    assert isinstance(baseline.forest, IsolationForest)
    assert baseline.training_windows == second.training_windows == 40
    assert baseline.threshold == second.threshold
    test = example_series(900)
    rows = score_capture(baseline, test, capture_id="held-out")
    assert rows == score_capture(second, test, capture_id="held-out")
    assert len(rows) == 40
    assert all(w["anomalous"] == (w["score"] > baseline.threshold) for w in rows)
    assert all(w["threshold"] == baseline.threshold for w in rows)


def test_edge_windows_evidence_frames_and_protocol_filter(baseline):
    rows = [event(201.75, 1), event(202.0, 3), event(202.5, 6, direction="response"),
            event(202.7, 7, protocol="dnp3"), event(203.0, 8), event(204.1, 9)]
    rows[1]["packet_indices"] = [2, 3]
    windows = score_capture(baseline, list(reversed(rows)), capture_id="edge-test")
    assert [w["start_time"] for w in windows] == [202, 203]
    assert [w["end_time"] for w in windows] == [203, 204]
    assert [w["packet_indices"] for w in windows] == [[2, 3, 6], [8]]
    assert tuple(windows[0]["features"]) == FEATURE_NAMES
    assert windows[0]["features"]["messages_per_second"] == 2
    assert windows[0]["features"]["requests_per_second"] == 1
    assert windows[0]["features"]["mean_interarrival_ms"] == 500
    assert windows[0]["features"]["read_fraction"] == 1


def test_two_second_scale_and_dnp3_features():
    model = fit_baseline({"dn-train": example_series(100, 48, "dnp3")}, protocol="dnp3", window_seconds=2)
    windows = score_capture(model, example_series(600, 4, "dnp3"), capture_id="dn-held")
    assert model.training_windows == 24
    assert [w["start_time"] for w in windows] == [600, 602]
    assert windows[0]["features"]["read_fraction"] == 1
    assert windows[0]["features"]["messages_per_second"] == 2.5


def test_train_and_score_ids_and_event_overlap_are_rejected(baseline):
    rows = example_series(100)
    with pytest.raises(ValueError, match="ID was used for training"):
        score_capture(baseline, [], capture_id="normal-train")
    partial = deepcopy(rows[10:14])
    for n, row in enumerate(partial, start=1):
        row.update(packet_index=n, packet_indices=[n])
    with pytest.raises(ValueError, match="events used for training"):
        score_capture(baseline, partial, capture_id="renamed-overlap")
    with pytest.raises(ValueError, match="overlapping training"):
        fit_baseline({"a": rows, "b": rows}, protocol="modbus")


def test_no_data_or_partial_time_is_not_classified(baseline):
    assert score_capture(baseline, [], capture_id="empty") == []
    assert score_capture(baseline, [event(200.3, 1), event(200.5, 2)], capture_id="short") == []
    assert score_capture(baseline, example_series(700, protocol="dnp3"), capture_id="dnp") == []


def test_fit_requires_enough_benign_windows():
    with pytest.raises(ValueError, match="at least 16"):
        fit_baseline({"short": example_series(200, 15)}, protocol="modbus")
    with pytest.raises(ValueError, match="no complete nonempty"):
        fit_baseline({"wrong": example_series(200, protocol="dnp3")}, protocol="modbus")


def test_sustained_confirmation_preserves_isolated_flags_and_detects_final_pair():
    def row(start, flag, capture_id="capture", *, protocol="modbus"):
        return {"start_time": start, "end_time": start + 1, "capture_id": capture_id,
                "protocol": protocol, "anomalous": flag, "packet_indices": [start, start + 1]}
    raw = [row(1, True), row(3, True), row(4, False), row(5, True),
           row(6, True, "other"), row(7, True, "other", protocol="dnp3"),
           row(8, True, "other", protocol="dnp3")]
    marked = confirm_sustained_windows(raw)
    assert [w["confirmed"] for w in marked] == [False, False, False, False, False, False, True]
    assert marked[-1]["confirmation_packet_indices"] == [7, 8, 9]
    assert all(w["confirmation_packet_indices"] == [] for w in marked[:-1])
    assert [w["anomalous"] for w in marked] == [w["anomalous"] for w in raw]
    assert all("confirmed" not in w for w in raw)

def test_rate_rule_is_independent_of_forest_on_flat_training():
    model = fit_baseline({"steady": example_series(100, constant=True)}, protocol="modbus")
    assert model.request_rate_limit == 2.0
    raw = []
    # Requests/s by second: 3, 2 (at limit), 3, 3 (new peer), gap, 3, 3, 3.
    for start, count, peer in [(600, 3, "a"), (601, 2, "a"), (602, 3, "a"), (603, 3, "b"),
                               (605, 3, "b"), (606, 3, "b"), (607, 3, "b")]:
        for offset in range(count):
            e = event(start + offset / 16, len(raw) + 1)
            e["src"] = peer
            raw.append(e)
        raw.append(event(start + 0.5, len(raw) + 1, direction="response"))
    raw.append(event(608, len(raw) + 1))
    windows = confirm_sustained_windows(score_capture(model, raw, capture_id="separate"))
    assert [w["rate_outlier"] for w in windows] == [True, False, True, True, True, True, True]
    assert [w["rate_confirmed"] for w in windows] == [False, False, False, False, False, True, True]
    assert not any(w["anomalous"] or w["confirmed"] for w in windows)
    assert all(w["request_rate_limit"] == 2.0 for w in windows)
    assert windows[-1]["rate_confirmation_packet_indices"] == [
        e["packet_index"] for e in raw if 606 <= e["timestamp"] < 608 and e["direction"] == "request"]


def test_rate_rule_checks_each_requesting_pair_separately():
    model = fit_baseline({"steady": example_series(100, constant=True)}, protocol="modbus")
    raw = []
    for start in (400, 401):
        for offset, peer in enumerate(("a", "a", "b", "b")):
            e = event(start + offset / 16, len(raw) + 1)
            e["src"] = peer
            raw.append(e)
    raw.append(event(402, len(raw) + 1))
    windows = confirm_sustained_windows(score_capture(model, raw, capture_id="two-peers"))
    assert all(w["features"]["requests_per_second"] == 4 for w in windows)
    assert not any(w["rate_outlier"] or w["rate_confirmed"] for w in windows)