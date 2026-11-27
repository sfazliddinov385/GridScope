"""Fit and evaluate a protocol-specific polling baseline on decoded PCAP events.

Use separately labeled benign captures for fitting. Only nonempty, fully bounded
time windows are eligible. Silence and the two partial capture edges provide no
classification evidence. A seeded IsolationForest and a separate sustained
request-rate rule score polling behavior. Packet-level command policy is checked independently.
"""
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import math

import numpy as np
from sklearn.ensemble import IsolationForest


FEATURE_NAMES = (
    "messages_per_second",
    "requests_per_second",
    "unique_peer_pairs",
    "unique_request_functions",
    "read_fraction",
    "write_or_control_fraction",
    "mean_interarrival_ms",
    "interarrival_std_ms",
)
READS = {"modbus": {1, 2, 3, 4}, "dnp3": {1}}
WRITES = {"modbus": {5, 6, 15, 16, 22, 23}, "dnp3": {2, 3, 4, 5, 6}}
MIN_TRAIN_WINDOWS = 16
TRAIN_SCORE_QUANTILE = 0.99


@dataclass(frozen=True)
class Baseline:
    protocol: str
    window_seconds: int
    training_ids: tuple[str, ...]
    training_windows: int
    threshold: float
    request_rate_limit: float
    forest: IsolationForest = field(repr=False)
    training_events: frozenset = field(repr=False)


def _protocol_events(events, protocol):
    selected = [e for e in events if e["protocol"] == protocol]
    if any(not math.isfinite(e["timestamp"]) for e in selected):
        raise ValueError("decoded event contains a non-finite timestamp")
    return sorted(selected, key=lambda e: e["timestamp"])


def _fingerprints(events):
    # Packet numbers are slice-relative, so renaming or re-slicing a capture
    # cannot defeat the overlap check just by renumbering its frames.
    return {(e["timestamp"], e["src"], e["dst"], e["direction"], e["function"]) for e in events}


def _features(events, protocol, seconds):
    requests = [e for e in events if e["direction"] == "request"]
    request_count = len(requests)
    peers = {tuple(sorted((e["src"], e["dst"]))) for e in events}
    functions = [e["function"] for e in requests]
    gaps_ms = np.diff([e["timestamp"] for e in events]) * 1000
    return (
        len(events) / seconds,
        request_count / seconds,
        len(peers),
        len(set(functions)),
        sum(f in READS[protocol] for f in functions) / max(1, request_count),
        sum(f in WRITES[protocol] for f in functions) / max(1, request_count),
        float(gaps_ms.mean()) if gaps_ms.size else 0.0,
        float(gaps_ms.std()) if gaps_ms.size else 0.0,
    )


def _request_streams(events, seconds):
    streams = defaultdict(list)
    for event in events:
        if event["direction"] == "request":
            streams[(event["src"], event["dst"])].append(event)
    return [
        {"src": src, "dst": dst, "requests_per_second": len(rows) / seconds,
         "packet_indices": sorted({idx for row in rows for idx in row["packet_indices"]})}
        for (src, dst), rows in sorted(streams.items())
    ]


def _windows(events, protocol, seconds):
    if not events:
        return []
    first_full = math.ceil(events[0]["timestamp"] / seconds)
    stop = math.floor(events[-1]["timestamp"] / seconds)
    buckets = defaultdict(list)
    for event in events:
        bucket = math.floor(event["timestamp"] / seconds)
        if first_full <= bucket < stop:
            buckets[bucket].append(event)
    windows = []
    for bucket, rows in buckets.items():
        frames = {frame for event in rows for frame in event["packet_indices"]}
        windows.append({
            "start_time": bucket * seconds,
            "end_time": (bucket + 1) * seconds,
            "protocol": protocol,
            "packet_indices": sorted(frames),
            "request_streams": _request_streams(rows, seconds),
            "features": dict(zip(FEATURE_NAMES, _features(rows, protocol, seconds), strict=True)),
        })
    return windows


def _matrix(windows):
    return np.array([[w["features"][key] for key in FEATURE_NAMES] for w in windows], dtype=float)


def fit_baseline(captures: Mapping[str, Sequence[dict]], *, protocol: str, window_seconds: int = 1) -> Baseline:
    """Train on disjoint benign captures only. A capture ID is its manifest ID."""
    if protocol not in READS:
        raise ValueError(f"unsupported baseline protocol: {protocol!r}")
    if type(window_seconds) is not int or window_seconds < 1:
        raise ValueError("window_seconds must be a positive integer")
    if not captures or any(not isinstance(key, str) or not key.strip() for key in captures):
        raise ValueError("training requires nonempty capture IDs")

    windows = []
    fingerprints = set()
    for capture_id in sorted(captures):
        events = _protocol_events(captures[capture_id], protocol)
        keys = _fingerprints(events)
        if not fingerprints.isdisjoint(keys):
            raise ValueError(f"{capture_id}: overlapping training capture data")
        fingerprints.update(keys)
        captured = _windows(events, protocol, window_seconds)
        if not captured:
            raise ValueError(f"{capture_id}: no complete nonempty {protocol} training windows")
        windows.extend(captured)
    if len(windows) < MIN_TRAIN_WINDOWS:
        raise ValueError(f"{protocol} baseline needs at least {MIN_TRAIN_WINDOWS} complete nonempty "
                         f"training windows, found {len(windows)}")
    matrix = _matrix(windows)
    # A constant baseline still supplies a request-rate limit. Its isolation
    # trees have no split points and therefore cannot distinguish new samples.
    request_rate_limit = 2.0 * max(w["features"]["requests_per_second"] for w in windows)
    forest = IsolationForest(n_estimators=128, random_state=42, n_jobs=1, contamination="auto")
    forest.fit(matrix)
    # Freeze the threshold before reading any evaluation capture. Higher scores
    # mean more unusual windows. Ties at the threshold remain normal.
    threshold = float(np.quantile(-forest.score_samples(matrix), TRAIN_SCORE_QUANTILE))
    return Baseline(protocol, window_seconds, tuple(sorted(captures)), len(windows),
                    threshold, request_rate_limit, forest, frozenset(fingerprints))


def score_capture(model: Baseline, events: Sequence[dict], *, capture_id: str) -> list[dict]:
    """Return all scored windows, including normal windows, with one-based evidence frames."""
    if not isinstance(capture_id, str) or not capture_id.strip():
        raise ValueError("evaluation requires a nonempty capture ID")
    if capture_id in model.training_ids:
        raise ValueError(f"{capture_id}: evaluation capture ID was used for training")
    selected = _protocol_events(events, model.protocol)
    if not model.training_events.isdisjoint(_fingerprints(selected)):
        raise ValueError(f"{capture_id}: evaluation contains events used for training")
    windows = _windows(selected, model.protocol, model.window_seconds)
    if windows:
        scores = -model.forest.score_samples(_matrix(windows))
        for window, score in zip(windows, scores, strict=True):
            streams = window.pop("request_streams")
            outliers = [s for s in streams if s["requests_per_second"] > model.request_rate_limit]
            window.update(capture_id=capture_id, score=float(score), threshold=model.threshold,
                          anomalous=bool(score > model.threshold), request_rate_limit=model.request_rate_limit,
                          rate_outlier=bool(outliers), rate_outlier_streams=outliers)
    return windows


def confirm_sustained_windows(windows: Sequence[dict]) -> list[dict]:
    """Confirm consecutive forest outliers or a sustained rate excess on the same peer pair.

    Ordered rows come from score_capture. Each confirmed row includes the frames
    that support its two-window decision. An empty time bucket breaks adjacency.
    """
    annotated = []
    previous = None
    for row in windows:
        adjacent = (
            previous is not None
            and row["capture_id"] == previous["capture_id"]
            and row["protocol"] == previous["protocol"]
            and row["start_time"] == previous["end_time"]
        )
        confirmed = bool(adjacent and row["anomalous"] and previous["anomalous"])
        evidence = sorted(set(previous["packet_indices"]) | set(row["packet_indices"])) if confirmed else []
        rate_evidence = set()
        if adjacent:
            prior = {(s["src"], s["dst"]): s for s in previous.get("rate_outlier_streams", [])}
            for stream in row.get("rate_outlier_streams", []):
                key = (stream["src"], stream["dst"])
                if key in prior:
                    rate_evidence.update(prior[key]["packet_indices"])
                    rate_evidence.update(stream["packet_indices"])
        annotated.append({**row, "confirmed": confirmed, "confirmation_packet_indices": evidence,
                          "rate_confirmed": bool(rate_evidence),
                          "rate_confirmation_packet_indices": sorted(rate_evidence)})
        previous = row
    return annotated