import json

from scripts import attack_ics_layer as attack
from scripts import build_dashboard_data as dashboard
from scripts.run_phase2 import MANIFEST, benchmark
from scripts.validate_topology import ROOT


def test_navigator_does_not_claim_unobserved_behavior():
    rules = {"A": {"technique": "T0848"}, "B": {"technique": "T1692.001"}}
    captures = [{"id": "benign", "role": "benign", "rule_counts": {"A": 4}},
                {"id": "positive", "role": "positive", "rule_counts": {"B": 2}}]
    layer = attack.navigator_layer(attack.technique_results({"captures": captures}, rules))
    results = {t["techniqueID"]: t for t in layer["techniques"]}
    assert results["T0848"]["score"] == 0
    assert results["T1692.001"]["score"] == 1
    assert results["T1692"] == {"techniqueID": "T1692", "showSubtechniques": True}
    assert "positive (2)" in results["T1692.001"]["comment"]


def test_site_snapshot_tracks_replay_and_topology(tmp_path, monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    # Generate the actual input the default-branch publisher consumes, including its case IDs.
    report = benchmark(MANIFEST, tmp_path / "locker")
    source = tmp_path / "replay.json"
    source.write_text(json.dumps(report), encoding="utf-8")
    site = tmp_path / "site"
    dashboard.build(source, site)
    for name in ("status.json", "attack-ics-layer.json"):
        assert json.loads((site / name).read_text()) == json.loads((ROOT / "docs" / name).read_text())
    data = json.loads((site / "status.json").read_text())
    assert data["replay"]["case_count"] == sum(len(c["cases"]) for c in report["captures"])
    assert set(dashboard.ASSETS).issubset({p.name for p in site.iterdir()})
    assert {p.stem for p in (site / "evidence").iterdir()} == set(dashboard.RECEIPTS)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_SHA", "a" * 40)
    monkeypatch.setenv("GITHUB_RUN_ID", "42")
    dashboard.build(source, site)
    deployed = json.loads((site / "status.json").read_text())
    assert deployed["build"] == {"commit": "a" * 40, "run": "42"}
