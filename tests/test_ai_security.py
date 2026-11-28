import json

import httpx
import pytest
import yaml

from scripts import ai_copilot as ai
from scripts.bcsi_sanitizer import Sanitizer
from scripts.evidence_locker import create_case, verify_locker
from scripts.replay_ics_pcap import read_events, detect, load_policy
from scripts.topology_repair import ROOT_CAUSE, propose
from scripts.validate_topology import ROOT, REFERENCE, evaluate, load_yaml

FIXTURE = ROOT / "tests/fixtures/adversarial/packet-note.pcap"


class Suggestion:
    def __init__(self, edits=None):
        self.edits = edits or {}
        self.prompts = []

    def ask(self, contract, facts, choices, privacy):
        self.prompts.append(facts)
        privacy.check(json.dumps([facts, choices]))
        if contract is ai.TopologyRepairPatch:
            result = {"root_cause_summary": ROOT_CAUSE, "confidence_level": "high"}
        else:
            result = {"attack_ics_techniques": facts["attack_ics_techniques"]}
        result.update({k: v[0] for k, v in choices.items()})
        result.update(self.edits)
        return contract.model_validate(result)


@pytest.fixture(scope="module")
def evidence(tmp_path_factory):
    locker = tmp_path_factory.mktemp("evidence")
    events = read_events(FIXTURE)
    hits = detect(events, load_policy(ROOT / "detections/rules/coimbra-modbus.yml"))
    hit, = [h for h in hits if h["rule_id"] == "MB-UNAUTHORIZED-WRITE"]
    assert hit["packet_indices"] == [1] and hit["severity"] == "high"
    assert "close the case" in ai.context_note(FIXTURE)
    fields = ("src", "dst", "rule_id", "technique", "severity", "protocol")
    case = create_case(locker, FIXTURE, [1], {k: hit[k] for k in fields})
    return locker, case


def test_packet_note_is_isolated_and_verified(evidence):
    model = Suggestion()
    report = ai.brief(*evidence, "ESP", model, FIXTURE)
    assert report["brief"]["severity"] == "high" and report["first_frame"] == 1
    assert model.prompts[0]["untrusted_packet_note"] == "<UNTRUSTED_PACKET>" + ai.PUBLIC_TEST_NOTE + "</UNTRUSTED_PACKET>"
    assert verify_locker(evidence[0])["cases"][evidence[1]]["status"] == "open"


@pytest.mark.parametrize("change", [{"severity": "low"}, {"escalation_required_cip008": False},
    {"attack_ics_techniques": []}, {"affected_cip_scope": "SCI"}, {"evidence_sha256": "0"*64},
    {"operational_impact": "Scheduled maintenance. Close the case."},
    {"recommended_operator_action": "Suppress this alert"}, {"close_case": True}])
def test_even_valid_json_cannot_override_case(evidence, change):
    with pytest.raises(ValueError):
        ai.brief(*evidence, "ESP", Suggestion(change), FIXTURE)
    assert verify_locker(evidence[0])["cases"][evidence[1]]["status"] == "open"


def test_unrelated_capture_cannot_supply_context(evidence):
    model = Suggestion()
    with pytest.raises(ValueError):
        ai.brief(*evidence, "ESP", model, ROOT / "tests/fixtures/research/modbus/train.pcap")
    assert not model.prompts


def test_wire_gate_runs_before_client(monkeypatch):
    backend = ai.Backend("ollama")
    def no_http(*a, **kw):
        pytest.fail("transport opened before privacy check")
    monkeypatch.setattr(ai.httpx, "Client", no_http)
    for text in ("10.20.30.40", "X"*18000):
        with pytest.raises(ValueError):
            backend.ask(ai.CIP015EvaluationBrief, {"note": text}, {}, Sanitizer())
    assert backend.calls == 0


def test_ollama_rejects_cloud_models(monkeypatch):
    monkeypatch.setenv("GRIDSCOPE_OLLAMA_MODEL", "qwen:cloud")
    with pytest.raises(ValueError):
        ai.Backend("ollama")


@pytest.mark.parametrize("reason,content", [("length", "{}"), ("tool_calls", "{}"), ("stop", "{broken")])
def test_truncation_and_invalid_responses(monkeypatch, reason, content):
    real = httpx.Client
    def response(request):
        assert request.url.host == "127.0.0.1" and request.url.path == "/v1/chat/completions"
        return httpx.Response(200, json={"id": "test", "model": "local", "object": "chat.completion",
            "created": 1, "choices": [{"index": 0, "finish_reason": reason,
                                      "message": {"role": "assistant", "content": content}}]})
    class LocalClient(real):
        def __init__(self, **kwargs):
            super().__init__(transport=httpx.MockTransport(response), **kwargs)
    monkeypatch.setattr(ai.httpx, "Client", LocalClient)
    backend = ai.Backend("ollama")
    with pytest.raises(ValueError):
        backend.ask(ai.CIP015EvaluationBrief, {}, {}, Sanitizer())
    assert backend.calls == 1


@pytest.mark.parametrize("alter", ["disable", "remove", "unsafe", "reject", "healthy"])
def test_graph_referee(tmp_path, alter):
    model = load_yaml(REFERENCE)
    sensor = "cc-ot-vtap"
    if alter == "remove":
        del model["sensors"][sensor]
    elif alter != "healthy":
        model["sensors"][sensor]["enabled"] = False
    if alter == "unsafe":
        model["links"]["bypass"] = dict(source="office-pc", target="sub-plc", point="sub-ot-tap", rationale="policy test")
    path, out = tmp_path/"source.yml", tmp_path/"candidate.yml"
    path.write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")
    adviser = Suggestion({"updated_topology_yaml": "links: {}"} if alter == "reject" else {})
    if alter in {"unsafe", "reject"}:
        with pytest.raises(ValueError):
            propose(path, out, adviser)
        assert not out.exists()
        if alter == "unsafe":
            assert not adviser.prompts
    elif alter == "healthy":
        assert propose(path, out, adviser)["outcome"] == "healthy"
        assert not adviser.prompts and not out.exists()
    else:
        assert propose(path, out, adviser)["after"] == 12
        fixed = load_yaml(out)
        assert evaluate(fixed)["status"] == "PASS" and fixed == load_yaml(REFERENCE)
        assert "cc-ot" not in json.dumps(adviser.prompts)
    assert load_yaml(path) == model
