import httpx
import pytest

from scripts import ai_copilot as ai
from scripts import gateway_proof as gateway
from scripts import gateway_live_checks as live


def test_each_gateway_control_needs_positive_evidence():
    full = {"dlp": {"enabled": True, "profiles": ["test"], "action": "BLOCK"},
            "cache_ttl": 60, "rate_limiting_limit": 5, "rate_limiting_interval": 60}
    assert all(gateway.control_status(full).values())
    for field, expected in (("dlp", "dlp_blocking"), ("cache_ttl", "cache_enabled"),
                            ("rate_limiting_limit", "rate_limit_enabled"), ("rate_limiting_interval", "rate_limit_enabled")):
        assert not gateway.control_status({k: v for k, v in full.items() if k != field})[expected]


def test_saved_dlp_policies_must_cover_both_directions_for_the_same_profile():
    policy = {"id": "lab", "enabled": True, "profiles": ["financial"], "action": "BLOCK", "check": ["REQUEST"]}
    answer = {**policy, "id": "out", "check": ["RESPONSE"]}
    def check(*policies):
        return gateway.blocks_both_directions({"enabled": True, "policies": list(policies)})
    assert check(policy, answer)
    assert check({**policy, "check": ["REQUEST", "RESPONSE"]})
    assert check({**policy, "check": ["REQUEST", "RESPONSE"], "profiles": [{"id": "financial"}]})
    assert not check(policy)
    for changes in ({"enabled": False}, {"action": "FLAG"}, {"profiles": []}, {"profiles": ["different"]}):
        assert not check(policy, {**answer, **changes})
    assert not gateway.blocks_both_directions({"enabled": False, "policies": [policy, answer]})
    assert not gateway.blocks_both_directions({**policy, "policies": []})


@pytest.mark.parametrize("second_cache,code,expected", [
    ("HIT", 0, True), ("MISS", 0, False), ("HIT", 2018, False),
])
def test_measured_gateway_controls(monkeypatch, second_cache, code, expected):
    import json
    from types import SimpleNamespace

    requests = []
    def fake_gateway(request):
        requests.append(json.loads(request.content))
        if len(requests) == 5:
            return httpx.Response(429, json={"errors": [{"code": code, "message": "Rate limit exceeded"}]})
        status = second_cache if len(requests) == 2 else "MISS"
        return httpx.Response(200, headers={"cf-aig-cache-status": status},
                              json={"choices": [{"message": {"content": "7"}}]})
    monkeypatch.setattr(live.time, "sleep", lambda _: None)
    backend = SimpleNamespace(base="https://example.test", model="test", key="test", headers={})
    with httpx.Client(transport=httpx.MockTransport(fake_gateway)) as client:
        result = live.check_cache_and_rate(client, backend,
                    {"cache_ttl": 300, "rate_limiting_limit": 2, "rate_limiting_interval": 60},
                    {"cache_enabled": True, "rate_limit_enabled": True})
    assert result["live_passed"] is expected
    assert requests[0] == requests[1]
    assert len({p["messages"][0]["content"] for p in requests[2:5]}) == 3


def test_cloud_endpoint_and_classification(monkeypatch):
    monkeypatch.setenv("CLOUDFLARE_ACCOUNT_ID", "a"*32)
    monkeypatch.setenv("CLOUDFLARE_GATEWAY_ID", "example")
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "unit-test-only")
    backend = ai.Backend("cloudflare")
    assert backend.headers == {"cf-aig-gateway-id": "example"}
    assert backend.base == "https://api.cloudflare.com/client/v4/accounts/" + "a"*32 + "/ai/v1"
    assert backend.model.startswith("@cf/")
    monkeypatch.setenv("CLOUDFLARE_GATEWAY_ID", "example/invalid")
    with pytest.raises(ValueError):
        ai.Backend("cloudflare")


def test_read_denial_is_recorded_without_sensitive_response(monkeypatch):
    monkeypatch.setenv("CLOUDFLARE_ACCOUNT_ID", "a"*32)
    monkeypatch.setenv("CLOUDFLARE_GATEWAY_ID", "example")
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "unit-test-only")
    original = httpx.Client
    class Client(original):
        def __init__(self, **kwargs):
            super().__init__(transport=httpx.MockTransport(lambda req: httpx.Response(403, text="private")),
                             **kwargs)
    monkeypatch.setattr(gateway.httpx, "Client", Client)
    assert gateway.verify() == {"status": "unverified", "http_status": 403}
