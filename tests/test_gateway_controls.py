import httpx
import pytest

from scripts import ai_copilot as ai
from scripts import gateway_proof as gateway


def test_each_gateway_control_needs_positive_evidence():
    full = {"dlp": {"enabled": True, "profiles": ["test"], "action": "BLOCK"},
            "cache_ttl": 60, "rate_limiting_limit": 5, "rate_limiting_interval": 60}
    assert all(gateway.control_status(full).values())
    for field, expected in (("dlp", "dlp_blocking"), ("cache_ttl", "cache_enabled"),
                            ("rate_limiting_limit", "rate_limit_enabled"), ("rate_limiting_interval", "rate_limit_enabled")):
        assert not gateway.control_status({k: v for k, v in full.items() if k != field})[expected]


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
