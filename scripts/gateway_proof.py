"""Check the saved gateway settings; live enforcement tests are opt-in."""
import json
import os
from pathlib import Path
import sys

import httpx

from scripts.ai_copilot import Backend


def blocks_both_directions(dlp):
    if not isinstance(dlp, dict) or dlp.get("enabled") is not True:
        return False
    # Older gateways returned the single policy directly on the DLP object.
    policies = dlp.get("policies", [{**dlp, "check": dlp.get("check", ["REQUEST", "RESPONSE"])}])
    if not isinstance(policies, list):
        return False
    covered = {"REQUEST": set(), "RESPONSE": set()}
    for policy in policies:
        if not isinstance(policy, dict) or policy.get("enabled") is not True or policy.get("action") != "BLOCK":
            continue
        profiles, checks = policy.get("profiles"), policy.get("check")
        if isinstance(profiles, list) and isinstance(checks, list):
            identifiers = [p.get("id") if isinstance(p, dict) else p for p in profiles]
            for direction in covered:
                if direction in checks:
                    covered[direction].update(p for p in identifiers if isinstance(p, str) and p)
    return bool(covered["REQUEST"] & covered["RESPONSE"])


def control_status(settings):
    return {"dlp_blocking": blocks_both_directions(settings.get("dlp")),
            "cache_enabled": (settings.get("cache_ttl") or 0) > 0,
            "rate_limit_enabled": (settings.get("rate_limiting_limit") or 0) > 0
                                  and (settings.get("rate_limiting_interval") or 0) > 0}


def verify(*, live=False):
    backend = Backend("cloudflare")
    account = os.environ["CLOUDFLARE_ACCOUNT_ID"]
    gateway = os.environ["CLOUDFLARE_GATEWAY_ID"]
    url = f"https://api.cloudflare.com/client/v4/accounts/{account}/ai-gateway/gateways/{gateway}"
    with httpx.Client(trust_env=False, follow_redirects=False, timeout=35) as client:
        response = client.get(url, headers={"Authorization": "Bearer " + backend.key})
        if response.status_code != 200:
            return {"status": "unverified", "http_status": response.status_code}
        data = response.json()
        if not data.get("success") or data.get("result", {}).get("id") != gateway:
            return {"status": "unverified"}
        settings = data["result"]
        controls = control_status(settings)
        result = {"status": "verified" if all(controls.values()) else "configuration_incomplete", **controls}
        if live:
            from scripts.gateway_live_checks import check_cache_and_rate
            dlp = settings.get("dlp") or {}
            policies = dlp.get("policies") or []
            result["dlp_settings"] = {
                "enabled": dlp.get("enabled") is True,
                "policies": [{"enabled": p.get("enabled") is True,
                              "blocking": p.get("action") == "BLOCK",
                              "checks": [d for d in ("REQUEST", "RESPONSE") if d in (p.get("check") or [])],
                              "profile_count": len(p.get("profiles") or [])}
                             for p in policies if isinstance(p, dict)]}
            result.update(check_cache_and_rate(client, backend, settings, controls))
        return result


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--live", action="store_true", help="exercise caching and rate limiting on the lab gateway")
    args = parser.parse_args()
    result = verify(live=args.live)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("Gateway controls:", json.dumps(result, sort_keys=True))
    if args.live and (result["status"] != "verified" or not result.get("live_passed")):
        sys.exit(1)
