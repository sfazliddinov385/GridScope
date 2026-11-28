"""Read the gateway's control settings without sending test traffic or printing identifiers."""
import json
import os
from pathlib import Path
import sys

import httpx

from scripts.ai_copilot import Backend


def control_status(settings):
    dlp = settings.get("dlp") or {}
    return {"dlp_blocking": bool(dlp.get("enabled") and dlp.get("profiles") and dlp.get("action") == "BLOCK"),
            "cache_enabled": (settings.get("cache_ttl") or 0) > 0,
            "rate_limit_enabled": (settings.get("rate_limiting_limit") or 0) > 0
                                  and (settings.get("rate_limiting_interval") or 0) > 0}


def verify():
    backend = Backend("cloudflare")
    account = os.environ["CLOUDFLARE_ACCOUNT_ID"]
    gateway = os.environ["CLOUDFLARE_GATEWAY_ID"]
    url = f"https://api.cloudflare.com/client/v4/accounts/{account}/ai-gateway/gateways/{gateway}"
    with httpx.Client(trust_env=False, follow_redirects=False, timeout=15) as client:
        response = client.get(url, headers={"Authorization": "Bearer " + backend.key})
    if response.status_code != 200:
        return {"status": "unverified", "http_status": response.status_code}
    data = response.json()
    if not data.get("success") or data.get("result", {}).get("id") != gateway:
        return {"status": "unverified"}
    controls = control_status(data["result"])
    return {"status": "verified" if all(controls.values()) else "configuration_incomplete", **controls}


if __name__ == "__main__":
    result = verify()
    Path(sys.argv[1]).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("Gateway controls:", json.dumps(result, sort_keys=True))
