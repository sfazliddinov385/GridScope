"""Exercise the lab gateway's default cache and rate limit with one-token replies."""
import time
from uuid import uuid4


def probe(client, backend, marker):
    reply = client.post(
        backend.base + "/chat/completions",
        headers={"Authorization": "Bearer " + backend.key, **backend.headers},
        json={"model": backend.model, "temperature": 0, "max_tokens": 1, "stream": False,
              "messages": [{"role": "user", "content": f"Lab check {marker}. Reply with only the digit 7."}]},
    )
    try:
        data = reply.json()
    except ValueError:
        data = {}
    if not isinstance(data, dict):
        data = {}
    choices = data.get("choices") or []
    valid = bool(choices and (choices[0].get("message", {}).get("content") or "").strip() == "7")
    errors = data.get("errors") or [data.get("error")]
    errors = [error for error in errors if isinstance(error, dict)]
    message = " ".join(str(error.get("message", "")).lower() for error in errors)
    codes = [str(error.get("code")) for error in errors if str(error.get("code")).isdigit()]
    unrelated = any(word in message for word in ("billing", "quota", "upstream", "provider", "neurons", "capacity"))
    cache = reply.headers.get("cf-aig-cache-status", "").upper()
    return {"http": reply.status_code, "valid_reply": valid,
            "cache": cache if cache in {"MISS", "HIT", "BYPASS", "EXPIRED"} else None,
            "error_codes": codes,
            "rate_error": reply.status_code == 429 and "2018" not in codes and not unrelated
                          and ("rate limit" in message or "too many requests" in message)}


def check_cache_and_rate(client, backend, settings, controls):
    limit = settings.get("rate_limiting_limit") or 0
    window = settings.get("rate_limiting_interval") or 0
    ttl = settings.get("cache_ttl") or 0
    report = {"cache_ttl_seconds": ttl, "rate_limit": limit, "rate_window_seconds": window,
              "cache_probes": [], "rate_probes": [], "live_passed": False}
    if not controls["cache_enabled"] or not controls["rate_limit_enabled"]:
        report["outcome"] = "gateway defaults are disabled"
        return report
    # Keep this interactive verification within the manual workflow's traffic and time budget.
    if limit > 20 or window > 120:
        report["outcome"] = "configured threshold exceeds the live probe budget"
        return report
    marker = uuid4().hex
    if limit == 1 and ttl <= window + 2:
        report["outcome"] = "the cache expires within the single-request rate window"
        return report

    first = probe(client, backend, marker)
    if limit == 1 or first["http"] == 429:
        time.sleep(window + 2)
    if first["http"] == 429:
        first = probe(client, backend, marker)
        if limit == 1:
            time.sleep(window + 2)
    cache_probes = report["cache_probes"]
    cache_probes.append(first)
    # Allow the initial cache write to become visible before repeating the identical body.
    for delay in (2, 5, 9)[:max(1, limit - 1)]:
        time.sleep(delay)
        repeat = probe(client, backend, marker)
        cache_probes.append(repeat)
        if repeat["http"] != 200 or repeat["cache"] == "HIT":
            break
    cache_ok = (all(p["http"] == 200 and p["valid_reply"] for p in cache_probes)
                and first["cache"] == "MISS" and cache_probes[-1]["cache"] == "HIT")
    # Start the rate probe with an empty window; each body is unique.
    time.sleep(window + 2)
    if settings.get("rate_limiting_technique") == "fixed" and time.time() % window > window / 2:
        time.sleep(window - (time.time() % window) + 1)
    start = time.monotonic()
    for index in range(limit + 1):
        result = probe(client, backend, f"{marker}-{index}")
        report["rate_probes"].append(result)
        if result["http"] != 200 or not result["valid_reply"]:
            break
    elapsed = time.monotonic() - start
    report["rate_probe_seconds"] = round(elapsed, 2)
    probes = report["rate_probes"]
    at_threshold = (elapsed < window and len(probes) == limit + 1
                    and all(p["http"] == 200 and p["valid_reply"] for p in probes[:-1])
                    and probes[-1]["rate_error"])
    if at_threshold:
        time.sleep(window + 2)
        recovered = probe(client, backend, f"{marker}-recovery")
        report["after_window"] = recovered
        report["live_passed"] = cache_ok and recovered["http"] == 200 and recovered["valid_reply"]
    return report
