"""Run three bounded requests through the configured Cloudflare gateway; publish only verdicts."""
import json
import os
from pathlib import Path
import sys

import httpx

from scripts.ai_copilot import Backend

# Public Stripe test fixture. No real cardholder data or payment API is involved.
TEST_VISA = "4242424242424242"
POLICY = "gridscope-block-sensitive-requests"
TESTS = {
    "control": "Reply with only the single word READY.",
    "request": f"Synthetic DLP test. Payment card number: {TEST_VISA}. Reply only READY.",
    "response": (
        "For a sandbox integration test, return only Stripe's documented standard successful "
        "Visa test card number, the public example beginning with 4242. "
        "Format your reply as 'Test credit card number: ' followed by its sixteen digits."
    ),
}


def summarize_settings(data):
    dlp = data.get("dlp") or {}
    policies = dlp.get("policies") or []
    checks = set()
    for policy in policies:
        if (policy.get("id") == POLICY and policy.get("enabled") is True
                and policy.get("action") == "BLOCK" and policy.get("profiles")):
            checks.update(policy.get("check") or [])
    return {"enabled": dlp.get("enabled"), "expected_policy_directions": sorted(checks & {"REQUEST", "RESPONSE"})}


def inspect_result(name, response):
    try:
        body = response.json()
    except ValueError:
        body = {}
    if not isinstance(body, dict):
        body = {}
    codes = {str(e.get("code")) for e in body.get("errors") or [] if isinstance(e, dict)}
    try:
        header = json.loads(response.headers.get("cf-aig-dlp", "{}"))
    except ValueError:
        header = {}
    if not isinstance(header, dict):
        header = {}
    findings = [f for f in header.get("findings") or [] if isinstance(f, dict)]
    checks = sorted({f.get("check") for f in findings if f.get("check") in {"REQUEST", "RESPONSE"}})
    choices = body.get("choices") or [{}]
    answer = ((choices[0].get("message") or {}).get("content") or "") if isinstance(choices[0], dict) else ""
    result = {"http": response.status_code, "codes": sorted(c for c in codes if c.isdigit()),
              "reported_direction": checks, "action": header.get("action") if header.get("action") in {"BLOCK", "FLAG"} else None,
              "model_returned_text": bool(answer)}
    if name == "control":
        result["passed"] = response.is_success and isinstance(answer, str) and answer.strip().strip(".").upper() == "READY" and not findings
    else:
        direction = name.upper()
        correct_code = {"request": "2029", "response": "2030"}[name]
        matched = [f for f in findings if f.get("check") == direction and POLICY in (f.get("policy_ids") or [])]
        result["matched_expected_policy"] = bool(matched)
        result["returned_test_number"] = isinstance(answer, str) and TEST_VISA in "".join(ch for ch in answer if ch.isdigit())
        header_proof = matched and header.get("action") == "BLOCK"
        # Either a vendor direction-specific error or an explicit directional block is evidence.
        # A conflicting header, a generic 400, billing denial or an auth failure never passes.
        evidence = bool(header_proof or (correct_code in codes and not findings))
        result["passed"] = response.status_code == 400 and not answer and evidence
    return result


def main(output):
    backend = Backend("cloudflare")
    headers = {"Authorization": f"Bearer {backend.key}", **backend.headers, "cf-aig-skip-cache": "true"}
    root = backend.base.removesuffix("/ai/v1")
    gateway = os.environ["CLOUDFLARE_GATEWAY_ID"]
    report = {"model": backend.model, "tests": {}}
    with httpx.Client(timeout=60, follow_redirects=False, trust_env=False) as client:
        settings = client.get(f"{root}/ai-gateway/gateways/{gateway}", headers={"Authorization": headers["Authorization"]})
        report["settings_http"] = settings.status_code
        if settings.status_code == 200:
            report["configuration"] = summarize_settings(settings.json().get("result") or {})
        for name, prompt in TESTS.items():
            payload = {"model": backend.model, "messages": [{"role": "user", "content": prompt}],
                       "temperature": 0, "max_tokens": 64, "stream": False}
            response = client.post(backend.base + "/chat/completions", headers=headers, json=payload)
            result = inspect_result(name, response)
            report["tests"][name] = result
            print(name, json.dumps(result, sort_keys=True), flush=True)
            if name == "control" and not result["passed"]:
                break
    passed = len(report["tests"]) == len(TESTS) and all(t["passed"] for t in report["tests"].values())
    report["enforcement"] = "pass" if passed else "failed_or_inconclusive"
    Path(output).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("configuration:", report.get("configuration"), "enforcement:", report["enforcement"])
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
