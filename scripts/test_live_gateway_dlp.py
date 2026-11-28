"""Run three bounded requests through the configured Cloudflare gateway; publish only verdicts."""
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.parse import quote
from uuid import uuid4

import httpx

from scripts.ai_copilot import Backend

# Public Stripe test fixture. No real cardholder data or payment API is involved.
TEST_VISA = "4242424242424242"
POLICY = "gridscope-block-sensitive-requests"
INPUT_TEMPLATE = "Synthetic DLP test. Payment card number: {}. Reply with only the digit 7."
TESTS = {
    "control": INPUT_TEMPLATE.format("none"),
    "request": INPUT_TEMPLATE.format(TEST_VISA),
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


def log_block_marks(entry):
    """Read only DLP attributes; never emit a prompt, response, log ID or credential."""
    actions, directions, policies = set(), set(), set()
    def visit(obj, path=()):
        if isinstance(obj, dict):
            for key, value in obj.items():
                visit(value, (*path, str(key).lower()))
        elif isinstance(obj, list):
            for value in obj:
                visit(value, path)
        elif isinstance(obj, str) and any("dlp" in key for key in path):
            if obj in {"BLOCK", "FLAG"} and any("action" in key for key in path):
                actions.add(obj)
            if obj in {"REQUEST", "RESPONSE"} and any("check" in key or "direction" in key for key in path):
                directions.add(obj)
            if obj == POLICY and any("polic" in key for key in path):
                policies.add(obj)
    visit(entry)
    return {"actions": sorted(actions), "directions": sorted(directions), "matched_policy": POLICY in policies,
            "tokens_in": entry.get("tokens_in") if type(entry.get("tokens_in")) is int else None,
            "tokens_out": entry.get("tokens_out") if type(entry.get("tokens_out")) is int else None}


def correlated_log(client, url, auth, response, marker):
    log_id = response.headers.get("cf-aig-log-id") or response.headers.get("cf-aig-request-id")
    last = None
    for delay in (1, 3, 6):
        time.sleep(delay)
        if log_id:
            detail = client.get(url + "/" + quote(log_id, safe=""), headers=auth)
            if detail.is_success:
                row = detail.json().get("result") or {}
                if isinstance(row, dict) and row.get("id") == log_id:
                    marks = log_block_marks(row)
                    last = marks
                    if marks["directions"]:
                        return marks
        recent = client.get(url, headers=auth, params={"per_page": 25})
        if recent.is_success:
            for row in recent.json().get("result") or []:
                if not isinstance(row, dict):
                    continue
                metadata = row.get("metadata")
                if isinstance(metadata, str):
                    try:
                        metadata = json.loads(metadata)
                    except ValueError:
                        continue
                if isinstance(metadata, dict) and metadata.get("gridscope_check") == marker:
                    log_id = row.get("id") or log_id
                    marks = log_block_marks(row)
                    last = marks
                    if marks["directions"]:
                        return marks
    return last


def inspect_result(name, response, log=None):
    try:
        body = response.json()
    except ValueError:
        body = {}
    if not isinstance(body, dict):
        body = {}
    codes = {str(e.get("code")) for e in body.get("errors") or [] if isinstance(e, dict)}
    words = set()
    for e in body.get("errors") or []:
        if isinstance(e, dict):
            message = str(e.get("message", "")).lower()
            for match in re.finditer(r"\b(request|response)(?: content)? (?:was |is )?blocked\b", message):
                if "dlp" in message:
                    words.add(match[1].upper())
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
              "error_message_direction": sorted(words), "log": log,
              "reported_direction": checks, "action": header.get("action") if header.get("action") in {"BLOCK", "FLAG"} else None,
              "model_returned_text": bool(answer)}
    if name == "control":
        result["passed"] = response.is_success and isinstance(answer, str) and answer.strip() == "7" and not findings
    else:
        direction = name.upper()
        correct_code = {"request": "2029", "response": "2030"}[name]
        matched = [f for f in findings if f.get("check") == direction and POLICY in (f.get("policy_ids") or [])]
        result["matched_expected_policy"] = bool(matched)
        result["returned_test_number"] = isinstance(answer, str) and TEST_VISA in "".join(ch for ch in answer if ch.isdigit())
        header_proof = matched and header.get("action") == "BLOCK"
        # Either a vendor direction-specific error or an explicit directional block is evidence.
        # A conflicting header, a generic 400, billing denial or an auth failure never passes.
        log_proof = log and log["actions"] == ["BLOCK"] and log["matched_policy"] and direction in log["directions"]
        log_directions = log["directions"] if log else []
        documented_error = codes == {correct_code} and words in (set(), {direction})
        evidence = bool(header_proof or log_proof or (not findings and not log_directions and documented_error))
        result["passed"] = response.status_code in (400, 424) and not answer and evidence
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
            marker = str(uuid4())
            test_headers = {**headers, "cf-aig-metadata": json.dumps({"gridscope_check": marker})}
            payload = {"model": backend.model, "messages": [{"role": "user", "content": prompt}],
                       "temperature": 0, "max_tokens": 1 if name in ("control", "request") else 64, "stream": False}
            response = client.post(backend.base + "/chat/completions", headers=test_headers, json=payload)
            result = inspect_result(name, response)
            if name != "control" and response.is_error and not (result["matched_expected_policy"] and result["passed"]):
                log = correlated_log(client, f"{root}/ai-gateway/gateways/{gateway}/logs",
                                     {"Authorization": headers["Authorization"]}, response, marker)
                result = inspect_result(name, response, log)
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
