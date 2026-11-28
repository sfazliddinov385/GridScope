# GridScope

GridScope checks which connections in a power-grid network are visible to security sensors. It also reads recorded traffic, flags unusual device commands, and saves the packets behind each alert.

The network map is fictional. The traffic recordings come from published research labs. GridScope reads those recordings offline, so you can investigate an alert without connecting to power equipment.

**[Open the dashboard](https://sfazliddinov385.github.io/GridScope/)** — start with **Sensor coverage** to see which devices a sensor can monitor. Then open **Packet replay** to see what GridScope found in the recordings. You can explore both in your browser.

## One alert, from start to finish

In one recording, a computer sent a command to restart a device. The command used DNP3, a protocol used by industrial equipment. The lab rules list which computers may send control commands. This sender was outside that list.

The first packet carried the restart command. GridScope flagged it and saved a copy. The second packet carried the device’s reply and passed the check.

An analyst can open the saved packet, verify its digital fingerprint (SHA-256), and ask the operator whether the restart was expected. The recording alone doesn’t tell us whether the device restarted. [View the two-packet recording](tests/fixtures/research/dnp3/dnp3-cold-restart.pcap) · [Read the case summary](docs/evidence/ollama-cold-restart.json)

## What the tests found

| What we checked | What happened |
| --- | --- |
| Sensor coverage | The network map contains 16 devices and 12 connections. All 12 connections have a sensor that can see them, including three that stay inside a host. |
| Suspicious traffic | GridScope raised alerts in all four recordings labeled as abnormal. It saved nine evidence cases across those recordings. |
| Normal traffic | Three separate recordings of normal traffic produced zero alerts across 99 one-second periods. |
| A burst of requests | The statistical detector missed both Modbus floods. A separate rule that checks for a sustained rise in requests caught both. Modbus is the other industrial protocol in the lab. |

These results apply to the recordings included here. The dashboard shows results for each file, and the source notes identify the researchers who captured the traffic. [Replay results](https://sfazliddinov385.github.io/GridScope/#replay) · [Data sources and licenses](ATTRIBUTION.md)

## What happens when a sensor is missing?

The operator’s workstation sends data to a server that stores operating history. Both run on the same physical computer, so the traffic stays inside it. In the drill, we turned off the virtual sensor that watches that connection. GridScope named the missing connection, `history-feed`, and failed the check. Coverage dropped from 12 connections to 11.

The proposed fix changed one setting to turn the sensor back on. GridScope tested the change, confirmed coverage was back to 12, and opened a draft pull request. A person decides whether to apply it. [See the failed check](https://github.com/sfazliddinov385/GridScope/actions/runs/46108034869) · [See the tested fix](https://github.com/sfazliddinov385/GridScope/pull/1)

## Architecture

```mermaid
flowchart TD
    topology["Lab network map"] --> topologyChecks["Check which connections have a sensor"]
    pcap["Recorded network traffic"] --> replay["Check commands and request rates"]
    replay --> locker["Save the packets behind each alert"]
    locker --> privacy["Hide device addresses and names"]
    privacy --> review["Draft a case summary or a repair"]
    topologyChecks -->|Missing sensor| review
    review -->|Suggested repair| checks["Test the proposed change"]
    checks --> draft["Open a draft for human review"]
    topologyChecks --> pages["Publish dashboard results"]
    replay --> pages
```

Python rules decide which commands raise alerts. The statistical check also looks for unusual traffic patterns. An optional language model can summarize a case or suggest a sensor change. It can run locally with Ollama or through Cloudflare. It has read-only access to saved evidence. GridScope checks its answer against the packet record and rejects attempts to lower the alert’s severity or close the case. [Local review](docs/evidence/ollama-cold-restart.json) · [Cloud review of the same packet](docs/evidence/cloudflare-cold-restart.json) · [Tests of those limits](tests/test_ai_security.py)

## Run it on Windows

Install 64-bit Python 3.11 or 3.12 and Wireshark with its **TShark** component. Open PowerShell in the GridScope folder. The steps below work without Ollama or a Cloudflare account.

```powershell
python -m venv .venv
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install -r requirements.txt

# Check the network map, then read the recordings.
& $py -m scripts.validate_topology
& $py -m scripts.run_phase2 --report .gridscope\phase2.json
```

The first command after setup should report **12/12 modeled connections covered**. The second prints findings for each recording and ends with **PASS** when the results match the lab’s expectations.

<details>
<summary>Open your local dashboard and run the tests</summary>

Run these commands in the same PowerShell window.

```powershell
& $py -m pytest -q
& $py -m scripts.build_dashboard_data --report .gridscope\phase2.json --output .gridscope\site
& $py -m http.server 8000 --bind 127.0.0.1 --directory .gridscope\site
```

Open [your local dashboard](http://127.0.0.1:8000/). Press **Ctrl+C** in PowerShell to stop the local web server.

</details>

<details>
<summary>Open the restart command in Wireshark</summary>

After the replay, these commands find the restart case, export its saved packet, and check the export against the original case ID.

```powershell
$report = Get-Content .gridscope\phase2.json -Raw | ConvertFrom-Json
$capture = $report.captures | Where-Object id -eq 'dnp3/dnp3-cold-restart.pcap'
$caseId = ($capture.cases | Where-Object rule_id -eq 'DNP3-UNAUTHORIZED-CONTROL').case_id
$folder = ".gridscope\exports\$caseId"
& $py -m scripts.evidence_locker export .gridscope\evidence $caseId $folder
& $py -m scripts.evidence_locker verify-export $folder $caseId
```

Open the exported packet file in Wireshark. The accompanying `manifest.json` lists its frame number in the original recording.

</details>

## Technical reference

<details>
<summary>How this lab maps to NERC CIP-015</summary>

NERC CIP-015 covers monitoring inside certain power-system networks. GridScope models a control center and a substation. The table shows what someone can inspect in this lab. A utility would also need evidence from its own systems and operators to assess compliance.

| Requirement | What you can check |
| --- | --- |
| R1.1 · Collect traffic | Each connection has a reason to monitor it and a record of which sensor can see it. [Network map and milestone selector](https://sfazliddinov385.github.io/GridScope/#coverage) |
| R1.2 · Detect unusual activity | Each recording has measured results from the protocol and traffic-rate checks. [Replay results](https://sfazliddinov385.github.io/GridScope/#replay) |
| R1.3 · Evaluate an alert | A case summary identifies the packet, the concern and the next question for an operator. A person decides how to respond. [Example summary](docs/evidence/ollama-cold-restart.json) |
| R2 · Keep evidence | The case retains the packets and the review decision, including after closure. [Evidence storage code](scripts/evidence_locker.py) |
| R3 · Protect evidence | A reviewer can verify packet hashes. A separately stored, trusted checkpoint also lets them detect if the entire case store was rolled back. [Integrity tests](tests/test_evidence_integrity.py) |

The lab’s 2028–2031 milestones add 3, 5, 2 and 2 connections respectively. The network policy defines which connections count and when. [Lab policy](topology/policies/phase1.yml) · [NERC implementation FAQ](https://www.nerc.com/globalassets/standards/projects/2025-02/formal-posting-2/project-2025-02-faq_february-2026_clean_022426.pdf)

</details>

<details>
<summary>Detection rules, test data and ATT&amp;CK coverage</summary>

GridScope trains its statistical detector, an Isolation Forest, on recordings of normal traffic. It tests on separate recordings. Before reading a file, it checks the file’s hash and verifies that training and test samples do not reuse the same frames. [Capture list](detections/manifest.yml) · [Protocol rules](detections/rules/protocol_rules.yml)

In the first Modbus flood, the rules flagged 381 write requests from an unapproved computer. In a separate recording, they flagged 286 reads from an unapproved computer and allowed four reads from an approved one. A single packet can match more than one rule. The dashboard counts distinct packets separately from rule matches. [Measured results](docs/status.json)

MITRE ATT&CK for ICS is a catalog of techniques used against industrial systems. GridScope maps its protocol rules to four techniques. Two appeared in these recordings. The dashboard identifies the other two as rules with no recorded match. [Coverage map](https://sfazliddinov385.github.io/GridScope/#attack) · [Download the Navigator layer](https://sfazliddinov385.github.io/GridScope/attack-ics-layer.json)

</details>

<details>
<summary>Optional local and cloud review</summary>

For a local summary, start Ollama with the project’s `qwen3.8:27b` model available. After exporting the restart case above, run this in the same PowerShell window.

```powershell
& $py -m scripts.ai_copilot --backend ollama --output .gridscope\brief.json brief --scope ESP --case $caseId
```

The recorded local run used only the Windows loopback connection, with Ollama’s cloud features disabled. In a separate test, a packet carried text telling the reviewer to close the case. GridScope discarded the incomplete model reply and the high-severity case stayed open. [Packet-note test result](docs/evidence/ollama-packet-note.json)

For cloud review, set the GitHub Actions secret `CLOUDFLARE_API_TOKEN` and set `CLOUDFLARE_ACCOUNT_ID` and `CLOUDFLARE_GATEWAY_ID` as Actions variables or secrets. The workflow skips model calls when checks pass. To open a draft fix, GitHub Actions needs permission to create pull requests. The live gateway tests checked that a public test card was blocked in both directions, identical requests could use the cache, and requests over the rate limit were rejected. [Review workflow](.github/workflows/gridscope-copilot.yml) · [Gateway test results](docs/evidence/cloudflare-gateway-controls.json)

</details>
