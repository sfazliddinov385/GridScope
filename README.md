# GridScope

GridScope helps an OT analyst answer two questions. Which internal connections can our sensors see? Which packets support an alert? It checks a fictional power-grid topology, replays genuine Modbus and DNP3 research captures, and records the frames behind each finding. An advisory copilot can write a triage brief or propose a sensor repair for human review.

**[Open the monitoring dashboard](https://sfazliddinov385.github.io/GridScope/)** · [Download the ATT&CK for ICS layer](https://sfazliddinov385.github.io/GridScope/attack-ics-layer.json) · [Explore the repair drill](https://github.com/sfazliddinov385/GridScope/pull/1)

The reference network has **12 of 12** declared feeds covered. The replay detected **four of four** labeled captures and produced **zero alerts** on three held-out benign captures spanning 99 scored windows. Nine evidence cases preserve the matching frames. The Isolation Forest missed both Modbus floods. A separate sustained-rate rule detected both. These measurements describe the included research samples.

## Architecture

```mermaid
flowchart TD
    topology["Modeled assets, feeds and sensors"] --> topologyChecks["Topology and segmentation checks"]
    pcap["Published Modbus and DNP3 captures"] --> replay["Protocol rules and behavioral baseline"]
    replay --> locker["Packet evidence and SHA-256 manifests"]
    locker --> privacy["Local privacy check"]
    privacy --> ai["Ollama or Cloudflare advisory review"]
    topologyChecks -->|Blind spot| ai
    ai -->|Proposed repair| referee["Graph referee and replay tests"]
    referee --> draft["Draft pull request for human review"]
    topologyChecks --> pages["Validated GitHub Pages dashboard"]
    replay --> pages
```

In the sensor-loss drill, disabling a virtual tap hid the HMI-to-historian connection. The original check failed at 11 of 12 covered feeds. Cloudflare proposed a one-flag change. The referee reran coverage, segmentation, replay and tests in a clean worktree before opening the draft repair. [Original failed run](https://github.com/sfazliddinov385/GridScope/actions/runs/46108034869) · [Successful repair validation](https://github.com/sfazliddinov385/GridScope/actions/runs/46108092714) · [Draft PR](https://github.com/sfazliddinov385/GridScope/pull/1)

## CIP-015 evidence matrix

| Requirement | What the lab measures or records | Evidence |
| --- | --- | --- |
| R1.1 · Collection | A rationale for each modeled feed and a physical, virtual or host observation point that can see it | [Sensor coverage by milestone](https://sfazliddinov385.github.io/GridScope/#coverage) |
| R1.2 · Detection | Protocol rules, a learned polling baseline and a sustained-rate rule evaluated on separate training and held-out PCAPs | [Replay results](https://sfazliddinov385.github.io/GridScope/#replay) |
| R1.3 · Evaluation | A structured advisory brief ties severity, escalation review and the recommended action to an evidence hash. An operator decides the disposition. | [Verified offline brief](docs/evidence/ollama-cold-restart.json) |
| R2 · Retention | Each detected case retains packet slices and its evaluation state. The example locker retains evidence after case closure. | [Evidence locker](scripts/evidence_locker.py) |
| R3 · Protection | The offline verifier checks packet hashes and detects changes to a locker against a separately retained trusted checkpoint. Production access controls and checkpoint custody are outside this lab. | [Integrity tests](tests/test_evidence_integrity.py) |

## Local quickstart

On Windows, install 64-bit Python 3.11 or 3.12 and Wireshark with TShark. From the repository root, run these in PowerShell.

```powershell
python -m venv .venv
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install -r requirements.txt
& $py -m scripts.validate_topology
& $py -m scripts.run_phase2 --report .gridscope\phase2.json
& $py -m pytest -q
& $py -m scripts.build_dashboard_data --report .gridscope\phase2.json --output .gridscope\site
& $py -m http.server 8000 --bind 127.0.0.1 --directory .gridscope\site
```

Open [the local dashboard](http://127.0.0.1:8000/). The topology, replay, tests and dashboard build run without model credentials. A passing push to `main` builds the public site from that same run's measurements. Its status JSON includes the source commit. The ATT&CK layer scores a technique only when a configured protocol rule matches a labeled positive capture. [Publishing workflow](.github/workflows/gridscope-ci.yml) · [Capture attribution](ATTRIBUTION.md)

## Review a finding with the copilot

Phase 3 starts with a verified evidence case. Python checks the stored packet digest and detector policy. The copilot returns a short JSON brief with the affected lab scope, evidence hash, ATT&CK technique, severity, possible operational impact, an operator action and a flag for human escalation review. A high-severity lab alert triggers review under the example policy. A human determines incident reportability and any operational response.

The [local DNP3 example](docs/evidence/ollama-cold-restart.json) records one completed inference using Qwen on Windows. It links the unauthorized control on frame 1 to the actual evidence digest. The client restricts local requests to the loopback chat endpoint and disables proxy discovery and redirects. The recorded run used Ollama with cloud features disabled.

After running the Phase 2 replay below, use PowerShell with the local Ollama server running:

```powershell
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install -r requirements.txt
& $py -m scripts.ai_copilot --backend ollama --output .gridscope\brief.json brief --scope ESP --case 69ad6c1b5d388b643fa6c6fb80cb07194ffeb2e731a02c739b6580794ce2e3a0
```

The scope is an analyst-supplied lab classification. The prompts contain selected detector facts and locally reversible aliases. A separate data field carries an opaque alias for optional packet notes. One exact, public test sentence passes through verbatim so the model actually sees the instruction to close the case. Schema validation, evidence matching and a list of reviewed operator actions reject a downgraded alert, altered hash, invented technique or instruction to close the case. The copilot has read-only access to evidence.

Run `python -m scripts.check_packet_note --output .gridscope/injection.json` in the project environment to repeat the [local packet-note exercise](docs/evidence/ollama-packet-note.json). The receipt records the actual finish reason and the independently verified case state. A token-limit rejection shows that incomplete output was discarded. The adversarial tests separately submit complete, valid JSON suggestions that attempt to lower severity, replace a hash or tell an operator to close the case.

### Cloud checks and draft repairs

The [advisory workflow](.github/workflows/gridscope-copilot.yml) skips successful checks. On a failed push to the default branch or the designated exercise branch, it rechecks the failure against trusted code. For a missing sensor it requests a bounded change to the sensor section. Python checks the full candidate for coverage and segmentation, then runs the tests and packet benchmark in a clean worktree. The workflow opens a draft pull request against the branch that failed. Review and merge are manual. A failing replay with a retained case can produce an advisory brief. The exercise uses the public cold-restart case to demonstrate cloud triage alongside a real modeled blind spot.

Cloud setup uses the Actions secret `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` and `CLOUDFLARE_GATEWAY_ID` as Actions variables or secrets. Requests use a Cloudflare-hosted Workers AI model at temperature zero. Each call has an input ceiling and an output budget. A truncated or invalid answer fails closed. The gateway settings receipt records whether the API confirmed blocking DLP, caching and rate limiting. Reading those settings requires AI Gateway Read in addition to inference access. An unavailable setting is reported explicitly. Automatic draft creation requires the repository's Actions setting allowing GitHub Actions to create pull requests.

The [recorded drill](https://github.com/sfazliddinov385/GridScope/actions/runs/46108034869) disabled the tap on the control-center virtual switch. The historian feed lost coverage. Cloudflare produced a [cold-restart brief](docs/evidence/cloudflare-cold-restart.json) and a [repair receipt](docs/evidence/cloudflare-sensor-repair.json). The [referee run](https://github.com/sfazliddinov385/GridScope/actions/runs/46108092714/job/140865268875) restored 12 of 12 monitored connections and passed all 136 tests present during the drill. The [candidate commit](https://github.com/sfazliddinov385/GridScope/commit/443a9755ee2b37f82d88767578e82aba1559a766) changed one sensor flag. The original run retains its failure as evidence.

The [Phase 3 gateway evidence](docs/evidence/cloudflare-gateway-controls.json) records the live test of the Financial Information DLP policy in both directions, a cache miss followed by a hit for an identical prompt, and the request that exceeded the configured rate limit. To repeat the cache and rate-limit checks, run [Verify gateway cache and rate limit](.github/workflows/gateway-proof.yml) from GitHub Actions. It uses short synthetic prompts and records whether a new request succeeds after the rate window resets.

## Replay the research captures

Use 64-bit Python 3.11 or 3.12 and install Wireshark with its TShark component. The reader opens the checked-in PCAP slices offline. From the repository root in PowerShell, create the environment once and run the benchmark.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m scripts.run_phase2 --report .gridscope\phase2.json
.\.venv\Scripts\python.exe -m pytest -q
```

The [replay manifest](detections/manifest.yml) declares the training, held-out benign and labeled positive captures. Before decoding, GridScope verifies each slice's SHA-256 and rejects repeated capture bytes or overlapping frame ranges from the same original file. The protocol rules use a fixed testbed-specific master and write/control policy. A rule match identifies the contributing frame numbers. Authorization is a property of the policy in this demonstration. [Dataset authors, terms and source records](ATTRIBUTION.md)

GridScope fits a separate Isolation Forest to each protocol's benign training data. It scores complete, nonempty one-second windows, reports every raw outlier, and confirms a forest alert after two adjacent outliers. The threshold is the 99th percentile of training scores. A separate rate rule confirms a burst when one source-destination pair exceeds twice the maximum observed benign request rate for two consecutive windows. Protocol rules can alert on the first command.

### What the replay caught

| Held-out captures | Protocol rules | Isolation Forest | Sustained rate rule |
| --- | --- | --- | --- |
| Two nominal Modbus recordings and one normal DNP3 window | 0 matches | 0 outliers in 99 scored windows | 0 alerts |
| Coimbra query flood with register writes | Flagged all 381 write requests from the unapproved master | 0 of 4 windows flagged | Confirmed in 3 windows |
| Coimbra Query2 flood with reads | Flagged 286 reads from the unapproved master. Four reads from the approved master passed. | 0 of 2 windows flagged | Confirmed in 1 window |
| DNP3 cold restart and disable-unsolicited commands | Flagged frame 1 in each capture. The reply in frame 2 passed. | Captures too short to score | Captures too short to score |

The forest missed both floods. After the first miss, the sustained rate check was added and evaluated on a separately selected Query2 recording and a previously unused benign recording. The new recording and its time window were chosen before scoring. These results describe the included testbed samples. The JSON report counts rule matches separately from unique frames because one request can match multiple rules.

The reader uses TShark for Modbus/TCP on port 502 and DNP3, including the publisher's additional TCP port 20001. It preserves the contributing frame numbers when a response spans several records. Some valid DNP3 response envelopes contain an object variation TShark cannot interpret. GridScope marks the object payload as opaque and uses the verified response header for traffic counts.

### Inspect an alert

The replay stores the source digest, detector metadata, exact frame indices, extracted packets and their SHA-256 in a local SQLite locker. This example exports the unauthorized DNP3 cold-restart command and verifies the exported bytes against its case ID.

```powershell
$py = '.\.venv\Scripts\python.exe'
$report = Get-Content .gridscope\phase2.json -Raw | ConvertFrom-Json
$capture = $report.captures | Where-Object id -eq 'dnp3/dnp3-cold-restart.pcap'
$case = ($capture.cases | Where-Object rule_id -eq 'DNP3-UNAUTHORIZED-CONTROL').case_id
& $py scripts\evidence_locker.py export .gridscope\evidence $case ".gridscope\exports\$case"
& $py scripts\evidence_locker.py verify-export ".gridscope\exports\$case" $case
```

Open the exported capture in Wireshark and use `manifest.json` to locate the corresponding original frames. Cases start open. Closing a case records the reviewer, disposition and action. The packet evidence stays available. To detect a whole-locker rollback, retain a trusted checkpoint outside the locker and supply it to `verify --checkpoint`. Re-pin after new cases or evaluations to protect the latest state.

Each successful GitHub Actions run publishes the measured JSON report and a verified cold-restart evidence export in the `gridscope-replay-report` artifact. [Workflow runs](https://github.com/sfazliddinov385/GridScope/actions/workflows/gridscope-ci.yml)

## Run the topology check on Windows

From the repository root, run these PowerShell commands with Python 3.11 or 3.12. If your working Python is in Anaconda, use `& "$env:USERPROFILE\anaconda3\python.exe" -m venv .venv` for the first command.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe scripts\validate_topology.py
.\.venv\Scripts\python.exe -m pytest -q
```

The reference network has 16 assets and 12 monitored connections. Nine run across physical segments. Three stay on host-local virtual switches. Use `--through 2029` for a cumulative milestone check or `--json` to see each connection, its collection rationale, and the sensors credited with observing it.

## See a blind spot

In [the topology](topology/substation_cc.yml), the operator HMI sends data to the historian on the same hypervisor. Only the virtual tap on that host sees the modeled feed. The following PowerShell example disables that tap **in a temporary copy**, then runs the normal validator.

```powershell
$demoPath = Join-Path $env:TEMP ("gridscope-" + [guid]::NewGuid() + ".yml")
@'
import sys
from pathlib import Path
import yaml

topology = yaml.safe_load(Path("topology/substation_cc.yml").read_text(encoding="utf-8"))
topology["sensors"]["cc-ot-vtap"]["enabled"] = False
Path(sys.argv[1]).write_text(yaml.safe_dump(topology), encoding="utf-8")
'@ | .\.venv\Scripts\python.exe - $demoPath
.\.venv\Scripts\python.exe scripts\validate_topology.py $demoPath
```

The check exits with code `1`, reports **11/12** covered, and names `history-feed`, its endpoints, and `cc-ot-vswitch`. The [tests](tests/test_topology_policy.py) also introduce a direct office-to-PLC connection and an indirect route through an ordinary authentication server. Both fail even when a sensor covers the connection.

## What the policy checks

- **Access paths.** The graph follows declared session direction. The approved access broker terminates an office session and starts a separate authorized one. GridScope removes approved brokers from the reachability graph and reports a path to every ESP asset still reachable from Corporate IT.
- **Feed placement.** A physical tap or SPAN must observe the declared physical segment. A virtual tap must observe the exact switch on the right hypervisor. An endpoint network telemetry sensor covers only connections involving that endpoint. A disabled sensor earns no coverage.
- **Inventory.** Each connection needs a collection rationale. Dropping a previously reviewed connection raises a finding. A new in-scope asset without any declared communication also raises a finding. Unknown references, duplicate YAML keys, and an impossible same-host observation point produce an input error.
- **Evidence.** The JSON output lists the link, endpoints, observation point, medium, milestone, rationale, and matching sensors. Exit codes are `0` for pass, `1` for policy findings, and `2` for invalid input. The GitHub Actions workflow runs the default validator and test suite on pushes and pull requests.

## Scope and milestones

This lab models one high-impact control center and one medium-impact substation with external routable connectivity. Its 100% coverage target applies to the links declared in that model. Actual sensor operation and utility compliance require separate evidence. R1.1 calls for risk-based selection of network feeds. The segmentation rule and the two additional boundary feeds are explicit lab policies. [NERC technical rationale](https://www.nerc.com/globalassets/standards/projects/2025-02/formal-posting-2/project-2025-02-technical-rationale_feb-2026_clean_022426.pdf) · [FERC notice](https://www.govinfo.gov/content/pkg/FR-2026-10-13/html/2026-20880.htm)

| U.S. milestone | Systems represented in this lab | Newly due lab links |
| --- | --- | ---: |
| October 2028 | Control-center BES Cyber Systems (BCS), associated Protected Cyber Assets (PCA), and supporting shared cyber infrastructure (SCI) | 3 |
| October 2029 | Control-center electronic access control or monitoring systems (EACMS), physical access control systems (PACS), and supporting SCI | 5 |
| October 2030 | Remaining qualifying substation BCS, associated PCA, and supporting SCI | 2 |
| October 2031 | Associated substation EACMS, PACS, and supporting SCI | 2 |

SCI takes the earliest milestone of the categories it supports. A same-site internal connection is due when both endpoints are in scope. The office-to-broker and control-center-to-station feeds are extra lab coverage, counted from the first applicable endpoint and identified as `additional_lab_boundary` in JSON. Segmentation and the inventory of reviewed connections are checked at every milestone. [NERC implementation FAQ](https://www.nerc.com/globalassets/standards/projects/2025-02/formal-posting-2/project-2025-02-faq_february-2026_clean_022426.pdf)

The [reviewed policy](topology/policies/phase1.yml) holds the access broker, collection years, and expected communications. The [schema](topology/policies/topology.schema.yml) defines the topology format. Phase 1 runs entirely from these files.
