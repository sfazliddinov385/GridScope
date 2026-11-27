# GridScope

GridScope checks whether a fictional power-grid network has monitoring where its design calls for it. Phase 1 reads a YAML topology, checks access paths, and names the sensor that can see each declared connection. A change that creates a blind spot or an unbrokered path from Corporate IT into an electronic security perimeter (ESP) fails the check.

## Try it on Windows

From the repository root, run these PowerShell commands with Python 3.11 or later. If your working Python is in Anaconda, use `& "$env:USERPROFILE\anaconda3\python.exe" -m venv .venv` for the first command.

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

The [reviewed policy](topology/policies/phase1.yml) holds the access broker, collection years, and expected communications. The [schema](topology/policies/topology.schema.yml) defines the topology format. Phase 1 runs entirely from these files. Packet replay with published research-testbed captures is planned for Phase 2.
