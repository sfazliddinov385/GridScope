"""Validate the GridScope lab's declared connections and collection points offline."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import sys

import networkx as nx
import yaml
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
POLICIES = ROOT / "topology" / "policies"
REFERENCE = ROOT / "topology" / "substation_cc.yml"
YEARS = (2028, 2029, 2030, 2031)


class StrictLoader(yaml.SafeLoader):
    """Detect duplicate IDs before YAML can silently replace their definitions."""

    def construct_mapping(self, node, deep=False):
        keys = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node)
            if not isinstance(key, str) or key in keys:
                raise ValueError(f"line {key_node.start_mark.line + 1}: invalid or duplicate key {key!r}")
            keys.add(key)
        return super().construct_mapping(node, deep=deep)


def load_yaml(path):
    with Path(path).open(encoding="utf-8-sig") as stream:
        return yaml.load(stream, Loader=StrictLoader)


def validate_inventory(model, policy):
    schema = Draft202012Validator(load_yaml(POLICIES / "topology.schema.yml"))
    error = next(schema.iter_errors(model), None)
    if error:
        location = ".".join(map(str, error.absolute_path)) or "topology"
        raise ValueError(f"{location}: {error.message}")

    assets = model["assets"]
    points = model["observation_points"]
    for name, asset in assets.items():
        corporate = asset["site"] == "corporate"
        if corporate != (asset["category"] == "IT") or (corporate and asset["esp"]):
            raise ValueError(f"{name}: corporate IT must be outside the ESP and use category IT")
        if asset["category"] in {"BCS", "PCA"} and not asset["esp"]:
            raise ValueError(f"{name}: this lab models BCS and PCA inside an ESP")
        if "host" in asset:
            host = assets.get(asset["host"], {})
            if (host.get("category") != "SCI" or host["site"] != asset["site"]
                    or asset["category"] not in host["supports"]):
                raise ValueError(f"{name}: host must be same-site SCI supporting {asset['category']}")

    for broker in policy["approved_brokers"]:
        asset = assets.get(broker, {})
        if asset.get("category") != "EACMS" or asset["esp"]:
            raise ValueError(f"{broker}: approved broker must be an EACMS outside the ESP")

    for name, point in points.items():
        if point["medium"] == "virtual" and assets.get(point["host"], {}).get("category") != "SCI":
            raise ValueError(f"{name}: virtual switch requires a known SCI host")

    for name, link in model["links"].items():
        src, dst, point = link["source"], link["target"], link["point"]
        if src not in assets or dst not in assets or point not in points or src == dst:
            raise ValueError(f"{name}: link needs two distinct known assets and a known observation point")
        src_host = assets[src].get("host")
        same_host = src_host is not None and src_host == assets[dst].get("host")
        vantage = points[point]
        if same_host and vantage.get("host") != src_host:
            raise ValueError(f"{name}: same-host traffic must use a virtual switch on {src_host}")
        if not same_host and vantage["medium"] == "virtual":
            raise ValueError(f"{name}: host-local switch requires both endpoints on {vantage['host']}")

    for name, sensor in model["sensors"].items():
        if sensor["type"] == "host_telemetry":
            if sensor["asset"] not in assets:
                raise ValueError(f"{name}: endpoint telemetry requires a known asset")
        else:
            medium = "virtual" if sensor["type"] == "virtual_tap" else "physical"
            if points.get(sensor["point"], {}).get("medium") != medium:
                raise ValueError(f"{name}: {sensor['type']} requires a {medium} observation point")


def asset_year(asset, policy):
    if asset["category"] == "IT":
        return None
    years = policy["collection_years"][asset["site"]]
    return min(years[category] for category in asset.get("supports", [asset["category"]]))


def segmentation_findings(graph, assets, brokers):
    # A broker terminates the office session and starts a separately authorized one.
    unmediated = graph.subgraph(set(graph) - set(brokers))
    findings = []
    for source in sorted(name for name in unmediated if assets[name]["site"] == "corporate"):
        for target, path in sorted(nx.single_source_shortest_path(unmediated, source).items()):
            if assets[target]["esp"]:
                findings.append({"code": "FORBIDDEN_PATH", "path": path,
                                 "message": "Unbrokered Corporate IT to ESP path: " + " -> ".join(path)})
    return findings


def evaluate(model, through=2031):
    if through not in YEARS:
        raise ValueError("unsupported milestone")
    policy = load_yaml(POLICIES / "phase1.yml")
    validate_inventory(model, policy)
    assets = model["assets"]
    graph = nx.DiGraph()
    graph.add_nodes_from(assets)
    graph.add_edges_from((link["source"], link["target"]) for link in model["links"].values())
    findings = segmentation_findings(graph, assets, policy["approved_brokers"])
    for source, target in policy["required_flows"]:
        if not graph.has_edge(source, target):
            findings.append({"code": "MISSING_FLOW", "path": [source, target],
                             "message": f"Missing risk-reviewed connection: {source} -> {target}"})

    point_sensors = defaultdict(set)
    endpoint_sensors = defaultdict(set)
    for name, sensor in model["sensors"].items():
        if sensor["enabled"]:
            if sensor["type"] == "host_telemetry":
                endpoint_sensors[sensor["asset"]].add(name)
            else:
                point_sensors[sensor["point"]].add(name)

    years = {name: asset_year(asset, policy) for name, asset in assets.items()}
    for name in sorted(nx.isolates(graph)):
        if years[name] is not None and years[name] <= through:
            findings.append({"code": "NO_DECLARED_TRAFFIC", "asset": name,
                             "message": f"{name} is in scope but has no modeled communication"})

    links = []
    for name, link in sorted(model["links"].items()):
        src, dst, point = link["source"], link["target"], link["point"]
        due_years = [y for y in (years[src], years[dst]) if y is not None]
        # This lab also monitors its external and inter-site links as soon as either end is due.
        boundary = assets[src]["site"] != assets[dst]["site"]
        year = min(due_years, default=None) if boundary else max(due_years, default=None)
        if year is None or year > through:
            continue
        sensors = sorted(point_sensors[point] | endpoint_sensors[src] | endpoint_sensors[dst])
        links.append({"id": name, **link, "medium": model["observation_points"][point]["medium"],
                      "collection_basis": "additional_lab_boundary" if boundary else "internal_lab_feed",
                      "milestone": year, "sensors": sensors})
        if not sensors:
            findings.append({"code": "MISSING_COVERAGE", "link": name, "milestone": year,
                             "message": f"{name}: {src} -> {dst} has no active sensor at {point} or either endpoint"})
    return {"status": "FAIL" if findings else "PASS", "through": through, "assets": len(assets),
            "covered": sum(bool(row["sensors"]) for row in links), "in_scope": len(links),
            "links": links, "findings": findings}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("topology", nargs="?", type=Path, default=REFERENCE)
    parser.add_argument("--through", type=int, choices=YEARS, default=2031,
                        help="check collection due through this milestone (default: 2031)")
    parser.add_argument("--json", action="store_true", help="print sensor evidence and findings as JSON")
    args = parser.parse_args(argv)
    try:
        report = evaluate(load_yaml(args.topology), args.through)
    except (OSError, ValueError, yaml.YAMLError) as error:
        if args.json:
            print(json.dumps({"status": "INVALID", "error": str(error)}))
        else:
            print(f"INVALID: {error}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"{report['status']} through {args.through}: {report['covered']}/{report['in_scope']} "
              f"modeled connections covered across {report['assets']} assets")
        for year in YEARS:
            if year <= args.through:
                rows = [row for row in report["links"] if row["milestone"] == year]
                print(f"  {year}: {sum(bool(row['sensors']) for row in rows)}/{len(rows)} newly due")
        for finding in report["findings"]:
            print(f"  {finding['code']}: {finding['message']}")
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
