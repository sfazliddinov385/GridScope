"use strict";

const repo = "https://github.com/sfazliddinov385/GridScope";
const byId = id => document.getElementById(id);
const recordingNames = {
  "modbus/holdout.pcap": "Normal polling",
  "modbus/holdout-replication.pcap": "Normal polling, second recording",
  "modbus/query-flood.pcap": "Burst of write requests",
  "modbus/query-flood-replication.pcap": "Burst of read requests",
  "dnp3/dnp3-normal-holdout.pcap": "Normal device traffic",
  "dnp3/dnp3-cold-restart.pcap": "Restart command",
  "dnp3/dnp3-disable-unsolicited.pcap": "Command to stop automatic device reports"
};
const techniqueNames = {
  "T0848": "An unapproved computer controls or polls a device",
  "T1692.001": "A device receives an unauthorized command",
  "T0836": "Someone changes a device setting",
  "T0888": "Someone looks up details about a remote device"
};

function node(tag, value, className) {
  const el = document.createElement(tag);
  if (value !== undefined) el.textContent = value;
  if (className) el.className = className;
  return el;
}

function link(label, url, className) {
  const el = node("a", label, className);
  el.href = url;
  return el;
}

function showCaptures(rows, protocol) {
  const body = byId("captures");
  body.replaceChildren();
  for (const c of rows) {
    const [family, file] = c.id.split("/");
    if (protocol !== "all" && family !== protocol) continue;
    const tr = node("tr");
    const name = node("td");
    const protocolName = family === "modbus" ? "Modbus" : family.toUpperCase();
    name.append(link(recordingNames[c.id] || file, repo + "/blob/main/tests/fixtures/research/" + c.id),
      node("small", protocolName));
    tr.append(name, node("td", c.role === "positive" ? "Abnormal" : "Normal"),
      node("td", c.distinct_rule_frames), node("td", c.scored_windows ? c.confirmed_windows : "—"),
      node("td", c.scored_windows ? c.confirmed_rate_windows : "—"));
    body.append(tr);
  }
}

function render(data) {
  const {topology, replay, techniques, evidence} = data;
  window.renderCoverage(byId("sensor-map"), topology);
  const metrics = [
    [topology.covered + " of " + topology.total, "Connections with a sensor"],
    [replay.detected + " of " + replay.positives, "Abnormal recordings flagged"],
    [replay.false_alerts, "Alerts in " + replay.benign + " normal recordings"],
    [replay.case_count, "Cases saved for review"]
  ];
  for (const [value, label] of metrics) {
    const box = node("div", undefined, "metric");
    box.append(node("strong", value), node("span", label));
    byId("metrics").append(box);
  }
  for (const m of topology.milestones) {
    const box = node("div", undefined, "mile");
    box.append(node("span", "October " + m.year), node("strong", m.covered + " of " + m.total + " covered"),
      node("small", m.newly_due + " connections added this year"));
    byId("milestones").append(box);
  }
  const filter = byId("protocol");
  filter.addEventListener("change", () => showCaptures(replay.captures, filter.value));
  showCaptures(replay.captures, filter.value);
  const floods = replay.captures.filter(c => c.role === "positive" && c.id.includes("flood"));
  const forest = floods.filter(c => c.confirmed_windows > 0).length;
  const rate = floods.filter(c => c.confirmed_rate_windows > 0).length;
  byId("replay-observation").textContent = "In " + floods.length + " Modbus recordings, a computer sent requests in a burst. " +
    "The check for unusual traffic patterns caught " + forest + " of those bursts. The check for a high request rate caught " +
    rate + " of " + floods.length + ".";
  const observed = techniques.filter(t => t.matches > 0).length;
  byId("attack-summary").textContent = "MITRE ATT&CK is a catalog of ways people attack industrial systems. GridScope has rules for " +
    techniques.length + " of those patterns. The recordings matched " + observed + ".";
  for (const t of [...techniques].sort((a,b) => b.matches - a.matches)) {
    const row = node("div", undefined, "tech");
    const description = node("div");
    description.append(node("strong", techniqueNames[t.id] || t.name));
    if (techniqueNames[t.id]) description.append(node("small", t.name));
    row.append(link(t.id, "https://attack.mitre.org/techniques/" + t.id.replace(".", "/") + "/", "code"),
      description, node("span", t.matches ? t.matches + " rule matches" : "No matches in these recordings", t.matches ? "tag seen" : "tag"));
    byId("techniques").append(row);
  }
  byId("local-summary").textContent = "Packet " + evidence.review_frame +
    " contains the restart request. The review ran on a local computer and recorded the packet’s digital fingerprint so an analyst can verify the saved copy.";
  byId("repair-summary").textContent = "Switching off one sensor hid the connection between a workstation and the server that stores its history. Coverage dropped to " +
    evidence.repair_before + " of " + evidence.repair_total + ". The proposed fix brought it back to " + evidence.repair_after + " in testing.";
  byId("run-status").textContent = data.build ? "Results from version " + data.build.commit.slice(0,7) : "Results from the local test run";
  if (data.build) byId("run").href = repo + "/actions/runs/" + data.build.run;
}

fetch("status.json", {cache:"no-cache"}).then(response => {
  if (!response.ok) throw new Error("Missing data");
  return response.json();
}).then(render).catch(() => {
  byId("run-status").textContent = "Results unavailable";
  const error = byId("error");
  error.hidden = false;
  error.textContent = "The results didn’t load. Refresh the page or use the GitHub checks link below.";
});
