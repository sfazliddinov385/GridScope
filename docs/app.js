"use strict";

const repo = "https://github.com/sfazliddinov385/GridScope";
const byId = id => document.getElementById(id);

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
    name.append(link(family.toUpperCase() + " / " + file, repo + "/blob/main/tests/fixtures/research/" + c.id));
    tr.append(name, node("td", c.role === "positive" ? "Labeled anomaly" : "Benign"),
      node("td", c.distinct_rule_frames), node("td", c.scored_windows ? c.confirmed_windows : "—"),
      node("td", c.scored_windows ? c.confirmed_rate_windows : "—"));
    body.append(tr);
  }
}

function render(data) {
  const {topology, replay, techniques, evidence} = data;
  window.renderCoverage(byId("sensor-map"), topology);
  const metrics = [
    [topology.covered + " / " + topology.total, "Modeled feeds covered"],
    [replay.detected + " / " + replay.positives, "Labeled captures detected"],
    [replay.false_alerts, "Alerts on benign holdouts"],
    [replay.case_count, "Retained evidence cases"]
  ];
  for (const [value, label] of metrics) {
    const box = node("div", undefined, "metric");
    box.append(node("strong", value), node("span", label));
    byId("metrics").append(box);
  }
  for (const m of topology.milestones) {
    const box = node("div", undefined, "mile");
    box.append(node("span", "OCT " + m.year), node("strong", m.covered + " / " + m.total),
      node("small", m.newly_due + " newly due feeds"));
    byId("milestones").append(box);
  }
  const filter = byId("protocol");
  filter.addEventListener("change", () => showCaptures(replay.captures, filter.value));
  showCaptures(replay.captures, filter.value);
  const floods = replay.captures.filter(c => c.role === "positive" && c.id.includes("flood"));
  const forest = floods.filter(c => c.confirmed_windows > 0).length;
  const rate = floods.filter(c => c.confirmed_rate_windows > 0).length;
  byId("replay-observation").textContent = "On the " + floods.length + " recorded Modbus flood captures, the Isolation Forest flagged " +
    forest + " and the sustained-rate rule flagged " + rate + ". The benign holdouts contributed " + replay.benign_windows + " scored windows.";
  const observed = techniques.filter(t => t.matches > 0).length;
  byId("attack-summary").textContent = observed + " of " + techniques.length + " mapped techniques appeared in the labeled replay. The Navigator layer uses ICS ATT&CK v" + data.attack_release + ".";
  for (const t of [...techniques].sort((a,b) => b.matches - a.matches)) {
    const row = node("div", undefined, "tech");
    row.append(link(t.id, "https://attack.mitre.org/techniques/" + t.id.replace(".", "/") + "/", "code"),
      node("strong", t.name), node("span", t.matches ? "Observed · " + t.matches + " rule matches" : "Configured · no matches", t.matches ? "tag seen" : "tag"));
    byId("techniques").append(row);
  }
  byId("local-summary").textContent = evidence.local_model + " reviewed the DNP3 control on frame " + evidence.review_frame +
    " over a " + evidence.transport + " connection. Its brief identifies the retained packet by SHA-256.";
  byId("repair-summary").textContent = "Disabling the virtual tap left " + evidence.repair_before + " of " + evidence.repair_total +
    " feeds covered. The referee checked the proposed repair and restored coverage to " + evidence.repair_after + " feeds before human review.";
  byId("run-status").textContent = data.build ? "Verified · " + data.build.commit.slice(0,7) : "Verified local snapshot";
  if (data.build) byId("run").href = repo + "/actions/runs/" + data.build.run;
}

fetch("status.json", {cache:"no-cache"}).then(response => {
  if (!response.ok) throw new Error("Missing data");
  return response.json();
}).then(render).catch(() => {
  byId("run-status").textContent = "Results unavailable";
  const error = byId("error");
  error.hidden = false;
  error.textContent = "The dashboard could not load this build. Refresh the page or open the measured results in the GitHub workflow.";
});
