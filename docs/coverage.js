(() => {
  "use strict";

  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  const places = {corporate: "Office", control_center: "Control center", substation: "Substation"};
  const devices = {
    "office-pc": "Office computer", "cc-access": "Access gateway", "cc-auth": "Sign-in server",
    "cc-badge": "Badge server", "cc-access-hv": "Access server host", "cc-hmi": "Operator’s workstation",
    "cc-historian": "History server", "cc-ot-hv": "Control system host", "cc-engineer": "Engineering workstation",
    "sub-rtu": "Remote terminal", "sub-plc": "Equipment controller", "sub-engineer": "Engineering workstation",
    "sub-gateway": "Access gateway", "sub-badge": "Badge server", "sub-access-hv": "Access server host",
    "sub-admin": "Admin workstation"
  };

  function siteName(id) {
    if (places[id]) return places[id];
    const words = id.replaceAll("_", " ");
    return words.charAt(0).toUpperCase() + words.slice(1);
  }

  function endpoint(label, id, asset) {
    const node = element("div", "cov-endpoint");
    node.append(
      element("span", "cov-field", label),
      element("strong", "cov-device", devices[id] || id),
      element("span", "cov-meta", siteName(asset.site))
    );
    return node;
  }

  function detail(label, value) {
    const group = element("div");
    group.append(element("dt", "cov-field", label), element("dd", "cov-id", value));
    return group;
  }

  window.renderCoverage = function renderCoverage(container, topology) {
    const { assets, links, milestones } = topology;
    const years = milestones.map(milestone => milestone.year).sort((a, b) => a - b);
    const sites = [...new Set(Object.values(assets).map(asset => asset.site))].sort();
    const shell = element("div", "cov-shell");
    const toolbar = element("div", "cov-toolbar");
    const legend = element("div", "cov-legend");
    const yearLabel = element("label", "cov-year", "Show connections due by");
    const year = element("select", "cov-select");
    for (const value of years) year.append(new Option(String(value), String(value)));
    if (years.length) year.value = String(years[years.length - 1]);
    yearLabel.append(year);
    toolbar.append(legend, yearLabel);

    const columns = element("div", "cov-columns");
    const matrixPane = element("div", "cov-matrix-pane");
    const inspector = element("div", "cov-inspector");
    columns.append(matrixPane, inspector);
    shell.append(toolbar, columns);
    container.replaceChildren(shell);

    let selectedPair = null;
    let selectedLink = null;

    function inspect(routes) {
      inspector.replaceChildren();
      if (!routes.length) {
        inspector.append(element("p", "cov-empty", "No connections are due by this year."));
        return;
      }
      const route = routes.find(link => link.id === selectedLink) || routes[0];
      selectedLink = route.id;
      const label = element("label", "cov-route", "Choose a connection");
      const select = element("select", "cov-select");
      for (const link of routes) {
        const from = devices[link.source] || link.source;
        const to = devices[link.target] || link.target;
        select.append(new Option(from + " to " + to, link.id));
      }
      select.value = route.id;
      label.append(select);

      const panel = element("div", "cov-route-detail");
      function showRoute(link) {
        const monitored = link.sensors.length > 0;
        const path = element("div", "cov-path");
        const wire = element("span", "cov-wire");
        wire.setAttribute("aria-hidden", "true");
        path.append(endpoint("From", link.source, assets[link.source]), wire,
          endpoint("To", link.target, assets[link.target]));

        const details = element("details", "cov-details");
        details.append(element("summary", null, "Sensor names and network details"));
        const metadata = element("dl", "cov-metadata");
        metadata.append(detail("Device IDs", link.source + " → " + link.target), detail("Connection ID", link.id),
          detail("Where traffic is watched", link.point), detail(link.sensors.length === 1 ? "Sensor ID" : "Sensor IDs",
            monitored ? link.sensors.join(", ") : "None"));
        details.append(metadata, element("p", "cov-rationale", link.rationale));
        const footer = element("div", "cov-route-footer");
        footer.append(element("span", "cov-chip cov-" + link.medium,
          link.medium === "virtual" ? "Inside one computer" : "On the physical network"),
          element("span", monitored ? "cov-covered" : "cov-missing", monitored ? "Sensor present" : "No sensor"));
        panel.replaceChildren(path, footer, details);
      }
      select.addEventListener("change", () => {
        selectedLink = select.value;
        showRoute(routes.find(link => link.id === selectedLink));
      });
      inspector.append(label, panel);
      showRoute(route);
    }

    function render() {
      const active = links.filter(link => link.milestone <= Number(year.value));
      const sitePairs = new Map();
      for (const link of active) {
        const key = JSON.stringify([assets[link.source].site, assets[link.target].site]);
        if (!sitePairs.has(key)) sitePairs.set(key, []);
        sitePairs.get(key).push(link);
      }
      if (!sitePairs.has(selectedPair)) {
        const largest = [...sitePairs].sort((a, b) => b[1].length - a[1].length);
        selectedPair = largest.length ? largest[0][0] : null;
        const example = active.find(link => link.id === "history-feed");
        if (example) {
          selectedLink = example.id;
          selectedPair = JSON.stringify([assets[example.source].site, assets[example.target].site]);
        }
      }
      legend.replaceChildren();
      for (const medium of ["physical", "virtual"]) {
        const count = active.filter(link => link.medium === medium).length;
        const label = medium === "physical" ? "on the physical network" : "inside a computer";
        legend.append(element("span", "cov-key cov-" + medium, count + " " + label));
      }
      const gaps = active.filter(link => !link.sensors.length).length;
      if (gaps) legend.append(element("span", "cov-key cov-gap", gaps + " uncovered"));
      const table = element("table", "cov-matrix");
      const caption = element("caption");
      caption.append(element("strong", null, "Connections by location"),
        element("span", "cov-caption-note", "Find the sender on the left and the receiver across the top."));
      const head = table.createTHead().insertRow();
      const source = element("th", null, "From / to");
      source.scope = "col";
      head.append(source);
      for (const site of sites) {
        const th = element("th", null, siteName(site));
        th.scope = "col";
        head.append(th);
      }
      const body = table.createTBody();
      for (const from of sites) {
        const row = body.insertRow();
        const th = element("th", null, siteName(from));
        th.scope = "row";
        row.append(th);
        for (const to of sites) {
          const key = JSON.stringify([from, to]);
          const routes = sitePairs.get(key) || [];
          const cell = row.insertCell();
          if (!routes.length) {
            const none = element("span", "cov-no-route", "—");
            none.setAttribute("role", "img");
            none.setAttribute("aria-label", "No modeled connections");
            cell.append(none);
            continue;
          }
          const button = element("button", "cov-cell");
          button.type = "button";
          button.setAttribute("aria-pressed", String(selectedPair === key));
          const covered = routes.filter(link => link.sensors.length).length;
          button.setAttribute("aria-label", siteName(from) + " to " + siteName(to) +
            ", " + covered + " of " + routes.length + " connections monitored");
          button.append(element("strong", null, String(routes.length)));
          const bars = element("span", "cov-bars");
          bars.setAttribute("aria-hidden", "true");
          for (const link of routes) {
            bars.append(element("i", link.sensors.length ? "cov-" + link.medium : "cov-gap"));
          }
          button.append(bars);
          button.addEventListener("click", () => {
            for (const previous of table.querySelectorAll('[aria-pressed="true"]')) {
              previous.setAttribute("aria-pressed", "false");
            }
            button.setAttribute("aria-pressed", "true");
            selectedPair = key;
            inspect(routes);
          });
          cell.append(button);
        }
      }
      table.prepend(caption);
      matrixPane.replaceChildren(table);
      inspect(sitePairs.get(selectedPair) || []);
    }
    year.addEventListener("change", render);
    render();
  };
})();
