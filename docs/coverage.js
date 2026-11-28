(() => {
  "use strict";

  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function siteName(id) {
    const words = id.replaceAll("_", " ");
    return words.charAt(0).toUpperCase() + words.slice(1);
  }

  function endpoint(label, id, asset) {
    const node = element("div", "cov-endpoint");
    node.append(
      element("span", "cov-field", label),
      element("strong", "cov-id", id),
      element("span", "cov-meta", [asset.category, siteName(asset.site)].filter(Boolean).join(" · "))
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
    const yearLabel = element("label", "cov-year", "Coverage through");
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
        inspector.append(element("p", "cov-empty", "No connections are in scope for this milestone."));
        return;
      }
      const route = routes.find(link => link.id === selectedLink) || routes[0];
      selectedLink = route.id;
      const label = element("label", "cov-route", "Inspect connection");
      const select = element("select", "cov-select");
      for (const link of routes) select.append(new Option(link.id, link.id));
      select.value = route.id;
      label.append(select);

      const panel = element("div", "cov-route-detail");
      function showRoute(link) {
        const monitored = link.sensors.length > 0;
        const path = element("div", "cov-path");
        const wire = element("span", "cov-wire");
        wire.setAttribute("aria-hidden", "true");
        path.append(endpoint("Source", link.source, assets[link.source]), wire,
          endpoint("Destination", link.target, assets[link.target]));

        const metadata = element("dl", "cov-metadata");
        metadata.append(detail("Observation point", link.point),
          detail(link.sensors.length === 1 ? "Active sensor" : "Active sensors",
            monitored ? link.sensors.join(", ") : "None"));
        const footer = element("div", "cov-route-footer");
        footer.append(element("span", "cov-chip cov-" + link.medium, siteName(link.medium) + " feed"),
          element("span", monitored ? "cov-covered" : "cov-missing", monitored ? "Monitored" : "Uncovered"));
        panel.replaceChildren(path, metadata, element("p", "cov-rationale", link.rationale), footer);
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
      }
      legend.replaceChildren();
      for (const medium of ["physical", "virtual"]) {
        const count = active.filter(link => link.medium === medium).length;
        legend.append(element("span", "cov-key cov-" + medium, count + " " + medium));
      }
      const gaps = active.filter(link => !link.sensors.length).length;
      if (gaps) legend.append(element("span", "cov-key cov-gap", gaps + " uncovered"));
      const table = element("table", "cov-matrix");
      const caption = element("caption");
      caption.append(element("strong", null, "Site connections"),
        element("span", "cov-caption-note", "Rows are sources. Columns are destinations."));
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
