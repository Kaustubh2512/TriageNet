/* TriageNet dashboard behaviour.
 *
 * Kept in a separate file so the strict CSP can allow `script-src 'self'`
 * without `'unsafe-inline'`. Every captured value is written with textContent;
 * no attacker-controlled string is ever parsed as HTML.
 */
(function () {
  "use strict";

  const severities = ["critical", "high", "medium", "low", "info"];
  const colors = ["#ff7b72", "#ffa657", "#f2cc60", "#79c0ff", "#a5d6ff"];
  const status = document.getElementById("status");
  const results = document.getElementById("results");
  let chart = null;

  function setStatus(message, kind) {
    status.textContent = message;
    status.dataset.kind = kind || "";
  }

  function text(id, value) {
    const element = document.getElementById(id);
    element.textContent =
      value === null || value === undefined || value === "" ? "—" : String(value);
  }

  function clearList(id) {
    const list = document.getElementById(id);
    while (list.firstChild) {
      list.removeChild(list.firstChild);
    }
  }

  function addTextItem(id, value) {
    const item = document.createElement("li");
    item.textContent = String(value);
    document.getElementById(id).appendChild(item);
  }

  function setLink(id, url) {
    const link = document.getElementById(id);
    link.href = url;
    link.removeAttribute("tabindex");
  }

  function renderCounts(report) {
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    report.findings.forEach(function (finding) {
      if (Object.prototype.hasOwnProperty.call(counts, finding.severity)) {
        counts[finding.severity] += 1;
      }
    });
    const canvas = document.getElementById("severity-chart");
    const data = {
      labels: severities.map(function (name) {
        return name.toUpperCase();
      }),
      datasets: [
        {
          label: "Findings",
          data: severities.map(function (name) {
            return counts[name];
          }),
          backgroundColor: colors,
        },
      ],
    };
    if (chart) {
      chart.destroy();
    }
    chart = new Chart(canvas, {
      type: "bar",
      data: data,
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: { y: { beginAtZero: true, ticks: { precision: 0 } } },
      },
    });
  }

  function renderFindings(report) {
    const body = document.getElementById("findings-body");
    while (body.firstChild) {
      body.removeChild(body.firstChild);
    }
    report.findings.forEach(function (finding) {
      const row = document.createElement("tr");
      const cells = [
        {
          text: String(finding.severity).toUpperCase(),
          className: "pill severity--" + finding.severity,
        },
        { text: finding.title },
        { text: String(finding.risk_score) + "/100" },
        { text: finding.mitre.technique_id },
      ];
      cells.forEach(function (cell) {
        const td = document.createElement("td");
        if (cell.className) {
          const span = document.createElement("span");
          span.className = cell.className;
          span.textContent = cell.text;
          td.appendChild(span);
        } else {
          td.textContent = cell.text;
        }
        row.appendChild(td);
      });
      body.appendChild(row);
    });
    document.getElementById("findings-empty").hidden = report.findings.length > 0;
  }

  function renderReport(report) {
    const id = encodeURIComponent(report.id);
    text("report-filename", report.filename || "Unnamed capture");
    const verdict = document.getElementById("report-verdict");
    verdict.textContent = String(report.verdict).toUpperCase();
    verdict.className = "verdict verdict--" + report.verdict;
    text("report-findings", String(report.findings.length));
    text("report-packets", String(report.stats.packets_analyzed));
    text("report-time", report.analysis_seconds.toFixed(3) + "s");
    text("report-reason", report.verdict_reason);
    setLink("link-view", "/api/reports/" + id + "/view");
    setLink("link-json", "/api/reports/" + id + "/download?format=json");
    setLink("link-markdown", "/api/reports/" + id + "/download?format=markdown");
    results.hidden = false;
    document.getElementById("chart-panel").hidden = false;
    document.getElementById("findings-panel").hidden = false;
    renderCounts(report);
    renderFindings(report);
    clearList("warnings-list");
    report.warnings.forEach(function (warning) {
      addTextItem("warnings-list", warning);
    });
    document.getElementById("warnings-panel").hidden = report.warnings.length === 0;
  }

  async function loadReport(id) {
    const response = await fetch("/api/reports/" + encodeURIComponent(id));
    if (!response.ok) {
      throw new Error("Report not found or expired");
    }
    renderReport(await response.json());
  }

  function handleSummary(summary) {
    history.replaceState(null, "", "/?report=" + encodeURIComponent(summary.report_id));
    setStatus(
      "Analysis complete: " + summary.verdict + " (" + summary.findings + " findings).",
      ""
    );
    return loadReport(summary.report_id);
  }

  async function post(path, options) {
    const response = await fetch(path, options);
    const payload = await response.json();
    if (!response.ok) {
      throw new Error(payload.detail || "Request failed");
    }
    return payload;
  }

  document.getElementById("upload-form").addEventListener("submit", async function (event) {
    event.preventDefault();
    const input = document.getElementById("pcap-file");
    if (!input.files || !input.files[0]) {
      setStatus("Choose a capture first.", "error");
      return;
    }
    setStatus("Analysing capture…", "");
    try {
      const form = new FormData();
      form.append("file", input.files[0]);
      await handleSummary(await post("/api/analyze", { method: "POST", body: form }));
    } catch (error) {
      setStatus(error instanceof Error ? error.message : "Analysis failed", "error");
    }
  });

  document.getElementById("demo-button").addEventListener("click", async function () {
    setStatus("Running synthetic demo…", "");
    try {
      await handleSummary(await post("/api/demo", { method: "POST" }));
    } catch (error) {
      setStatus(error instanceof Error ? error.message : "Demo failed", "error");
    }
  });

  const initial = document.body.dataset.reportId;
  if (initial) {
    loadReport(initial).catch(function (error) {
      setStatus(error.message, "error");
    });
  }
})();
