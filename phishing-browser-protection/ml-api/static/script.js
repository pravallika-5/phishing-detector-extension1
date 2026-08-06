let barChart = null;
let pieChart = null;

document.addEventListener("DOMContentLoaded", () => {
  const page = document.body.dataset.page;

  const btn = document.getElementById("analyze-btn");
  const input = document.getElementById("url-input");
  const copyBtn = document.getElementById("copy-tx-btn");
  const clearBtn = document.getElementById("clear-activity");

  if (btn) btn.addEventListener("click", analyzeURL);

  if (input) {
    input.addEventListener("keypress", (e) => {
      if (e.key === "Enter") analyzeURL();
    });
  }

  if (copyBtn) copyBtn.addEventListener("click", copyFinalTx);
  if (clearBtn) clearBtn.addEventListener("click", clearActivity);

  if (page === "index") {
    restoreDashboard();
    loadHistory();
  }

  if (page === "report") {
    loadReport();
  }
});

async function analyzeURL() {
  const input = document.getElementById("url-input");
  const urlInput = input ? input.value.trim() : "";

  if (!urlInput) {
    showToast("Please enter a URL");
    return;
  }

  showLoader(true);

  try {
    const res = await fetch("/api/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: urlInput })
    });

    const data = await res.json();

    if (!res.ok || data.error) {
      showToast(data.error || "Backend error");
      showLoader(false);
      return;
    }

    const payload = {
      ...data,
      analyzed_url: urlInput,
      analyzed_at: new Date().toLocaleTimeString()
    };

    localStorage.setItem("lastResult", JSON.stringify(payload));
    pushLocalActivity(urlInput, payload.phishing, payload.source);
    renderResults(payload);
    loadHistory();
  } catch (err) {
    console.error(err);
    showToast("Server not reachable");
  }

  showLoader(false);
}

function restoreDashboard() {
  const saved = localStorage.getItem("lastResult");
  if (!saved) return;

  try {
    const data = JSON.parse(saved);
    renderResults(data);

    const input = document.getElementById("url-input");
    if (input && data.analyzed_url) {
      input.value = data.analyzed_url;
    }
  } catch (e) {
    console.error("Failed to restore dashboard:", e);
  }
}

function getValidatorArray(data) {
  return [
    { key: "html", label: "HTML", obj: data.html || null },
    { key: "js", label: "JS", obj: data.js || null },
    { key: "infra", label: "Infra", obj: data.infra || null },
    { key: "threat", label: "Threat Intel", obj: data.threat || null }
  ];
}

function renderResults(data) {
  const resultsSection = document.getElementById("results-section");
  const preAnalysis = document.getElementById("pre-analysis");
  const verdictCard = document.getElementById("verdict-card");

  if (resultsSection) resultsSection.classList.add("visible");
  if (preAnalysis) preAnalysis.style.display = "none";

  if (verdictCard) {
    if (data.phishing === 1) {
      verdictCard.className = "verdict-card danger";
      verdictCard.innerHTML = `<h2>🚨 PHISHING DETECTED</h2>`;
    } else {
      verdictCard.className = "verdict-card safe";
      verdictCard.innerHTML = `<h2>✅ SAFE WEBSITE</h2>`;
    }
  }

  const mlValue = typeof data.ml === "number"
    ? (data.ml * 100)
    : (data.phishing ? 85 : 15);

  setText("ml-pct", `${mlValue.toFixed(1)}%`);
  setText("ai-confidence", `${mlValue.toFixed(1)}%`);
  setText("consensus-value", formatSource(data.source));

  const consensusFill = document.getElementById("consensus-fill");
  if (consensusFill) {
    if (data.source === "validators") {
      const votes = data.validator_summary?.phishing_votes || 0;
      const total = data.validator_summary?.total || 4;
      consensusFill.style.width = `${(votes / total) * 100}%`;
    } else {
      consensusFill.style.width = `${data.phishing ? 92 : 24}%`;
    }
  }

  const circle = document.querySelector("#ml-ring .fill");
  if (circle) {
    const circumference = 339;
    const offset = circumference - (circumference * mlValue) / 100;
    circle.style.strokeDashoffset = offset;
  }

  const validators = getValidatorArray(data);
  validators.forEach((v) => renderValidator(v.key, v.obj));

  renderTransactions(data.transactions || []);
  setFinalTx(data);
  toggleBlockchainSection(data);
  renderCharts(data);
}

function renderValidator(prefix, obj) {
  const scoreEl = document.getElementById(`${prefix}-score`);
  const barEl = document.getElementById(`${prefix}-bar`);
  const progBarEl = document.getElementById(`${prefix}-prog-bar`);
  const confEl = document.getElementById(`${prefix}-conf-val`);
  const stakeEl = document.getElementById(`${prefix}-stake-val`);
  const chipEl = document.getElementById(`${prefix}-chip`);

  if (!obj) {
    if (scoreEl) scoreEl.innerText = "—";
    if (barEl) barEl.style.width = "0%";
    if (progBarEl) progBarEl.style.width = "0%";
    if (confEl) confEl.innerText = "—";
    if (stakeEl) stakeEl.innerText = "—";
    if (chipEl) {
      chipEl.innerText = "—";
      chipEl.classList.remove("safe", "phish", "danger", "neutral");
      chipEl.classList.add("neutral");
    }
    return;
  }

  const conf = ((obj.confidence || 0) * 100).toFixed(0) + "%";
  const decisionText = obj.decision ? "PHISHING" : "SAFE";

  if (scoreEl) scoreEl.innerText = conf;
  if (barEl) barEl.style.width = conf;
  if (progBarEl) {
    progBarEl.style.width = conf;
    progBarEl.classList.remove("safe", "danger");
    progBarEl.classList.add(obj.decision ? "danger" : "safe");
  }
  if (confEl) confEl.innerText = conf;
  if (stakeEl) stakeEl.innerText = `${obj.stake ?? "—"} ETH`;

  if (chipEl) {
    chipEl.innerText = decisionText;
    chipEl.classList.remove("safe", "phish", "danger", "neutral");
    chipEl.classList.add(obj.decision ? "phish" : "safe");
  }
}

function renderTransactions(txs) {
  const list = document.getElementById("tx-list");
  if (!list) return;

  list.innerHTML = "";

  if (!txs || !txs.length) {
    list.innerHTML = `<div class="tx-item">No validator transactions</div>`;
    return;
  }

  txs.forEach((tx) => {
    const item = document.createElement("div");
    item.className = "tx-item";

    if (typeof tx === "string") {
      item.innerHTML = `
        <i class="fa-solid fa-link"></i>
        <span>${tx}</span>
      `;
    } else {
      item.innerHTML = `
        <i class="fa-solid fa-link"></i>
        <span>${tx.validator || "validator"} • ${tx.stake ?? "—"} ETH • ${tx.decision ? "PHISHING" : "SAFE"} • ${tx.hash || "—"}</span>
      `;
    }

    list.appendChild(item);
  });
}

function setFinalTx(data) {
  const txEl =
    document.getElementById("final-tx-hash") ||
    document.getElementById("report-tx");

  if (!txEl) return;

  const finalValue = data.final_tx || data.tx || "Not stored";
  txEl.innerText = finalValue;
}

function toggleBlockchainSection(data) {
  const txList = document.getElementById("tx-list");
  const txHash =
    document.getElementById("final-tx-hash") ||
    document.getElementById("report-tx");

  const hasBlockchainData = Boolean(
    (data.transactions && data.transactions.length) ||
    data.final_tx ||
    data.tx
  );

  if (txList && !hasBlockchainData) {
    txList.innerHTML = `<div class="tx-item">No blockchain transaction for this result</div>`;
  }

  if (txHash && !hasBlockchainData) {
    txHash.innerText = "Not stored";
  }
}

function renderCharts(data) {
  const html = (data.html?.confidence ?? 0) * 100;
  const js = (data.js?.confidence ?? 0) * 100;
  const infra = (data.infra?.confidence ?? 0) * 100;
  const threat = (data.threat?.confidence ?? 0) * 100;

  const labels = ["HTML", "JS", "Infra", "Threat Intel"];
  const values = [html, js, infra, threat];

  if (barChart) {
    barChart.destroy();
    barChart = null;
  }

  if (pieChart) {
    pieChart.destroy();
    pieChart = null;
  }

  const barCanvas =
    document.getElementById("barChart") ||
    document.getElementById("reportBar");

  if (barCanvas) {
    barChart = new Chart(barCanvas, {
      type: "bar",
      data: {
        labels,
        datasets: [{
          label: "Threat %",
          data: values,
          backgroundColor: [
            "rgba(26,110,245,0.7)",
            "rgba(217,119,6,0.7)",
            "rgba(109,40,217,0.7)",
            "rgba(220,38,38,0.7)"
          ],
          borderColor: [
            "rgba(26,110,245,1)",
            "rgba(217,119,6,1)",
            "rgba(109,40,217,1)",
            "rgba(220,38,38,1)"
          ],
          borderWidth: 1.5,
          borderRadius: 6
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { labels: { color: "#1e293b", font: { family: "Syne" } } }
        },
        scales: {
          y: {
            beginAtZero: true, max: 100,
            ticks: { color: "#64748b" },
            grid: { color: "rgba(0,0,0,.06)" }
          },
          x: {
            ticks: { color: "#64748b" },
            grid: { display: false }
          }
        }
      }
    });
  }

  const pieCanvas =
    document.getElementById("pieChart") ||
    document.getElementById("reportPie");

  if (pieCanvas) {
    pieChart = new Chart(pieCanvas, {
      type: "pie",
      data: {
        labels: ["Safe", "Phishing"],
        datasets: [{
          data: data.phishing ? [10, 90] : [90, 10],
          backgroundColor: ["rgba(22,163,74,0.75)", "rgba(220,38,38,0.75)"],
          borderColor: ["rgba(22,163,74,1)", "rgba(220,38,38,1)"],
          borderWidth: 2
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { labels: { color: "#1e293b", font: { family: "Syne" } } }
        }
      }
    });
  }
}

async function loadHistory() {
  const list = document.getElementById("activity-list");
  if (!list) return;

  list.innerHTML = "";

  let items = [];

  try {
    const res = await fetch("/api/history");
    if (res.ok) {
      items = await res.json();
      localStorage.setItem("activityHistory", JSON.stringify(items));
    }
  } catch (e) {
    console.warn("Could not load server history, using local history");
  }

  if (!items.length) {
    try {
      items = JSON.parse(localStorage.getItem("activityHistory")) || [];
    } catch {
      items = [];
    }
  }

  if (!items.length) {
    list.innerHTML = `<div class="activity-item"><span>No recent scans yet</span></div>`;
    return;
  }

  items.slice().reverse().forEach((item) => addActivityToDOM(item));
}

function pushLocalActivity(url, result, source) {
  let items = [];
  try {
    items = JSON.parse(localStorage.getItem("activityHistory")) || [];
  } catch {
    items = [];
  }

  items.push({
    url,
    result,
    source: source || "local",
    time: new Date().toLocaleTimeString()
  });

  localStorage.setItem("activityHistory", JSON.stringify(items.slice(-20)));
}

function addActivityToDOM(item) {
  const list = document.getElementById("activity-list");
  if (!list) return;

  const activity = document.createElement("div");
  activity.className = "activity-item";

  activity.innerHTML = `
    <span>${item.url || "Unknown URL"}</span>
    <strong style="color:${item.result ? "red" : "lime"}">
      ${item.result ? "PHISHING" : "SAFE"}
    </strong>
  `;

  list.prepend(activity);
}

function clearActivity() {
  localStorage.removeItem("activityHistory");
  const list = document.getElementById("activity-list");
  if (list) {
    list.innerHTML = `<div class="activity-item"><span>No recent scans yet</span></div>`;
  }
  showToast("Activity cleared");
}

function loadReport() {
  const raw = localStorage.getItem("lastResult");
  if (!raw) {
    console.warn("No report data found");
    return;
  }

  let data;
  try {
    data = JSON.parse(raw);
  } catch (e) {
    console.error("Invalid report data", e);
    return;
  }

  const verdictContainer = document.getElementById("report-verdict");
  if (verdictContainer) {
    verdictContainer.innerHTML = data.phishing === 1
      ? `<div class="card" style="border:1px solid rgba(220,38,38,.25)"><h2 style="color:#dc2626">🚨 PHISHING DETECTED</h2><p style="color:var(--muted);margin-top:8px">Final verdict generated using ML, validator voting, threat intelligence, and blockchain verification.</p></div>`
      : `<div class="card" style="border:1px solid rgba(22,163,74,.25)"><h2 style="color:#16a34a">✅ SAFE WEBSITE</h2><p style="color:var(--muted);margin-top:8px">URL classified as safe using available evidence from model, validators, and threat-intelligence pipeline.</p></div>`;
  }

  const mlValue = typeof data.ml === "number"
    ? (data.ml * 100)
    : (data.phishing ? 70 : 40);

  setText("report-ml-score", `${mlValue.toFixed(1)}%`);
  setText("ai-confidence", `${mlValue.toFixed(1)}%`);
  setText("ai-confidence-2", `${mlValue.toFixed(1)}%`);

  const circle = document.querySelector("#ml-ring .fill");
  if (circle) {
    const circumference = 415;
    const offset = circumference - (circumference * mlValue) / 100;
    circle.style.strokeDashoffset = offset;
  }

  renderReportValidatorCards(data);
  renderReportBreakdown(data);
  setFinalTx(data);
  toggleBlockchainSection(data);
  renderCharts(data);

  setText("report-consensus-count", `${data.validator_summary?.total || 0}-of-${data.validator_summary?.total || 0}`);
}

function renderReportValidatorCards(data) {
  const cards = document.querySelectorAll(".validator-card");
  const values = [data.html, data.js, data.infra, data.threat];

  if (!cards.length) return;

  cards.forEach((card, i) => {
    const v = values[i];

    const confEl = card.querySelector(".conf");
    const stakeEl = card.querySelector(".stake");
    const decisionEl = card.querySelector(".decision");
    const barEl = card.querySelector(".prog-fill");
    const reasonEl = card.querySelector(".validator-reason");
    const signalEl = card.querySelector(".validator-signals");

    if (!v) {
      if (confEl) confEl.innerText = "—";
      if (stakeEl) stakeEl.innerText = "—";
      if (reasonEl) reasonEl.innerText = "Validator not used for this scan";
      if (signalEl) signalEl.innerText = "No validator signals available";
      if (decisionEl) {
        decisionEl.innerText = "—";
        decisionEl.classList.remove("safe", "phish", "danger");
        decisionEl.classList.add("neutral");
      }
      if (barEl) {
        barEl.style.width = "0%";
        barEl.classList.remove("safe", "danger");
      }
      return;
    }

    const conf = ((v.confidence || 0) * 100).toFixed(0) + "%";
    const decisionText = v.decision ? "PHISHING" : "SAFE";

    if (confEl) confEl.innerText = conf;
    if (stakeEl) stakeEl.innerText = `${v.stake ?? "—"} ETH`;
    if (reasonEl) reasonEl.innerText = v.reason || "No explanation provided";
    if (signalEl) signalEl.innerText = (v.signals && v.signals.length)
      ? v.signals.join(" • ")
      : "No notable signals";

    if (decisionEl) {
      decisionEl.innerText = decisionText;
      decisionEl.classList.remove("neutral", "safe", "phish", "danger");
      decisionEl.classList.add(v.decision ? "phish" : "safe");
    }

    if (barEl) {
      barEl.style.width = conf;
      barEl.classList.remove("safe", "danger");
      barEl.classList.add(v.decision ? "danger" : "safe");
    }
  });
}

function renderReportBreakdown(data) {
  updateBreakdownRow("html", data.html);
  updateBreakdownRow("js", data.js);
  updateBreakdownRow("infra", data.infra);
  updateBreakdownRow("threat", data.threat);
}

function updateBreakdownRow(prefix, obj) {
  const confEl = document.querySelector(`.conf-${prefix}`);
  const stakeEl = document.querySelector(`.stake-${prefix}`);
  const decEl = document.querySelector(`.decision-${prefix}`);

  if (obj) {
    if (confEl) confEl.innerText = ((obj.confidence || 0) * 100).toFixed(0) + "%";
    if (stakeEl) stakeEl.innerText = `${obj.stake ?? "—"} ETH`;
    if (decEl) decEl.innerText = obj.decision ? "PHISHING" : "SAFE";
  } else {
    if (confEl) confEl.innerText = "—";
    if (stakeEl) stakeEl.innerText = "—";
    if (decEl) decEl.innerText = "—";
  }
}

function copyFinalTx() {
  const txEl =
    document.getElementById("final-tx-hash") ||
    document.getElementById("report-tx");

  if (!txEl) return;

  const value = txEl.innerText.trim();
  if (!value || value === "Not stored") {
    showToast("No transaction hash to copy");
    return;
  }

  navigator.clipboard.writeText(value)
    .then(() => showToast("Transaction hash copied"))
    .catch(() => showToast("Copy failed"));
}

function showLoader(state) {
  const loader = document.getElementById("loader-overlay");
  if (loader) {
    loader.style.display = state ? "flex" : "none";
  }
}

function showToast(msg) {
  const toast = document.getElementById("toast");
  if (!toast) return;

  toast.innerText = msg;
  toast.classList.add("show");

  setTimeout(() => {
    toast.classList.remove("show");
  }, 2500);
}

function setText(id, value) {
  const el = document.getElementById(id);
  if (el) el.innerText = value;
}

function formatSource(source) {
  if (!source) return "—";
  if (source === "ml-high") return "ML Direct High-Risk";
  if (source === "ml-low") return "ML Direct Low-Risk";
  if (source === "validators") return "Validator Consensus";
  if (source === "blockchain") return "Blockchain Verified";
  return source;
}