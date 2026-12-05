const SIEM_API_URL = "YOUR_NEW_API_URL";

function setTableRow(text) {
  const tbody = document.getElementById("events-body");
  const tr = document.createElement("tr");
  const td = document.createElement("td");
  td.colSpan = 4;
  td.textContent = text;
  tr.appendChild(td);
  tbody.replaceChildren(tr);
}

function renderThreats(threats) {
  const tbody = document.getElementById("events-body");

  if (!Array.isArray(threats) || threats.length === 0) {
    setTableRow("No suspicious events recorded.");
    return;
  }

  const rows = threats.map((item) => {
    const tr = document.createElement("tr");

    const tdTime = document.createElement("td");
    tdTime.textContent = item.timestamp || "N/A";

    const tdIp = document.createElement("td");
    tdIp.textContent = item.hashed_ip || "N/A";

    const tdUa = document.createElement("td");
    tdUa.textContent = item.user_agent || "unknown";

    const tdSev = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = "badge";
    badge.textContent = item.severity || "MEDIUM";
    tdSev.appendChild(badge);

    tr.append(tdTime, tdIp, tdUa, tdSev);
    return tr;
  });

  tbody.replaceChildren(...rows);
}

async function loadTelemetry() {
  const statusEl = document.getElementById("status");
  const threatsEl = document.getElementById("threats");
  const visitorsEl = document.getElementById("visitors");

  const baseUrl = SIEM_API_URL.trim().replace(/\/+$/, "");
  if (!baseUrl || baseUrl === "YOUR_NEW_API_URL") {
    statusEl.textContent = "Standby";
    statusEl.className = "value";
    setTableRow("Awaiting backend connection.");
    return;
  }

  try {
    const apiUrl = new URL(baseUrl);
    if (apiUrl.protocol !== "https:" && !(apiUrl.protocol === "http:" && apiUrl.hostname === "localhost")) {
      throw new Error("The API URL must use HTTPS.");
    }
    const response = await fetch(`${apiUrl.href.replace(/\/+$/, "")}/siem?view=siem`, { cache: "no-store" });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }

    const data = await response.json();
    const threats = Array.isArray(data.threats) ? data.threats : [];
    const threatCount =
      typeof data.threat_count === "number" ? data.threat_count : threats.length;

    const visitorCount = Number(data.visitor_count ?? 0);
    const safeVisitorCount =
      Number.isFinite(visitorCount) && visitorCount >= 0
        ? Math.floor(visitorCount)
        : 0;
    const safeThreatCount =
      Number.isFinite(threatCount) && threatCount >= 0
        ? Math.floor(threatCount)
        : 0;

    visitorsEl.textContent = safeVisitorCount;
    threatsEl.textContent = safeThreatCount;

    if (safeThreatCount > 0) {
      statusEl.textContent = "Alerts Active";
      statusEl.className = "value alert";
    } else {
      statusEl.textContent = "Active";
      statusEl.className = "value ok";
    }

    renderThreats(threats);
  } catch (err) {
    console.error("Failed to load SIEM telemetry:", err);
    statusEl.textContent = "Error";
    statusEl.className = "value alert";
    setTableRow(`Connection error: ${err.message}`);
  }
}

document.getElementById("refresh-btn").addEventListener("click", loadTelemetry);
window.addEventListener("DOMContentLoaded", loadTelemetry);
