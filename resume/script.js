const RESUME_API_URL = "YOUR_NEW_API_URL";
const SIEM_DASHBOARD_URL = "YOUR_NEW_SIEM_AMPLIFY_URL";

async function updateVisitorCount() {
  const countEl = document.getElementById("visitor-count");
  const siemLinkEl = document.getElementById("siem-link");

  if (siemLinkEl && SIEM_DASHBOARD_URL !== "YOUR_NEW_SIEM_AMPLIFY_URL") {
    try {
      const siemUrl = new URL(SIEM_DASHBOARD_URL);
      if (siemUrl.protocol === "https:" || siemUrl.protocol === "http:" && siemUrl.hostname === "localhost") {
        siemLinkEl.href = siemUrl.href;
      }
    } catch {
      siemLinkEl.removeAttribute("href");
    }
  }

  const baseUrl = RESUME_API_URL.trim().replace(/\/+$/, "");
  if (!baseUrl || baseUrl === "YOUR_NEW_API_URL") {
    countEl.textContent = "Awaiting backend URL";
    return;
  }

  try {
    const apiUrl = new URL(baseUrl);
    if (apiUrl.protocol !== "https:" && !(apiUrl.protocol === "http:" && apiUrl.hostname === "localhost")) {
      throw new Error("The API URL must use HTTPS.");
    }
    const response = await fetch(`${apiUrl.href.replace(/\/+$/, "")}/`, { cache: "no-store" });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    const data = await response.json();
    const visitorCount = Number(data.visitor_count);
    countEl.textContent =
      Number.isFinite(visitorCount) && visitorCount >= 0
        ? String(Math.floor(visitorCount))
        : "Unavailable";
  } catch (err) {
    console.error("Failed to fetch visitor count:", err);
    countEl.textContent = "Unavailable";
  }
}

window.addEventListener("DOMContentLoaded", updateVisitorCount);
