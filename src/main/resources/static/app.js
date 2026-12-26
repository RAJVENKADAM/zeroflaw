(function () {
  "use strict";

  const configuredBase = typeof window.ZEROFLAW_API_BASE_URL === "string"
    ? window.ZEROFLAW_API_BASE_URL.trim()
    : "";
  const isGitHubPages = window.location.hostname.endsWith(".github.io");
  const apiBase = (configuredBase || window.location.origin).replace(/\/+$/, "");
  const numberFormat = new Intl.NumberFormat();

  function formatNumber(value) {
    const number = Number(value);
    return Number.isFinite(number) ? numberFormat.format(number) : "—";
  }

  function setStat(name, value) {
    document.querySelectorAll('[data-stat="' + name + '"]').forEach(function (element) {
      if (name === "cleanPassRate") {
        element.textContent = Number.isFinite(Number(value)) ? Number(value).toFixed(1) + "%" : "—";
      } else if (name === "avgScanSeconds") {
        element.textContent = Number.isFinite(Number(value)) ? Number(value).toFixed(2) : "—";
      } else if (name === "latestReleaseTag") {
        element.textContent = value || "—";
      } else {
        element.textContent = formatNumber(value);
      }
    });
  }

  function setStatsStatus(state, message) {
    const status = document.getElementById("stats-status");
    if (!status) return;
    status.dataset.state = state;
    status.lastElementChild.textContent = message;
  }

  function fetchWithTimeout(url, options, timeoutMs) {
    const controller = new AbortController();
    const timer = window.setTimeout(function () { controller.abort(); }, timeoutMs || 15000);
    return fetch(url, Object.assign({ signal: controller.signal }, options || {}))
      .finally(function () { window.clearTimeout(timer); });
  }

  async function loadStats() {
    if (isGitHubPages && !configuredBase) {
      setStatsStatus("connecting", "Connecting to live telemetry...");
      return;
    }
    try {
      const response = await fetchWithTimeout(apiBase + "/api/v1/public/stats", {
        headers: { "Accept": "application/json" }
      });
      if (!response.ok) throw new Error("Stats request returned HTTP " + response.status);
      const stats = await response.json();
      [
        "totalDownloads", "githubWindowsDownloads", "githubMacDownloads",
        "githubLinuxDownloads", "totalScans", "totalFilesScanned",
        "totalVulnerabilitiesCaught", "cleanPassRate", "totalReportsGenerated",
        "totalCertificatesIssued", "avgScanSeconds", "codeRetainedBytes",
        "latestReleaseTag", "githubStars"
      ].forEach(function (key) {
        setStat(key, stats[key]);
      });
      setStatsStatus("connected", "Live stats · updated");
    } catch (error) {
      // Cold-start or offline backend: keep the badge calm and the page usable.
      setStatsStatus("connecting", "Connecting to live telemetry...");
      console.warn("Live stats temporarily unavailable", error);
    }
  }

  const copyButton = document.getElementById("copy-command");
  if (copyButton) {
    copyButton.addEventListener("click", async function () {
      const label = document.getElementById("copy-label");
      try {
        await navigator.clipboard.writeText("npx zeroflaw@latest scan .");
        label.textContent = "Copied";
        window.setTimeout(function () { label.textContent = "Copy"; }, 1600);
      } catch (error) {
        label.textContent = "Select command";
        console.error("Could not copy the CLI command", error);
      }
    });
  }

  const scanForm = document.getElementById("scan-form");
  if (scanForm) {
    scanForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      const sourceCode = document.getElementById("source-code").value;
      const language = document.getElementById("language").value;
      const button = document.getElementById("scan-button");
      const result = document.getElementById("scan-result");
      button.disabled = true;
      result.hidden = false;
      result.dataset.state = "";
      result.textContent = "Scanning…";

      try {
        if (isGitHubPages && !configuredBase) {
          throw new Error("The dashboard API is not configured. Set the ZEROFLAW_API_BASE_URL repository variable.");
        }
        const response = await fetch(apiBase + "/api/v1/scans/validate", {
          method: "POST",
          headers: { "Content-Type": "application/json", "Accept": "application/json" },
          body: JSON.stringify({
            sourceCode: sourceCode,
            language: language,
            inputType: "PASTE"
          })
        });
        const body = await response.json().catch(function () { return {}; });
        if (!response.ok) {
          throw new Error(body.message || body.error || "Scan request returned HTTP " + response.status);
        }
        if (body.status === "UNSUPPORTED_LANGUAGE") {
          result.dataset.state = "error";
          result.textContent = "This language is not supported by the configured scanner.";
        } else if (Number(body.vulnerabilityCount) > 0) {
          result.dataset.state = "vulnerable";
          result.textContent = "Potential SQL injection risk found (" + formatNumber(body.vulnerabilityCount) + "). Review the code and use parameterized queries with bound values.";
        } else {
          result.dataset.state = "safe";
          result.textContent = "No SQL injection findings detected in this sample.";
        }
        loadStats();
      } catch (error) {
        result.dataset.state = "error";
        result.textContent = error.message || "The scan could not be completed. Check the API configuration and try again.";
        console.error("ZeroFlaw scan request failed", error);
      } finally {
        button.disabled = false;
      }
    });
  }

  loadStats();
  window.setInterval(loadStats, 60_000);
}());
