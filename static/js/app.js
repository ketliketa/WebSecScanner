(function () {
  const urlInput = document.getElementById("url");
  const analyzeBtn = document.getElementById("analyze");
  const loadingEl = document.getElementById("loading");
  const reportSection = document.getElementById("report");
  const errorEl = document.getElementById("error");

  function showLoading(show) {
    loadingEl.classList.toggle("hidden", !show);
    if (show) {
      reportSection.classList.add("hidden");
      errorEl.classList.add("hidden");
    }
  }

  function showError(message) {
    errorEl.textContent = message;
    errorEl.classList.remove("hidden");
    reportSection.classList.add("hidden");
  }

  function showReport(data) {
    errorEl.classList.add("hidden");
    document.getElementById("report-url").textContent = data.url;
    document.getElementById("report-date").textContent = "Data: " + formatDate(data.timestamp);

    document.getElementById("score-passed").textContent = data.summary.passed;
    document.getElementById("score-warnings").textContent = data.summary.warnings;

    const recList = document.getElementById("recommendations");
    recList.innerHTML = "";
    (data.summary.recommendations || []).forEach(function (rec) {
      const li = document.createElement("li");
      li.textContent = rec;
      recList.appendChild(li);
    });

    // SSL
    const sslBox = document.getElementById("ssl-result");
    const ssl = data.ssl || {};
    sslBox.className = "result-box " + (ssl.passed ? "passed" : "failed");
    sslBox.innerHTML =
      "<strong>" + escapeHtml(ssl.message || "") + "</strong>" +
      (ssl.details ? "<small>" + escapeHtml(ssl.details) + "</small>" : "");

    // Headers
    const headersContainer = document.getElementById("headers-result");
    headersContainer.innerHTML = "";
    (data.headers || []).forEach(function (h) {
      const div = document.createElement("div");
      div.className = "header-item " + (h.present ? "present" : "missing");
      div.innerHTML =
        "<div class=\"name\">" + escapeHtml(h.header) + (h.present ? " ✓" : " — mungon") + "</div>" +
        (h.value ? "<div class=\"value\">" + escapeHtml(h.value) + "</div>" : "") +
        (h.recommendation ? "<div class=\"rec\">" + escapeHtml(h.recommendation) + "</div>" : "");
      headersContainer.appendChild(div);
    });

    // Privacy / Terms links
    const privacyContainer = document.getElementById("privacy-result");
    const links = data.privacy_terms_links || [];
    if (links.length === 0) {
      privacyContainer.innerHTML = "<p class=\"none\">Nuk u gjetën lidhje të qarta për politika privatësie ose kushte përdorimi.</p>";
    } else {
      const ul = document.createElement("ul");
      links.forEach(function (item) {
        const li = document.createElement("li");
        const a = document.createElement("a");
        a.href = item.url;
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        a.textContent = item.text || item.url;
        li.appendChild(a);
        ul.appendChild(li);
      });
      privacyContainer.innerHTML = "";
      privacyContainer.appendChild(ul);
    }

    reportSection.classList.remove("hidden");
  }

  function formatDate(iso) {
    if (!iso) return "";
    try {
      const d = new Date(iso);
      return d.toLocaleString("sq-AL");
    } catch (_) {
      return iso;
    }
  }

  function escapeHtml(s) {
    const div = document.createElement("div");
    div.textContent = s;
    return div.innerHTML;
  }

  function doAnalyze() {
    const url = (urlInput.value || "").trim();
    if (!url) {
      showError("Ju lutemi vendosni një URL.");
      return;
    }

    showLoading(true);
    analyzeBtn.disabled = true;

    fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: url }),
    })
      .then(function (res) {
        return res.json().then(function (data) {
          if (!res.ok) throw new Error(data.error || "Gabim në server");
          return data;
        });
      })
      .then(showReport)
      .catch(function (err) {
        showError(err.message || "Ndodhi një gabim. Provoni përsëri.");
      })
      .finally(function () {
        showLoading(false);
        analyzeBtn.disabled = false;
      });
  }

  analyzeBtn.addEventListener("click", doAnalyze);
  urlInput.addEventListener("keydown", function (e) {
    if (e.key === "Enter") doAnalyze();
  });
})();
