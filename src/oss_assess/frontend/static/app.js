(function () {
  "use strict";

  var STEP_ORDER = [
    "clone",
    "inspect",
    "scorecard",
    "osv-scanner",
    "gitleaks",
    "zizmor",
    "actionlint",
    "opengrep",
    "malcontent",
    "finalize"
  ];

  function detectStepIndex(stageText) {
    var text = (stageText || "").toLowerCase();
    if (!text || text.indexOf("antrean") !== -1) {
      return -1;
    }
    if (text.indexOf("mengambil repositori") !== -1 || text.indexOf("clone") !== -1) {
      return 0;
    }
    if (text.indexOf("deteksi") !== -1 || text.indexOf("ekosistem") !== -1) {
      return 1;
    }
    for (var i = 2; i < STEP_ORDER.length - 1; i += 1) {
      if (text.indexOf(STEP_ORDER[i]) !== -1) {
        return i;
      }
    }
    if (text.indexOf("selesai") !== -1 || text.indexOf("finalisasi") !== -1) {
      return STEP_ORDER.length - 1;
    }
    return 0;
  }

  function updateChecklist(stageText) {
    var list = document.getElementById("progress-steps");
    if (!list) {
      return;
    }
    var activeIdx = detectStepIndex(stageText);
    var items = list.querySelectorAll("li[data-step]");
    for (var i = 0; i < items.length; i += 1) {
      items[i].className = "";
      if (i < activeIdx) {
        items[i].className = "step-done";
      } else if (i === activeIdx) {
        items[i].className = "step-active";
      }
    }
  }

  function initPolling() {
    var root = document.getElementById("assessment-root");
    if (!root) {
      return;
    }
    var status = root.getAttribute("data-status");
    var assessmentId = root.getAttribute("data-assessment-id");
    if (!assessmentId || (status !== "QUEUED" && status !== "RUNNING")) {
      return;
    }

    var badge = document.getElementById("job-status-badge");
    var stageText = document.getElementById("job-stage-text");
    var elapsedEl = document.getElementById("job-elapsed");
    var startedAtRaw = root.getAttribute("data-started-at");
    var startMs = startedAtRaw ? Date.parse(startedAtRaw) : Date.now();
    if (isNaN(startMs)) {
      startMs = Date.now();
    }

    function updateElapsed() {
      if (!elapsedEl) {
        return;
      }
      var secs = Math.max(0, Math.floor((Date.now() - startMs) / 1000));
      elapsedEl.textContent = "Durasi berjalan: " + secs + " dtk";
    }

    updateElapsed();
    updateChecklist(stageText ? stageText.textContent : "");
    var elapsedTimer = window.setInterval(updateElapsed, 1000);

    function poll() {
      fetch("/api/assessments/" + encodeURIComponent(assessmentId), {
        credentials: "same-origin",
        headers: { Accept: "application/json" }
      })
        .then(function (resp) {
          if (!resp.ok) {
            return null;
          }
          return resp.json();
        })
        .then(function (data) {
          if (!data) {
            window.setTimeout(poll, 2000);
            return;
          }
          if (badge && typeof data.status === "string") {
            badge.textContent = data.status;
            badge.className = "badge badge-" + data.status.toLowerCase();
          }
          if (stageText && typeof data.stage === "string") {
            stageText.textContent = data.stage;
            updateChecklist(data.stage);
          }
          if (data.status === "DONE" || data.status === "FAILED") {
            window.clearInterval(elapsedTimer);
            window.location.reload();
            return;
          }
          window.setTimeout(poll, 1500);
        })
        .catch(function () {
          window.setTimeout(poll, 3000);
        });
    }

    window.setTimeout(poll, 1500);
  }

  function buildGroupedView(visibleRows, container) {
    while (container.firstChild) {
      container.removeChild(container.firstChild);
    }
    var groups = {};
    var order = [];

    visibleRows.forEach(function (row) {
      var pkg = row.getAttribute("data-package") || row.getAttribute("data-scanner") || "lainnya";
      if (!groups[pkg]) {
        groups[pkg] = [];
        order.push(pkg);
      }
      groups[pkg].push(row);
    });

    if (!order.length) {
      var empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "Tidak ada temuan yang cocok dengan filter.";
      container.appendChild(empty);
      return;
    }

    order.forEach(function (pkg) {
      var card = document.createElement("div");
      card.className = "group-card";

      var details = document.createElement("details");
      details.open = true;

      var summary = document.createElement("summary");
      summary.textContent = pkg + " (" + groups[pkg].length + " temuan)";
      details.appendChild(summary);

      var list = document.createElement("ul");
      list.className = "compact-list";
      groups[pkg].forEach(function (row) {
        var li = document.createElement("li");
        var sev = row.getAttribute("data-severity") || "INFO";
        var title = row.getAttribute("data-title") || "";
        var badge = document.createElement("span");
        badge.className = "badge badge-sev-" + sev.toLowerCase();
        badge.textContent = sev;
        li.appendChild(badge);
        li.appendChild(document.createTextNode(" " + title));
        list.appendChild(li);
      });
      details.appendChild(list);
      card.appendChild(details);
      container.appendChild(card);
    });
  }

  function initFiltersAndPagination() {
    var severitySelect = document.getElementById("filter-severity");
    var scannerSelect = document.getElementById("filter-scanner");
    var queryInput = document.getElementById("filter-query");
    var quickChips = Array.prototype.slice.call(document.querySelectorAll(".quick-chip"));
    var groupToggle = document.getElementById("toggle-group-package");
    var groupedContainer = document.getElementById("grouped-packages-view");
    var tableWrap = document.getElementById("findings-table-wrap");
    var showMoreBtn = document.getElementById("btn-show-more");
    var countEl = document.getElementById("filter-count");
    var rows = Array.prototype.slice.call(document.querySelectorAll(".finding-row"));
    if (!rows.length) {
      return;
    }

    var activeQuickFilter = "all";
    var pageLimit = 50;

    function syncQuickChipStyles() {
      quickChips.forEach(function (chip) {
        var key = chip.getAttribute("data-quick-filter") || "all";
        chip.classList.toggle("btn-active", key === activeQuickFilter);
      });
    }

    function matchesQuickFilter(rowSev, rowScanner) {
      if (activeQuickFilter === "crit_high") {
        return rowSev === "CRITICAL" || rowSev === "HIGH";
      }
      if (activeQuickFilter === "secrets") {
        return rowScanner === "gitleaks";
      }
      if (activeQuickFilter === "ci") {
        return rowScanner === "zizmor" || rowScanner === "actionlint";
      }
      if (activeQuickFilter === "deps") {
        return rowScanner === "osv-scanner";
      }
      if (activeQuickFilter === "code") {
        return rowScanner === "opengrep" || rowScanner === "malcontent";
      }
      return true;
    }

    function applyFilter() {
      var sev = severitySelect ? severitySelect.value : "";
      var scanner = scannerSelect ? scannerSelect.value : "";
      var query = queryInput ? queryInput.value.trim().toLowerCase() : "";
      var matched = [];

      rows.forEach(function (row) {
        var rowSev = row.getAttribute("data-severity") || "";
        var rowScanner = row.getAttribute("data-scanner") || "";
        var rowSearch = (row.getAttribute("data-search") || "").toLowerCase();
        var match =
          matchesQuickFilter(rowSev, rowScanner) &&
          (!sev || rowSev === sev) &&
          (!scanner || rowScanner === scanner) &&
          (!query || rowSearch.indexOf(query) !== -1);
        if (match) {
          matched.push(row);
        } else {
          row.hidden = true;
        }
      });

      var isGrouped = Boolean(groupToggle && groupToggle.checked);
      if (isGrouped && groupedContainer && tableWrap) {
        tableWrap.hidden = true;
        groupedContainer.hidden = false;
        if (showMoreBtn) {
          showMoreBtn.hidden = true;
        }
        buildGroupedView(matched, groupedContainer);
        if (countEl) {
          countEl.textContent = "Menampilkan " + matched.length + " dari " + rows.length + " temuan (dikelompokkan per paket).";
        }
        return;
      }

      if (groupedContainer && tableWrap) {
        groupedContainer.hidden = true;
        tableWrap.hidden = false;
      }

      var displayed = Math.min(matched.length, pageLimit);
      for (var i = 0; i < matched.length; i += 1) {
        matched[i].hidden = i >= pageLimit;
      }

      if (showMoreBtn) {
        if (matched.length > pageLimit) {
          showMoreBtn.hidden = false;
          showMoreBtn.textContent = "Tampilkan 50 lagi (" + (matched.length - pageLimit) + " tersisa)";
        } else {
          showMoreBtn.hidden = true;
        }
      }

      if (countEl) {
        countEl.textContent =
          "Menampilkan " + displayed + " dari " + matched.length + " temuan cocok (total " + rows.length + ").";
      }
    }

    quickChips.forEach(function (chip) {
      chip.addEventListener("click", function () {
        activeQuickFilter = chip.getAttribute("data-quick-filter") || "all";
        if (activeQuickFilter === "crit_high" && severitySelect) {
          severitySelect.value = "";
        }
        if (
          (activeQuickFilter === "secrets" ||
            activeQuickFilter === "ci" ||
            activeQuickFilter === "deps" ||
            activeQuickFilter === "code") &&
          scannerSelect
        ) {
          scannerSelect.value = "";
        }
        syncQuickChipStyles();
        pageLimit = 50;
        applyFilter();
      });
    });

    if (severitySelect) {
      severitySelect.addEventListener("change", function () {
        if (activeQuickFilter === "crit_high") {
          activeQuickFilter = "all";
          syncQuickChipStyles();
        }
        pageLimit = 50;
        applyFilter();
      });
    }
    if (scannerSelect) {
      scannerSelect.addEventListener("change", function () {
        if (
          activeQuickFilter === "secrets" ||
          activeQuickFilter === "ci" ||
          activeQuickFilter === "deps" ||
          activeQuickFilter === "code"
        ) {
          activeQuickFilter = "all";
          syncQuickChipStyles();
        }
        pageLimit = 50;
        applyFilter();
      });
    }
    if (queryInput) {
      queryInput.addEventListener("input", function () {
        pageLimit = 50;
        applyFilter();
      });
    }
    if (groupToggle) {
      groupToggle.addEventListener("change", applyFilter);
    }
    if (showMoreBtn) {
      showMoreBtn.addEventListener("click", function () {
        pageLimit += 50;
        applyFilter();
      });
    }

    syncQuickChipStyles();
    applyFilter();
  }

  initPolling();
  initFiltersAndPagination();
})();
