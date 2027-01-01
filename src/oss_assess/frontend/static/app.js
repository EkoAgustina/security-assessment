(function () {
  "use strict";

  var STEP_ORDER = [
    "clone",
    "inspect",
    "scorecard",
    "provenance",
    "osv-scanner",
    "syft",
    "grype",
    "gitleaks",
    "zizmor",
    "actionlint",
    "trivy",
    "opengrep",
    "malcontent",
    "malcontent-diff",
    "guarddog",
    "finalize"
  ];

  var SCANNER_STEPS = {
    scorecard: true,
    provenance: true,
    "osv-scanner": true,
    syft: true,
    grype: true,
    gitleaks: true,
    zizmor: true,
    actionlint: true,
    trivy: true,
    opengrep: true,
    malcontent: true,
    "malcontent-diff": true,
    guarddog: true
  };

  function detectStepIndex(stageText) {
    var text = (stageText || "").toLowerCase();
    if (!text || text.indexOf("queued") !== -1) {
      return -1;
    }
    if (text.indexOf("cloning") !== -1 || text.indexOf("clone") !== -1) {
      return 0;
    }
    if (text.indexOf("inspect") !== -1 || text.indexOf("ecosystem") !== -1) {
      return 1;
    }
    for (var i = 2; i < STEP_ORDER.length - 1; i += 1) {
      if (text.indexOf(STEP_ORDER[i]) !== -1) {
        return i;
      }
    }
    if (text.indexOf("completed") !== -1 || text.indexOf("finaliz") !== -1) {
      return STEP_ORDER.length - 1;
    }
    return 0;
  }

  function parseSelectedScanners(root) {
    var raw = root ? root.getAttribute("data-selected-scanners") || "" : "";
    var map = {};
    if (!raw.trim()) {
      return null;
    }
    raw.split(",").forEach(function (name) {
      var trimmed = name.trim();
      if (trimmed) {
        map[trimmed] = true;
      }
    });
    return map;
  }

  function updateChecklist(stageText, selectedMap) {
    var list = document.getElementById("progress-steps");
    if (!list) {
      return;
    }
    var activeIdx = detectStepIndex(stageText);
    var items = list.querySelectorAll("li[data-step]");
    for (var i = 0; i < items.length; i += 1) {
      var stepName = items[i].getAttribute("data-step") || "";
      items[i].className = "";
      if (selectedMap && SCANNER_STEPS[stepName] && !selectedMap[stepName]) {
        items[i].className = "step-unselected";
        continue;
      }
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

    var selectedMap = parseSelectedScanners(root);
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
      elapsedEl.textContent = "Elapsed: " + secs + "s";
    }

    updateElapsed();
    updateChecklist(stageText ? stageText.textContent : "", selectedMap);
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
            updateChecklist(data.stage, selectedMap);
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

  function initScannerSelector() {
    var form = document.getElementById("assessment-form");
    var boxes = Array.prototype.slice.call(document.querySelectorAll(".scanner-checkbox"));
    if (!form || !boxes.length) {
      return;
    }

    var btnReady = document.getElementById("btn-select-ready");
    var btnAll = document.getElementById("btn-select-all");
    var btnClear = document.getElementById("btn-clear-scanners");
    var errorBanner = document.getElementById("scanner-validation-error");

    function clearError() {
      if (errorBanner) {
        errorBanner.textContent = "";
        errorBanner.hidden = true;
      }
    }

    if (btnReady) {
      btnReady.addEventListener("click", function () {
        boxes.forEach(function (box) {
          box.checked = box.getAttribute("data-ready") === "true";
        });
        clearError();
      });
    }
    if (btnAll) {
      btnAll.addEventListener("click", function () {
        boxes.forEach(function (box) {
          box.checked = true;
        });
        clearError();
      });
    }
    if (btnClear) {
      btnClear.addEventListener("click", function () {
        boxes.forEach(function (box) {
          box.checked = false;
        });
      });
    }

    boxes.forEach(function (box) {
      box.addEventListener("change", clearError);
    });

    form.addEventListener("submit", function (event) {
      var anyChecked = boxes.some(function (box) {
        return box.checked;
      });
      if (!anyChecked) {
        event.preventDefault();
        if (errorBanner) {
          errorBanner.textContent =
            "Please select at least one scanner before starting an assessment.";
          errorBanner.hidden = false;
        }
      }
    });
  }

  function initConfirmDialogAndHistory() {
    var dialog = document.getElementById("confirm-dialog");
    var titleEl = document.getElementById("confirm-dialog-title");
    var messageEl = document.getElementById("confirm-dialog-message");
    var cancelBtn = document.getElementById("confirm-dialog-cancel");
    var submitBtn = document.getElementById("confirm-dialog-submit");
    var pendingForm = null;

    function openConfirm(form, title, message) {
      if (!dialog || typeof dialog.showModal !== "function") {
        form.submit();
        return;
      }
      pendingForm = form;
      if (titleEl) {
        titleEl.textContent = title || "Confirm Action";
      }
      if (messageEl) {
        messageEl.textContent = message || "Are you sure you want to continue?";
      }
      dialog.showModal();
    }

    if (cancelBtn && dialog) {
      cancelBtn.addEventListener("click", function () {
        pendingForm = null;
        dialog.close();
      });
    }

    if (submitBtn && dialog) {
      submitBtn.addEventListener("click", function () {
        var formToSubmit = pendingForm;
        pendingForm = null;
        dialog.close();
        if (formToSubmit) {
          formToSubmit.submit();
        }
      });
    }

    var confirmForms = Array.prototype.slice.call(document.querySelectorAll(".confirmable-form"));
    confirmForms.forEach(function (form) {
      form.addEventListener("submit", function (event) {
        event.preventDefault();
        var title = form.getAttribute("data-confirm-title") || "Confirm Delete";
        var msg = form.getAttribute("data-confirm-message") || "Permanently delete this item?";
        openConfirm(form, title, msg);
      });
    });

    var selectAllBox = document.getElementById("select-all-history");
    var rowBoxes = Array.prototype.slice.call(document.querySelectorAll(".history-checkbox"));
    var compareBtn = document.getElementById("btn-compare-selected");
    var bulkBtn = document.getElementById("btn-delete-selected");
    var bulkForm = document.getElementById("bulk-delete-form");

    if (!rowBoxes.length || !bulkBtn || !bulkForm) {
      return;
    }

    function enabledRowBoxes() {
      return rowBoxes.filter(function (box) {
        return !box.disabled;
      });
    }

    function syncBulkState() {
      var enabled = enabledRowBoxes();
      var checkedBoxes = enabled.filter(function (box) {
        return box.checked;
      });
      var checkedCount = checkedBoxes.length;
      bulkBtn.disabled = checkedCount === 0;
      bulkBtn.textContent = "Delete Selected (" + checkedCount + ")";
      if (compareBtn) {
        var doneCount = checkedBoxes.filter(function (box) {
          return box.getAttribute("data-status") === "DONE";
        }).length;
        compareBtn.disabled = !(checkedCount === 2 && doneCount === 2);
      }
      if (selectAllBox) {
        selectAllBox.checked = enabled.length > 0 && checkedCount === enabled.length;
        selectAllBox.indeterminate = checkedCount > 0 && checkedCount < enabled.length;
      }
    }

    if (compareBtn) {
      compareBtn.addEventListener("click", function () {
        var checkedBoxes = enabledRowBoxes().filter(function (box) {
          return box.checked;
        });
        if (checkedBoxes.length !== 2) {
          return;
        }
        var pair = checkedBoxes.map(function (box, idx) {
          return {
            id: box.value,
            status: box.getAttribute("data-status") || "",
            createdAt: box.getAttribute("data-created-at") || "",
            domIndex: idx
          };
        });
        if (pair[0].status !== "DONE" || pair[1].status !== "DONE") {
          return;
        }
        pair.sort(function (a, b) {
          if (a.createdAt < b.createdAt) {
            return -1;
          }
          if (a.createdAt > b.createdAt) {
            return 1;
          }
          return a.domIndex - b.domIndex;
        });
        window.location.assign(
          "/compare?base=" +
            encodeURIComponent(pair[0].id) +
            "&target=" +
            encodeURIComponent(pair[1].id)
        );
      });
    }

    if (selectAllBox) {
      selectAllBox.addEventListener("change", function () {
        var targetState = Boolean(selectAllBox.checked);
        enabledRowBoxes().forEach(function (box) {
          box.checked = targetState;
        });
        syncBulkState();
      });
    }

    rowBoxes.forEach(function (box) {
      box.addEventListener("change", syncBulkState);
    });

    bulkForm.addEventListener("submit", function (event) {
      event.preventDefault();
      var checkedCount = enabledRowBoxes().filter(function (box) {
        return box.checked;
      }).length;
      if (checkedCount === 0) {
        return;
      }
      openConfirm(
        bulkForm,
        "Delete Selected Assessments",
        "Permanently delete " + checkedCount + " selected assessment(s) from local history?"
      );
    });

    syncBulkState();
  }

  function buildGroupedView(visibleRows, container) {
    while (container.firstChild) {
      container.removeChild(container.firstChild);
    }
    var groups = {};
    var order = [];

    visibleRows.forEach(function (row) {
      var pkg = row.getAttribute("data-package") || row.getAttribute("data-scanner") || "other";
      if (!groups[pkg]) {
        groups[pkg] = [];
        order.push(pkg);
      }
      groups[pkg].push(row);
    });

    if (!order.length) {
      var empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "No findings match the current filter.";
      container.appendChild(empty);
      return;
    }

    order.forEach(function (pkg) {
      var card = document.createElement("div");
      card.className = "group-card";

      var details = document.createElement("details");
      details.open = true;

      var summary = document.createElement("summary");
      summary.textContent = pkg + " (" + groups[pkg].length + " finding(s))";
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
    var pageLimit = 20;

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
        return rowScanner === "osv-scanner" || rowScanner === "grype";
      }
      if (activeQuickFilter === "iac") {
        return rowScanner === "trivy";
      }
      if (activeQuickFilter === "code") {
        return (
          rowScanner === "opengrep" ||
          rowScanner === "malcontent" ||
          rowScanner === "malcontent-diff" ||
          rowScanner === "guarddog"
        );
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
          countEl.textContent =
            "Showing " +
            matched.length +
            " of " +
            rows.length +
            " findings (grouped by package).";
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
          showMoreBtn.textContent =
            "Show 20 more (" + (matched.length - pageLimit) + " remaining)";
        } else {
          showMoreBtn.hidden = true;
        }
      }

      if (countEl) {
        countEl.textContent =
          "Showing " +
          displayed +
          " of " +
          matched.length +
          " matching findings (" +
          rows.length +
          " total).";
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
            activeQuickFilter === "iac" ||
            activeQuickFilter === "code") &&
          scannerSelect
        ) {
          scannerSelect.value = "";
        }
        syncQuickChipStyles();
        pageLimit = 20;
        applyFilter();
      });
    });

    if (severitySelect) {
      severitySelect.addEventListener("change", function () {
        if (activeQuickFilter === "crit_high") {
          activeQuickFilter = "all";
          syncQuickChipStyles();
        }
        pageLimit = 20;
        applyFilter();
      });
    }
    if (scannerSelect) {
      scannerSelect.addEventListener("change", function () {
        if (
          activeQuickFilter === "secrets" ||
          activeQuickFilter === "ci" ||
          activeQuickFilter === "deps" ||
          activeQuickFilter === "iac" ||
          activeQuickFilter === "code"
        ) {
          activeQuickFilter = "all";
          syncQuickChipStyles();
        }
        pageLimit = 20;
        applyFilter();
      });
    }
    if (queryInput) {
      queryInput.addEventListener("input", function () {
        pageLimit = 20;
        applyFilter();
      });
    }
    if (groupToggle) {
      groupToggle.addEventListener("change", applyFilter);
    }
    if (showMoreBtn) {
      showMoreBtn.addEventListener("click", function () {
        pageLimit += 20;
        applyFilter();
      });
    }

    syncQuickChipStyles();
    applyFilter();
  }

  initScannerSelector();
  initConfirmDialogAndHistory();
  initPolling();
  initFiltersAndPagination();
})();
