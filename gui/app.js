/* --------------------------------------------------------------------------
   Log Intelligence · dashboard behaviour
   Vanilla JavaScript, no build step and no external dependencies.
   -------------------------------------------------------------------------- */

(() => {
  "use strict";

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

  const VIEWS = {
    analyze: "Analyze",
    performance: "Performance",
    rules: "Detection rules",
  };

  const SEVERITIES = [
    { key: "CRITICAL", label: "Critical", color: "#8f3b35" },
    { key: "HIGH", label: "High", color: "#b05a45" },
    { key: "MEDIUM", label: "Medium", color: "#c08a3e" },
    { key: "LOW", label: "Low", color: "#7d8b5b" },
    { key: "INFO", label: "Info", color: "#5b7c8a" },
    { key: "DEBUG", label: "Debug", color: "#a9a597" },
    { key: "UNKNOWN", label: "Unknown", color: "#d0c5b1" },
  ];

  const RULES = [
    {
      id: "failed_login",
      key: "REPEATED_FAILED_LOGINS",
      name: "Repeated failed logins",
      short: "Failed logins",
      threshold: "5 failures in 5 minutes",
      tone: "rose",
      icon: "i-alert",
      description:
        "Groups failed login attempts by source IP in a five-minute window. Five or more failures from one address is treated as a probable brute-force attempt.",
      example: "10.0.0.1 has six failures between 09:01 and 09:06 UTC.",
    },
    {
      id: "high_rate",
      key: "HIGH_EVENT_RATE",
      name: "High event rate",
      short: "High rate",
      threshold: "100 events in 60 seconds",
      tone: "amber",
      icon: "i-performance",
      description:
        "Looks for one source IP producing an unusually large number of events inside a one-minute window, which can indicate scanning or log flooding.",
      example: "The high_rate.csv fixture crosses 100 events in one minute.",
    },
    {
      id: "error_spike",
      key: "ERROR_SPIKE",
      name: "Error spike",
      short: "Error spike",
      threshold: "10 errors at 2× baseline",
      tone: "slate",
      icon: "i-analyze",
      description:
        "Compares errors in each minute with the average of the previous five minutes. Ten or more errors at twice the baseline is reported as a spike.",
      example: "errorspike.csv creates a burst after a quiet baseline.",
    },
    {
      id: "restricted",
      key: "RESTRICTED_RESOURCE_ATTEMPTS",
      name: "Restricted resource attempts",
      short: "Restricted",
      threshold: "3 attempts in 5 minutes",
      tone: "gold",
      icon: "i-rules",
      description:
        "Counts attempts to touch restricted prefixes such as /admin, /root and /etc/shadow. Three attempts from one source IP in five minutes is flagged.",
      example: "10.0.0.2 tries /admin four times.",
    },
    {
      id: "nonworking",
      key: "NON_WORKING_HOURS_ACTIVITY",
      name: "Off-hours activity",
      short: "Off-hours",
      threshold: "5 events outside work hours",
      tone: "olive",
      icon: "i-clock",
      description:
        "Flags five or more events from one source IP outside 08:00–18:00 UTC on ISO weekdays, using the configured working calendar.",
      example: "10.0.0.3 is active at 02:00 UTC on a weekday.",
    },
  ];

  const FINDING_META = Object.fromEntries(
    RULES.map((rule) => [rule.key, { label: rule.name, tone: rule.tone, icon: rule.icon }])
  );

  const LOADING_STEPS = [
    ["Reading your log file…", "Parsing records and normalizing timestamps."],
    ["Extracting source addresses…", "Grouping events by IP and building time windows."],
    ["Applying detection rules…", "Checking failure, rate, error, resource and off-hours windows."],
    ["Summarizing results…", "Aggregating statistics, severities and findings."],
    ["Finishing up…", "The analyzer is merging partial results."],
  ];

  const state = {
    health: null,
    view: "analyze",
    file: null,
    sample: null,
    engine: "sequential",
    threads: 4,
    ranks: 2,
    disabled: new Set(),
    running: false,
    result: null,
    findingsFilter: "all",
    showAllIps: false,
    demo: null,
    demoPromise: null,
    loadingTimer: null,
    loadingStart: 0,
    loadingStep: -1,
  };

  let toastTimer = null;

  const UTC_TIME = new Intl.DateTimeFormat("en-GB", {
    timeZone: "UTC",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  });
  const UTC_DATE = new Intl.DateTimeFormat("en-GB", {
    timeZone: "UTC",
    day: "numeric",
    month: "short",
    year: "numeric",
  });

  /* ------------------------------------------------------------------------
     Formatting helpers
     ------------------------------------------------------------------------ */

  function escapeHtml(value) {
    return String(value ?? "").replace(/[&<>"']/g, (character) => {
      switch (character) {
        case "&":
          return "&amp;";
        case "<":
          return "&lt;";
        case ">":
          return "&gt;";
        case '"':
          return "&quot;";
        default:
          return "&#39;";
      }
    });
  }

  function formatNumber(value) {
    const number = Number(value);
    if (!Number.isFinite(number)) return "—";
    return number.toLocaleString("en-US", { maximumFractionDigits: 0 });
  }

  function formatBytes(bytes) {
    const value = Number(bytes);
    if (!Number.isFinite(value) || value < 0) return "—";
    if (value < 1024) return `${value} B`;
    if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
    return `${(value / (1024 * 1024)).toFixed(1)} MB`;
  }

  function formatSeconds(seconds) {
    const value = Number(seconds);
    if (!Number.isFinite(value)) return "—";
    if (value >= 60) return `${(value / 60).toFixed(2)} min`;
    if (value >= 1) return `${value.toFixed(3)} s`;
    if (value >= 0.001) return `${(value * 1000).toFixed(2)} ms`;
    return `${(value * 1e6).toFixed(1)} µs`;
  }

  function utcTime(date) {
    return UTC_TIME.format(date);
  }

  function utcDate(date) {
    return UTC_DATE.format(date);
  }

  function formatWindow(start, end) {
    const first = new Date(start);
    const last = new Date(end);
    if (Number.isNaN(first.getTime()) || Number.isNaN(last.getTime())) return "—";
    const dayFirst = utcDate(first);
    const dayLast = utcDate(last);
    if (dayFirst === dayLast) {
      return `${utcTime(first)}–${utcTime(last)} UTC · ${dayFirst}`;
    }
    return `${dayFirst} ${utcTime(first)} – ${dayLast} ${utcTime(last)} UTC`;
  }

  function formatUtcStamp(value) {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return "—";
    return `${utcDate(date)}, ${utcTime(date)} UTC`;
  }

  function formatConfig(configuration) {
    const hybrid = /^hybrid-(\d+)x(\d+)$/.exec(configuration || "");
    if (hybrid) {
      return {
        title: "Hybrid",
        detail: `${hybrid[1]} ranks × ${hybrid[2]} threads`,
      };
    }
    const openmp = /^openmp-(\d+)$/.exec(configuration || "");
    if (openmp) {
      return { title: "OpenMP", detail: `${openmp[1]} threads` };
    }
    const mpi = /^mpi-(\d+)$/.exec(configuration || "");
    if (mpi) {
      return { title: "MPI", detail: `${mpi[1]} processes` };
    }
    if (configuration === "sequential") {
      return { title: "Sequential", detail: "1 process" };
    }
    return { title: configuration || "Configuration", detail: "" };
  }

  function normalizeView(value) {
    return Object.prototype.hasOwnProperty.call(VIEWS, value) ? value : "analyze";
  }

  function engineInfo(id) {
    return state.health?.engines?.find((engine) => engine.id === id) || null;
  }

  function selectedInputName() {
    return state.file?.name || state.sample || "log file";
  }

  /* ------------------------------------------------------------------------
     Startup and static events
     ------------------------------------------------------------------------ */

  async function init() {
    bindStatic();
    renderRuleToggles();
    updateRulesSummary();
    renderRuleCards();

    const initial = normalizeView(location.hash.replace(/^#/, ""));
    setView(initial, true, false);
    await loadHealth();

    const params = new URLSearchParams(location.search);
    if (params.get("demo") === "1" && state.health) {
      const sample =
        state.health.samples.find((item) => item.id === "sample.csv") ||
        state.health.samples[0];
      if (sample) {
        selectSample(sample.id);
        runAnalysis();
      }
    }
  }

  function bindStatic() {
    document.addEventListener("click", (event) => {
      const trigger = event.target.closest("[data-view]");
      if (!trigger) return;
      if (trigger.tagName === "A") event.preventDefault();
      if (trigger.disabled) return;
      setView(trigger.dataset.view, true, true);
    });

    document.addEventListener("keydown", (event) => {
      if (event.metaKey || event.ctrlKey || event.altKey) {
        if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
          event.preventDefault();
          runAnalysis();
        }
        return;
      }
      if (event.target.closest("input, textarea, select")) return;
      const shortcuts = { 1: "analyze", 2: "performance", 3: "rules" };
      if (shortcuts[event.key]) {
        event.preventDefault();
        setView(shortcuts[event.key], true, true);
      }
    });

    window.addEventListener("hashchange", () => {
      setView(normalizeView(location.hash.replace(/^#/, "")), false, true);
    });

    const dropzone = $("#dropzone");
    const fileInput = $("#file-input");
    dropzone.addEventListener("click", () => fileInput.click());
    dropzone.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        fileInput.click();
      }
    });
    fileInput.addEventListener("change", (event) => {
      const file = event.target.files?.[0];
      if (file) handleFiles([file]);
      event.target.value = "";
    });

    ["dragenter", "dragover"].forEach((name) => {
      dropzone.addEventListener(name, (event) => {
        event.preventDefault();
        dropzone.classList.add("is-dragging");
      });
    });
    ["dragleave", "dragend"].forEach((name) => {
      dropzone.addEventListener(name, () => dropzone.classList.remove("is-dragging"));
    });
    dropzone.addEventListener("drop", (event) => {
      event.preventDefault();
      dropzone.classList.remove("is-dragging");
      handleFiles(event.dataTransfer?.files);
    });
    window.addEventListener("dragover", (event) => event.preventDefault());
    window.addEventListener("drop", (event) => {
      event.preventDefault();
      if (event.target.closest("#dropzone")) return;
      handleFiles(event.dataTransfer?.files);
    });

    $("#samples").addEventListener("click", (event) => {
      const button = event.target.closest("[data-sample]");
      if (button) selectSample(button.dataset.sample);
    });

    $("#engine-grid").addEventListener("click", (event) => {
      const button = event.target.closest("[data-engine]");
      if (button && !button.disabled) chooseEngine(button.dataset.engine);
    });

    $("#thread-options").addEventListener("click", (event) => {
      const button = event.target.closest("[data-value]");
      if (!button || state.running) return;
      state.threads = Number(button.dataset.value);
      updateWorkerPanel();
      updateRunButton();
    });

    $("#rank-options").addEventListener("click", (event) => {
      const button = event.target.closest("[data-value]");
      if (!button || state.running) return;
      state.ranks = Number(button.dataset.value);
      updateWorkerPanel();
      updateRunButton();
    });

    $("#rule-toggles").addEventListener("click", (event) => {
      const toggle = event.target.closest(".switch");
      if (!toggle || state.running) return;
      const id = toggle.dataset.rule;
      const nowDisabled = !state.disabled.has(id);
      if (nowDisabled) state.disabled.add(id);
      else state.disabled.delete(id);
      toggle.setAttribute("aria-checked", String(!nowDisabled));
      toggle.closest(".rule-toggle")?.classList.toggle("is-off", nowDisabled);
      updateRulesSummary();
    });

    $("#rules-reset").addEventListener("click", () => {
      if (state.running) return;
      state.disabled.clear();
      renderRuleToggles();
      updateRulesSummary();
      showToast("Detection rules reset to their defaults.");
    });

    $("#file-clear").addEventListener("click", clearSelection);
    $("#run-button").addEventListener("click", runAnalysis);
    $("#new-run").addEventListener("click", runAnalysis);
    $("#retry-button").addEventListener("click", runAnalysis);
    $("#export-button").addEventListener("click", exportResult);

    $("#show-all-ips").addEventListener("click", () => {
      if (!state.result) return;
      state.showAllIps = !state.showAllIps;
      renderIpTable(state.result.report);
    });

    $("#finding-filters").addEventListener("click", (event) => {
      const chip = event.target.closest("[data-filter]");
      if (!chip || !state.result) return;
      state.findingsFilter = chip.dataset.filter;
      renderFindings(state.result.report);
    });
  }

  async function loadHealth() {
    try {
      const response = await fetch("/api/health", { cache: "no-store" });
      if (!response.ok) throw new Error(`Health check failed (${response.status}).`);
      const health = await response.json();
      if (!health.ok) throw new Error(health.error || "Health check failed.");
      state.health = health;
      applyHealth(health);
    } catch (error) {
      setEngineStatus("error", "Service unavailable");
      showToast(
        "Could not reach the local analyzer service. Restart scripts/gui.py.",
        true
      );
      updateRunButton();
    }
  }

  function applyHealth(health) {
    const release = health.release || {};
    $("#release-name").textContent = release.name || "local";
    $("#footer-release").textContent = release.name
      ? `${release.name}${release.commit ? ` · ${release.commit}` : ""}`
      : "local build";
    $("#upload-limit").textContent = health.limits?.max_upload_mb ?? 256;

    const anyEngine = health.engines.some((engine) => engine.available);
    setEngineStatus(
      anyEngine ? "ready" : "error",
      anyEngine ? "Analyzer ready" : "Build required"
    );
    $("#build-banner").hidden = anyEngine;

    renderSamples(health.samples || []);
    renderEngineGrid();

    if (!state.engine || !engineInfo(state.engine)?.available) {
      const first = health.engines.find((engine) => engine.available);
      state.engine = first ? first.id : null;
      renderEngineGrid();
    }

    updateWorkerPanel();
    updateRunButton();

    if (health.demo_available) {
      loadDemo();
    } else {
      $("#hero-speedup").textContent = "—";
      renderPerformanceUnavailable(
        "The measured Phase 4 demo data is not available.",
        "Run `make demo` in the project folder to generate it."
      );
    }
  }

  function setEngineStatus(kind, text) {
    const pill = $("#engine-status");
    pill.className = `status-pill is-${kind}`;
    const label = pill.querySelector("span");
    if (label) label.textContent = text;
  }

  function renderSamples(samples) {
    const container = $("#samples");
    if (!samples.length) {
      container.innerHTML =
        '<p class="muted" style="margin:6px 0 0">No built-in samples found. Restore the data/ folder.</p>';
      return;
    }
    container.innerHTML = samples
      .map((sample) => {
        const active = state.sample === sample.id ? " is-active" : "";
        return `
          <button class="sample-btn${active}" type="button" data-sample="${escapeHtml(sample.id)}">
            <span class="sample-icon">
              <svg class="icon" aria-hidden="true"><use href="#${sample.format === "syslog" ? "i-file" : "i-grid"}"></use></svg>
            </span>
            <span class="sample-text">
              <strong>${escapeHtml(sample.label)}</strong>
              <small>${escapeHtml(sample.detail)}</small>
            </span>
            <svg class="icon sample-arrow" aria-hidden="true"><use href="#i-arrow"></use></svg>
          </button>`;
      })
      .join("");
  }

  function canChangeInput() {
    if (!state.running) return true;
    showToast("Wait for the current analysis to finish.", true);
    return false;
  }

  function selectSample(id) {
    if (!canChangeInput()) return;
    const sample = state.health?.samples?.find((item) => item.id === id);
    if (!sample) return;
    state.file = null;
    state.sample = id;
    state.showAllIps = false;
    $("#file-input").value = "";
    $$(".sample-btn").forEach((button) => {
      button.classList.toggle("is-active", button.dataset.sample === id);
    });
    showFileChip(id, `${sample.detail} · built-in sample`);
    updateDropContext();
    resetResults();
    updateRunButton();
  }

  function handleFiles(files) {
    if (!files || !files.length || !canChangeInput()) return;
    const file = files[0];
    const dot = file.name.lastIndexOf(".");
    const extension = dot >= 0 ? file.name.slice(dot).toLowerCase() : "";
    if (![".csv", ".log", ".txt"].includes(extension)) {
      showToast("Choose a .csv, .log or .txt file.", true);
      return;
    }
    const maxMb = state.health?.limits?.max_upload_mb ?? 256;
    if (file.size <= 0) {
      showToast("That file is empty.", true);
      return;
    }
    if (file.size > maxMb * 1024 * 1024) {
      showToast(`That file is larger than the ${maxMb} MB limit.`, true);
      return;
    }
    state.file = file;
    state.sample = null;
    state.showAllIps = false;
    $$(".sample-btn").forEach((button) => button.classList.remove("is-active"));
    showFileChip(file.name, `${formatBytes(file.size)} · ${extension.slice(1).toUpperCase()}`);
    updateDropContext();
    resetResults();
    updateRunButton();
    showToast(`${file.name} is ready to analyze.`);
  }

  function showFileChip(name, meta) {
    $("#file-name").textContent = name;
    $("#file-size").textContent = meta;
    $("#file-chip").hidden = false;
  }

  function clearSelection() {
    if (!canChangeInput()) return;
    state.file = null;
    state.sample = null;
    state.showAllIps = false;
    $("#file-input").value = "";
    $("#file-chip").hidden = true;
    $$(".sample-btn").forEach((button) => button.classList.remove("is-active"));
    updateDropContext();
    resetResults();
    updateRunButton();
  }

  function updateDropContext() {
    const hasInput = Boolean(state.file || state.sample);
    $("#drop-title").textContent = hasInput
      ? "Replace with another file"
      : "Drop a log file here";
    $("#drop-hint").innerHTML = hasInput
      ? "drop a new file or <u>browse</u>"
      : "or <u>browse</u> from your computer";
  }

  function updateRunButton() {
    const hasInput = Boolean(state.file || state.sample);
    const info = engineInfo(state.engine);
    const ready = Boolean(hasInput && info?.available && !state.running);
    const button = $("#run-button");
    button.disabled = !ready;
    button.classList.toggle("is-running", state.running);
    button.setAttribute("aria-busy", String(state.running));
    const label = $(".btn-label", button);
    if (label) label.textContent = state.running ? "Analyzing…" : "Run analysis";

    const alert = $("#engine-unavailable");
    let message = "";
    if (state.health && !state.health.engines.some((engine) => engine.available)) {
      message =
        "No analyzer binaries were found. Run make -j4, then reload this page.";
    } else if (info && !info.available) {
      message = `${info.label} is not available. ${info.reason || "Build it with make -j4."}`;
    }
    alert.textContent = message;
    alert.hidden = !message;
  }

  function renderEngineGrid() {
    const grid = $("#engine-grid");
    if (!state.health) {
      grid.innerHTML = "";
      return;
    }
    const engines = state.health.engines;
    if (!engines.length) {
      grid.innerHTML =
        '<div class="inline-alert" style="grid-column:1/-1">No engines were reported. Reload after running make -j4.</div>';
      return;
    }
    grid.innerHTML = engines
      .map((engine) => {
        const active = engine.id === state.engine ? " is-active" : "";
        const disabled = engine.available ? "" : " disabled";
        const title = engine.available ? engine.blurb : engine.reason;
        return `
          <button class="engine-btn${active}" type="button" role="radio"
                  aria-checked="${engine.id === state.engine}" data-engine="${escapeHtml(engine.id)}"
                  title="${escapeHtml(title || "")}"${disabled}>
            <span class="engine-name">${escapeHtml(engine.label)}</span>
            <span class="engine-blurb">${escapeHtml(engine.blurb)}</span>
          </button>`;
      })
      .join("");
  }

  function chooseEngine(id) {
    if (state.running) return;
    const info = engineInfo(id);
    if (!info || !info.available) {
      showToast(info?.reason || "That engine is not available.", true);
      return;
    }
    state.engine = id;
    renderEngineGrid();
    updateWorkerPanel();
    updateRunButton();
  }

  function renderChips(container, values, current) {
    container.innerHTML = values
      .map(
        (value) => `
        <button class="chip${Number(value) === Number(current) ? " is-active" : ""}"
                type="button" role="radio" aria-checked="${Number(value) === Number(current)}"
                data-value="${value}">${value}</button>`
      )
      .join("");
  }

  function updateWorkerPanel() {
    const info = engineInfo(state.engine);
    const threadRow = $("#thread-row");
    const rankRow = $("#rank-row");
    const threads = state.threads;
    const ranks = state.ranks;
    const cpus = state.health?.host?.logical_cpus || 8;

    threadRow.hidden = !info?.threads;
    rankRow.hidden = !info?.ranks;
    if (info?.threads) renderChips($("#thread-options"), [2, 4, 8], threads);
    if (info?.ranks) renderChips($("#rank-options"), [2, 4, 8], ranks);

    let summary = "Choose an available engine to run an analysis.";
    if (info) {
      if (info.id === "sequential") {
        summary = "1 process · the baseline for every speedup comparison";
      } else if (info.id === "openmp") {
        summary = `${threads} OpenMP threads in one process · ${cpus} logical CPUs detected`;
      } else if (info.id === "mpi") {
        summary = `${ranks} MPI processes · ${ranks <= cpus ? `${cpus} logical CPUs detected` : "more ranks than CPUs"}`;
      } else if (info.id === "hybrid") {
        const total = threads * ranks;
        summary = `${ranks} ranks × ${threads} threads = ${total} workers · ${
          total <= cpus ? `${cpus} logical CPUs detected` : "oversubscribed on this host"
        }`;
      }
      if (!info.available) summary += " · currently unavailable";
    }
    $("#worker-summary").textContent = summary;
  }

  function renderRuleToggles() {
    $("#rule-toggles").innerHTML = RULES.map((rule) => {
      const disabled = state.disabled.has(rule.id);
      return `
        <div class="rule-toggle tone-${rule.tone}${disabled ? " is-off" : ""}">
          <span class="rule-dot" aria-hidden="true"></span>
          <span class="rule-toggle-name">${escapeHtml(rule.name)}<small>${escapeHtml(rule.threshold)}</small></span>
          <button class="switch" type="button" role="switch" data-rule="${rule.id}"
                  aria-checked="${!disabled}" aria-label="Toggle ${escapeHtml(rule.name)}"></button>
        </div>`;
    }).join("");
  }

  function updateRulesSummary() {
    const active = RULES.length - state.disabled.size;
    $("#rules-summary").textContent =
      active === 0
        ? "No rules active — findings will be empty"
        : `${active} of ${RULES.length} rules active`;
  }

  /* ------------------------------------------------------------------------
     Running an analysis
     ------------------------------------------------------------------------ */

  class ApiError extends Error {
    constructor(message, hint, detail, status) {
      super(message);
      this.name = "ApiError";
      this.hint = hint || "";
      this.detail = detail || "";
      this.status = status;
    }
  }

  async function runAnalysis() {
    if (state.running) return;
    if (!state.file && !state.sample) {
      showToast("Choose a file or sample first.", true);
      $("#dropzone").focus();
      return;
    }
    const info = engineInfo(state.engine);
    if (!info?.available) {
      showToast("Choose an available engine first.", true);
      return;
    }

    state.running = true;
    state.result = null;
    updateRunButton();
    showLoading();

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 310000);

    try {
      const params = new URLSearchParams();
      params.set("engine", state.engine);
      if (info.threads) params.set("threads", String(state.threads));
      if (info.ranks) params.set("ranks", String(state.ranks));
      if (state.disabled.size) {
        params.set("disabled", Array.from(state.disabled).join(","));
      }

      let body = null;
      if (state.file) {
        params.set("name", state.file.name);
        body = state.file;
      } else {
        params.set("sample", state.sample);
      }

      const response = await fetch(`/api/analyze?${params.toString()}`, {
        method: "POST",
        headers: body ? { "Content-Type": "application/octet-stream" } : {},
        body,
        signal: controller.signal,
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok || !payload.ok) {
        throw new ApiError(
          payload.error || `Request failed (${response.status}).`,
          payload.hint,
          payload.detail,
          response.status
        );
      }
      renderResult(payload.run);
    } catch (error) {
      if (error.name === "AbortError") {
        showError(
          "The analysis took longer than five minutes and was stopped.",
          "Try a smaller file, fewer workers, or the command-line analyzer.",
          504
        );
      } else if (error instanceof ApiError) {
        showError(error.message, error.hint, error.status);
      } else {
        showError(
          error.message || "The dashboard could not complete the request.",
          "Check the terminal running scripts/gui.py for details.",
          0
        );
      }
    } finally {
      clearTimeout(timeout);
      state.running = false;
      stopLoadingTimer();
      updateRunButton();
    }
  }

  function showLoading() {
    stopLoadingTimer();
    $("#results-empty").hidden = true;
    $("#results-content").hidden = true;
    $("#results-error").hidden = true;
    $("#results-loading").hidden = false;
    $("#loading-file").textContent = selectedInputName();
    $("#loading-timer").textContent = "0.0s";
    state.loadingStart = performance.now();
    state.loadingStep = -1;
    setLoadingStep(0);
    state.loadingTimer = setInterval(() => {
      const elapsed = (performance.now() - state.loadingStart) / 1000;
      $("#loading-timer").textContent = `${elapsed.toFixed(1)}s`;
      const index = Math.min(LOADING_STEPS.length - 1, Math.floor(elapsed / 1.5));
      if (index !== state.loadingStep) setLoadingStep(index);
    }, 100);
  }

  function setLoadingStep(index) {
    state.loadingStep = index;
    $("#loading-title").textContent = LOADING_STEPS[index][0];
    $("#loading-step").textContent = LOADING_STEPS[index][1];
  }

  function stopLoadingTimer() {
    if (state.loadingTimer) {
      clearInterval(state.loadingTimer);
      state.loadingTimer = null;
    }
  }

  function showError(message, hint, status) {
    stopLoadingTimer();
    $("#results-empty").hidden = true;
    $("#results-content").hidden = true;
    $("#results-loading").hidden = true;
    $("#results-error").hidden = false;

    const titles = {
      409: "The analyzer is not available.",
      413: "That file is too large.",
      504: "The analysis timed out.",
    };
    $("#error-title").textContent =
      titles[status] || "Analysis couldn't complete.";
    $("#error-message").textContent = message;
    const hintElement = $("#error-hint");
    hintElement.textContent = hint || "";
    hintElement.hidden = !hint;
    showToast(message, true);
  }

  function resetResults() {
    if (state.running) return;
    state.result = null;
    state.findingsFilter = "all";
    state.showAllIps = false;
    $("#results-content").hidden = true;
    $("#results-loading").hidden = true;
    $("#results-error").hidden = true;
    $("#results-empty").hidden = false;
  }

  function showToast(message, isError = false) {
    const toast = $("#toast");
    toast.textContent = message;
    toast.classList.toggle("is-error", isError);
    toast.classList.add("is-visible");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.classList.remove("is-visible"), 4200);
  }

  function exportResult() {
    if (!state.result) return;
    const report = state.result.report;
    const base =
      (state.result.input?.name || "analysis").replace(/\.[^.]+$/, "") || "analysis";
    const blob = new Blob([JSON.stringify(report, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `${base}-analysis.json`;
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1200);
    showToast("JSON report exported.");
  }

  /* ------------------------------------------------------------------------
     Result rendering
     ------------------------------------------------------------------------ */

  function describeRun(run) {
    if (run.engine === "hybrid") {
      return `Hybrid · ${run.ranks} ranks × ${run.threads} threads`;
    }
    if (run.engine === "openmp") return `OpenMP · ${run.threads} threads`;
    if (run.engine === "mpi") return `MPI · ${run.ranks} processes`;
    return "Sequential · 1 process";
  }

  function renderResult(run) {
    if (!run || !run.report) {
      showError("The analyzer returned an empty report.", "", 0);
      return;
    }
    state.result = run;
    state.findingsFilter = "all";
    state.showAllIps = false;

    const report = run.report;
    const input = report.input || {};
    const timing = report.timing || {};
    const statistics = report.statistics || {};
    const anomalies = report.anomalies || {};

    stopLoadingTimer();
    $("#results-empty").hidden = true;
    $("#results-loading").hidden = true;
    $("#results-error").hidden = true;
    $("#results-content").hidden = false;

    $("#result-file").textContent = run.input?.name || input.path || "Log report";
    $("#result-engine").textContent = describeRun(run);
    $("#result-time").textContent = `${formatSeconds(timing.processing_seconds)} processing`;
    $("#result-records").textContent = `${formatNumber(input.records_read)} records read`;

    renderKpis(run);
    renderSeverity(report);
    renderRuleBreakdown(report);
    renderFindings(report);
    renderIpTable(report);
    renderDetails(run);

    const details = $(".details-card");
    if (details) details.open = false;

    if (window.matchMedia("(max-width: 900px)").matches) {
      requestAnimationFrame(() => {
        $("#results-content").scrollIntoView({ behavior: "smooth", block: "start" });
      });
    }
  }

  function renderKpis(run) {
    const report = run.report;
    const input = report.input || {};
    const statistics = report.statistics || {};
    const timing = report.timing || {};
    const anomalies = report.anomalies || {};
    const config = report.config || {};
    const ruleCount = Object.keys(config).length || RULES.length;
    const activeRules = Object.values(config).filter((entry) => entry && entry.enabled).length;
    const findings = Number(anomalies.total_findings || 0);

    const cards = [
      {
        label: "Records read",
        icon: "i-file",
        tone: "var(--green)",
        value: input.records_read,
        format: formatNumber,
        sub: `${formatNumber(input.valid_records)} valid · ${formatNumber(input.malformed_records)} malformed`,
      },
      {
        label: "Findings",
        icon: "i-shield",
        tone: "var(--rose)",
        value: findings,
        format: formatNumber,
        sub: `${activeRules} of ${ruleCount} rules active`,
      },
      {
        label: "Unique source IPs",
        icon: "i-grid",
        tone: "var(--slate)",
        value: statistics.unique_source_ips,
        format: formatNumber,
        sub: `${formatNumber(statistics.rule_matched_events)} rule-matched events`,
      },
      {
        label: "Throughput",
        icon: "i-performance",
        tone: "var(--gold-deep)",
        value: timing.valid_records_per_second,
        format: (value) => formatNumber(Math.round(value)),
        sub: `${formatSeconds(timing.processing_seconds)} processing · ${formatSeconds(run.wall_seconds)} wall`,
      },
    ];

    $("#kpis").innerHTML = cards
      .map(
        (card) => `
        <article class="kpi" style="--kpi-tone:${card.tone}">
          <div class="kpi-label">
            <svg class="icon" aria-hidden="true"><use href="#${card.icon}"></use></svg>
            ${card.label}
          </div>
          <strong class="kpi-value">—</strong>
          <small>${card.sub}</small>
        </article>`
      )
      .join("");

    $$(".kpi-value", $("#kpis")).forEach((element, index) => {
      animateNumber(element, cards[index].value, cards[index].format);
    });
  }

  function animateNumber(element, value, formatter) {
    const target = Number(value);
    if (!Number.isFinite(target)) {
      element.textContent = "—";
      return;
    }
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduced || Math.abs(target) < 40) {
      element.textContent = formatter(target);
      return;
    }
    const start = performance.now();
    const duration = 650;
    const frame = (now) => {
      const progress = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      element.textContent = formatter(target * eased);
      if (progress < 1) requestAnimationFrame(frame);
    };
    requestAnimationFrame(frame);
  }

  function animateBars(scope) {
    requestAnimationFrame(() => {
      $$("[data-width]", scope).forEach((bar) => {
        bar.style.width = bar.dataset.width;
      });
    });
  }

  function renderSeverity(report) {
    const counts = report.statistics?.severity_counts || {};
    const entries = SEVERITIES.map((item) => ({
      ...item,
      count: Number(counts[item.key] || 0),
    })).filter((item) => item.count > 0);
    const total = entries.reduce((sum, item) => sum + item.count, 0);
    const bar = $("#severity-bar");
    const legend = $("#severity-legend");

    $("#severity-total").textContent = total
      ? `${formatNumber(total)} records with a severity`
      : "no severity records";

    if (!total) {
      bar.innerHTML = '<span class="severity-empty"></span>';
      legend.innerHTML = "";
      return;
    }

    bar.innerHTML = entries
      .map((item) => {
        const percentage = (item.count / total) * 100;
        return `<span title="${item.label}: ${formatNumber(item.count)}" style="background:${item.color};width:0" data-width="${percentage.toFixed(3)}%"></span>`;
      })
      .join("");

    legend.innerHTML = entries
      .map((item) => {
        const percentage = Math.round((item.count / total) * 100);
        return `
          <span class="legend-item">
            <span class="legend-dot" style="background:${item.color}"></span>
            <span class="legend-name">${item.label}</span>
            <strong>${formatNumber(item.count)}</strong>
            <span class="pct">${percentage}%</span>
          </span>`;
      })
      .join("");

    animateBars(bar);
  }

  function renderRuleBreakdown(report) {
    const byRule = report.anomalies?.by_rule || {};
    const rows = RULES.map((rule) => ({
      ...rule,
      count: Number(byRule[rule.key] || 0),
    }));
    const max = Math.max(1, ...rows.map((row) => row.count));
    const total = rows.reduce((sum, row) => sum + row.count, 0);

    $("#rule-total").textContent = `${formatNumber(total)} total`;
    $("#rule-breakdown").innerHTML = rows
      .map(
        (row) => `
        <div class="breakdown-row tone-${row.tone}${row.count === 0 ? " is-zero" : ""}">
          <span class="breakdown-label" title="${escapeHtml(row.name)}">${escapeHtml(row.short)}</span>
          <span class="breakdown-count">${formatNumber(row.count)}</span>
          <span class="breakdown-track"><span style="width:0" data-width="${((row.count / max) * 100).toFixed(2)}%"></span></span>
        </div>`
      )
      .join("");
    animateBars($("#rule-breakdown"));
  }

  function renderFindings(report) {
    const anomalies = report.anomalies || {};
    const findings = anomalies.findings || [];
    const byRule = anomalies.by_rule || {};
    const availableFilters = RULES.filter((rule) => Number(byRule[rule.key] || 0) > 0);

    if (
      state.findingsFilter !== "all" &&
      !availableFilters.some((rule) => rule.key === state.findingsFilter)
    ) {
      state.findingsFilter = "all";
    }

    const chips = [
      `<button class="filter-chip${state.findingsFilter === "all" ? " is-active" : ""}" type="button" data-filter="all" aria-pressed="${state.findingsFilter === "all"}">All ${findings.length}</button>`,
      ...availableFilters.map(
        (rule) => `
        <button class="filter-chip${state.findingsFilter === rule.key ? " is-active" : ""}"
                type="button" data-filter="${rule.key}"
                aria-pressed="${state.findingsFilter === rule.key}">${escapeHtml(rule.short)} ${Number(byRule[rule.key] || 0)}</button>`
      ),
    ];
    $("#finding-filters").innerHTML = chips.join("");

    const visible =
      state.findingsFilter === "all"
        ? findings
        : findings.filter((finding) => finding.rule === state.findingsFilter);

    if (!visible.length) {
      const message = findings.length
        ? "No findings for this rule in this run."
        : "No findings. Every event stayed inside the configured thresholds.";
      $("#findings-list").innerHTML = `
        <div class="findings-empty">
          <svg class="icon" aria-hidden="true"><use href="#i-check"></use></svg>
          <span><strong>${findings.length ? "Clear for this filter." : "Nothing suspicious found."}</strong> ${escapeHtml(message)}</span>
        </div>`;
      return;
    }

    $("#findings-list").innerHTML = visible
      .map((finding, index) => {
        const meta = FINDING_META[finding.rule] || {
          label: finding.rule,
          tone: "slate",
          icon: "i-alert",
        };
        const count = Number(finding.event_count || 0);
        const resource = finding.resource
          ? `<span><svg class="icon" aria-hidden="true"><use href="#i-file"></use></svg>${escapeHtml(finding.resource)}</span>`
          : "";
        return `
          <article class="finding tone-${meta.tone}" style="animation-delay:${Math.min(index * 24, 200)}ms">
            <span class="finding-icon">
              <svg class="icon" aria-hidden="true"><use href="#${meta.icon}"></use></svg>
            </span>
            <div class="finding-main">
              <div class="finding-top">
                <span class="finding-title">${escapeHtml(meta.label)}</span>
                <span class="finding-ip">${escapeHtml(finding.source_ip || "unknown source")}</span>
              </div>
              <div class="finding-sub">
                ${resource}
                <span><svg class="icon" aria-hidden="true"><use href="#i-clock"></use></svg>${escapeHtml(formatWindow(finding.window_start, finding.window_end))}</span>
              </div>
              ${finding.details ? `<div class="finding-details">${escapeHtml(finding.details)}</div>` : ""}
            </div>
            <div class="finding-meta">
              <div class="finding-count">${formatNumber(count)}<small>${count === 1 ? "event" : "events"}</small></div>
            </div>
          </article>`;
      })
      .join("");
  }

  function renderIpTable(report) {
    const sourceIps = Array.isArray(report.source_ips) ? [...report.source_ips] : [];
    sourceIps.sort((left, right) => {
      const difference = Number(right.events || 0) - Number(left.events || 0);
      if (difference !== 0) return difference;
      return String(left.ip || "").localeCompare(String(right.ip || ""));
    });

    const visible = state.showAllIps ? sourceIps : sourceIps.slice(0, 10);
    const body = $("#ip-table-body");
    if (!visible.length) {
      body.innerHTML =
        '<tr><td colspan="7" class="muted">No source IPs were parsed from this input.</td></tr>';
    } else {
      body.innerHTML = visible
        .map((ip) => {
          const numberCell = (value) => {
            const number = Number(value || 0);
            return `<td class="num${number === 0 ? " ip-zero" : ""}">${formatNumber(number)}</td>`;
          };
          const firstSeen = ip.first_seen
            ? formatUtcStamp(ip.first_seen)
            : "—";
          return `
            <tr>
              <td class="mono">${escapeHtml(ip.ip || "—")}</td>
              <td class="num ip-events">${formatNumber(ip.events)}</td>
              ${numberCell(ip.failed_logins)}
              ${numberCell(ip.access_denied)}
              ${numberCell(ip.off_hours_events)}
              ${numberCell(ip.restricted_attempts)}
              <td>${escapeHtml(firstSeen)}</td>
            </tr>`;
        })
        .join("");
    }

    const button = $("#show-all-ips");
    button.hidden = sourceIps.length <= 10;
    button.textContent = state.showAllIps
      ? "Show top 10 source IPs"
      : `Show all ${sourceIps.length} source IPs`;
  }

  function renderDetails(run) {
    const report = run.report;
    const input = report.input || {};
    const timing = report.timing || {};
    const malformed = report.malformed_samples || [];
    const configText = JSON.stringify(report.config || {}, null, 2);

    const malformedHtml = malformed.length
      ? `<div class="malformed-list">
           <h4>Malformed lines</h4>
           <ul style="margin:0;padding-left:15px">
             ${malformed
               .map(
                 (sample) =>
                   `<li>Line ${formatNumber(sample.line_number)}: ${escapeHtml(sample.reason || "unknown reason")}</li>`
               )
               .join("")}
           </ul>
         </div>`
      : "";

    $("#details-body").innerHTML = `
      <div class="detail-grid">
        <div class="detail-item"><span>Engine</span><strong>${escapeHtml(describeRun(run))}</strong></div>
        <div class="detail-item"><span>Input format</span><strong>${escapeHtml(input.format || "auto")}</strong></div>
        <div class="detail-item"><span>Processing time</span><strong>${escapeHtml(formatSeconds(timing.processing_seconds))}</strong></div>
        <div class="detail-item"><span>Total analyzer time</span><strong>${escapeHtml(formatSeconds(timing.total_seconds))}</strong></div>
        <div class="detail-item"><span>Wall time</span><strong>${escapeHtml(formatSeconds(run.wall_seconds))}</strong></div>
        <div class="detail-item"><span>Started</span><strong>${escapeHtml(formatUtcStamp(run.started_at))}</strong></div>
        <div class="detail-item"><span>Report phase</span><strong>${escapeHtml(report.phase || "—")}</strong></div>
        <div class="detail-item"><span>Malformed samples</span><strong>${formatNumber(malformed.length)} shown</strong></div>
        <div class="detail-item" style="grid-column:1/-1"><span>Command</span><code>${escapeHtml(run.command || "")}</code></div>
      </div>
      ${malformedHtml}
      <pre class="config-pre">${escapeHtml(configText)}</pre>`;
  }

  /* ------------------------------------------------------------------------
     Measured performance view
     ------------------------------------------------------------------------ */

  async function loadDemo(force = false) {
    if (state.demo && !force) return state.demo;
    if (state.demoPromise && !force) return state.demoPromise;

    state.demoPromise = (async () => {
      try {
        const response = await fetch("/api/demo", { cache: "no-store" });
        const data = await response.json().catch(() => ({}));
        if (!response.ok || !data.ok) {
          throw new Error(data.error || "The measured demo data is unavailable.");
        }
        state.demo = data;
        renderPerformance(data);
        return data;
      } catch (error) {
        renderPerformanceUnavailable(
          error.message,
          "Run `make demo` in the project folder and reload the dashboard."
        );
        if (state.view === "performance") showToast(error.message, true);
        return null;
      } finally {
        state.demoPromise = null;
      }
    })();

    return state.demoPromise;
  }

  function renderPerformance(data) {
    const summary = Array.isArray(data.summary) ? data.summary : [];
    if (!summary.length) {
      renderPerformanceUnavailable("No measured rows were found in the demo data.");
      return;
    }

    const dataset = data.dataset || {};
    const environment = data.environment || {};
    const method = data.method || {};
    const best = summary.reduce((left, right) =>
      Number(right.speedup_vs_sequential || 0) >
      Number(left.speedup_vs_sequential || 0)
        ? right
        : left
    );
    const sequential =
      summary.find((row) => row.configuration === "sequential") || summary[0];
    const bestConfig = formatConfig(best.configuration);
    const bestSpeedup = Number(best.speedup_vs_sequential || 0);
    const bestMedian = Number(best.median_internal_seconds || 0);
    const sequentialMedian = Number(sequential.median_internal_seconds || 0);

    $("#hero-speedup").textContent = bestSpeedup
      ? `${bestSpeedup.toFixed(2)}×`
      : "—";

    const fact = (label, value, detail, highlight = false) => `
      <div class="perf-fact${highlight ? " is-highlight" : ""}">
        <span>${escapeHtml(label)}</span>
        <strong>${escapeHtml(value)}</strong>
        <small>${escapeHtml(detail)}</small>
      </div>`;

    $("#perf-summary").innerHTML = [
      fact(
        "Dataset",
        formatNumber(dataset.records),
        `${Number(dataset.input_mib || 0).toFixed(1)} MiB CSV · seed ${method.seed ?? "fixed"}`
      ),
      fact(
        "Sequential median",
        `${sequentialMedian.toFixed(3)} s`,
        "same-session baseline"
      ),
      fact(
        "Peak speedup",
        `${bestSpeedup.toFixed(2)}×`,
        `${bestConfig.title} · ${best.total_workers} workers`,
        true
      ),
      fact(
        "Best median",
        `${bestMedian.toFixed(3)} s`,
        `${bestConfig.title} · ${bestConfig.detail}`
      ),
    ].join("");

    const maxTime = Math.max(
      ...summary.map((row) => Number(row.median_internal_seconds) || 0),
      0.001
    );
    $("#perf-chart").innerHTML = summary
      .map((row) => {
        const config = formatConfig(row.configuration);
        const median = Number(row.median_internal_seconds || 0);
        const speedup = Number(row.speedup_vs_sequential || 0);
        const width = (median / maxTime) * 100;
        const isBest = row.configuration === best.configuration;
        const isSequential = row.configuration === "sequential";
        return `
          <div class="perf-row${isSequential ? " is-seq" : ""}${isBest ? " is-best" : ""}">
            <div class="perf-row-label">
              <strong>${escapeHtml(config.title)}</strong>
              <small>${escapeHtml(config.detail)}</small>
            </div>
            <div class="perf-track">
              <span style="width:0" data-width="${width.toFixed(2)}%"></span>
            </div>
            <div class="perf-row-value">
              <strong>${median.toFixed(3)}s</strong>
              <span>${speedup.toFixed(3)}×</span>
            </div>
          </div>`;
      })
      .join("");
    animateBars($("#perf-chart"));

    $("#perf-table-body").innerHTML = summary
      .map((row) => {
        const config = formatConfig(row.configuration);
        const median = Number(row.median_internal_seconds || 0);
        const minimum = Number(row.min_internal_seconds || 0);
        const maximum = Number(row.max_internal_seconds || 0);
        const speedup = Number(row.speedup_vs_sequential || 0);
        const isBest = row.configuration === best.configuration;
        return `
          <tr${isBest ? ' class="is-best"' : ""}>
            <td>
              <strong>${escapeHtml(config.title)}</strong>
              <small class="muted" style="display:block">${escapeHtml(config.detail)}</small>
            </td>
            <td class="num">${formatNumber(row.total_workers)}</td>
            <td class="num">${median.toFixed(3)} s</td>
            <td class="num">${minimum.toFixed(3)}–${maximum.toFixed(3)} s</td>
            <td class="num"${isBest ? ' style="color:var(--green-deep);font-weight:700"' : ""}>${speedup.toFixed(3)}×</td>
          </tr>`;
      })
      .join("");

    const noisy = summary.find((row) => row.configuration === "openmp-8");
    let note =
      "Every measured run is retained. The table reports medians, and the JSON in results/phase4_demo.json keeps each individual run.";
    if (noisy) {
      note = `OpenMP-8 is the noisy row: its three runs spanned ${Number(
        noisy.min_internal_seconds
      ).toFixed(3)}–${Number(noisy.max_internal_seconds).toFixed(
        3
      )} s, so its median sits above OpenMP-4. Every run is kept — no result was discarded.`;
    }
    $("#perf-note").textContent = note;

    $("#perf-host").textContent = [
      environment.cpu_model || "this machine",
      `${environment.logical_cpus || "?"} logical CPUs`,
      environment.distribution || "WSL2",
    ].join(" · ");
  }

  function renderPerformanceUnavailable(message, hint) {
    const safeMessage = message || "The measured demo data is unavailable.";
    $("#perf-summary").innerHTML = `
      <div class="perf-fact" style="grid-column:1/-1">
        <span>Measurement data</span>
        <strong style="font-size:19px">Not available yet</strong>
        <small>${escapeHtml(safeMessage)}</small>
      </div>`;
    $("#perf-chart").innerHTML =
      '<p class="muted" style="margin:8px 0 4px">The analysis dashboard is unaffected.</p>';
    $("#perf-table-body").innerHTML =
      '<tr><td colspan="5" class="muted">No measured rows to show.</td></tr>';
    $("#perf-note").textContent =
      hint || "Run `make demo` to generate results/phase4_demo.json.";
    $("#perf-host").textContent = "—";
    if (!state.demo) $("#hero-speedup").textContent = "—";
  }

  /* ------------------------------------------------------------------------
     Rule reference cards and view routing
     ------------------------------------------------------------------------ */

  function renderRuleCards() {
    $("#rule-cards").innerHTML = RULES.map((rule, index) => {
      return `
        <article class="card rule-card tone-${rule.tone}">
          <div class="rule-card-head">
            <span class="rule-card-icon">
              <svg class="icon" aria-hidden="true"><use href="#${rule.icon}"></use></svg>
            </span>
            <h3>${escapeHtml(rule.name)}</h3>
            <span class="rule-number">${String(index + 1).padStart(2, "0")}</span>
          </div>
          <span class="rule-threshold-pill">${escapeHtml(rule.threshold)}</span>
          <p>${escapeHtml(rule.description)}</p>
          <div class="rule-example"><strong>Example</strong> ${escapeHtml(rule.example)}</div>
        </article>`;
    }).join("");
  }

  function setView(view, updateHash = true, scroll = true) {
    const next = normalizeView(view);
    state.view = next;

    $$("[data-view-panel]").forEach((panel) => {
      const active = panel.dataset.viewPanel === next;
      panel.hidden = !active;
      panel.classList.toggle("is-active", active);
    });
    $$(".nav-item").forEach((item) => {
      const active = item.dataset.view === next;
      item.classList.toggle("is-active", active);
      item.setAttribute("aria-current", active ? "page" : "false");
    });

    $("#crumb").textContent = VIEWS[next];
    document.title =
      next === "analyze"
        ? "Log Intelligence · Parallel SIEM Analytics"
        : `${VIEWS[next]} · Log Intelligence`;

    if (updateHash) {
      const hash = `#${next}`;
      if (location.hash !== hash) {
        history.replaceState(null, "", `${location.pathname}${location.search}${hash}`);
      }
    }
    if (scroll) window.scrollTo(0, 0);

    if (next === "performance") loadDemo();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
