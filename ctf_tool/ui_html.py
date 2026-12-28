"""Self-contained dark-mode HTML/CSS/JS Web UI page for ctf-tool."""

from __future__ import annotations

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>CTF-Tool Workbench — Jeopardy CTF Solver & Triage UI</title>
<style>
  :root {
    --bg: #0b0f17;
    --panel: #121826;
    --panel-2: #182032;
    --border: #253047;
    --text: #e6edf7;
    --muted: #8ea0bf;
    --accent: #38bdf8;
    --accent-2: #818cf8;
    --green: #22c55e;
    --green-bg: rgba(34, 197, 94, 0.14);
    --amber: #f59e0b;
    --amber-bg: rgba(245, 158, 11, 0.14);
    --red: #ef4444;
    --red-bg: rgba(239, 68, 68, 0.14);
    --mono: "JetBrains Mono", "Cascadia Code", Consolas, monospace;
    --sans: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: radial-gradient(circle at top right, #162038 0%, var(--bg) 52%);
    color: var(--text);
    font-family: var(--sans);
    min-height: 100vh;
    line-height: 1.5;
  }
  .container {
    max-width: 1220px;
    margin: 0 auto;
    padding: 20px 20px 60px;
  }
  header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 14px;
    border-bottom: 1px solid var(--border);
    padding-bottom: 16px;
    margin-bottom: 20px;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .logo {
    width: 38px;
    height: 38px;
    border-radius: 10px;
    background: linear-gradient(135deg, var(--accent), var(--accent-2));
    display: grid;
    place-items: center;
    font-weight: 800;
    color: #07101f;
    font-family: var(--mono);
  }
  .brand h1 {
    margin: 0;
    font-size: 1.25rem;
    letter-spacing: -0.02em;
  }
  .brand p {
    margin: 2px 0 0;
    color: var(--muted);
    font-size: 0.84rem;
  }
  .engines-bar {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    align-items: center;
  }
  .pill {
    font-size: 0.74rem;
    font-family: var(--mono);
    padding: 3px 9px;
    border-radius: 999px;
    border: 1px solid var(--border);
    background: var(--panel);
    color: var(--muted);
  }
  .pill.on {
    color: #86efac;
    border-color: rgba(34, 197, 94, 0.35);
    background: rgba(34, 197, 94, 0.1);
  }
  .tabs {
    display: flex;
    gap: 8px;
    margin-bottom: 18px;
    flex-wrap: wrap;
  }
  .tab-btn {
    background: var(--panel);
    border: 1px solid var(--border);
    color: var(--muted);
    padding: 9px 16px;
    border-radius: 10px;
    cursor: pointer;
    font-weight: 600;
    font-size: 0.9rem;
    transition: all 0.15s ease;
  }
  .tab-btn:hover { color: var(--text); border-color: var(--accent); }
  .tab-btn.active {
    background: linear-gradient(135deg, rgba(56,189,248,0.18), rgba(129,140,248,0.18));
    color: var(--text);
    border-color: var(--accent);
  }
  .tab-panel { display: none; }
  .tab-panel.active { display: block; }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 18px;
    margin-bottom: 16px;
  }
  .card h2, .card h3 {
    margin: 0 0 12px;
    font-size: 1rem;
    font-weight: 700;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }
  .grid-2 {
    display: grid;
    grid-template-columns: 1.2fr 1fr;
    gap: 16px;
  }
  @media (max-width: 900px) { .grid-2 { grid-template-columns: 1fr; } }

  /* Upload Dropzone */
  .dropzone {
    border: 2px dashed #334566;
    border-radius: 12px;
    padding: 26px 18px;
    text-align: center;
    background: rgba(15, 23, 42, 0.55);
    cursor: pointer;
    transition: all 0.15s ease;
  }
  .dropzone:hover, .dropzone.dragover {
    border-color: var(--accent);
    background: rgba(56, 189, 248, 0.08);
  }
  .dropzone strong { color: var(--accent); }
  .file-list {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-top: 12px;
  }
  .file-chip {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 5px 10px;
    font-family: var(--mono);
    font-size: 0.78rem;
  }
  .file-chip button {
    background: none;
    border: none;
    color: var(--muted);
    cursor: pointer;
    font-size: 0.95rem;
    padding: 0 2px;
  }
  .file-chip button:hover { color: var(--red); }

  label.field-label {
    display: block;
    font-size: 0.8rem;
    color: var(--muted);
    margin: 10px 0 5px;
    font-weight: 600;
  }
  input[type="text"], textarea {
    width: 100%;
    background: #0c121e;
    border: 1px solid var(--border);
    color: var(--text);
    border-radius: 9px;
    padding: 9px 11px;
    font-family: var(--mono);
    font-size: 0.85rem;
  }
  input[type="text"]:focus, textarea:focus {
    outline: none;
    border-color: var(--accent);
  }
  textarea { min-height: 118px; resize: vertical; }

  .cat-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 7px;
    margin-top: 6px;
  }
  .cat-chip {
    padding: 5px 11px;
    border-radius: 999px;
    font-size: 0.78rem;
    border: 1px solid var(--border);
    background: #0c121e;
    color: var(--muted);
    cursor: pointer;
    user-select: none;
  }
  .cat-chip.selected {
    background: rgba(56, 189, 248, 0.16);
    border-color: var(--accent);
    color: var(--text);
    font-weight: 600;
  }

  .actions-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-top: 16px;
  }
  .btn {
    border: none;
    border-radius: 10px;
    padding: 10px 18px;
    font-weight: 700;
    font-size: 0.9rem;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 8px;
  }
  .btn-primary {
    background: linear-gradient(135deg, var(--accent), var(--accent-2));
    color: #06101e;
  }
  .btn-primary:disabled { opacity: 0.55; cursor: not-allowed; }
  .btn-secondary {
    background: var(--panel-2);
    color: var(--text);
    border: 1px solid var(--border);
    font-size: 0.82rem;
    padding: 7px 12px;
  }
  .btn-secondary:hover { border-color: var(--accent); }

  /* Results Flag Banner */
  .flag-banner {
    background: linear-gradient(135deg, rgba(34, 197, 94, 0.14), rgba(16, 185, 129, 0.06));
    border: 1px solid rgba(34, 197, 94, 0.45);
    border-radius: 14px;
    padding: 16px 18px;
    margin-bottom: 16px;
  }
  .flag-banner.empty {
    background: var(--panel);
    border-color: var(--border);
  }
  .flag-item {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    background: rgba(8, 13, 23, 0.72);
    border: 1px solid rgba(34, 197, 94, 0.35);
    border-radius: 10px;
    padding: 10px 14px;
    margin-top: 10px;
  }
  .flag-text {
    font-family: var(--mono);
    font-size: 1rem;
    font-weight: 700;
    color: #86efac;
    word-break: break-all;
  }
  .badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 6px;
    font-size: 0.72rem;
    font-family: var(--mono);
    font-weight: 700;
    text-transform: uppercase;
  }
  .badge-high { background: var(--green-bg); color: #86efac; }
  .badge-medium { background: var(--amber-bg); color: #fcd34d; }
  .badge-low, .badge-info { background: rgba(148, 163, 184, 0.15); color: var(--muted); }
  .badge-cat { background: rgba(56, 189, 248, 0.16); color: var(--accent); }

  .score-row {
    display: flex;
    align-items: center;
    gap: 10px;
    margin: 7px 0;
    font-size: 0.85rem;
  }
  .score-bar-wrap {
    flex: 1;
    height: 8px;
    background: #0c121e;
    border-radius: 999px;
    overflow: hidden;
  }
  .score-bar {
    height: 100%;
    background: linear-gradient(90deg, var(--accent), var(--accent-2));
  }
  .finding-card {
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 11px 13px;
    margin-bottom: 8px;
  }
  .finding-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    margin-bottom: 5px;
  }
  .finding-title { font-weight: 700; font-size: 0.9rem; }
  .finding-detail {
    font-family: var(--mono);
    font-size: 0.8rem;
    color: #cbd5e1;
    white-space: pre-wrap;
    word-break: break-word;
  }
  .triage-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(290px, 1fr));
    gap: 10px;
  }
  .triage-item {
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 11px 13px;
    font-size: 0.82rem;
  }
  .mono { font-family: var(--mono); }
  .muted { color: var(--muted); }
  details summary { cursor: pointer; color: var(--muted); font-size: 0.84rem; }
  .status-line { font-size: 0.83rem; color: var(--muted); font-family: var(--mono); }
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="brand">
      <div class="logo">CTF</div>
      <div>
        <h1>CTF-Tool Workbench</h1>
        <p>Upload challenge files, binaries, PCAPs, images, or ciphertexts for automated triage & flag recovery</p>
      </div>
    </div>
    <div class="engines-bar" id="enginesBar">
      <span class="pill">Loading engines...</span>
    </div>
  </header>

  <div class="tabs">
    <button class="tab-btn active" data-tab="analyzeTab">Analyze Challenge</button>
    <button class="tab-btn" data-tab="decodeTab">Decode Scratchpad</button>
    <button class="tab-btn" data-tab="kbTab">Playbooks & Writeup KB</button>
  </div>

  <!-- TAB 1: ANALYZE -->
  <section id="analyzeTab" class="tab-panel active">
    <div class="card">
      <h2>Upload Challenge Artifacts & Parameters</h2>
      <div class="grid-2">
        <div>
          <div class="dropzone" id="dropzone">
            <input type="file" id="fileInput" multiple style="display:none" />
            <div><strong>Drop challenge files here</strong> or click to browse</div>
            <div class="muted" style="font-size:0.8rem;margin-top:4px">
              Supports ZIP/TAR/XZ archives, ELFs, PEs, PCAP/PCAPNG, PNG/JPEG/WAV, PDF, disk images, Python/C/JS sources
            </div>
          </div>
          <div class="file-list" id="fileList"></div>

          <label class="field-label" for="inlineText">Challenge Prompt / Ciphertext / Inline Code</label>
          <textarea id="inlineText" placeholder="Paste ciphertext, RSA n/e/c parameters, base64, JWT, Python source, or challenge description..."></textarea>
        </div>

        <div>
          <label class="field-label" for="flagPrefix">Flag Prefix (optional — boosts exact verification)</label>
          <input type="text" id="flagPrefix" placeholder="e.g. CTF, picoCTF, CSAW, wctf, flag" />

          <label class="field-label" for="flagRegex">Flag Pattern Regex</label>
          <input type="text" id="flagRegex" value="[A-Za-z0-9_]{2,16}\{[^}\r\n]{3,128}\}" />

          <label class="field-label" for="targetUrl">Target URL / Domain / Handle (optional)</label>
          <input type="text" id="targetUrl" placeholder="https://example.ctf/ or domain / @handle" />

          <label class="field-label">Categories (leave all unselected to auto-run full pipeline)</label>
          <div class="cat-chips" id="catChips">
            <span class="cat-chip" data-cat="crypto">crypto</span>
            <span class="cat-chip" data-cat="forensics">forensics</span>
            <span class="cat-chip" data-cat="rev">rev</span>
            <span class="cat-chip" data-cat="pwn">pwn</span>
            <span class="cat-chip" data-cat="web">web</span>
            <span class="cat-chip" data-cat="osint">osint</span>
            <span class="cat-chip" data-cat="misc">misc</span>
          </div>

          <label style="display:flex;align-items:center;gap:8px;margin-top:14px;font-size:0.84rem;cursor:pointer;">
            <input type="checkbox" id="allowNetwork" />
            <span>Allow passive network lookups (<code class="mono">--allow-network</code>, opt-in)</span>
          </label>
        </div>
      </div>

      <div class="actions-row">
        <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
          <button class="btn btn-primary" id="runAnalyzeBtn">Run Analysis</button>
          <button class="btn btn-secondary" id="clearAllBtn">Clear Inputs</button>
          <span class="status-line" id="analyzeStatus"></span>
        </div>
        <button class="btn btn-secondary" id="downloadJsonBtn" style="display:none;">Download JSON Report</button>
      </div>
    </div>

    <div id="resultsContainer" style="display:none;">
      <div class="flag-banner" id="flagBanner"></div>

      <div class="grid-2">
        <div class="card">
          <h3>Predicted Classification</h3>
          <div id="classificationBox"></div>
        </div>
        <div class="card">
          <h3>Strategy & Execution Summary</h3>
          <div id="strategyBox"></div>
        </div>
      </div>

      <div class="card">
        <h3>Uploaded Files Triage</h3>
        <div class="triage-grid" id="triageBox"></div>
      </div>

      <div class="card">
        <h3>
          <span>Detailed Findings</span>
          <span style="display:flex;gap:6px;flex-wrap:wrap;" id="findingFilters"></span>
        </h3>
        <div id="findingsBox"></div>
      </div>

      <div class="card">
        <h3>Matched Playbooks & Next Steps</h3>
        <div id="playbooksBox"></div>
      </div>
    </div>
  </section>

  <!-- TAB 2: DECODE -->
  <section id="decodeTab" class="tab-panel">
    <div class="card">
      <h2>Instant Layered Encoding & Classical Cipher Decoder</h2>
      <label class="field-label" for="decodeInput">Encoded Text / Blob</label>
      <textarea id="decodeInput" placeholder="Paste Base64, Hex, Base32, Base85, Morse, Binary, ROT13/ROT47, Caesar, Affine, Railfence, or Zlib-b64..."></textarea>
      <div style="display:flex;gap:12px;margin-top:10px;align-items:flex-end;flex-wrap:wrap;">
        <div style="flex:1;min-width:200px;">
          <label class="field-label" for="decodePrefix">Expected Flag Prefix (optional)</label>
          <input type="text" id="decodePrefix" placeholder="CTF" />
        </div>
        <button class="btn btn-primary" id="runDecodeBtn">Decode Layers</button>
      </div>
      <div id="decodeResults" style="margin-top:14px;"></div>
    </div>
  </section>

  <!-- TAB 3: KB -->
  <section id="kbTab" class="tab-panel">
    <div class="card">
      <h2>Search Curated Playbooks & Indexed Writeups</h2>
      <div style="display:flex;gap:10px;flex-wrap:wrap;">
        <input type="text" id="kbQuery" placeholder="Search techniques (e.g. rsa wiener, png ihdr, pyjail, padding oracle, ssti)..." style="flex:1;" />
        <button class="btn btn-primary" id="runKbBtn">Search KB</button>
      </div>
      <div class="status-line" id="kbStatsLine" style="margin-top:8px;"></div>
      <div id="kbResults" style="margin-top:14px;"></div>
    </div>
  </section>
</div>

<script>
(() => {
  let selectedFiles = [];
  let lastReport = null;
  let activeConfidenceFilter = "all";

  const $ = (id) => document.getElementById(id);

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatBytes(n) {
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
    return (n / 1048576).toFixed(2) + " MB";
  }

  function copyText(text, btn) {
    navigator.clipboard?.writeText(text).then(() => {
      if (!btn) return;
      const prev = btn.textContent;
      btn.textContent = "Copied!";
      setTimeout(() => { btn.textContent = prev; }, 1100);
    });
  }

  // Tabs
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      $(btn.dataset.tab).classList.add("active");
    });
  });

  // Category filter pills
  document.querySelectorAll(".cat-chip").forEach((chip) => {
    chip.addEventListener("click", () => chip.classList.toggle("selected"));
  });

  // Drag & drop + file picker
  const dropzone = $("dropzone");
  const fileInput = $("fileInput");

  function renderFileList() {
    const box = $("fileList");
    box.innerHTML = "";
    selectedFiles.forEach((f, idx) => {
      const chip = document.createElement("div");
      chip.className = "file-chip";
      chip.innerHTML = `<span>${escapeHtml(f.name)}</span><span class="muted">(${formatBytes(f.size)})</span>`;
      const rm = document.createElement("button");
      rm.textContent = "×";
      rm.title = "Remove file";
      rm.addEventListener("click", (e) => {
        e.stopPropagation();
        selectedFiles.splice(idx, 1);
        renderFileList();
      });
      chip.appendChild(rm);
      box.appendChild(chip);
    });
  }

  function addFiles(fileList) {
    for (const f of fileList) {
      if (!selectedFiles.some((x) => x.name === f.name && x.size === f.size)) {
        selectedFiles.push(f);
      }
    }
    renderFileList();
  }

  dropzone.addEventListener("click", () => fileInput.click());
  fileInput.addEventListener("change", () => {
    if (fileInput.files.length) addFiles(fileInput.files);
    fileInput.value = "";
  });
  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    if (e.dataTransfer?.files?.length) addFiles(e.dataTransfer.files);
  });

  $("clearAllBtn").addEventListener("click", () => {
    selectedFiles = [];
    renderFileList();
    $("inlineText").value = "";
    $("targetUrl").value = "";
    $("flagPrefix").value = "";
    $("resultsContainer").style.display = "none";
    $("downloadJsonBtn").style.display = "none";
    $("analyzeStatus").textContent = "";
    document.querySelectorAll(".cat-chip.selected").forEach((c) => c.classList.remove("selected"));
  });

  $("downloadJsonBtn").addEventListener("click", () => {
    if (!lastReport) return;
    const blob = new Blob([JSON.stringify(lastReport, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "ctf-report.json";
    a.click();
    URL.revokeObjectURL(a.href);
  });

  async function loadServerInfo() {
    try {
      const res = await fetch("/api/info");
      const info = await res.json();
      const bar = $("enginesBar");
      bar.innerHTML = "";
      const caps = { ...(info.engines?.crypto || {}), ...(info.engines?.rev || {}) };
      const order = ["z3", "sympy", "pycryptodome", "capstone", "elftools", "pefile", "angr", "pillow", "scapy"];
      order.forEach((k) => {
        const span = document.createElement("span");
        span.className = "pill" + (caps[k] ? " on" : "");
        span.textContent = (caps[k] ? "✓ " : "· ") + k;
        bar.appendChild(span);
      });
      if (info.kb_stats) {
        $("kbStatsLine").textContent =
          `KB ready: ${info.kb_stats.builtin_playbooks || 0} built-in playbooks · ${info.kb_stats.writeups_indexed || 0} indexed writeups`;
      }
    } catch {
      $("enginesBar").innerHTML = '<span class="pill">Offline check failed</span>';
    }
  }

  function renderFindings(report) {
    const all = [
      ...(report.triage_findings || []).map((f) => ({ ...f, _section: "triage" })),
      ...(report.results || []).flatMap((r) =>
        (r.findings || []).map((f) => ({ ...f, _cat: r.category }))
      ),
    ];
    const counts = { all: all.length, high: 0, medium: 0, low: 0, info: 0 };
    all.forEach((f) => { counts[f.confidence] = (counts[f.confidence] || 0) + 1; });

    const filtBox = $("findingFilters");
    filtBox.innerHTML = "";
    ["all", "high", "medium", "low", "info"].forEach((lvl) => {
      const b = document.createElement("button");
      b.className = "btn btn-secondary" + (activeConfidenceFilter === lvl ? " active" : "");
      b.style.borderColor = activeConfidenceFilter === lvl ? "var(--accent)" : "";
      b.textContent = `${lvl.toUpperCase()} (${counts[lvl] || 0})`;
      b.addEventListener("click", () => {
        activeConfidenceFilter = lvl;
        renderFindings(report);
      });
      filtBox.appendChild(b);
    });

    const box = $("findingsBox");
    const filtered = activeConfidenceFilter === "all"
      ? all
      : all.filter((f) => f.confidence === activeConfidenceFilter);

    if (!filtered.length) {
      box.innerHTML = '<div class="muted">No findings match this filter.</div>';
      return;
    }
    box.innerHTML = filtered.slice(0, 120).map((f) => `
      <div class="finding-card">
        <div class="finding-head">
          <span class="badge badge-${escapeHtml(f.confidence || "info")}">${escapeHtml(f.confidence || "info")}</span>
          <span class="badge badge-cat">${escapeHtml(f.plugin || "triage")}</span>
          <span class="finding-title">${escapeHtml(f.title)}</span>
          ${f.flag_candidate ? `<span class="badge badge-high mono">${escapeHtml(f.flag_candidate)}</span>` : ""}
        </div>
        <div class="finding-detail">${escapeHtml(f.detail)}</div>
      </div>
    `).join("");
  }

  function renderReport(report) {
    lastReport = report;
    activeConfidenceFilter = "all";
    $("resultsContainer").style.display = "block";
    $("downloadJsonBtn").style.display = "inline-flex";

    // 1. Flags banner
    const verified = (report.verified_flags || []).filter((v) => v.verified);
    const rejected = (report.verified_flags || []).filter((v) => !v.verified);
    const banner = $("flagBanner");

    if (verified.length) {
      banner.className = "flag-banner";
      banner.innerHTML = `<h3>Verified Flags Recovered (${verified.length})</h3>` +
        verified.map((v, i) => `
          <div class="flag-item">
            <div>
              <div class="flag-text">${escapeHtml(v.flag)}</div>
              <div class="muted" style="font-size:0.78rem;margin-top:2px;">
                conf=${Number(v.confidence_score).toFixed(2)} · plugin=${escapeHtml(v.plugin)} · ${escapeHtml(v.evidence)}
              </div>
            </div>
            <button class="btn btn-secondary copy-flag-btn" data-idx="${i}">Copy Flag</button>
          </div>
        `).join("");
      banner.querySelectorAll(".copy-flag-btn").forEach((btn) => {
        btn.addEventListener("click", () => copyText(verified[Number(btn.dataset.idx)].flag, btn));
      });
    } else {
      banner.className = "flag-banner empty";
      banner.innerHTML = `<h3>No Verified Flag Automatically Recovered</h3>
        <div class="muted" style="font-size:0.86rem;">Review findings, classification signals, decoded payloads, and suggested playbooks below.</div>`;
    }
    if (rejected.length) {
      const det = document.createElement("details");
      det.style.marginTop = "10px";
      det.innerHTML = `<summary>Filtered low-confidence / code noise candidates (${rejected.length})</summary>` +
        rejected.slice(0, 15).map((r) =>
          `<div class="mono muted" style="font-size:0.76rem;margin-top:4px;">[rejected: ${escapeHtml(r.rejected_reason || "noise")}] ${escapeHtml(r.flag)} (${escapeHtml(r.plugin)})</div>`
        ).join("");
      banner.appendChild(det);
    }

    // 2. Classification
    const cls = report.classification || {};
    const scores = cls.scores || {};
    const maxScore = Math.max(1, ...Object.values(scores));
    const sortedScores = Object.entries(scores).filter(([, s]) => s > 0).sort((a, b) => b[1] - a[1]);
    $("classificationBox").innerHTML = `
      <div style="margin-bottom:10px;">
        <span class="badge badge-cat" style="font-size:0.88rem;padding:4px 10px;">
          ${escapeHtml((cls.primary_category || "unknown").toUpperCase())}
        </span>
        <span class="muted" style="font-size:0.82rem;margin-left:8px;">
          Top-3: ${escapeHtml((cls.top_categories || []).join(" · "))}
        </span>
      </div>
      ${sortedScores.map(([cat, sc]) => `
        <div class="score-row">
          <span class="mono" style="width:76px;">${escapeHtml(cat)}</span>
          <div class="score-bar-wrap"><div class="score-bar" style="width:${Math.min(100, (sc / maxScore) * 100).toFixed(1)}%"></div></div>
          <span class="mono muted" style="width:42px;text-align:right;">${sc.toFixed(1)}</span>
        </div>
      `).join("")}
    `;

    // 3. Strategy & explanation
    const strat = report.strategy || [];
    $("strategyBox").innerHTML = `
      <div class="muted" style="font-size:0.82rem;margin-bottom:10px;">
        Iterations executed: <strong class="mono">${report.iterations || 1}</strong>
      </div>
      <div style="font-size:0.82rem;margin-bottom:10px;">${escapeHtml(report.explanation || "")}</div>
      ${strat.slice(0, 6).map((h) => `
        <div class="score-row" style="font-size:0.78rem;">
          <span class="badge badge-cat">${escapeHtml(h.plugin_name)}</span>
          <span class="muted" style="flex:1;">${escapeHtml(h.rationale)}</span>
          <span class="mono">${Number(h.priority_score).toFixed(1)}</span>
        </div>
      `).join("")}
    `;

    // 4. Triage
    const triage = report.triage || [];
    $("triageBox").innerHTML = triage.length
      ? triage.map((a) => `
        <div class="triage-item">
          <div style="font-weight:700;margin-bottom:4px;" class="mono">${escapeHtml(a.path)}</div>
          <div class="muted">${escapeHtml(a.magic_type)} · ${formatBytes(a.size)} · entropy=${Number(a.entropy).toFixed(2)}</div>
          <div class="mono muted" style="font-size:0.73rem;margin-top:4px;">sha256: ${escapeHtml((a.sha256 || "").slice(0, 24))}…</div>
          ${(a.embedded_signatures || []).length ? `<div style="margin-top:4px;font-size:0.75rem;">Carved sigs: ${a.embedded_signatures.map((s) => `${escapeHtml(s.signature)}@0x${s.offset.toString(16)}`).join(", ")}</div>` : ""}
        </div>
      `).join("")
      : '<div class="muted">No files uploaded (inline text/URL mode).</div>';

    // 5. Findings
    renderFindings(report);

    // 6. Playbooks
    const hints = report.playbook_hints || [];
    $("playbooksBox").innerHTML = hints.length
      ? hints.map((p) => `
        <div class="finding-card">
          <div class="finding-head">
            <span class="badge badge-cat">${escapeHtml(p.category)}</span>
            <span class="finding-title">${escapeHtml(p.title)}</span>
          </div>
          <div class="muted" style="font-size:0.84rem;margin-bottom:6px;">${escapeHtml(p.summary)}</div>
          <ul style="margin:0;padding-left:18px;font-size:0.8rem;color:#cbd5e1;">
            ${(p.next_steps || []).map((s) => `<li>${escapeHtml(s)}</li>`).join("")}
          </ul>
        </div>
      `).join("")
      : '<div class="muted">No specific follow-up playbook matched.</div>';
  }

  $("runAnalyzeBtn").addEventListener("click", async () => {
    const textVal = $("inlineText").value.trim();
    const urlVal = $("targetUrl").value.trim();
    if (!selectedFiles.length && !textVal && !urlVal) {
      $("analyzeStatus").textContent = "Drop at least one file, inline text, or URL first.";
      return;
    }
    const fd = new FormData();
    selectedFiles.forEach((f) => fd.append("files", f, f.name));
    if (textVal) fd.append("text", textVal);
    if ($("flagPrefix").value.trim()) fd.append("flag_prefix", $("flagPrefix").value.trim());
    if ($("flagRegex").value.trim()) fd.append("flag_regex", $("flagRegex").value.trim());
    if (urlVal) {
      if (urlVal.startsWith("http://") || urlVal.startsWith("https://")) fd.append("url", urlVal);
      else if (urlVal.startsWith("@")) fd.append("handle", urlVal.slice(1));
      else if (urlVal.includes(".")) fd.append("domain", urlVal);
      else fd.append("url", urlVal);
    }
    const cats = Array.from(document.querySelectorAll(".cat-chip.selected")).map((c) => c.dataset.cat);
    if (cats.length) fd.append("categories", cats.join(","));
    if ($("allowNetwork").checked) fd.append("allow_network", "true");

    const btn = $("runAnalyzeBtn");
    btn.disabled = true;
    $("analyzeStatus").textContent = "Analyzing artifacts...";
    const t0 = performance.now();
    try {
      const resp = await fetch("/api/analyze", { method: "POST", body: fd });
      const data = await resp.json();
      if (!resp.ok) {
        $("analyzeStatus").textContent = "Error: " + (data.error || resp.statusText);
      } else {
        const ms = Math.round(performance.now() - t0);
        $("analyzeStatus").textContent = `Completed in ${ms} ms`;
        renderReport(data);
      }
    } catch (err) {
      $("analyzeStatus").textContent = "Request failed: " + err;
    } finally {
      btn.disabled = false;
    }
  });

  $("runDecodeBtn").addEventListener("click", async () => {
    const text = $("decodeInput").value.trim();
    if (!text) return;
    const resp = await fetch("/api/decode", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, flag_prefix: $("decodePrefix").value.trim() || null }),
    });
    const data = await resp.json();
    const hits = data.hits || [];
    $("decodeResults").innerHTML = hits.length
      ? hits.map((h) => `
        <div class="finding-card">
          <div class="finding-head">
            <span class="badge badge-cat">${escapeHtml((h.chain || []).join(" -> "))}</span>
            ${(h.flags || []).map((fl) => `<span class="badge badge-high mono">${escapeHtml(fl)}</span>`).join("")}
          </div>
          <div class="finding-detail">${escapeHtml(h.value)}</div>
        </div>
      `).join("")
      : '<div class="muted">No high-signal decodings found.</div>';
  });

  async function searchKb() {
    const q = $("kbQuery").value.trim();
    if (!q) return;
    const resp = await fetch(`/api/kb/search?q=${encodeURIComponent(q)}&limit=15`);
    const data = await resp.json();
    const hits = data.hits || [];
    $("kbResults").innerHTML = hits.length
      ? hits.map((h) => `
        <div class="finding-card">
          <div class="finding-head">
            <span class="badge badge-cat">${escapeHtml(h.category || "")}</span>
            <span class="finding-title">${escapeHtml(h.title || "")}</span>
            <span class="muted mono" style="font-size:0.74rem;">${escapeHtml(h.event || "")}</span>
          </div>
          <div class="finding-detail">${escapeHtml(h.snippet || "")}</div>
        </div>
      `).join("")
      : '<div class="muted">No KB matches found.</div>';
  }

  $("runKbBtn").addEventListener("click", searchKb);
  $("kbQuery").addEventListener("keydown", (e) => { if (e.key === "Enter") searchKb(); });

  loadServerInfo();
})();
</script>
</body>
</html>
"""
