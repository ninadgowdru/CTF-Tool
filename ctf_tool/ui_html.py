"""Self-contained multi-workspace dark-mode HTML/CSS/JS Web UI for ctf-tool."""

from __future__ import annotations

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>CTF-Tool Workbench — Modular Category Labs</title>
<style>
  :root {
    --bg: #080c14;
    --sidebar: #0e1422;
    --panel: #121929;
    --panel-2: #172035;
    --border: #24314a;
    --text: #e6edf7;
    --muted: #8b9dbb;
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
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    min-height: 100vh;
    display: flex;
    line-height: 1.5;
  }

  /* Sidebar */
  aside.sidebar {
    width: 248px;
    flex-shrink: 0;
    background: var(--sidebar);
    border-right: 1px solid var(--border);
    padding: 18px 12px;
    display: flex;
    flex-direction: column;
    gap: 14px;
    position: sticky;
    top: 0;
    height: 100vh;
    overflow-y: auto;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 4px 8px 12px;
    border-bottom: 1px solid var(--border);
  }
  .logo {
    width: 34px;
    height: 34px;
    border-radius: 9px;
    background: linear-gradient(135deg, var(--accent), var(--accent-2));
    display: grid;
    place-items: center;
    font-weight: 800;
    font-size: 0.85rem;
    color: #06101e;
    font-family: var(--mono);
  }
  .brand-title { font-weight: 800; font-size: 1rem; letter-spacing: -0.02em; }
  .brand-sub { font-size: 0.72rem; color: var(--muted); }

  .nav-section-label {
    font-size: 0.68rem;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--muted);
    padding: 0 10px;
    margin-top: 4px;
  }
  .nav-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .nav-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    width: 100%;
    text-align: left;
    background: transparent;
    border: 1px solid transparent;
    color: var(--muted);
    padding: 9px 11px;
    border-radius: 10px;
    cursor: pointer;
    font-size: 0.87rem;
    font-weight: 600;
    transition: all 0.14s ease;
  }
  .nav-item:hover {
    color: var(--text);
    background: rgba(56, 189, 248, 0.06);
  }
  .nav-item.active {
    color: var(--text);
    background: linear-gradient(135deg, rgba(56,189,248,0.16), rgba(129,140,248,0.14));
    border-color: rgba(56, 189, 248, 0.4);
  }
  .nav-tag {
    font-family: var(--mono);
    font-size: 0.68rem;
    padding: 1px 6px;
    border-radius: 6px;
    background: var(--panel-2);
    color: var(--accent);
  }

  /* Main Area */
  main.workspace {
    flex: 1;
    min-width: 0;
    padding: 20px 26px 60px;
    max-width: 1280px;
  }
  .topbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 18px;
    padding-bottom: 14px;
    border-bottom: 1px solid var(--border);
  }
  .ws-header h1 {
    margin: 0;
    font-size: 1.32rem;
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .ws-header p {
    margin: 3px 0 0;
    color: var(--muted);
    font-size: 0.86rem;
  }
  .engines-bar {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
  }
  .pill {
    font-size: 0.72rem;
    font-family: var(--mono);
    padding: 3px 8px;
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

  @media (max-width: 860px) {
    body { flex-direction: column; }
    aside.sidebar { width: 100%; height: auto; position: static; }
    .nav-list { flex-direction: row; flex-wrap: wrap; }
    .nav-item { width: auto; }
  }

  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 18px;
    margin-bottom: 16px;
  }
  .card h2, .card h3 {
    margin: 0 0 12px;
    font-size: 0.98rem;
    font-weight: 700;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }
  .grid-2 {
    display: grid;
    grid-template-columns: 1.2fr 1fr;
    gap: 16px;
  }
  .grid-equal {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
    gap: 14px;
  }
  @media (max-width: 960px) { .grid-2 { grid-template-columns: 1fr; } }

  .dropzone {
    border: 2px dashed #334566;
    border-radius: 12px;
    padding: 22px 16px;
    text-align: center;
    background: rgba(12, 18, 30, 0.72);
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
    margin-top: 10px;
  }
  .file-chip {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 5px 10px;
    font-family: var(--mono);
    font-size: 0.77rem;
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
    font-size: 0.78rem;
    color: var(--muted);
    margin: 10px 0 4px;
    font-weight: 600;
  }
  input[type="text"], textarea {
    width: 100%;
    background: #0b101b;
    border: 1px solid var(--border);
    color: var(--text);
    border-radius: 9px;
    padding: 8px 11px;
    font-family: var(--mono);
    font-size: 0.84rem;
  }
  input[type="text"]:focus, textarea:focus {
    outline: none;
    border-color: var(--accent);
  }
  textarea { min-height: 112px; resize: vertical; }

  .hint-strip {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-bottom: 12px;
  }
  .hint-chip {
    font-size: 0.75rem;
    color: #bae6fd;
    background: rgba(56, 189, 248, 0.1);
    border: 1px solid rgba(56, 189, 248, 0.25);
    border-radius: 999px;
    padding: 3px 10px;
  }

  .actions-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-top: 15px;
  }
  .btn {
    border: none;
    border-radius: 9px;
    padding: 9px 17px;
    font-weight: 700;
    font-size: 0.88rem;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 7px;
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
    font-size: 0.8rem;
    padding: 7px 12px;
  }
  .btn-secondary:hover { border-color: var(--accent); }

  .flag-banner {
    background: linear-gradient(135deg, rgba(34, 197, 94, 0.15), rgba(16, 185, 129, 0.06));
    border: 1px solid rgba(34, 197, 94, 0.45);
    border-radius: 14px;
    padding: 15px 18px;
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
    background: rgba(8, 13, 23, 0.78);
    border: 1px solid rgba(34, 197, 94, 0.35);
    border-radius: 10px;
    padding: 10px 14px;
    margin-top: 9px;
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
    font-size: 0.71rem;
    font-family: var(--mono);
    font-weight: 700;
    text-transform: uppercase;
  }
  .badge-high, .badge-ok { background: var(--green-bg); color: #86efac; }
  .badge-medium, .badge-warn { background: var(--amber-bg); color: #fcd34d; }
  .badge-bad { background: var(--red-bg); color: #fca5a5; }
  .badge-low, .badge-info { background: rgba(148, 163, 184, 0.15); color: var(--muted); }
  .badge-cat { background: rgba(56, 189, 248, 0.16); color: var(--accent); }

  .score-row {
    display: flex;
    align-items: center;
    gap: 10px;
    margin: 7px 0;
    font-size: 0.84rem;
  }
  .score-bar-wrap {
    flex: 1;
    height: 8px;
    background: #0b101b;
    border-radius: 999px;
    overflow: hidden;
  }
  .score-bar {
    height: 100%;
    background: linear-gradient(90deg, var(--accent), var(--accent-2));
  }

  .sub-panel {
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-radius: 11px;
    padding: 13px 15px;
  }
  .sub-panel h4 {
    margin: 0 0 9px;
    font-size: 0.88rem;
    color: #cbd5e1;
  }
  .kv-row {
    display: flex;
    justify-content: space-between;
    gap: 10px;
    font-size: 0.81rem;
    padding: 4px 0;
    border-bottom: 1px dashed rgba(36, 49, 74, 0.7);
  }
  .kv-row:last-child { border-bottom: none; }
  .finding-card {
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 10px 13px;
    margin-bottom: 8px;
  }
  .finding-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    margin-bottom: 4px;
  }
  .finding-title { font-weight: 700; font-size: 0.89rem; }
  .finding-detail {
    font-family: var(--mono);
    font-size: 0.79rem;
    color: #cbd5e1;
    white-space: pre-wrap;
    word-break: break-word;
  }
  .mono { font-family: var(--mono); }
  .muted { color: var(--muted); }
  .status-line { font-size: 0.82rem; color: var(--muted); font-family: var(--mono); }
  a.ext-link { color: var(--accent); text-decoration: none; font-family: var(--mono); font-size: 0.78rem; }
  a.ext-link:hover { text-decoration: underline; }
  details summary { cursor: pointer; color: var(--muted); font-size: 0.83rem; }
  .hidden { display: none !important; }
</style>
</head>
<body>
<aside class="sidebar">
  <div class="brand">
    <div class="logo">CTF</div>
    <div>
      <div class="brand-title">CTF-Tool</div>
      <div class="brand-sub">Category Labs UI</div>
    </div>
  </div>

  <div class="nav-section-label">Workspaces</div>
  <div class="nav-list" id="navWorkspaces">
    <button class="nav-item active" data-ws="auto"><span>Auto-Triage Hub</span><span class="nav-tag">ALL</span></button>
    <button class="nav-item" data-ws="osint"><span>OSINT Investigator</span><span class="nav-tag">GEO/ID</span></button>
    <button class="nav-item" data-ws="crypto"><span>Crypto Lab</span><span class="nav-tag">Z3/RSA</span></button>
    <button class="nav-item" data-ws="forensics"><span>Forensics Lab</span><span class="nav-tag">PCAP/IMG</span></button>
    <button class="nav-item" data-ws="rev"><span>Reverse Engineering</span><span class="nav-tag">CS/ANGR</span></button>
    <button class="nav-item" data-ws="pwn"><span>Pwn & Binary Audit</span><span class="nav-tag">ELF/PIE</span></button>
    <button class="nav-item" data-ws="web"><span>Web Security Lab</span><span class="nav-tag">JWT/JS</span></button>
    <button class="nav-item" data-ws="misc"><span>Misc & Puzzles</span><span class="nav-tag">ESO/QR</span></button>
  </div>

  <div class="nav-section-label">Utilities</div>
  <div class="nav-list">
    <button class="nav-item" data-ws="decode"><span>Decode Scratchpad</span><span class="nav-tag">FAST</span></button>
    <button class="nav-item" data-ws="kb"><span>Writeups & Playbook KB</span><span class="nav-tag">FTS5</span></button>
  </div>
</aside>

<main class="workspace">
  <div class="topbar">
    <div class="ws-header">
      <h1>
        <span id="wsTitle">Auto-Triage Hub</span>
        <span class="badge badge-cat" id="wsBadge">ALL PLUGINS</span>
      </h1>
      <p id="wsSubtitle">Drop unfamiliar challenge artifacts to auto-classify, peel nested archives, run all solvers, and jump to the matching lab.</p>
    </div>
    <div class="engines-bar" id="enginesBar">
      <span class="pill">Loading engines...</span>
    </div>
  </div>

  <!-- ANALYZER WORKSPACE VIEW (shared across Auto + 7 Category Labs with tailored views) -->
  <section id="analyzerSection">
    <div class="card">
      <div class="hint-strip" id="wsHints"></div>

      <div class="grid-2">
        <div>
          <div class="dropzone" id="dropzone">
            <input type="file" id="fileInput" multiple style="display:none" />
            <div><strong>Drop challenge files here</strong> or click to browse</div>
            <div class="muted" id="dropHelp" style="font-size:0.79rem;margin-top:4px;"></div>
          </div>
          <div class="file-list" id="fileList"></div>

          <label class="field-label" for="inlineText" id="textLabel">Challenge Prompt / Ciphertext / Inline Input</label>
          <textarea id="inlineText"></textarea>
        </div>

        <div>
          <label class="field-label" for="flagPrefix">Expected Flag Prefix (optional — boosts exact matching)</label>
          <input type="text" id="flagPrefix" placeholder="e.g. CTF, picoCTF, CSAW, wctf, flag" />

          <label class="field-label" for="flagRegex">Flag Pattern Regex</label>
          <input type="text" id="flagRegex" value="[A-Za-z0-9_]{2,16}\{[^}\r\n]{3,128}\}" />

          <div id="osintExtraFields" class="hidden">
            <label class="field-label" for="domainInput">Target Domain (DNS / RDAP / Wayback)</label>
            <input type="text" id="domainInput" placeholder="example.org" />
            <label class="field-label" for="handleInput">Target Username / Handle</label>
            <input type="text" id="handleInput" placeholder="e.g. jdoe_ctf" />
          </div>

          <div id="urlFieldWrap">
            <label class="field-label" for="targetUrl" id="urlLabel">Target URL / Handle / Domain (optional)</label>
            <input type="text" id="targetUrl" placeholder="https://example.ctf/ or domain" />
          </div>

          <label style="display:flex;align-items:center;gap:8px;margin-top:12px;font-size:0.83rem;cursor:pointer;">
            <input type="checkbox" id="runFocusedOnly" checked />
            <span id="focusCheckboxLabel">Run focused workspace plugins only (uncheck to sweep all categories)</span>
          </label>

          <label style="display:flex;align-items:center;gap:8px;margin-top:8px;font-size:0.83rem;cursor:pointer;">
            <input type="checkbox" id="allowNetwork" />
            <span>Allow passive network lookups (<code class="mono">--allow-network</code>, opt-in)</span>
          </label>
        </div>
      </div>

      <div class="actions-row">
        <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
          <button class="btn btn-primary" id="runAnalyzeBtn">Analyze Files & Find Flags</button>
          <button class="btn btn-secondary" id="clearAllBtn">Clear Inputs</button>
          <span class="status-line" id="analyzeStatus"></span>
        </div>
        <div style="display:flex;gap:8px;align-items:center;">
          <button class="btn btn-secondary hidden" id="jumpRecommendedBtn"></button>
          <button class="btn btn-secondary hidden" id="downloadJsonBtn">Download JSON Report</button>
        </div>
      </div>
    </div>

    <div id="resultsContainer" class="hidden">
      <div class="flag-banner" id="flagBanner"></div>

      <!-- Specialized Per-Category Lab Panels -->
      <div class="card hidden" id="labSpecializedCard">
        <h3 id="labSpecializedTitle">Category Specialized Inspector</h3>
        <div class="grid-equal" id="labSpecializedGrid"></div>
      </div>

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
        <div class="grid-equal" id="triageBox"></div>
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

  <!-- DECODE SCRATCHPAD -->
  <section id="decodeSection" class="hidden">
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

  <!-- KB SEARCH -->
  <section id="kbSection" class="hidden">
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
</main>

<script>
(() => {
  const WORKSPACES = {
    auto: {
      title: "Auto-Triage Hub",
      badge: "ALL PLUGINS",
      cat: null,
      subtitle: "Drop unfamiliar challenge files to auto-classify, peel nested archives, run all category engines, and inspect verified flags.",
      dropHelp: "Supports ZIP/TAR/XZ archives, ELFs, PEs, PCAP/PCAPNG, images, audio, PDFs, disk images, and source scripts",
      textLabel: "Challenge Description / Ciphertext / Inline Input",
      textPlaceholder: "Paste challenge prompt, ciphertext, RSA n/e/c, JWT, or code snippet...",
      btnLabel: "Auto-Triage & Find Flags",
      hints: ["Auto-Classifies Top-3", "Recursive Archive Peeling", "Multi-Plugin Execution"],
    },
    osint: {
      title: "OSINT Investigator",
      badge: "OSINT LAB",
      cat: "osint",
      subtitle: "Extract EXIF/IPTC/XMP/GPS coordinates, camera metadata, WiGLE BSSIDs, Discord Snowflakes, UUIDv1, emails, and passive domain/handle pivots.",
      dropHelp: "Drop photos (.jpg, .png, .webp, .tiff), documents (.pdf, .docx, .eml), SSH keys, or .git repos",
      textLabel: "Target Bios / Snowflakes / Coordinates / Raw OSINT Text",
      textPlaceholder: "Paste Discord IDs, UUIDv1s, headers, leaked keys, emails, handles, or text clues...",
      btnLabel: "Run OSINT Investigation",
      hints: ["EXIF GPS + Map Links", "IPTC / MakerNote / BSSID", "Snowflake & UUIDv1 Decode", "Passive DNS/RDAP/Wayback"],
    },
    crypto: {
      title: "Crypto Lab",
      badge: "CRYPTO LAB",
      cat: "crypto",
      subtitle: "Solve RSA weaknesses, LLL/Coppersmith small roots, PyCryptodome AES modes, Berlekamp-Massey LFSRs, ECC Pohlig-Hellman, MT19937, XOR & Z3 scripts.",
      dropHelp: "Drop chall.py, .sage files, output.txt, PEM public keys, or encrypted binary blobs",
      textLabel: "Parameters (n/e/c/iv/key), Ciphertext, or Python Encryption Script",
      textPlaceholder: "n = ...\ne = 3\nc = ...\n# or hex/base64 ciphertext / AES key+iv",
      btnLabel: "Run Crypto Solvers",
      hints: ["SymPy / Wiener / Hastad / Coppersmith", "PyCryptodome AES/ChaCha20", "GF(2) LFSR Berlekamp-Massey", "Z3 BitVec & Multi-Layer Decode"],
    },
    forensics: {
      title: "Forensics Lab",
      badge: "FORENSICS LAB",
      cat: "forensics",
      subtitle: "Reassemble TCP/HTTP/gzip PCAP streams, recover PNG IHDR CRCs & Pillow bit-planes, unpack PDF streams, FAT16/ext4 disk images, WAV DTMF, and .git blobs.",
      dropHelp: "Drop .pcap/.pcapng captures, PNG/BMP/GIF images, MP4/WAV media, PDFs, SQLite .db, disk .img, or memory dumps",
      textLabel: "Optional Zero-Width Unicode / Whitespace Stego / Context Notes",
      textPlaceholder: "Paste suspicious whitespace/unicode text or forensics hints...",
      btnLabel: "Run Forensics Recovery",
      hints: ["Stateful TCP Stream + Gzip/ZIP Carving", "Pillow R/G/B/A Bit-Planes", "PDF FlateDecode/ASCII85", "FAT16/ext4 Disk & .git Objects"],
    },
    rev: {
      title: "Reverse Engineering Studio",
      badge: "REV STUDIO",
      cat: "rev",
      subtitle: "Disassemble ELF/PE sections via Capstone + pyelftools, run bounded angr symbolic solving, solve Z3 C/Python/Java constraints, and unpack .pyc/.wasm/.apk/.hex.",
      dropHelp: "Drop ELF/PE/Mach-O binaries, .pyc, .class/.jar, .apk/.dex, .wasm, .luac, .pck, .hex, or checker source files",
      textLabel: "Decompiled C / Python / Java Flag Checker Constraints",
      textPlaceholder: "if ((flag[0] ^ 0x13) == 85 && flag[1] == 'T') ...",
      btnLabel: "Disassemble & Solve Binary",
      hints: ["Capstone + pyelftools Symbols", "angr Bounded Symbolic Execution", "Z3 C/Python/Java AST Solver", "PYC / WASM / APK / Intel HEX"],
    },
    pwn: {
      title: "Pwn & Binary Audit",
      badge: "PWN AUDIT",
      cat: "pwn",
      subtitle: "Inspect NX/PIE/RELRO/Canary/FORTIFY/CET mitigations, imported sinks (gets/strcpy/printf), win symbols, gadget density, C memory bounds, and Dockerfiles.",
      dropHelp: "Drop target ELF/PE binaries, libc.so, C/C++ source files, nsjail.cfg, or Dockerfiles",
      textLabel: "C/C++ Vulnerable Source or Container Config",
      textPlaceholder: "Paste vulnerable C source or Dockerfile / docker-compose.yml...",
      btnLabel: "Audit Binary Mitigations & Sinks",
      hints: ["NX / PIE / RELRO / Canary / CET", "pyelftools Sinks & Win Symbols", ".text Gadget Surface", "C Bounds & Format-String Audit"],
    },
    web: {
      title: "Web Security Lab",
      badge: "WEB LAB",
      cat: "web",
      subtitle: "Decode & audit JWT headers/claims, inspect HTML comments/hidden fields/JS sourcemaps, parse HTTP transcripts, lint web source, and passively inspect URLs.",
      dropHelp: "Drop HTML, JS, CSS, PHP, Python Flask/Django source, .map files, or HTTP request/response logs",
      textLabel: "JWT Token (eyJ...), Raw HTTP Request/Response, or HTML/JS Source",
      textPlaceholder: "Paste eyJhbGciOiJub25lIn0... or raw HTTP response or HTML/JS source...",
      btnLabel: "Inspect Web Artifacts",
      hints: ["JWT Header & Claims Decoder", "HTML/JS Secret & SourceMap Finder", "HTTP Transcript Routes", "SSRF/SSTI/SQLi/Auth SAST"],
    },
    misc: {
      title: "Misc & Puzzles",
      badge: "MISC LAB",
      cat: "misc",
      subtitle: "Execute Brainfuck/Ook interpreters, decode Braille/Tap Code/QWERTY ciphers, inspect QR/ASCII art & Nmap sweeps, and deobfuscate esoteric scripts.",
      dropHelp: "Drop puzzle text files, QR/script files, Nmap logs, or unknown CTF challenge files",
      textLabel: "Esoteric Code (Brainfuck/Ook), Puzzle Cipher, or Script",
      textPlaceholder: "++++++++[>++++[>++>+++>+++>+<<<<-]>+>+>->>+[<]<-]>>...",
      btnLabel: "Run Misc Solvers",
      hints: ["Brainfuck & Ook! Sandbox", "Braille / Tap / QWERTY", "QR & Unicode Homoglyph Audit", "Nmap Service Parsing"],
    },
  };

  let currentWorkspace = "auto";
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

  function switchWorkspace(wsKey) {
    currentWorkspace = wsKey;
    document.querySelectorAll(".nav-item").forEach((b) => {
      b.classList.toggle("active", b.dataset.ws === wsKey);
    });

    $("analyzerSection").classList.toggle("hidden", wsKey === "decode" || wsKey === "kb");
    $("decodeSection").classList.toggle("hidden", wsKey !== "decode");
    $("kbSection").classList.toggle("hidden", wsKey !== "kb");

    if (wsKey === "decode") {
      $("wsTitle").textContent = "Decode Scratchpad";
      $("wsBadge").textContent = "UTILITY";
      $("wsSubtitle").textContent = "Quick recursive Base64, Hex, Base32, Base85, Morse, Binary, ROT13/ROT47, Caesar, Affine, Railfence, and Zlib decoder.";
      return;
    }
    if (wsKey === "kb") {
      $("wsTitle").textContent = "Playbooks & Writeup Knowledge Base";
      $("wsBadge").textContent = "SQLITE FTS5";
      $("wsSubtitle").textContent = "Search 26 built-in curated playbooks and indexed competition writeups offline.";
      return;
    }

    const cfg = WORKSPACES[wsKey];
    $("wsTitle").textContent = cfg.title;
    $("wsBadge").textContent = cfg.badge;
    $("wsSubtitle").textContent = cfg.subtitle;
    $("dropHelp").textContent = cfg.dropHelp;
    $("textLabel").textContent = cfg.textLabel;
    $("inlineText").placeholder = cfg.textPlaceholder;
    $("runAnalyzeBtn").textContent = cfg.btnLabel;
    $("wsHints").innerHTML = cfg.hints.map((h) => `<span class="hint-chip">${escapeHtml(h)}</span>`).join("");

    $("osintExtraFields").classList.toggle("hidden", wsKey !== "osint");
    $("urlFieldWrap").classList.toggle("hidden", wsKey === "osint");
    if (wsKey === "web") {
      $("urlLabel").textContent = "Target Web URL (requires --allow-network for passive GET)";
      $("targetUrl").placeholder = "https://challenge.ctf/login";
    } else {
      $("urlLabel").textContent = "Target URL / Reference (optional)";
      $("targetUrl").placeholder = "https://example.ctf/";
    }

    const focusWrap = $("runFocusedOnly").parentElement;
    focusWrap.classList.toggle("hidden", wsKey === "auto");
    if (wsKey !== "auto") {
      $("focusCheckboxLabel").textContent = `Run ${cfg.badge} (+ triage) only — uncheck to sweep all categories`;
    }

    if (lastReport) {
      renderSpecializedLab(lastReport);
    }
  }

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchWorkspace(btn.dataset.ws));
  });

  // File Dropzone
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

  function addFiles(files) {
    for (const f of files) {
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
  dropzone.addEventListener("dragover", (e) => { e.preventDefault(); dropzone.classList.add("dragover"); });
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
    $("domainInput").value = "";
    $("handleInput").value = "";
    $("flagPrefix").value = "";
    lastReport = null;
    $("resultsContainer").classList.add("hidden");
    $("downloadJsonBtn").classList.add("hidden");
    $("jumpRecommendedBtn").classList.add("hidden");
    $("analyzeStatus").textContent = "";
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
      ["z3", "sympy", "pycryptodome", "capstone", "elftools", "pefile", "angr", "pillow", "scapy"].forEach((k) => {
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
      $("enginesBar").innerHTML = '<span class="pill">Info check failed</span>';
    }
  }

  function renderSpecializedLab(report) {
    const allFindings = [
      ...(report.triage_findings || []),
      ...(report.results || []).flatMap((r) => r.findings || []),
    ];
    const wsKey = currentWorkspace === "auto"
      ? (report.classification?.primary_category || "auto")
      : currentWorkspace;

    const card = $("labSpecializedCard");
    const grid = $("labSpecializedGrid");
    const titleEl = $("labSpecializedTitle");
    const panels = [];

    if (wsKey === "osint") {
      titleEl.textContent = "OSINT Investigator — Geolocation, Identities & Pivots";
      const geos = allFindings.filter((f) => f.data && typeof f.data.lat === "number" && typeof f.data.lon === "number");
      if (geos.length) {
        panels.push(`<div class="sub-panel"><h4>Geolocation Coordinates (${geos.length})</h4>` +
          geos.map((g) => {
            const lat = g.data.lat, lon = g.data.lon;
            const gmaps = `https://www.google.com/maps?q=${encodeURIComponent(lat + "," + lon)}`;
            const osm = `https://www.openstreetmap.org/?mlat=${encodeURIComponent(lat)}&mlon=${encodeURIComponent(lon)}#map=15/${encodeURIComponent(lat)}/${encodeURIComponent(lon)}`;
            return `<div class="kv-row"><span>${escapeHtml(g.title)}</span><span class="mono">${lat}, ${lon} · <a class="ext-link" href="${gmaps}" target="_blank" rel="noopener">GMaps</a> · <a class="ext-link" href="${osm}" target="_blank" rel="noopener">OSM</a></span></div>`;
          }).join("") + `</div>`);
      }
      const pivotKeys = [
        ["emails", "Emails"], ["handles", "Handles"], ["ips", "IPv4 Addresses"],
        ["bssids", "Wi-Fi BSSIDs"], ["what3words", "What3Words"], ["plus_codes", "Plus Codes"],
        ["mgrs", "MGRS Grid"], ["san_names", "TLS SANs"], ["commits", "Git Commits"]
      ];
      const rows = [];
      pivotKeys.forEach(([k, label]) => {
        const vals = [...new Set(allFindings.flatMap((f) => (f.data && Array.isArray(f.data[k])) ? f.data[k] : []))];
        if (vals.length) rows.push(`<div class="kv-row"><span>${escapeHtml(label)}</span><span class="mono">${escapeHtml(vals.slice(0, 6).join(", "))}</span></div>`);
      });
      if (rows.length) panels.push(`<div class="sub-panel"><h4>Extracted Pivots & Indicators</h4>${rows.join("")}</div>`);
    } else if (wsKey === "pwn") {
      titleEl.textContent = "Pwn Lab — Mitigations, Sinks & Gadget Density";
      const mitFind = allFindings.find((f) => f.title && f.title.includes("hardening / mitigation"));
      if (mitFind) {
        panels.push(`<div class="sub-panel"><h4>Binary Security Mitigations</h4><div class="finding-detail">${escapeHtml(mitFind.detail)}</div></div>`);
      }
      const gadFind = allFindings.find((f) => f.data && ("ret" in f.data || "sinks" in f.data));
      if (gadFind) {
        const d = gadFind.data;
        panels.push(`<div class="sub-panel"><h4>Gadget Surface & Imported Sinks</h4>
          <div class="kv-row"><span>ret / pop rdi / pop rsi / syscall</span><span class="mono">${d.ret ?? 0} / ${d.pop_rdi_ret ?? 0} / ${d.pop_rsi_ret ?? 0} / ${d.syscall ?? 0}</span></div>
          <div class="kv-row"><span>Imported Sinks</span><span class="mono">${escapeHtml((d.sinks || []).join(", ") || "none detected")}</span></div>
          <div class="kv-row"><span>Target/Win Symbols</span><span class="mono">${escapeHtml((d.win_syms || []).join(", ") || "none detected")}</span></div>
        </div>`);
      }
    } else if (wsKey === "rev") {
      titleEl.textContent = "Reverse Engineering Studio — Symbols, Sections & Constraints";
      const binMeta = allFindings.find((f) => f.data && ("arch" in f.data || "exports" in f.data || "py_version" in f.data));
      if (binMeta) {
        const entries = Object.entries(binMeta.data).slice(0, 8);
        panels.push(`<div class="sub-panel"><h4>Executable Internals</h4>` +
          entries.map(([k, v]) => `<div class="kv-row"><span>${escapeHtml(k)}</span><span class="mono">${escapeHtml(Array.isArray(v) ? v.slice(0, 6).join(", ") : String(v))}</span></div>`).join("") +
        `</div>`);
      }
      const symFinds = allFindings.filter((f) => f.data && (f.data.symbols || f.data.stack_strings || f.data.xor_key_hex));
      if (symFinds.length) {
        panels.push(`<div class="sub-panel"><h4>Recovered Symbols & Decoded Strings</h4>` +
          symFinds.slice(0, 4).map((f) => `<div class="kv-row"><span>${escapeHtml(f.title)}</span><span class="mono">${escapeHtml(JSON.stringify(f.data).slice(0, 120))}</span></div>`).join("") +
        `</div>`);
      }
    } else if (wsKey === "crypto") {
      titleEl.textContent = "Crypto Lab — Recovered Keys, Curves & Cipher Chains";
      const cKeys = ["method", "n", "p", "q", "xor_key", "xor_key_hex", "vigenere_key", "mode", "lfsr_degree", "gcm_h", "chain"];
      const rows = [];
      allFindings.forEach((f) => {
        if (!f.data) return;
        cKeys.forEach((k) => {
          if (k in f.data) {
            const val = Array.isArray(f.data[k]) ? f.data[k].join(" -> ") : String(f.data[k]);
            rows.push(`<div class="kv-row"><span>${escapeHtml(k)} (${escapeHtml(f.title.slice(0, 28))})</span><span class="mono">${escapeHtml(val.slice(0, 64))}</span></div>`);
          }
        });
      });
      if (rows.length) panels.push(`<div class="sub-panel"><h4>Recovered Cryptographic Parameters</h4>${rows.slice(0, 10).join("")}</div>`);
    } else if (wsKey === "forensics") {
      titleEl.textContent = "Forensics Lab — Packet Streams, Filesystems & Objects";
      const fRows = [];
      allFindings.forEach((f) => {
        if (!f.data) return;
        ["packet_count", "tcp_streams", "dns_queries", "filesystems", "fat_entries", "ext_filenames", "tables", "git_objects_count", "dtmf"].forEach((k) => {
          if (k in f.data) {
            const v = Array.isArray(f.data[k]) ? f.data[k].slice(0, 8).join(", ") : String(f.data[k]);
            fRows.push(`<div class="kv-row"><span>${escapeHtml(k)}</span><span class="mono">${escapeHtml(v)}</span></div>`);
          }
        });
      });
      if (fRows.length) panels.push(`<div class="sub-panel"><h4>Capture, Disk & Stream Artifacts</h4>${fRows.slice(0, 10).join("")}</div>`);
    } else if (wsKey === "web") {
      titleEl.textContent = "Web Security Lab — JWT Claims, Routes & Audit Classes";
      const jwtFinds = allFindings.filter((f) => f.data && ("header" in f.data || "payload" in f.data));
      jwtFinds.slice(0, 2).forEach((jf) => {
        panels.push(`<div class="sub-panel"><h4>Decoded JWT Claims</h4><div class="finding-detail">${escapeHtml(JSON.stringify(jf.data, null, 2))}</div></div>`);
      });
      const routeLists = [...new Set(allFindings.flatMap((f) => (f.data && Array.isArray(f.data.routes)) ? f.data.routes : []))];
      if (routeLists.length) {
        panels.push(`<div class="sub-panel"><h4>Extracted Routes / Endpoints (${routeLists.length})</h4><div class="finding-detail">${escapeHtml(routeLists.slice(0, 25).join("\n"))}</div></div>`);
      }
    }

    if (panels.length) {
      grid.innerHTML = panels.join("");
      card.classList.remove("hidden");
    } else {
      card.classList.add("hidden");
    }
  }

  function renderFindings(report) {
    const all = [
      ...(report.triage_findings || []).map((f) => ({ ...f, _section: "triage" })),
      ...(report.results || []).flatMap((r) => (r.findings || []).map((f) => ({ ...f, _cat: r.category }))),
    ];
    const counts = { all: all.length, high: 0, medium: 0, low: 0, info: 0 };
    all.forEach((f) => { counts[f.confidence] = (counts[f.confidence] || 0) + 1; });

    const filtBox = $("findingFilters");
    filtBox.innerHTML = "";
    ["all", "high", "medium", "low", "info"].forEach((lvl) => {
      const b = document.createElement("button");
      b.className = "btn btn-secondary";
      b.style.borderColor = activeConfidenceFilter === lvl ? "var(--accent)" : "";
      b.textContent = `${lvl.toUpperCase()} (${counts[lvl] || 0})`;
      b.addEventListener("click", () => { activeConfidenceFilter = lvl; renderFindings(report); });
      filtBox.appendChild(b);
    });

    const filtered = activeConfidenceFilter === "all" ? all : all.filter((f) => f.confidence === activeConfidenceFilter);
    $("findingsBox").innerHTML = filtered.length
      ? filtered.slice(0, 120).map((f) => `
        <div class="finding-card">
          <div class="finding-head">
            <span class="badge badge-${escapeHtml(f.confidence || "info")}">${escapeHtml(f.confidence || "info")}</span>
            <span class="badge badge-cat">${escapeHtml(f.plugin || "triage")}</span>
            <span class="finding-title">${escapeHtml(f.title)}</span>
            ${f.flag_candidate ? `<span class="badge badge-high mono">${escapeHtml(f.flag_candidate)}</span>` : ""}
          </div>
          <div class="finding-detail">${escapeHtml(f.detail)}</div>
        </div>
      `).join("")
      : '<div class="muted">No findings match this confidence filter.</div>';
  }

  function renderReport(report) {
    lastReport = report;
    activeConfidenceFilter = "all";
    $("resultsContainer").classList.remove("hidden");
    $("downloadJsonBtn").classList.remove("hidden");

    const primCat = report.classification?.primary_category;
    const jumpBtn = $("jumpRecommendedBtn");
    if (currentWorkspace === "auto" && primCat && WORKSPACES[primCat]) {
      jumpBtn.textContent = `Open in ${WORKSPACES[primCat].title} →`;
      jumpBtn.classList.remove("hidden");
      jumpBtn.onclick = () => switchWorkspace(primCat);
    } else {
      jumpBtn.classList.add("hidden");
    }

    // 1. Flags Banner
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
        <div class="muted" style="font-size:0.85rem;">Inspect the category panel, detailed findings, triage artifacts, and matched playbooks below.</div>`;
    }
    if (rejected.length) {
      const det = document.createElement("details");
      det.style.marginTop = "10px";
      det.innerHTML = `<summary>Filtered noise / unverified candidates (${rejected.length})</summary>` +
        rejected.slice(0, 15).map((r) =>
          `<div class="mono muted" style="font-size:0.75rem;margin-top:4px;">[rejected: ${escapeHtml(r.rejected_reason || "noise")}] ${escapeHtml(r.flag)} (${escapeHtml(r.plugin)})</div>`
        ).join("");
      banner.appendChild(det);
    }

    // 2. Specialized Category Panel
    renderSpecializedLab(report);

    // 3. Classification
    const cls = report.classification || {};
    const scores = cls.scores || {};
    const maxScore = Math.max(1, ...Object.values(scores));
    const sortedScores = Object.entries(scores).filter(([, s]) => s > 0).sort((a, b) => b[1] - a[1]);
    $("classificationBox").innerHTML = `
      <div style="margin-bottom:10px;">
        <span class="badge badge-cat" style="font-size:0.86rem;padding:4px 10px;">
          ${escapeHtml((cls.primary_category || "unknown").toUpperCase())}
        </span>
        <span class="muted" style="font-size:0.81rem;margin-left:8px;">
          Top-3: ${escapeHtml((cls.top_categories || []).join(" · "))}
        </span>
      </div>
      ${sortedScores.map(([cat, sc]) => `
        <div class="score-row">
          <span class="mono" style="width:74px;">${escapeHtml(cat)}</span>
          <div class="score-bar-wrap"><div class="score-bar" style="width:${Math.min(100, (sc / maxScore) * 100).toFixed(1)}%"></div></div>
          <span class="mono muted" style="width:42px;text-align:right;">${sc.toFixed(1)}</span>
        </div>
      `).join("")}
    `;

    // 4. Strategy
    const strat = report.strategy || [];
    $("strategyBox").innerHTML = `
      <div class="muted" style="font-size:0.81rem;margin-bottom:8px;">
        Iterations executed: <strong class="mono">${report.iterations || 1}</strong>
      </div>
      <div style="font-size:0.81rem;margin-bottom:10px;">${escapeHtml(report.explanation || "")}</div>
      ${strat.slice(0, 6).map((h) => `
        <div class="score-row" style="font-size:0.77rem;">
          <span class="badge badge-cat">${escapeHtml(h.plugin_name)}</span>
          <span class="muted" style="flex:1;">${escapeHtml(h.rationale)}</span>
          <span class="mono">${Number(h.priority_score).toFixed(1)}</span>
        </div>
      `).join("")}
    `;

    // 5. Triage
    const triage = report.triage || [];
    $("triageBox").innerHTML = triage.length
      ? triage.map((a) => `
        <div class="sub-panel">
          <div style="font-weight:700;margin-bottom:4px;" class="mono">${escapeHtml(a.path)}</div>
          <div class="muted" style="font-size:0.8rem;">${escapeHtml(a.magic_type)} · ${formatBytes(a.size)} · entropy=${Number(a.entropy).toFixed(2)}</div>
          <div class="mono muted" style="font-size:0.72rem;margin-top:4px;">sha256: ${escapeHtml((a.sha256 || "").slice(0, 24))}…</div>
          ${(a.embedded_signatures || []).length ? `<div style="margin-top:4px;font-size:0.74rem;">Carved sigs: ${a.embedded_signatures.map((s) => `${escapeHtml(s.signature)}@0x${s.offset.toString(16)}`).join(", ")}</div>` : ""}
        </div>
      `).join("")
      : '<div class="muted">No files uploaded (inline input mode).</div>';

    // 6. Findings & Playbooks
    renderFindings(report);
    const hints = report.playbook_hints || [];
    $("playbooksBox").innerHTML = hints.length
      ? hints.map((p) => `
        <div class="finding-card">
          <div class="finding-head">
            <span class="badge badge-cat">${escapeHtml(p.category)}</span>
            <span class="finding-title">${escapeHtml(p.title)}</span>
          </div>
          <div class="muted" style="font-size:0.83rem;margin-bottom:6px;">${escapeHtml(p.summary)}</div>
          <ul style="margin:0;padding-left:18px;font-size:0.79rem;color:#cbd5e1;">
            ${(p.next_steps || []).map((s) => `<li>${escapeHtml(s)}</li>`).join("")}
          </ul>
        </div>
      `).join("")
      : '<div class="muted">No specific follow-up playbook matched.</div>';
  }

  $("runAnalyzeBtn").addEventListener("click", async () => {
    const textVal = $("inlineText").value.trim();
    const urlVal = $("targetUrl").value.trim();
    const domVal = $("domainInput").value.trim();
    const hndVal = $("handleInput").value.trim();
    if (!selectedFiles.length && !textVal && !urlVal && !domVal && !hndVal) {
      $("analyzeStatus").textContent = "Drop at least one file, text snippet, URL, domain, or handle first.";
      return;
    }

    const fd = new FormData();
    selectedFiles.forEach((f) => fd.append("files", f, f.name));
    if (textVal) fd.append("text", textVal);
    if ($("flagPrefix").value.trim()) fd.append("flag_prefix", $("flagPrefix").value.trim());
    if ($("flagRegex").value.trim()) fd.append("flag_regex", $("flagRegex").value.trim());
    if (currentWorkspace === "osint") {
      if (domVal) fd.append("domain", domVal);
      if (hndVal) fd.append("handle", hndVal);
    } else if (urlVal) {
      fd.append("url", urlVal);
    }
    const wsCfg = WORKSPACES[currentWorkspace];
    if (wsCfg && wsCfg.cat && $("runFocusedOnly").checked) {
      fd.append("categories", wsCfg.cat);
    }
    if ($("allowNetwork").checked) fd.append("allow_network", "true");

    const btn = $("runAnalyzeBtn");
    btn.disabled = true;
    $("analyzeStatus").textContent = "Running solvers...";
    const t0 = performance.now();
    try {
      const resp = await fetch("/api/analyze", { method: "POST", body: fd });
      const data = await resp.json();
      if (!resp.ok) {
        $("analyzeStatus").textContent = "Error: " + (data.error || resp.statusText);
      } else {
        $("analyzeStatus").textContent = `Completed in ${Math.round(performance.now() - t0)} ms`;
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

  switchWorkspace("auto");
  loadServerInfo();
})();
</script>
</body>
</html>
"""
