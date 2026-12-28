"""Self-contained Studio Web UI for ctf-tool featuring Modular Category Labs, StegSolve viewer, and Hex inspector."""

from __future__ import annotations

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>CTF-Tool Studio — Modular Jeopardy CTF & Steganography Workbench</title>
<style>
  :root {
    --bg: #070b13;
    --rail: #0b101b;
    --surface: #0f1624;
    --surface-2: #151e31;
    --surface-hover: #1a253c;
    --border: rgba(148, 163, 184, 0.14);
    --border-strong: rgba(56, 189, 248, 0.45);
    --text: #eef2f9;
    --text-soft: #cbd5e1;
    --muted: #7c8ea9;
    --accent: #38bdf8;
    --accent-2: #6366f1;
    --green: #10b981;
    --green-soft: rgba(16, 185, 129, 0.14);
    --amber: #f59e0b;
    --amber-soft: rgba(245, 158, 11, 0.14);
    --red: #ef4444;
    --red-soft: rgba(239, 68, 68, 0.14);
    --mono: "JetBrains Mono", "Cascadia Code", "Fira Code", Consolas, monospace;
    --sans: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    --shadow: 0 10px 30px rgba(0, 0, 0, 0.35);
  }
  * { box-sizing: border-box; }
  html, body { height: 100%; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    display: flex;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }

  /* Navigation Rail */
  aside.rail {
    width: 248px;
    flex-shrink: 0;
    background: var(--rail);
    border-right: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    padding: 16px 12px;
    height: 100vh;
    position: sticky;
    top: 0;
    overflow-y: auto;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 11px;
    padding: 4px 8px 16px;
    margin-bottom: 10px;
    border-bottom: 1px solid var(--border);
  }
  .brand-mark {
    width: 34px;
    height: 34px;
    border-radius: 10px;
    background: linear-gradient(135deg, var(--accent), var(--accent-2));
    display: grid;
    place-items: center;
    color: #06101d;
    font-weight: 800;
    font-family: var(--mono);
    font-size: 0.85rem;
    box-shadow: 0 4px 14px rgba(56, 189, 248, 0.28);
  }
  .brand-title { font-size: 0.96rem; font-weight: 700; letter-spacing: -0.02em; }
  .brand-sub { font-size: 0.72rem; color: var(--muted); }

  .rail-label {
    font-size: 0.67rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--muted);
    padding: 10px 10px 6px;
  }
  .nav-group { display: flex; flex-direction: column; gap: 3px; }
  .nav-btn {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    padding: 8px 10px;
    border-radius: 9px;
    border: 1px solid transparent;
    background: transparent;
    color: var(--muted);
    font-size: 0.85rem;
    font-weight: 500;
    cursor: pointer;
    text-align: left;
    transition: background 0.14s ease, color 0.14s ease, border-color 0.14s ease;
  }
  .nav-btn svg { width: 16px; height: 16px; flex-shrink: 0; opacity: 0.78; }
  .nav-btn span.lbl { flex: 1; }
  .nav-btn span.tag {
    font-family: var(--mono);
    font-size: 0.65rem;
    padding: 1px 6px;
    border-radius: 5px;
    background: rgba(148, 163, 184, 0.1);
    color: var(--muted);
  }
  .nav-btn:hover { background: var(--surface); color: var(--text); }
  .nav-btn.active {
    background: linear-gradient(90deg, rgba(56, 189, 248, 0.15), rgba(99, 102, 241, 0.09));
    border-color: rgba(56, 189, 248, 0.35);
    color: var(--text);
    font-weight: 600;
  }
  .nav-btn.active svg { color: var(--accent); opacity: 1; }
  .nav-btn.active span.tag { background: rgba(56, 189, 248, 0.2); color: var(--accent); }

  /* Main Studio Container */
  main.studio {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    min-height: 100vh;
  }
  header.topbar {
    position: sticky;
    top: 0;
    z-index: 20;
    background: rgba(7, 11, 19, 0.82);
    backdrop-filter: blur(12px);
    border-bottom: 1px solid var(--border);
    padding: 14px 28px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    flex-wrap: wrap;
  }
  .ws-meta h1 {
    margin: 0;
    font-size: 1.15rem;
    font-weight: 700;
    letter-spacing: -0.02em;
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .ws-meta p { margin: 2px 0 0; font-size: 0.82rem; color: var(--muted); }

  .engine-status-wrap { position: relative; }
  .engine-toggle {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 6px 12px;
    border-radius: 999px;
    background: var(--surface);
    border: 1px solid var(--border);
    color: var(--text-soft);
    font-size: 0.78rem;
    font-family: var(--mono);
    cursor: pointer;
  }
  .engine-toggle:hover { border-color: var(--border-strong); }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--green); display: inline-block; }
  .engine-popover {
    position: absolute;
    right: 0;
    top: calc(100% + 8px);
    width: 320px;
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 14px;
    box-shadow: var(--shadow);
    z-index: 50;
  }
  .engine-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; margin-top: 8px; }
  .engine-pill {
    font-family: var(--mono);
    font-size: 0.74rem;
    padding: 4px 8px;
    border-radius: 6px;
    background: var(--surface);
    border: 1px solid var(--border);
    display: flex;
    justify-content: space-between;
  }
  .engine-pill.on { color: #6ee7b7; border-color: rgba(16, 185, 129, 0.35); }

  .content {
    padding: 22px 28px 64px;
    max-width: 1320px;
    width: 100%;
    margin: 0 auto;
  }

  /* Surfaces & Forms */
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 18px 20px;
    margin-bottom: 16px;
  }
  .card-title {
    margin: 0 0 12px;
    font-size: 0.92rem;
    font-weight: 700;
    color: var(--text);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }
  .split { display: grid; grid-template-columns: 1.25fr 1fr; gap: 18px; }
  .grid-cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(310px, 1fr)); gap: 14px; }
  @media (max-width: 980px) { .split { grid-template-columns: 1fr; } }
  @media (max-width: 840px) {
    body { flex-direction: column; }
    aside.rail { width: 100%; height: auto; position: static; }
    .nav-group { flex-direction: row; flex-wrap: wrap; }
    .nav-btn { width: auto; }
  }

  .hint-row { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 14px; }
  .hint {
    font-size: 0.74rem;
    color: #93c5fd;
    background: rgba(56, 189, 248, 0.08);
    border: 1px solid rgba(56, 189, 248, 0.2);
    border-radius: 999px;
    padding: 3px 10px;
  }

  .dropzone {
    border: 1.5px dashed rgba(148, 163, 184, 0.32);
    border-radius: 12px;
    padding: 24px 16px;
    text-align: center;
    background: rgba(7, 11, 19, 0.6);
    cursor: pointer;
    transition: all 0.16s ease;
  }
  .dropzone:hover, .dropzone.dragover {
    border-color: var(--accent);
    background: rgba(56, 189, 248, 0.07);
  }
  .dropzone strong { color: var(--accent); }
  .file-chips { display: flex; flex-wrap: wrap; gap: 7px; margin-top: 10px; }
  .file-chip {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 4px 9px;
    border-radius: 7px;
    background: var(--surface-2);
    border: 1px solid var(--border);
    font-family: var(--mono);
    font-size: 0.76rem;
  }
  .file-chip button {
    border: none;
    background: none;
    color: var(--muted);
    cursor: pointer;
    padding: 0 2px;
    font-size: 0.92rem;
  }
  .file-chip button:hover { color: var(--red); }

  label.lbl {
    display: block;
    font-size: 0.76rem;
    font-weight: 600;
    color: var(--muted);
    margin: 10px 0 5px;
  }
  input[type="text"], textarea {
    width: 100%;
    background: #080c15;
    border: 1px solid var(--border);
    border-radius: 9px;
    padding: 9px 11px;
    color: var(--text);
    font-family: var(--mono);
    font-size: 0.83rem;
    transition: border-color 0.15s ease;
  }
  input[type="text"]:focus, textarea:focus {
    outline: none;
    border-color: var(--accent);
  }
  textarea { min-height: 110px; resize: vertical; }

  .toolbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-top: 16px;
    padding-top: 14px;
    border-top: 1px solid var(--border);
  }
  .btn {
    border: none;
    border-radius: 9px;
    padding: 9px 16px;
    font-size: 0.86rem;
    font-weight: 600;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 7px;
    transition: transform 0.08s ease, opacity 0.15s ease, border-color 0.15s ease;
  }
  .btn:active { transform: translateY(1px); }
  .btn-primary {
    background: linear-gradient(135deg, var(--accent), var(--accent-2));
    color: #050c17;
    font-weight: 700;
  }
  .btn-primary:disabled { opacity: 0.55; cursor: not-allowed; }
  .btn-ghost {
    background: var(--surface-2);
    color: var(--text-soft);
    border: 1px solid var(--border);
    padding: 7px 12px;
    font-size: 0.8rem;
  }
  .btn-ghost:hover { border-color: var(--border-strong); color: var(--text); }

  /* KPI Strip & Result Sub-Tabs */
  .kpi-strip {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
    gap: 12px;
    margin-bottom: 16px;
  }
  .kpi-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 13px 16px;
  }
  .kpi-label { font-size: 0.72rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; font-weight: 600; }
  .kpi-value { font-size: 1.25rem; font-weight: 800; font-family: var(--mono); margin-top: 4px; }

  .subtabs {
    display: flex;
    gap: 6px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 16px;
    flex-wrap: wrap;
  }
  .subtab-btn {
    background: none;
    border: none;
    border-bottom: 2px solid transparent;
    color: var(--muted);
    padding: 9px 14px;
    font-size: 0.85rem;
    font-weight: 600;
    cursor: pointer;
  }
  .subtab-btn:hover { color: var(--text); }
  .subtab-btn.active { color: var(--accent); border-bottom-color: var(--accent); }

  /* Flags Hero */
  .flag-hero {
    background: linear-gradient(135deg, rgba(16, 185, 129, 0.14), rgba(6, 78, 59, 0.08));
    border: 1px solid rgba(16, 185, 129, 0.4);
    border-radius: 14px;
    padding: 16px 18px;
    margin-bottom: 16px;
  }
  .flag-hero.empty {
    background: var(--surface);
    border-color: var(--border);
  }
  .flag-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    background: rgba(7, 11, 19, 0.78);
    border: 1px solid rgba(16, 185, 129, 0.3);
    border-radius: 10px;
    padding: 10px 14px;
    margin-top: 10px;
  }
  .flag-code { font-family: var(--mono); font-size: 1rem; font-weight: 700; color: #6ee7b7; word-break: break-all; }

  .badge {
    display: inline-block;
    padding: 2px 7px;
    border-radius: 5px;
    font-size: 0.69rem;
    font-family: var(--mono);
    font-weight: 700;
    text-transform: uppercase;
  }
  .badge-high { background: var(--green-soft); color: #6ee7b7; }
  .badge-medium { background: var(--amber-soft); color: #fcd34d; }
  .badge-low, .badge-info { background: rgba(148, 163, 184, 0.14); color: var(--muted); }
  .badge-cat { background: rgba(56, 189, 248, 0.14); color: var(--accent); }

  .sub-panel {
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 11px;
    padding: 13px 15px;
  }
  .sub-panel h4 { margin: 0 0 9px; font-size: 0.85rem; color: var(--text); }
  .kv-row {
    display: flex;
    justify-content: space-between;
    gap: 10px;
    font-size: 0.8rem;
    padding: 5px 0;
    border-bottom: 1px dashed rgba(148, 163, 184, 0.14);
  }
  .kv-row:last-child { border-bottom: none; }

  .score-row { display: flex; align-items: center; gap: 10px; margin: 7px 0; font-size: 0.82rem; }
  .score-track { flex: 1; height: 7px; background: #070b13; border-radius: 999px; overflow: hidden; }
  .score-fill { height: 100%; background: linear-gradient(90deg, var(--accent), var(--accent-2)); }

  .finding-card {
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 11px 14px;
    margin-bottom: 8px;
  }
  .finding-detail {
    font-family: var(--mono);
    font-size: 0.78rem;
    color: var(--text-soft);
    white-space: pre-wrap;
    word-break: break-word;
    margin-top: 5px;
  }

  /* StegSolve Visual Stage */
  .stego-grid { display: grid; grid-template-columns: 1.35fr 1fr; gap: 18px; }
  @media (max-width: 1020px) { .stego-grid { grid-template-columns: 1fr; } }
  .stego-stage {
    background-color: #060911;
    background-image: linear-gradient(45deg, #0e1422 25%, transparent 25%),
      linear-gradient(-45deg, #0e1422 25%, transparent 25%),
      linear-gradient(45deg, transparent 75%, #0e1422 75%),
      linear-gradient(-45deg, transparent 75%, #0e1422 75%);
    background-size: 16px 16px;
    background-position: 0 0, 0 8px, 8px -8px, -8px 0;
    border: 1px solid var(--border);
    border-radius: 12px;
    min-height: 280px;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 14px;
    overflow: hidden;
  }
  .stego-stage img {
    max-width: 100%;
    max-height: 400px;
    image-rendering: pixelated;
    border-radius: 6px;
  }
  .plane-strip {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(112px, 1fr));
    gap: 8px;
    margin-top: 12px;
  }
  .plane-thumb {
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 9px;
    padding: 6px;
    cursor: pointer;
    text-align: center;
    transition: border-color 0.14s ease;
  }
  .plane-thumb:hover, .plane-thumb.active { border-color: var(--accent); }
  .plane-thumb img {
    width: 100%;
    height: 64px;
    object-fit: contain;
    image-rendering: pixelated;
    border-radius: 4px;
    background: #060911;
  }
  .plane-thumb span {
    display: block;
    font-size: 0.7rem;
    color: var(--text-soft);
    margin-top: 4px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .hex-view {
    background: #070b13;
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px;
    font-family: var(--mono);
    font-size: 0.75rem;
    overflow-x: auto;
    white-space: pre;
    color: #93c5fd;
    max-height: 300px;
  }

  .toast {
    position: fixed;
    right: 22px;
    bottom: 22px;
    background: var(--surface-2);
    border: 1px solid var(--border-strong);
    color: var(--text);
    padding: 10px 16px;
    border-radius: 10px;
    font-size: 0.84rem;
    box-shadow: var(--shadow);
    z-index: 100;
    opacity: 0;
    transform: translateY(10px);
    transition: all 0.18s ease;
    pointer-events: none;
  }
  .toast.show { opacity: 1; transform: translateY(0); }

  .mono { font-family: var(--mono); }
  .muted { color: var(--muted); }
  .hidden { display: none !important; }
  a.ext-link { color: var(--accent); text-decoration: none; font-family: var(--mono); font-size: 0.78rem; }
  a.ext-link:hover { text-decoration: underline; }
</style>
</head>
<body>
<aside class="rail">
  <div class="brand">
    <div class="brand-mark">CTF</div>
    <div>
      <div class="brand-title">CTF-Tool Studio</div>
      <div class="brand-sub">Modular Solve Workbench</div>
    </div>
  </div>

  <div class="rail-label">Category Labs</div>
  <div class="nav-group">
    <button class="nav-btn active" data-ws="auto">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>
      <span class="lbl">Auto-Triage Hub</span><span class="tag">ALL</span>
    </button>
    <button class="nav-btn" data-ws="stego">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
      <span class="lbl">Steganography Lab</span><span class="tag">LSB</span>
    </button>
    <button class="nav-btn" data-ws="osint">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>
      <span class="lbl">OSINT Investigator</span><span class="tag">GEO</span>
    </button>
    <button class="nav-btn" data-ws="crypto">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
      <span class="lbl">Crypto Lab</span><span class="tag">Z3</span>
    </button>
    <button class="nav-btn" data-ws="forensics">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
      <span class="lbl">Forensics Lab</span><span class="tag">PCAP</span>
    </button>
    <button class="nav-btn" data-ws="rev">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/></svg>
      <span class="lbl">Reverse Engineering</span><span class="tag">ELF</span>
    </button>
    <button class="nav-btn" data-ws="pwn">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
      <span class="lbl">Pwn &amp; Binary Audit</span><span class="tag">PIE</span>
    </button>
    <button class="nav-btn" data-ws="web">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg>
      <span class="lbl">Web Security Lab</span><span class="tag">JWT</span>
    </button>
    <button class="nav-btn" data-ws="misc">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/></svg>
      <span class="lbl">Misc &amp; Puzzles</span><span class="tag">ESO</span>
    </button>
  </div>

  <div class="rail-label">Tools</div>
  <div class="nav-group">
    <button class="nav-btn" data-ws="decode">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>
      <span class="lbl">Decode Scratchpad</span><span class="tag">64/XOR</span>
    </button>
    <button class="nav-btn" data-ws="kb">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/></svg>
      <span class="lbl">Writeup KB</span><span class="tag">FTS5</span>
    </button>
  </div>
</aside>

<main class="studio">
  <header class="topbar">
    <div class="ws-meta">
      <h1><span id="wsTitle">Auto-Triage Hub</span><span class="badge badge-cat" id="wsBadge">ALL PLUGINS</span></h1>
      <p id="wsSubtitle">Drop unfamiliar artifacts to auto-classify, peel nested archives, run solvers, and jump to the matching category lab.</p>
    </div>
    <div class="engine-status-wrap">
      <button class="engine-toggle" id="engineToggleBtn" type="button">
        <span class="dot"></span>
        <span id="engineSummaryText">Checking engines...</span>
      </button>
      <div class="engine-popover hidden" id="enginePopover">
        <div style="font-size:0.8rem;font-weight:700;">Active Solver Backends</div>
        <div class="engine-grid" id="engineGrid"></div>
      </div>
    </div>
  </header>

  <div class="content">
    <!-- SHARED INPUT PANEL (for Auto + Category Labs + Stego Lab) -->
    <section id="workspaceShell">
      <div class="card">
        <div class="hint-row" id="wsHints"></div>
        <div class="split">
          <div>
            <div class="dropzone" id="dropzone">
              <input type="file" id="fileInput" multiple style="display:none" />
              <div><strong>Drop challenge files here</strong> or click to browse</div>
              <div class="muted" id="dropHelp" style="font-size:0.78rem;margin-top:4px;"></div>
            </div>
            <div class="file-chips" id="fileList"></div>

            <label class="lbl" for="inlineText" id="textLabel">Challenge Prompt / Inline Input</label>
            <textarea id="inlineText"></textarea>
          </div>

          <div>
            <label class="lbl" for="flagPrefix">Expected Flag Prefix (optional)</label>
            <input type="text" id="flagPrefix" placeholder="e.g. CTF, picoCTF, CSAW, wctf, flag" />

            <label class="lbl" for="flagRegex">Flag Pattern Regex</label>
            <input type="text" id="flagRegex" value="[A-Za-z0-9_]{2,16}\{[^}\r\n]{3,128}\}" />

            <div id="osintFields" class="hidden">
              <label class="lbl" for="domainInput">Target Domain (DNS / RDAP / Wayback)</label>
              <input type="text" id="domainInput" placeholder="example.org" />
              <label class="lbl" for="handleInput">Target Username / Handle</label>
              <input type="text" id="handleInput" placeholder="e.g. jdoe_ctf" />
            </div>

            <div id="urlWrap">
              <label class="lbl" for="targetUrl" id="urlLabel">Target URL / Endpoint (optional)</label>
              <input type="text" id="targetUrl" placeholder="https://example.ctf/" />
            </div>

            <label id="focusWrap" style="display:flex;align-items:center;gap:8px;margin-top:12px;font-size:0.82rem;cursor:pointer;">
              <input type="checkbox" id="runFocusedOnly" checked />
              <span id="focusLbl">Run focused lab only (uncheck to sweep all plugins)</span>
            </label>

            <label id="netWrap" style="display:flex;align-items:center;gap:8px;margin-top:8px;font-size:0.82rem;cursor:pointer;">
              <input type="checkbox" id="allowNetwork" />
              <span>Allow passive network lookups (<code class="mono">--allow-network</code>)</span>
            </label>
          </div>
        </div>

        <div class="toolbar">
          <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
            <button class="btn btn-primary" id="runActionBtn">Auto-Triage &amp; Find Flags</button>
            <button class="btn btn-ghost" id="clearAllBtn">Clear</button>
            <span class="mono muted" id="analyzeStatus" style="font-size:0.8rem;"></span>
          </div>
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
            <button class="btn btn-ghost hidden" id="jumpLabBtn"></button>
            <button class="btn btn-ghost hidden" id="downloadJsonBtn">Export JSON</button>
          </div>
        </div>
      </div>

      <!-- STEGO STUDIO RESULTS -->
      <div id="stegoResults" class="hidden">
        <div class="flag-hero" id="stegoFlagHero"></div>
        <div class="card">
          <div class="card-title"><span>Visual Bit-Plane Slicer (StegSolve)</span><span class="mono muted" id="stegoImgMeta" style="font-size:0.78rem;"></span></div>
          <div class="stego-grid">
            <div>
              <div class="stego-stage"><img id="stegoMainImg" alt="Bit-plane preview" /></div>
              <div class="plane-strip" id="stegoPlaneStrip"></div>
            </div>
            <div style="display:flex;flex-direction:column;gap:12px;">
              <div class="sub-panel">
                <h4>Bitstream Printable Strings &amp; Hidden Runs</h4>
                <div id="stegoStringsBox" class="finding-detail">No ASCII bit-plane runs detected.</div>
              </div>
              <div class="sub-panel">
                <h4>PNG Chunks &amp; Zero-Width Unicode</h4>
                <div id="stegoChunksBox" class="finding-detail">No chunks metadata.</div>
              </div>
              <div class="sub-panel">
                <h4>Stego Findings</h4>
                <div id="stegoFindingsBox"></div>
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- STANDARD ANALYZER RESULTS -->
      <div id="analyzerResults" class="hidden">
        <div class="kpi-strip" id="kpiStrip"></div>
        <div class="flag-hero" id="flagHero"></div>

        <div class="subtabs" id="resultSubtabs">
          <button class="subtab-btn active" data-rtab="overview">Lab Overview</button>
          <button class="subtab-btn" data-rtab="files">Files &amp; Hex Inspector</button>
          <button class="subtab-btn" data-rtab="findings">Findings Explorer</button>
          <button class="subtab-btn" data-rtab="playbooks">Playbooks &amp; Raw JSON</button>
        </div>

        <div id="rtab-overview">
          <div class="card hidden" id="labSpecializedCard">
            <div class="card-title" id="labSpecializedTitle">Specialized Lab View</div>
            <div class="grid-cards" id="labSpecializedGrid"></div>
          </div>
          <div class="split">
            <div class="card">
              <div class="card-title">Predicted Classification</div>
              <div id="classificationBox"></div>
            </div>
            <div class="card">
              <div class="card-title">Execution Strategy</div>
              <div id="strategyBox"></div>
            </div>
          </div>
        </div>

        <div id="rtab-files" class="hidden">
          <div class="card">
            <div class="card-title">Uploaded Artifacts Triage</div>
            <div class="grid-cards" id="triageBox"></div>
          </div>
          <div class="card" id="hexCard">
            <div class="card-title"><span>Live Hex &amp; ASCII Preview (First 512 Bytes)</span><span class="mono muted" id="hexFileName" style="font-size:0.78rem;"></span></div>
            <div class="hex-view" id="hexDump">Select or upload a file to preview hex bytes.</div>
          </div>
        </div>

        <div id="rtab-findings" class="hidden">
          <div class="card">
            <div class="card-title">
              <span>All Findings</span>
              <span style="display:flex;gap:6px;flex-wrap:wrap;" id="findingFilters"></span>
            </div>
            <div id="findingsBox"></div>
          </div>
        </div>

        <div id="rtab-playbooks" class="hidden">
          <div class="card">
            <div class="card-title">Matched Playbooks &amp; Next Steps</div>
            <div id="playbooksBox"></div>
          </div>
          <div class="card">
            <div class="card-title">Raw JSON Preview</div>
            <div class="hex-view" id="rawJsonPreview" style="color:var(--text-soft);"></div>
          </div>
        </div>
      </div>
    </section>

    <!-- DECODE SCRATCHPAD -->
    <section id="decodeSection" class="hidden">
      <div class="card">
        <div class="card-title">Instant Layered Encoding &amp; Classical Cipher Decoder</div>
        <label class="lbl" for="decodeInput">Encoded Text / Blob</label>
        <textarea id="decodeInput" placeholder="Paste Base64, Hex, Base32, Base85, Morse, Binary, ROT13/ROT47, Caesar, Affine, Railfence, or Zlib-b64..."></textarea>
        <div style="display:flex;gap:12px;margin-top:10px;align-items:flex-end;flex-wrap:wrap;">
          <div style="flex:1;min-width:200px;">
            <label class="lbl" for="decodePrefix">Expected Flag Prefix (optional)</label>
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
        <div class="card-title">Search Curated Playbooks &amp; Indexed Writeups</div>
        <div style="display:flex;gap:10px;flex-wrap:wrap;">
          <input type="text" id="kbQuery" placeholder="Search techniques (e.g. rsa wiener, png ihdr, pyjail, padding oracle, ssti)..." style="flex:1;" />
          <button class="btn btn-primary" id="runKbBtn">Search KB</button>
        </div>
        <div class="mono muted" id="kbStatsLine" style="font-size:0.78rem;margin-top:8px;"></div>
        <div id="kbResults" style="margin-top:14px;"></div>
      </div>
    </section>
  </div>
</main>

<div class="toast" id="toast"></div>

<script>
(() => {
  const WORKSPACES = {
    auto: {
      title: "Auto-Triage Hub",
      badge: "ALL PLUGINS",
      cat: null,
      subtitle: "Drop unfamiliar artifacts to auto-classify, peel nested archives, run solvers, and jump to the matching category lab.",
      dropHelp: "Supports ZIP/TAR/XZ archives, ELFs, PEs, PCAPs, PNG/JPEG/WAV, PDFs, disk images, and source code",
      textLabel: "Challenge Description / Ciphertext / Inline Input",
      textPlaceholder: "Paste challenge prompt, ciphertext, RSA parameters, JWT, or code snippet...",
      btnLabel: "Auto-Triage & Find Flags",
      hints: ["Top-3 Classification", "Safe Archive Peeling", "9-Engine Solver Dispatch"],
    },
    stego: {
      title: "Steganography Studio",
      badge: "STEGSOLVE + ZSTEG",
      cat: "stego",
      subtitle: "Slice RGB/Alpha bit-planes visually like StegSolve, scan row/col LSB & MSB strings, inspect PNG chunks, EOF data, WAV LSB, and zero-width Unicode.",
      dropHelp: "Drop an image (.png, .bmp, .gif, .webp, .jpg), audio (.wav), or text file to slice and extract hidden payloads",
      textLabel: "Optional Zero-Width Unicode / Whitespace Stego Text",
      textPlaceholder: "Paste suspicious text containing zero-width characters or trailing spaces/tabs...",
      btnLabel: "Slice Bit-Planes & Extract",
      hints: ["Visual Bit-Plane Slicer", "False-Color LSB Map", "Row & Col zsteg Sweep", "PNG Chunks & EOF Trailing", "Zero-Width Unicode"],
    },
    osint: {
      title: "OSINT Investigator",
      badge: "OSINT LAB",
      cat: "osint",
      subtitle: "Extract EXIF/IPTC/XMP GPS coordinates, camera metadata, BSSIDs, Discord Snowflakes, UUIDv1, emails, and passive domain/handle pivots.",
      dropHelp: "Drop photos (.jpg, .png, .webp, .tiff), documents (.pdf, .docx, .eml), SSH keys, or .git directories",
      textLabel: "Target Bios / Snowflakes / Coordinates / Raw OSINT Text",
      textPlaceholder: "Paste Discord IDs, UUIDv1s, email headers, or location clues...",
      btnLabel: "Run OSINT Investigation",
      hints: ["EXIF GPS + Map Links", "IPTC / MakerNote / BSSID", "Snowflake & UUIDv1", "Passive DNS / RDAP / Wayback"],
    },
    crypto: {
      title: "Crypto Lab",
      badge: "CRYPTO LAB",
      cat: "crypto",
      subtitle: "Break RSA weaknesses, LLL/Coppersmith small roots, PyCryptodome AES modes, Berlekamp-Massey LFSRs, ECC Pohlig-Hellman, MT19937, XOR & Z3 scripts.",
      dropHelp: "Drop chall.py, .sage files, output.txt, PEM public keys, or encrypted blobs",
      textLabel: "RSA/AES Parameters, Ciphertext, or Python Encryption Script",
      textPlaceholder: "n = ...\ne = 3\nc = ...\n# or AES key/iv/ct or cipher bytes",
      btnLabel: "Run Crypto Solvers",
      hints: ["SymPy / Wiener / Coppersmith", "PyCryptodome AES/ChaCha20", "GF(2) LFSR Berlekamp-Massey", "Z3 BitVec & Layered Decode"],
    },
    forensics: {
      title: "Forensics Lab",
      badge: "FORENSICS LAB",
      cat: "forensics",
      subtitle: "Reassemble TCP/HTTP/gzip PCAP streams, unpack PDF FlateDecode/ASCII85, recover FAT16/ext4 disk images, WAV DTMF, and .git objects/packfiles.",
      dropHelp: "Drop .pcap/.pcapng captures, PDFs, SQLite .db, disk .img, WAV audio, MP4s, or memory dumps",
      textLabel: "Optional Whitespace Stego / Context Notes",
      textPlaceholder: "Paste forensics context or encoded payload snippets...",
      btnLabel: "Run Forensics Recovery",
      hints: ["Stateful TCP Stream Reassembly", "PDF Flate/ASCII85 Carving", "FAT16/ext4 Disk Scanner", ".git Objects & Packfiles"],
    },
    rev: {
      title: "Reverse Engineering Studio",
      badge: "REV STUDIO",
      cat: "rev",
      subtitle: "Disassemble ELF/PE sections via Capstone + pyelftools, run bounded angr symbolic solving, solve Z3 C/Python/Java constraints, and inspect .pyc/.wasm/.apk/.hex.",
      dropHelp: "Drop ELF/PE/Mach-O binaries, .pyc, .class/.jar, .apk/.dex, .wasm, .luac, .pck, .hex, or C/Python checkers",
      textLabel: "Decompiled C / Python / Java Flag Checker Constraints",
      textPlaceholder: "if ((flag[0] ^ 0x13) == 85 && flag[1] == 'T') ...",
      btnLabel: "Disassemble & Solve",
      hints: ["Capstone + pyelftools Symbols", "angr Bounded Symbolic Execution", "Z3 C/Python/Java Solver", "PYC / WASM / APK / Intel HEX"],
    },
    pwn: {
      title: "Pwn & Binary Audit",
      badge: "PWN AUDIT",
      cat: "pwn",
      subtitle: "Inspect NX/PIE/RELRO/Canary/FORTIFY/CET mitigations, imported sinks (gets/strcpy/printf), win symbols, .text gadget density, C bounds, and Dockerfiles.",
      dropHelp: "Drop ELF/PE binaries, libc.so, C/C++ source files, nsjail.cfg, or Dockerfiles",
      textLabel: "C/C++ Vulnerable Source or Container Config",
      textPlaceholder: "Paste vulnerable C source or Dockerfile / docker-compose.yml...",
      btnLabel: "Audit Binary & Mitigations",
      hints: ["NX / PIE / RELRO / Canary / CET", "pyelftools Sinks & Win Symbols", ".text Gadget Surface", "C Bounds & Format-String Linter"],
    },
    web: {
      title: "Web Security Lab",
      badge: "WEB LAB",
      cat: "web",
      subtitle: "Decode & audit JWT headers/claims, inspect HTML comments/hidden inputs/sourcemaps, parse HTTP transcripts, audit web source, and passively inspect URLs.",
      dropHelp: "Drop HTML, JS, CSS, PHP, Python web source, .map files, or HTTP logs",
      textLabel: "JWT Token (eyJ...), HTTP Request/Response, or HTML/JS Source",
      textPlaceholder: "Paste eyJhbGciOiJub25lIn0... or HTTP response or HTML/JS source...",
      btnLabel: "Inspect Web Artifacts",
      hints: ["JWT Header & Claims", "HTML / SourceMap Secrets", "HTTP Transcript Routes", "SSRF/SSTI/SQLi/Auth SAST"],
    },
    misc: {
      title: "Misc & Puzzles",
      badge: "MISC LAB",
      cat: "misc",
      subtitle: "Run Brainfuck/Ook interpreters, decode Braille/Tap/QWERTY ciphers, inspect QR/ASCII art & Nmap sweeps, and deobfuscate scripts.",
      dropHelp: "Drop puzzle text files, Nmap logs, QR text art, or unknown CTF challenge files",
      textLabel: "Esoteric Code (Brainfuck/Ook), Puzzle Cipher, or Script",
      textPlaceholder: "++++++++[>++++[>++>+++>+++>+<<<<-]>+>+>->>+[<]<-]>>...",
      btnLabel: "Run Misc Solvers",
      hints: ["Brainfuck & Ook! Sandbox", "Braille / Tap / QWERTY", "QR & Unicode Audit", "Nmap Port Extraction"],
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

  function showToast(msg) {
    const t = $("toast");
    t.textContent = msg;
    t.classList.add("show");
    clearTimeout(t._timer);
    t._timer = setTimeout(() => t.classList.remove("show"), 2000);
  }

  function copyText(text) {
    navigator.clipboard?.writeText(text).then(() => showToast("Copied to clipboard"));
  }

  // Result sub-tabs
  document.querySelectorAll(".subtab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".subtab-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      ["overview", "files", "findings", "playbooks"].forEach((k) => {
        $("rtab-" + k).classList.toggle("hidden", btn.dataset.rtab !== k);
      });
    });
  });

  // Engine Popover
  $("engineToggleBtn").addEventListener("click", (e) => {
    e.stopPropagation();
    $("enginePopover").classList.toggle("hidden");
  });
  document.addEventListener("click", () => $("enginePopover").classList.add("hidden"));
  $("enginePopover").addEventListener("click", (e) => e.stopPropagation());

  function switchWorkspace(wsKey) {
    currentWorkspace = wsKey;
    document.querySelectorAll(".nav-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.ws === wsKey);
    });

    const isUtil = wsKey === "decode" || wsKey === "kb";
    $("workspaceShell").classList.toggle("hidden", isUtil);
    $("decodeSection").classList.toggle("hidden", wsKey !== "decode");
    $("kbSection").classList.toggle("hidden", wsKey !== "kb");

    if (wsKey === "decode") {
      $("wsTitle").textContent = "Decode Scratchpad";
      $("wsBadge").textContent = "UTILITY";
      $("wsSubtitle").textContent = "Recursive Base64, Hex, Base32, Base85, Morse, Binary, ROT13/ROT47, Caesar, Affine, Railfence & Zlib decoder.";
      return;
    }
    if (wsKey === "kb") {
      $("wsTitle").textContent = "Playbooks & Writeup Knowledge Base";
      $("wsBadge").textContent = "SQLITE FTS5";
      $("wsSubtitle").textContent = "Offline FTS5 search over curated technique cards and indexed CTF writeups.";
      return;
    }

    const cfg = WORKSPACES[wsKey];
    $("wsTitle").textContent = cfg.title;
    $("wsBadge").textContent = cfg.badge;
    $("wsSubtitle").textContent = cfg.subtitle;
    $("dropHelp").textContent = cfg.dropHelp;
    $("textLabel").textContent = cfg.textLabel;
    $("inlineText").placeholder = cfg.textPlaceholder;
    $("runActionBtn").textContent = cfg.btnLabel;
    $("wsHints").innerHTML = cfg.hints.map((h) => `<span class="hint">${escapeHtml(h)}</span>`).join("");

    $("osintFields").classList.toggle("hidden", wsKey !== "osint");
    $("urlWrap").classList.toggle("hidden", wsKey === "osint" || wsKey === "stego");
    $("focusWrap").classList.toggle("hidden", wsKey === "auto" || wsKey === "stego");
    $("netWrap").classList.toggle("hidden", wsKey === "stego");
    if (wsKey !== "auto" && wsKey !== "stego") {
      $("focusLbl").textContent = `Run ${cfg.badge} (+ triage) only — uncheck to sweep all categories`;
    }

    $("stegoResults").classList.toggle("hidden", wsKey !== "stego" || $("stegoPlaneStrip").children.length === 0);
    $("analyzerResults").classList.toggle("hidden", wsKey === "stego" || !lastReport);
    if (wsKey !== "stego" && lastReport) renderSpecializedLab(lastReport);
  }

  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchWorkspace(btn.dataset.ws));
  });

  // Hex dump preview of first uploaded file
  async function updateHexPreview(file) {
    if (!file) {
      $("hexFileName").textContent = "";
      $("hexDump").textContent = "Select or upload a file to preview hex bytes.";
      return;
    }
    $("hexFileName").textContent = `${file.name} (${formatBytes(file.size)})`;
    const buf = new Uint8Array(await file.slice(0, 512).arrayBuffer());
    const lines = [];
    for (let i = 0; i < buf.length; i += 16) {
      const slice = buf.slice(i, i + 16);
      const off = i.toString(16).padStart(4, "0");
      const hex = Array.from(slice, (b) => b.toString(16).padStart(2, "0")).join(" ").padEnd(47, " ");
      const asc = Array.from(slice, (b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : ".")).join("");
      lines.push(`${off}  ${hex}  |${asc}|`);
    }
    $("hexDump").textContent = lines.join("\n") || "(empty file)";
  }

  const dropzone = $("dropzone");
  const fileInput = $("fileInput");

  function renderFileList() {
    const box = $("fileList");
    box.innerHTML = "";
    selectedFiles.forEach((f, idx) => {
      const chip = document.createElement("div");
      chip.className = "file-chip";
      chip.innerHTML = `<span>${escapeHtml(f.name)}</span><span class="muted">(${formatBytes(f.size)})</span>`;
      chip.style.cursor = "pointer";
      chip.onclick = () => updateHexPreview(f);
      const rm = document.createElement("button");
      rm.textContent = "×";
      rm.title = "Remove";
      rm.onclick = (e) => {
        e.stopPropagation();
        selectedFiles.splice(idx, 1);
        renderFileList();
        updateHexPreview(selectedFiles[0]);
      };
      chip.appendChild(rm);
      box.appendChild(chip);
    });
    updateHexPreview(selectedFiles[0]);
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
    $("analyzerResults").classList.add("hidden");
    $("stegoResults").classList.add("hidden");
    $("downloadJsonBtn").classList.add("hidden");
    $("jumpLabBtn").classList.add("hidden");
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
      const caps = { ...(info.engines?.crypto || {}), ...(info.engines?.rev || {}) };
      const keys = ["z3", "sympy", "pycryptodome", "capstone", "elftools", "pefile", "angr", "pillow", "scapy"];
      const onCount = keys.filter((k) => caps[k]).length;
      $("engineSummaryText").textContent = `Engines: ${onCount}/${keys.length} Active`;
      $("engineGrid").innerHTML = keys.map((k) =>
        `<div class="engine-pill ${caps[k] ? "on" : ""}"><span>${escapeHtml(k)}</span><span>${caps[k] ? "READY" : "OFF"}</span></div>`
      ).join("");
      if (info.kb_stats) {
        $("kbStatsLine").textContent =
          `KB ready: ${info.kb_stats.builtin_playbooks || 0} built-in playbooks · ${info.kb_stats.writeups_indexed || 0} indexed writeups`;
      }
    } catch {
      $("engineSummaryText").textContent = "Server info unavailable";
    }
  }

  function renderFlagHero(targetEl, verifiedFlags) {
    const verified = (verifiedFlags || []).filter((v) => v.verified);
    const rejected = (verifiedFlags || []).filter((v) => !v.verified);
    if (verified.length) {
      targetEl.className = "flag-hero";
      targetEl.innerHTML = `<div style="font-weight:700;font-size:0.94rem;">Verified Flags Recovered (${verified.length})</div>` +
        verified.map((v, i) => `
          <div class="flag-row">
            <div>
              <div class="flag-code">${escapeHtml(v.flag)}</div>
              <div class="muted" style="font-size:0.76rem;margin-top:2px;">
                conf=${Number(v.confidence_score).toFixed(2)} · plugin=${escapeHtml(v.plugin)} · ${escapeHtml(v.evidence)}
              </div>
            </div>
            <button class="btn btn-ghost copy-flag-btn" data-idx="${i}">Copy Flag</button>
          </div>
        `).join("");
      targetEl.querySelectorAll(".copy-flag-btn").forEach((b) => {
        b.onclick = () => copyText(verified[Number(b.dataset.idx)].flag);
      });
    } else {
      targetEl.className = "flag-hero empty";
      targetEl.innerHTML = `<div style="font-weight:700;font-size:0.92rem;">No Verified Flag Automatically Recovered</div>
        <div class="muted" style="font-size:0.82rem;margin-top:2px;">Inspect the specialized lab views, visual planes, triage artifacts, and matched playbooks.</div>`;
    }
    if (rejected.length) {
      const det = document.createElement("details");
      det.style.marginTop = "10px";
      det.innerHTML = `<summary class="muted" style="cursor:pointer;font-size:0.8rem;">Filtered noise candidates (${rejected.length})</summary>` +
        rejected.slice(0, 15).map((r) =>
          `<div class="mono muted" style="font-size:0.74rem;margin-top:4px;">[${escapeHtml(r.rejected_reason || "noise")}] ${escapeHtml(r.flag)}</div>`
        ).join("");
      targetEl.appendChild(det);
    }
  }

  function renderStegoReport(data) {
    $("analyzerResults").classList.add("hidden");
    $("stegoResults").classList.remove("hidden");
    renderFlagHero($("stegoFlagHero"), data.verified_flags);

    const imgInfo = data.image_info || {};
    $("stegoImgMeta").textContent = imgInfo.width
      ? `${imgInfo.format || ""} · ${imgInfo.width}×${imgInfo.height} · mode=${imgInfo.mode}`
      : (data.file?.magic_type || "Text/Audio Stego");

    const planes = data.planes || [];
    const strip = $("stegoPlaneStrip");
    if (planes.length) {
      $("stegoMainImg").src = planes[0].src;
      strip.innerHTML = planes.map((p, idx) =>
        `<div class="plane-thumb ${idx === 0 ? "active" : ""}" data-idx="${idx}">
          <img src="${p.src}" alt="${escapeHtml(p.label)}" />
          <span>${escapeHtml(p.label)}</span>
        </div>`
      ).join("");
      strip.querySelectorAll(".plane-thumb").forEach((th) => {
        th.onclick = () => {
          strip.querySelectorAll(".plane-thumb").forEach((x) => x.classList.remove("active"));
          th.classList.add("active");
          $("stegoMainImg").src = planes[Number(th.dataset.idx)].src;
        };
      });
    } else {
      $("stegoMainImg").removeAttribute("src");
      strip.innerHTML = '<div class="muted" style="font-size:0.8rem;">Upload PNG, BMP, GIF, WebP, or JPEG to slice visual bit-planes.</div>';
    }

    const strings = data.strings || [];
    $("stegoStringsBox").innerHTML = strings.length
      ? strings.map((s) => `<div class="kv-row"><span class="muted">${escapeHtml(s.plane)}</span><span class="mono">${escapeHtml(s.text)}</span></div>`).join("")
      : "No readable ASCII bit-plane runs found.";

    const chunks = data.chunks || [];
    const zw = data.zero_width || {};
    const chunkLines = chunks.map((c) => `${c.type} (len=${c.length}, @0x${c.offset.toString(16)})`);
    if (zw.zero_width_count) {
      chunkLines.push(`Zero-Width Unicode chars: ${zw.zero_width_count}`);
      (zw.decoded || []).forEach((d) => chunkLines.push(`Decoded: ${d.decoded}`));
    }
    $("stegoChunksBox").textContent = chunkLines.length ? chunkLines.join("\n") : "No PNG chunks or zero-width Unicode chars detected.";

    const finds = (data.findings || []).filter((f) => f.confidence !== "info" || f.flag_candidate);
    $("stegoFindingsBox").innerHTML = finds.length
      ? finds.slice(0, 20).map((f) => `
        <div class="finding-card">
          <div><span class="badge badge-${escapeHtml(f.confidence)}">${escapeHtml(f.confidence)}</span> <strong style="font-size:0.84rem;">${escapeHtml(f.title)}</strong></div>
          <div class="finding-detail">${escapeHtml(f.detail)}</div>
        </div>
      `).join("")
      : '<div class="muted" style="font-size:0.8rem;">No high/medium anomalies detected.</div>';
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
      titleEl.textContent = "OSINT Investigator — Geolocation & Pivots";
      const geos = allFindings.filter((f) => f.data && typeof f.data.lat === "number" && typeof f.data.lon === "number");
      if (geos.length) {
        panels.push(`<div class="sub-panel"><h4>Geolocation Coordinates (${geos.length})</h4>` +
          geos.map((g) => {
            const lat = g.data.lat, lon = g.data.lon;
            const gm = `https://www.google.com/maps?q=${encodeURIComponent(lat + "," + lon)}`;
            const osm = `https://www.openstreetmap.org/?mlat=${encodeURIComponent(lat)}&mlon=${encodeURIComponent(lon)}#map=15/${encodeURIComponent(lat)}/${encodeURIComponent(lon)}`;
            return `<div class="kv-row"><span>${escapeHtml(g.title)}</span><span class="mono">${lat}, ${lon} · <a class="ext-link" href="${gm}" target="_blank" rel="noopener">GMaps</a> · <a class="ext-link" href="${osm}" target="_blank" rel="noopener">OSM</a></span></div>`;
          }).join("") + `</div>`);
      }
      const rows = [];
      [["emails", "Emails"], ["handles", "Handles"], ["ips", "IPv4"], ["bssids", "Wi-Fi BSSIDs"],
       ["what3words", "What3Words"], ["plus_codes", "Plus Codes"], ["mgrs", "MGRS"], ["san_names", "TLS SANs"], ["commits", "Git Commits"]
      ].forEach(([k, label]) => {
        const vals = [...new Set(allFindings.flatMap((f) => (f.data && Array.isArray(f.data[k])) ? f.data[k] : []))];
        if (vals.length) rows.push(`<div class="kv-row"><span>${escapeHtml(label)}</span><span class="mono">${escapeHtml(vals.slice(0, 6).join(", "))}</span></div>`);
      });
      if (rows.length) panels.push(`<div class="sub-panel"><h4>Pivots &amp; Indicators</h4>${rows.join("")}</div>`);
    } else if (wsKey === "pwn") {
      titleEl.textContent = "Pwn Audit — Binary Mitigations, Sinks & Gadgets";
      const mitFind = allFindings.find((f) => f.title && f.title.includes("hardening / mitigation"));
      if (mitFind) panels.push(`<div class="sub-panel"><h4>Mitigation Profile</h4><div class="finding-detail">${escapeHtml(mitFind.detail)}</div></div>`);
      const gad = allFindings.find((f) => f.data && ("ret" in f.data || "sinks" in f.data));
      if (gad) {
        const d = gad.data;
        panels.push(`<div class="sub-panel"><h4>Gadget Density &amp; Sinks</h4>
          <div class="kv-row"><span>ret / pop rdi / pop rsi / syscall</span><span class="mono">${d.ret ?? 0} / ${d.pop_rdi_ret ?? 0} / ${d.pop_rsi_ret ?? 0} / ${d.syscall ?? 0}</span></div>
          <div class="kv-row"><span>Imported Sinks</span><span class="mono">${escapeHtml((d.sinks || []).join(", ") || "none")}</span></div>
          <div class="kv-row"><span>Win / Target Symbols</span><span class="mono">${escapeHtml((d.win_syms || []).join(", ") || "none")}</span></div>
        </div>`);
      }
    } else if (wsKey === "rev") {
      titleEl.textContent = "Reverse Engineering — Binary Internals & Symbols";
      const binMeta = allFindings.find((f) => f.data && ("arch" in f.data || "exports" in f.data || "py_version" in f.data));
      if (binMeta) {
        panels.push(`<div class="sub-panel"><h4>Executable Internals</h4>` +
          Object.entries(binMeta.data).slice(0, 8).map(([k, v]) =>
            `<div class="kv-row"><span>${escapeHtml(k)}</span><span class="mono">${escapeHtml(Array.isArray(v) ? v.slice(0, 5).join(", ") : String(v))}</span></div>`
          ).join("") + `</div>`);
      }
      const symFinds = allFindings.filter((f) => f.data && (f.data.symbols || f.data.stack_strings || f.data.xor_key_hex));
      if (symFinds.length) {
        panels.push(`<div class="sub-panel"><h4>Recovered Symbols &amp; Strings</h4>` +
          symFinds.slice(0, 5).map((f) => {
            const val = f.data.symbols ? f.data.symbols.slice(0, 8).join(", ") : (f.data.stack_strings ? f.data.stack_strings.slice(0, 5).join(", ") : f.data.xor_key_hex);
            return `<div class="kv-row"><span>${escapeHtml(f.title)}</span><span class="mono">${escapeHtml(String(val))}</span></div>`;
          }).join("") + `</div>`);
      }
    } else if (wsKey === "crypto") {
      titleEl.textContent = "Crypto Lab — Recovered Keys & Cipher Chains";
      const rows = [];
      allFindings.forEach((f) => {
        if (!f.data) return;
        ["method", "n", "p", "q", "xor_key", "xor_key_hex", "vigenere_key", "mode", "lfsr_degree", "gcm_h", "chain"].forEach((k) => {
          if (k in f.data) {
            const val = Array.isArray(f.data[k]) ? f.data[k].join(" -> ") : String(f.data[k]);
            rows.push(`<div class="kv-row"><span>${escapeHtml(k)}</span><span class="mono">${escapeHtml(val.slice(0, 64))}</span></div>`);
          }
        });
      });
      if (rows.length) panels.push(`<div class="sub-panel"><h4>Cryptographic Artifacts</h4>${rows.slice(0, 10).join("")}</div>`);
    } else if (wsKey === "forensics") {
      titleEl.textContent = "Forensics Lab — Captures, Filesystems & Objects";
      const rows = [];
      allFindings.forEach((f) => {
        if (!f.data) return;
        ["packet_count", "tcp_streams", "dns_queries", "filesystems", "fat_entries", "ext_filenames", "tables", "git_objects_count", "dtmf"].forEach((k) => {
          if (k in f.data) {
            const val = Array.isArray(f.data[k]) ? f.data[k].slice(0, 8).join(", ") : String(f.data[k]);
            rows.push(`<div class="kv-row"><span>${escapeHtml(k)}</span><span class="mono">${escapeHtml(val)}</span></div>`);
          }
        });
      });
      if (rows.length) panels.push(`<div class="sub-panel"><h4>Capture &amp; Disk Recovery</h4>${rows.slice(0, 10).join("")}</div>`);
    } else if (wsKey === "web") {
      titleEl.textContent = "Web Security Lab — JWT Claims & Endpoints";
      allFindings.filter((f) => f.data && ("header" in f.data || "payload" in f.data)).slice(0, 2).forEach((jf) => {
        panels.push(`<div class="sub-panel"><h4>Decoded JWT</h4><div class="finding-detail">${escapeHtml(JSON.stringify(jf.data, null, 2))}</div></div>`);
      });
      const routes = [...new Set(allFindings.flatMap((f) => (f.data && Array.isArray(f.data.routes)) ? f.data.routes : []))];
      if (routes.length) {
        panels.push(`<div class="sub-panel"><h4>Discovered Routes (${routes.length})</h4><div class="finding-detail">${escapeHtml(routes.slice(0, 20).join("\n"))}</div></div>`);
      }
    }

    grid.innerHTML = panels.join("");
    card.classList.toggle("hidden", panels.length === 0);
  }

  function renderFindings(report) {
    const all = [
      ...(report.triage_findings || []),
      ...(report.results || []).flatMap((r) => r.findings || []),
    ];
    const counts = { all: all.length, high: 0, medium: 0, low: 0, info: 0 };
    all.forEach((f) => { counts[f.confidence] = (counts[f.confidence] || 0) + 1; });

    const filtBox = $("findingFilters");
    filtBox.innerHTML = "";
    ["all", "high", "medium", "low", "info"].forEach((lvl) => {
      const b = document.createElement("button");
      b.className = "btn btn-ghost";
      b.style.borderColor = activeConfidenceFilter === lvl ? "var(--accent)" : "";
      b.textContent = `${lvl.toUpperCase()} (${counts[lvl] || 0})`;
      b.onclick = () => { activeConfidenceFilter = lvl; renderFindings(report); };
      filtBox.appendChild(b);
    });

    const filtered = activeConfidenceFilter === "all" ? all : all.filter((f) => f.confidence === activeConfidenceFilter);
    $("findingsBox").innerHTML = filtered.length
      ? filtered.slice(0, 120).map((f) => `
        <div class="finding-card">
          <div>
            <span class="badge badge-${escapeHtml(f.confidence || "info")}">${escapeHtml(f.confidence || "info")}</span>
            <span class="badge badge-cat">${escapeHtml(f.plugin || "triage")}</span>
            <strong style="font-size:0.86rem;">${escapeHtml(f.title)}</strong>
            ${f.flag_candidate ? `<span class="badge badge-high mono">${escapeHtml(f.flag_candidate)}</span>` : ""}
          </div>
          <div class="finding-detail">${escapeHtml(f.detail)}</div>
        </div>
      `).join("")
      : '<div class="muted">No findings match this filter.</div>';
  }

  function renderReport(report) {
    lastReport = report;
    activeConfidenceFilter = "all";
    $("stegoResults").classList.add("hidden");
    $("analyzerResults").classList.remove("hidden");
    $("downloadJsonBtn").classList.remove("hidden");

    const primCat = report.classification?.primary_category || "unknown";
    const jumpBtn = $("jumpLabBtn");
    if (currentWorkspace === "auto" && WORKSPACES[primCat]) {
      jumpBtn.textContent = `Open ${WORKSPACES[primCat].title} →`;
      jumpBtn.classList.remove("hidden");
      jumpBtn.onclick = () => switchWorkspace(primCat);
    } else {
      jumpBtn.classList.add("hidden");
    }

    const allFinds = [
      ...(report.triage_findings || []),
      ...(report.results || []).flatMap((r) => r.findings || []),
    ];
    const hiMedCount = allFinds.filter((f) => f.confidence === "high" || f.confidence === "medium").length;
    const verifiedCount = (report.verified_flags || []).filter((v) => v.verified).length;
    $("kpiStrip").innerHTML = `
      <div class="kpi-card"><div class="kpi-label">Verified Flags</div><div class="kpi-value" style="color:${verifiedCount ? "#6ee7b7" : "var(--text)"};">${verifiedCount}</div></div>
      <div class="kpi-card"><div class="kpi-label">Predicted Category</div><div class="kpi-value" style="color:var(--accent);">${escapeHtml(primCat.toUpperCase())}</div></div>
      <div class="kpi-card"><div class="kpi-label">Files Triaged</div><div class="kpi-value">${(report.triage || []).length}</div></div>
      <div class="kpi-card"><div class="kpi-label">Actionable Signals</div><div class="kpi-value">${hiMedCount}</div></div>
    `;

    renderFlagHero($("flagHero"), report.verified_flags);
    renderSpecializedLab(report);

    const scores = report.classification?.scores || {};
    const maxS = Math.max(1, ...Object.values(scores));
    const sorted = Object.entries(scores).filter(([, s]) => s > 0).sort((a, b) => b[1] - a[1]);
    $("classificationBox").innerHTML = sorted.map(([c, s]) => `
      <div class="score-row">
        <span class="mono" style="width:74px;">${escapeHtml(c)}</span>
        <div class="score-track"><div class="score-fill" style="width:${Math.min(100, (s / maxS) * 100).toFixed(1)}%"></div></div>
        <span class="mono muted" style="width:40px;text-align:right;">${s.toFixed(1)}</span>
      </div>
    `).join("") || '<div class="muted">No classification scores.</div>';

    const strat = report.strategy || [];
    $("strategyBox").innerHTML = `
      <div class="muted" style="font-size:0.8rem;margin-bottom:8px;">Iterations: <strong class="mono">${report.iterations || 1}</strong> · ${escapeHtml(report.explanation || "")}</div>
      ${strat.slice(0, 6).map((h) => `
        <div class="score-row" style="font-size:0.77rem;">
          <span class="badge badge-cat">${escapeHtml(h.plugin_name)}</span>
          <span class="muted" style="flex:1;">${escapeHtml(h.rationale)}</span>
          <span class="mono">${Number(h.priority_score).toFixed(1)}</span>
        </div>
      `).join("")}
    `;

    const triage = report.triage || [];
    $("triageBox").innerHTML = triage.length
      ? triage.map((a) => `
        <div class="sub-panel">
          <div style="font-weight:700;" class="mono">${escapeHtml(a.path)}</div>
          <div class="muted" style="font-size:0.78rem;margin-top:3px;">${escapeHtml(a.magic_type)} · ${formatBytes(a.size)} · entropy=${Number(a.entropy).toFixed(2)}</div>
          <div class="mono muted" style="font-size:0.72rem;margin-top:4px;">sha256: ${escapeHtml((a.sha256 || "").slice(0, 24))}…</div>
        </div>
      `).join("")
      : '<div class="muted">No uploaded files (inline input mode).</div>';

    renderFindings(report);
    const hints = report.playbook_hints || [];
    $("playbooksBox").innerHTML = hints.length
      ? hints.map((p) => `
        <div class="finding-card">
          <div><span class="badge badge-cat">${escapeHtml(p.category)}</span> <strong>${escapeHtml(p.title)}</strong></div>
          <div class="muted" style="font-size:0.81rem;margin:4px 0;">${escapeHtml(p.summary)}</div>
          <ul style="margin:0;padding-left:18px;font-size:0.78rem;color:var(--text-soft);">
            ${(p.next_steps || []).map((s) => `<li>${escapeHtml(s)}</li>`).join("")}
          </ul>
        </div>
      `).join("")
      : '<div class="muted">No specific playbook matched.</div>';
    $("rawJsonPreview").textContent = JSON.stringify(report, null, 2).slice(0, 12000);
  }

  $("runActionBtn").addEventListener("click", async () => {
    const textVal = $("inlineText").value.trim();
    const urlVal = $("targetUrl").value.trim();
    const domVal = $("domainInput").value.trim();
    const hndVal = $("handleInput").value.trim();
    if (!selectedFiles.length && !textVal && !urlVal && !domVal && !hndVal) {
      $("analyzeStatus").textContent = "Drop at least one file or enter text/URL/domain first.";
      return;
    }

    const fd = new FormData();
    selectedFiles.forEach((f) => fd.append("files", f, f.name));
    if (textVal) fd.append("text", textVal);
    if ($("flagPrefix").value.trim()) fd.append("flag_prefix", $("flagPrefix").value.trim());
    if ($("flagRegex").value.trim()) fd.append("flag_regex", $("flagRegex").value.trim());

    const btn = $("runActionBtn");
    btn.disabled = true;
    const t0 = performance.now();

    if (currentWorkspace === "stego") {
      $("analyzeStatus").textContent = "Slicing bit-planes & scanning stego...";
      try {
        const resp = await fetch("/api/stego/inspect", { method: "POST", body: fd });
        const data = await resp.json();
        if (!resp.ok) {
          $("analyzeStatus").textContent = "Error: " + (data.error || resp.statusText);
        } else {
          $("analyzeStatus").textContent = `Sliced & analyzed in ${Math.round(performance.now() - t0)} ms`;
          renderStegoReport(data);
        }
      } catch (err) {
        $("analyzeStatus").textContent = "Request failed: " + err;
      } finally {
        btn.disabled = false;
      }
      return;
    }

    if (currentWorkspace === "osint") {
      if (domVal) fd.append("domain", domVal);
      if (hndVal) fd.append("handle", hndVal);
    } else if (urlVal) {
      fd.append("url", urlVal);
    }
    const cfg = WORKSPACES[currentWorkspace];
    if (cfg && cfg.cat && $("runFocusedOnly").checked) {
      fd.append("categories", cfg.cat);
    }
    if ($("allowNetwork").checked) fd.append("allow_network", "true");

    $("analyzeStatus").textContent = "Running solvers...";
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
          <div>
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
          <div>
            <span class="badge badge-cat">${escapeHtml(h.category || "")}</span>
            <strong>${escapeHtml(h.title || "")}</strong>
            <span class="muted mono" style="font-size:0.73rem;">${escapeHtml(h.event || "")}</span>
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
