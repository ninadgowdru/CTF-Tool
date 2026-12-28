<div align="center">

<h1 align="center">CTF-Tool</h1>

**A modular, zero-dependency Python CLI framework for Jeopardy-style CTF triage, decoding, forensics extraction, OSINT pivoting, static auditing, and post-CTF writeup search.**

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(Stdlib%20Only)-2EA44F)](#design-principles)
[![Plugins](https://img.shields.io/badge/Plugins-7%20Built--in%20%2B%20Custom-F97316)](#plugin-capabilities)
[![Tests](https://img.shields.io/badge/Tests-88%20Passing-2EA44F)](#development--testing)
[![License: MIT](https://img.shields.io/badge/License-MIT-EAB308)](LICENSE)

[Quick Start](#quick-start) • [Architecture](#architecture) • [Plugins](#plugin-capabilities) • [CLI Reference](#cli-reference) • [Benchmark](#nyu_ctf_bench-evaluation) • [Extending](#extending-with-custom-plugins)

</div>

---

## Overview

`ctf-tool` (`v0.1.0`) standardizes the repetitive first 15 minutes of a Jeopardy CTF challenge into a single extensible pipeline. Given files, folders, inline strings, URLs, domains, handles, or `.git` repositories, it automatically runs universal file triage, dispatches 7 specialized category analyzers (plus any custom plugins), classifies the challenge category, matches relevant post-CTF playbook techniques, and emits structured terminal or JSON reports.

### Design Principles

- **Zero Third-Party Runtime Dependencies:** Built strictly on the Python 3.11+ standard library (`struct`, `zlib`, `sqlite3`, `marshal`, `dis`, `email`, `zipfile`, `tarfile`, `xml.etree`, `urllib`). Drops cleanly into restricted environments or fresh virtualenvs.
- **Offline-First & Safe by Default:** All network operations (`--allow-network`) are strictly opt-in and restricted to passive lookups (HTTP `GET`, DNS/RDAP, `crt.sh`, Wayback CDX, GitHub API/archives, Nominatim/Overpass, FactorDB). Offensive exploitation, exploit/shellcode generation, and active attacks are explicitly out of scope.
- **Modular Plugin Architecture:** Every analyzer subclasses [`BasePlugin`](ctf_tool/plugins/base.py) with explicit `applies_to()` gating, priority ordering, isolated exception handling, and runtime loading via `--plugin-dir`.
- **Empirical Evaluation:** Benchmarked against the non-leaked `development` split of [NYU_CTF_Bench](https://github.com/NYU-LLM-CTF/NYU_CTF_Bench) (`57` challenges across 6 categories).

---

## Quick Start

```bash
# Clone the repository
git clone https://github.com/ninadgowdru/CTF-Tool.git
cd CTF-Tool

# Run zero-install with uv (Python 3.11+)
uv run python -m ctf_tool list-plugins

# Or install editable (core stdlib-only, or with optional solver/symbolic engines)
pip install -e .
pip install -e ".[all]"  # Adds Z3, SymPy, PyCryptodome, Capstone, pyelftools, pefile, Pillow, Scapy, angr
ctf-tool --help
```

Run your first analysis:

```bash
# Auto-triage a challenge directory or artifact with an expected flag prefix
ctf-tool analyze ./challenge.png --flag-prefix CTF

# Export a full machine-readable JSON report
ctf-tool analyze ./challenge_dir -c crypto,forensics --json -o report.json
```

---

## Architecture

Every `analyze` invocation executes an iterative solving pipeline orchestrated by [`execute_pipeline`](ctf_tool/core/runner.py):

```text
  Inputs: Files / Directories / Inline Text (-t) / URL (-u) / Domain / Handle / Git Repo
                                          │
                                          ▼
  1. Universal Triage          [ctf_tool/core/triage.py]
     • Magic bytes (ELF, PE, Mach-O, PNG, JPEG, PCAP/PCAPNG, MP4, AVI, FAT/NTFS, Intel HEX, etc.)
     • Shannon entropy, MD5/SHA-256, ASCII & UTF-16LE string extraction
     • Embedded magic scanning (appended ZIP/PNG/PDF/ELF) & archive entry inspection
     • Direct regex flag matching + encoded Hex/Base64 prefix hints
                                          │
                                          ▼
  2. Classification & Strategy [ctf_tool/core/classifier.py + ctf_tool/core/planner.py]
     • Top-1 & Top-3 category scoring + ordered multi-hypothesis strategy plan
     • Optional provider-agnostic LLM advisory hook [ctf_tool/core/llm.py] (disabled by default)
                                          │
                                          ▼
  3. Iterative Solver Engine   [ctf_tool/core/executor.py + ctf_tool/plugins/]
     • Executes prioritized category solvers + safe bounded archive/XZ/GZ peeling (iteration 2)
     • Process-isolated subprocess execution (`run_python_solver_isolated`) with network guard
                                          │
                                          ▼
  4. Verification & Playbook   [ctf_tool/core/executor.py + ctf_tool/core/kb.py]
     • Confidence scoring & code/noise filtering on candidate flags (`verified_flags`)
     • Matches 24 curated cards + structured SQLite FTS5 writeup KB (with leakage guard)
                                          │
                                          ▼
  5. Reproducible Explanation  [Terminal Summary / JSON via --json and -o]
```

---

## Plugin Capabilities

| Plugin | Category | Priority | Highlights |
| :--- | :--- | :---: | :--- |
| **[`crypto`](ctf_tool/plugins/crypto.py)** | `crypto` | `20` | BFS encoding decoder, Base64 binary XOR/`rol` probe, Vigenère, XOR (+crib), hardened RSA/Rabin/PEM, LCG, ECDSA, Hash ID, AES flaw checks |
| **[`osint`](ctf_tool/plugins/osint.py)** | `osint` | `25` | EXIF/GPS/XMP/IPTC/MakerNote, PDF/OOXML/EML metadata, Snowflake/UUIDv1, `.git` history, geo formats, opt-in passive web/DNS/RDAP/geo pivots |
| **[`forensics`](ctf_tool/plugins/forensics.py)** | `forensics` | `30` | PNG `IHDR` CRC/LSB/EOF, BMP/WAV/GIF/JPEG/PDF, PCAP/PCAPNG (incl. tampered SHB magic), corrupted ZIP fallback, carving, disk/SQLite & memory triage |
| **[`web`](ctf_tool/plugins/web.py)** | `web` | `35` | JWT audit, HTML/JS comments & routes, static source audit (SQLi, XSS, SSTI, SSRF, IDOR, Auth, Upload, LFI), opt-in passive HTTP GET check |
| **[`rev`](ctf_tool/plugins/rev.py)** | `rev` | `40` | ELF/PE/Mach-O, Intel HEX firmware, PyInstaller unpacker, `.NET`/`pyc`/JVM/DEX/APK/WASM/Lua/Hermes/Godot, stack-strings, `.rodata` XOR/rot |
| **[`pwn`](ctf_tool/plugins/pwn.py)** | `pwn` | `45` | ELF & PE security mitigations/internals (`NX`, `PIE`, `RELRO`, `Canary`, `FORTIFY`, `CET`, `RWX`, `GLIBC`), C/C++ bounds/UAF linter, Dockerfile audit |
| **[`misc`](ctf_tool/plugins/misc.py)** | `misc` | `55` | Bounded Brainfuck & Ook! interpreter, PowerShell/Bash deobfuscation, Unicode codepoints, ASCII/Unicode QR detector (+`zbarimg`), Nmap parsing |

<details>
<summary><strong>Detailed Breakdown by Category</strong></summary>

- **Cryptography (`crypto` + [`crypto_math`](ctf_tool/plugins/crypto_math.py)):**
  - Multi-layer BFS & classical cryptanalysis: Base64/Zlib/32/85/UUencode/Hex/Binary/Morse (incl. PCM `.wav` Morse demodulation), Baconian, Polybius, URL, ROT13/ROT47/Caesar (incl. ciphered prefix detection & placeholder/binary noise filtering), Atbash, Affine, Rail Fence, 3-char block transposition, prompt-key Vigenère, nibble-base16 ciphers, Mod-37 / Mod-41 inverse alphabets, UTF-16BE packed ASCII, and `O(676)` 2-opt monoalphabetic substitution with crib pinning and paired leak-file correlation.
  - Asymmetric, DLP, lattice & recurrence solvers: ASN.1 DER / PEM SPKI & CSR/certificate parsing (plus hex-in-image key recovery), prime/square/even `n`, leaked `dp`, CRT, Common Modulus, Håstad Broadcast, Franklin-Reiter related-message GCD, sum-of-primes quadratic, cluster/multi-prime & pairwise GCD, Wiener's attack, Fermat, prime-power Pollard `p-1`, time-bounded Brent rho, optional FactorDB lookup (`--allow-network`), smooth composite Pohlig-Hellman DLP, Coppersmith-Shamir LLL (including small-N NTRU & knapsack), Kronecker subproduct-tree modular Lagrange interpolation, and matrix exponentiation for linear recurrences (`Sequences`).
  - Symmetric, PRNG, LFSR & side-channel attacks: Base64 binary XOR/`rol 1..7`, known-prefix LFSR state recovery (2-LFSR combiners & 8-bit `steplfsr`), iterated subset XOR (`XtraORdinary`), timestamped SHA-256/MD5 AES-ECB/CBC recovery, 10-round GF(2)-linear AES inversion (`zero S-box`), AES-CPA first-round S-box Hamming-weight trace correlation, Addition Block Chaining (`AES-ABC`) PPM unchaining + optional OCR, multi-image visual cryptography (`Pixelated` mod-256/XOR + OCR), MT19937 state prediction, AES-GCM Forbidden Attack, LCG recovery, ECDSA nonce reuse, Z3 custom script solving, and AES/crypto source vulnerability auditing.

- **OSINT (`osint`):**
  - Image & document metadata: JPEG/PNG/WebP/TIFF EXIF, GPS (`DMS` -> Decimal + OSM/Google Maps links), XMP XML, IPTC `APP13`, `MakerNote`, `IFD1` embedded thumbnails, Base64-in-metadata extraction, PDF info/UTF-16BE streams, OOXML/ODF (`docProps`, `comments.xml`, `.rels` links), and `.eml` header/hop tracing.
  - Identifier & geolocation extractors: Discord/Twitter Snowflakes, UUIDv1 MAC/timestamp decoding, email addresses, `@handles`, IPs, BSSIDs, DDM/DMS, What3Words, Plus Codes, MGRS, and crypto wallet addresses.
  - Local Git inspection (`--git-dir`) and opt-in passive network pivots (`--allow-network` with `--domain` / `--handle`): DNS/DMARC, RDAP, `crt.sh`, Wayback CDX, GitHub profile/events, and Nominatim/Overpass geo-to-IP correlation.

- **Digital Forensics (`forensics`):**
  - Image & audio steganography: PNG chunk walker, `IHDR` CRC width/height repair, LSB extraction, trailing EOF checks; BMP & WAV PCM LSB; GIF comment extension blocks; JPEG/PDF trailing EOF payloads; zero-width Unicode and whitespace SNOW steganography.
  - Network & archive forensics: PCAP & PCAPNG deep parser (including tampered Section Header magic recovery and Simple/Enhanced Packet Blocks) extracting DNS hex-subdomain exfiltration, ICMP streams, HTTP payloads, and USB HID keyboard scan codes; embedded ZIP carving (`--carve-dir`); raw `PK\x03\x04` local-header recovery for malformed/truncated ZIPs; `.git`-in-archive detection.
  - Disk & memory triage: SQLite 3 read-only table inspection, MBR/GPT/ext2-4/NTFS/FAT32/ISO9660 signatures, and memory dump ASCII/UTF-16LE triage (`PAGEDU64` / `Linux version`).

- **Web Security Audit (`web`):**
  - Client & token analysis: JWT header/payload decoder (`alg=none` and expiration checks), HTML comments, hidden form inputs, `sourceMappingURL` discovery, `fetch`/`axios` route extraction, and JS `atob()` / `String.fromCharCode()` decoding.
  - Passive static SAST rules for **SQLi, XSS, SSTI, SSRF, IDOR, Authentication/Loose Comparison, Unrestricted File Upload, and LFI/Path Traversal**, plus opt-in passive HTTP `GET` header/cookie auditing.

- **Reverse Engineering (`rev`):**
  - Native & firmware formats: ELF32/64, PE32/32+ (overlay & `.rsrc`), Mach-O 32/64, and Intel HEX (`:BBAAAATT...`) firmware decoding.
  - Managed, bytecode & runtime unpackers: PyInstaller CArchive unpacker, `.NET` (`BSJB` `#US`/`#Strings`), Python `.pyc` (`marshal` + `dis`), Java `.class`/`.jar` constant pool, WebAssembly `.wasm`, Android `.dex`/`.apk` (`assets/` + JNI `lib/*.so`), Lua `.luac`, React Native Hermes bytecode, and Godot `.pck` (`GDPC`).
  - Static recovery helpers: UPX/Go/Rust/anti-debug fingerprinting, x86/x64 stack-string decoding, byte-array extraction, and `.rodata` XOR/`add`/`sub`/`rol`/`ror` decryption.

- **Binary Security Auditing (`pwn`):**
  - Pure-Python ELF security audit: `NX`, `PIE`, `RELRO`, Stack Canary, `FORTIFY_SOURCE`, Intel `CET` (`IBT`/`SHSTK`), `RWX` segments/sections, `.symtab`/`.dynsym` dangerous API categorization, `GLIBC_2.xx` version tags, `.comment` compiler info, `.init_array`, `PT_INTERP`, and `RPATH`/`RUNPATH` checks.
  - PE hardening audit (`ASLR`, `HighEntropyVA`, `DEP`, `CFG`, `NoSEH`, `/GS`, `RWX`), static C/C++ memory-safety linter (buffer size mismatches, dangling `free()`, `atoi` length bugs, off-by-one loops, unsafe functions), and Dockerfile/sandbox privilege checks.

- **Miscellaneous (`misc`):**
  - Bounded Brainfuck and Ook! execution, PowerShell `-EncodedCommand` (UTF-16LE Base64) and Bash `$'\x..'` / octal / base64 deobfuscation, Unicode codepoint decoding, ASCII/Unicode QR block detection (plus optional `zbarimg`), and Nmap service/port parsing.

</details>

### Multi-Archive Training & Evaluation Summary

| Benchmark / Archive | Mode | Total | Classified Correctly | With Findings | Notes |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **`NYU_CTF_Bench` (`development`)** | `--split development` | 57 | **51 (89.5%)** | **56 (98.2%)** | `7/57 (12.3%)` exact flags recovered |
| **`sajjadium/ctf-archives` (`ImaginaryCTF 2024`)** | `--split directory` | 53 | **43 (81.1%)** | **53 (100.0%)** | Full category coverage incl. Sage/MP3/PE.xz |
| **`sajjadium/ctf-archives` (`picoCTF`)** | `--split directory` | 37 | **30 (81.1%)** | **36 (97.3%)** | Solves `VaultDoor*` (8/8), `miniRSA`, `john_pollard`, `caesar`, `droids`, plus modern `stepic`/UTF-16/mod-37/41 |
| **`cryptohack/ctf_archive`** | Offline scan | 75 | **73 (97.3% Crypto/Auth)** | **72 (96.0%)** | Covers `.sage` ECC, LLL/Lattice, GM, AES modes |
| **CyLab Security Academy (`Cryptography`)** | Static corpus (`allow_network=False` / `True`) | 55 | **47+ (Crypto)** | **43 (78.2%) offline / 46 (83.6%) w/ FactorDB** | Exact verified flags offline (+4 high-conf partial breakthroughs: `john_pollard`, `flag_printer`, `AES-ABC`, `MSS_ADVANCE`) |

---

## CLI Reference

### `analyze` — Triage & Plugin Pipeline

```bash
ctf-tool analyze [files ...] [options]
```

| Option | Description |
| :--- | :--- |
| `-t, --text <str>` | Inline challenge description, ciphertext, token, or snippet |
| `-u, --url <url>` | Target URL or service endpoint (HTTP GET requires `--allow-network`) |
| `--flag-prefix <prefix>` | Expected flag wrapper prefix (e.g., `CTF`, `picoCTF`, `CSAW`) |
| `--flag-regex <pattern>` | Override default flag regex (`[A-Za-z0-9_]{2,16}\{[^}\r\n]{3,128}\}`) |
| `-c, --categories <list>` | Comma-separated plugin filter (`crypto,osint,forensics,web,rev,pwn,misc`) |
| `--carve-dir <dir>` | Output directory for carved embedded archives/images |
| `--git-dir <dir>` | Inspect local `.git` commit history & objects (repeatable) |
| `--domain <domain>` | Domain target for passive OSINT checks (with `--allow-network`) |
| `--handle <handle>` | Username/handle for passive OSINT lookups (with `--allow-network`) |
| `--plugin-dir <dir>` | Load custom `BasePlugin` modules from directory |
| `--allow-network` | Enable opt-in passive network lookups |
| `--json` / `-o <path>` | Print JSON report to stdout and/or save to file |

### `decode` — Quick Recursive Decoder

```bash
ctf-tool decode "SU5LRU02M0lNVldHWTMyN081WFhFM0RFUFU9PT09PT0=" --flag-prefix CTF
ctf-tool decode ./cipher.txt --flag-prefix CTF
```

### `kb` — Writeup Knowledge Base (SQLite FTS5)

Includes `26` built-in curated playbook cards and supports indexing local Markdown writeups, `7` baseline repositories (`--recommended`), or `6` expanded corpus repositories (`--extra-corpus`: `nautilus-institute/quals-2022`, `WolvSec/WolvCTF-2025-Challenges-Public`, `SniperOJ/Jeopardy-Writeups`, `0x4m4/BloodCodeCTF`, `Septyem/My-Public-CTF-Challenges`, `CUCTF/ctf-writeups`) into `~/.ctf_tool/writeups.db`:

```bash
ctf-tool kb ingest ./my_writeups --event MyCTF2026
ctf-tool kb sync-github --recommended --allow-network
ctf-tool kb sync-github --extra-corpus --allow-network
ctf-tool kb sync-github p4-team/ctf --allow-network
ctf-tool kb search "rsa wiener"
ctf-tool kb stats
ctf-tool kb ctftime-events --limit 15 --allow-network
```

### `benchmark` — Dataset Evaluation

Evaluate classifier accuracy, findings coverage, and offline static flag recovery against [`NYU_CTF_Bench`](https://github.com/NYU-LLM-CTF/NYU_CTF_Bench) or generic category-structured CTF archives (`--split directory`):

```bash
ctf-tool benchmark ./NYU_CTF_Bench --split development
ctf-tool benchmark ./ctf_archives/picoCTF --split directory
ctf-tool benchmark ./NYU_CTF_Bench --split development -c crypto,forensics -o dev_metrics.json
```

### `list-plugins`

```bash
ctf-tool list-plugins [--plugin-dir ./custom_plugins]
```

### `ui` — Modular Category Labs Web Workbench

Launch a zero-dependency local Studio Web UI (`http://127.0.0.1:8765`) with a navigation rail of specialized category labs (`Auto-Triage Hub`, `Steganography Lab`, `OSINT Investigator`, `Crypto Lab`, `Forensics Lab`, `Reverse Engineering`, `Pwn & Binary Audit`, `Web Security Lab`, `Misc & Puzzles`, `Decode Scratchpad`, and `Writeup KB`) featuring an interactive **StegSolve visual bit-plane slicer**, multi-file drag-and-drop, live 512-byte Hex/ASCII preview, specialized lab inspector panels, and JSON export:

```bash
ctf-tool ui --open
ctf-tool ui --host 127.0.0.1 --port 8765
```

---

## NYU_CTF_Bench Evaluation

Evaluated offline (`allow_network=False`, zero `test`-split leakage, without reading `box` hostnames or `category` labels into inference) on all **57 challenges** in the `NYU_CTF_Bench` `development` split:

| Metric | `development` (57) | `validation` (15) |
| :--- | :---: | :---: |
| **Top-1 Classification Accuracy** | **51 / 57 (89.5%)** | **13 / 15 (86.7%)** |
| **Top-3 Classification Accuracy** | **55 / 57 (96.5%)** | **15 / 15 (100.0%)** |
| **Exact Flag Recovery (Verified)** | **7 / 57 (12.3%)** | **4 / 15 (26.7%)** |
| **Challenges with Actionable Findings** | **56 / 57 (98.2%)** | **15 / 15 (100.0%)** |
| **Median / p95 Solve Time** | `253.1 ms / 5418.0 ms` | `185.2 ms / 1383.5 ms` |

<details>
<summary><strong>Per-Category Breakdown (`development` split)</strong></summary>

| Category | Support | Precision | Recall | F1 | Top-3 | Exact Solved |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `forensics` | 10 | 0.77 | 1.00 | 0.87 | 10 | 1 |
| `pwn` | 10 | 0.83 | 1.00 | 0.91 | 10 | 1 |
| `web` | 10 | 1.00 | 1.00 | 1.00 | 10 | 1 |
| `rev` | 10 | 0.90 | 0.90 | 0.90 | 10 | 0 |
| `crypto` | 11 | 1.00 | 0.73 | 0.84 | 9 | 2 |
| `misc` | 6 | 1.00 | 0.67 | 0.80 | 6 | 2 |

</details>

### Multi-Archive Training & Evaluation Summary

| Benchmark / Archive | Mode | Total | Classified Correctly | With Findings | Notes |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **`NYU_CTF_Bench` (`development`)** | `--split development` | 57 | **51 (89.5%)** | **56 (98.2%)** | `7/57 (12.3%)` exact flags recovered |
| **`sajjadium/ctf-archives` (`ImaginaryCTF 2024`)** | `--split directory` | 53 | **43 (81.1%)** | **53 (100.0%)** | Full category coverage incl. Sage/MP3/PE.xz |
| **`sajjadium/ctf-archives` (`picoCTF`)** | `--split directory` | 37 | **30 (81.1%)** | **36 (97.3%)** | Solves `VaultDoor*` (8/8), `miniRSA`, `john_pollard`, `caesar`, `droids`, plus modern `stepic`/UTF-16/mod-37/41 |
| **`cryptohack/ctf_archive`** | Offline scan | 75 | **73 (97.3% Crypto/Auth)** | **72 (96.0%)** | Covers `.sage` ECC, LLL/Lattice, GM, AES modes |
| **CyLab Security Academy (`Cryptography`)** | Static corpus (`allow_network=False` / `True`) | 55 | **47+ (Crypto)** | **43 (78.2%) offline / 46 (83.6%) w/ FactorDB** | Exact verified flags offline (+4 high-conf partial breakthroughs: `john_pollard`, `flag_printer`, `AES-ABC`, `MSS_ADVANCE`) |
| **`WolvSec/WolvCTF-2025-Challenges-Public`** | `--split directory` | 34 | **26 (76.5%, Top-3: 31/34)** | **34 (100.0%)** | Crypto `5/5`, OSINT `3/3`, Pwn `7/7`, Web `4/4` |
| **`0x4m4/BloodCodeCTF`** | `--split directory` | 22 | **12 (54.5%, Top-3: 15/22)** | **22 (100.0%)** | Web `5/5`, Forensics `5/5`, PyJail + Dockerfile support |

---

## Extending with Custom Plugins

Drop any `.py` file containing a [`BasePlugin`](ctf_tool/plugins/base.py) subclass into a folder and pass `--plugin-dir`:

```python
# custom_plugins/rot_helper.py
from ctf_tool.core.models import ChallengeContext, Finding, PluginResult
from ctf_tool.plugins.base import BasePlugin


class CustomHelperPlugin(BasePlugin):
    name = "custom_helper"
    category = "misc"
    description = "Example custom analyzer plugin"
    priority = 60

    def applies_to(self, ctx: ChallengeContext) -> bool:
        return bool(ctx.artifacts or ctx.text)

    def run(self, ctx: ChallengeContext) -> PluginResult:
        return PluginResult(
            plugin_name=self.name,
            category=self.category,
            ran=True,
            findings=[
                Finding(plugin=self.name, title="Custom check", detail="Analysis complete", confidence="info")
            ],
        )
```

```bash
ctf-tool analyze ./challenge.bin --plugin-dir ./custom_plugins
```

---

## Repository Layout

```text
CTF-Tool/
├── pyproject.toml                       # PEP 621 metadata & console entrypoint (`ctf-tool`)
├── LICENSE                              # MIT License
├── README.md
├── ctf_tool/
│   ├── cli.py                           # CLI (`analyze`, `decode`, `ui`, `list-plugins`, `kb`, `benchmark`)
│   ├── ui.py                            # Local Web UI server, multipart parser & REST endpoints
│   ├── ui_html.py                       # Self-contained dark-mode Web Workbench SPA
│   ├── core/
│   │   ├── benchmark.py                 # Confusion matrix, PRF1, Top-3, latency & split checks
│   │   ├── classifier.py                # Multi-signal Top-1/Top-3 challenge classifier
│   │   ├── executor.py                  # Archive peeling, isolated subprocesses & flag verification
│   │   ├── flag.py                      # Regex & Hex/Base64 prefix flag detector
│   │   ├── kb.py                        # Structured SQLite FTS5 writeup KB + leakage guard
│   │   ├── llm.py                       # Optional provider-agnostic LLM adapter (off by default)
│   │   ├── models.py                    # ChallengeContext, FileArtifact, Finding, RunReport
│   │   ├── planner.py                   # Multi-hypothesis strategy planner
│   │   ├── registry.py                  # Built-in & external plugin registry
│   │   ├── runner.py                    # Iterative pipeline execution coordinator
│   │   └── triage.py                    # Magic bytes, entropy, hashes, strings, carving, archives
│   └── plugins/
│       ├── base.py                      # BasePlugin abstract interface
│       ├── crypto.py                    # Encodings, XOR, RSA/Rabin, Vigenere, LCG, ECDSA, AES
│       ├── crypto_math.py               # MT19937, AES-GCM GHASH, ECC PH/BSGS, LLL & SymPy/Sage
│       ├── forensics.py                 # Steganography, PCAP/PCAPNG, carving, disk & memory triage
│       ├── forensics_recovery.py        # FAT16/32 deleted-file extractor, .git zlib, PDF, DTMF, Vol3
│       ├── misc.py                      # Esoteric langs, script deobfuscation, Braille/Tap/QWERTY, QR
│       ├── osint.py                     # Image/doc metadata, IDs, Git history, passive pivots
│       ├── pwn.py                       # ELF/PE hardening, gadget density, C/C++ bounds/fmt linter
│       ├── rev.py                       # Native/Intel HEX/bytecode/APK analyzers & rodata decoders
│       ├── rev_solvers.py               # AST/AC-3 flag-checker solver, packed-int & Z3/Ghidra/angr
│       ├── stego.py                     # Deep zsteg bit-planes, StegSolve PNG slicer & zero-width Unicode
│       └── web.py                       # JWT, HTTP transcript audit, static SAST rules, passive GET
└── tests/                               # 81 unit & end-to-end pytest tests
```

---

## Development & Testing

```bash
uv run --no-sync --with pytest pytest -v
```

Latest verified test run: `81 passed in 41.20s`.

---

## Scope & Responsible Use

`ctf-tool` is built strictly for **CTF competitions, defensive binary/source code auditing, digital forensics triage, and security education**. All plugins avoid offensive exploit/payload generation and active scanning; network lookups are disabled unless explicitly enabled via `--allow-network`.

---

## License

Released under the [MIT License](LICENSE).
