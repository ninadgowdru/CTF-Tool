# CTF-Tool

![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-zero%20(stdlib%20only)-brightgreen)
![Plugins](https://img.shields.io/badge/plugins-7%20built--in%20%2B%20custom-orange)
![License: MIT](https://img.shields.io/badge/license-MIT-yellow)

A fast, modular, zero-dependency Python 3.11+ CLI framework for Jeopardy-style CTF **triage, decoding, forensics extraction, OSINT pivoting, static binary/source auditing, and post-CTF writeup indexing**.

---

## Highlights

- **Zero Runtime Dependencies:** Built entirely on the Python 3.11+ standard library (`struct`, `zlib`, `sqlite3`, `marshal`, `dis`, `email`, `zipfile`, `xml.etree`, `urllib`).
- **Offline-First & Safe:** All network actions (`--allow-network`) are strictly opt-in and limited to passive public lookups.
- **7 Built-in Category Plugins:** `crypto`, `osint`, `forensics`, `web`, `rev`, `pwn`, and `misc`, plus dynamic external plugin loading via `--plugin-dir`.
- **Built-in Challenge Classifier & Benchmark Harness:** Heuristic challenge classification (`ctf_tool/core/classifier.py`) across all 7 categories plus `benchmark` CLI evaluation against `NYU_CTF_Bench`.
- **Built-in Writeup Knowledge Base:** SQLite FTS5 writeup search engine (`kb`) + 21 curated post-CTF technique playbook cards automatically matched to your challenge artifacts during `analyze`.

---

## Quick Start

```powershell
# Clone the repository
git clone https://github.com/ninadgowdru/CTF-Tool.git
cd CTF-Tool

# Run directly with uv (no extra dependencies required)
uv run python -m ctf_tool list-plugins

# Or install as an editable CLI package
pip install -e .
ctf-tool list-plugins
```

---

## Pipeline Architecture

```text
  [ Challenge Files / Inline Text / URL / Domain / Handle ]
                            │
                            ▼
          Universal Triage (ctf_tool/core/triage.py)
   (Magic bytes, MD5/SHA256, Entropy, Strings, Embedded Sigs,
              Flag Regex & Encoded Prefix Hints)
                            │
                            ▼
            Category Plugins (ctf_tool/plugins/)
   crypto | osint | forensics | web | rev | pwn | misc | custom
                            │
                            ▼
     Challenge Classifier + Writeup Playbook (classifier.py / kb.py)
                            │
                            ▼
         Terminal Report  /  Structured JSON (-o)
```

---

## Built-in Plugins

| Plugin | Category | Priority | Core Capabilities |
| :--- | :--- | :---: | :--- |
| **`crypto`** | `crypto` | 20 | BFS encoding pipeline (Base64, Base64+Zlib, Base32, Base85/ASCII85, UUencode, Hex, Binary, Decimal/Octal ASCII, Morse, Baconian, Polybius, URL, ROT13/ROT47/Caesar, Atbash, Affine, Reverse, Rail Fence) + Base64-wrapped binary XOR/bit-rotation (`rol`) scan; Vigenère auto-solver (IC + Chi-Squared); single-byte & repeating-key XOR (+ known-prefix crib); hardened RSA/Rabin solver (PEM keys, prime/square `n`, leaked `dp`, CRT, Common Modulus, Håstad Broadcast, small `e` & power-of-2 Tonelli-Shanks, shared GCD, Wiener, Fermat, Pollard `p-1` & rho, optional FactorDB); LCG recovery; ECDSA nonce reuse; Hash ID & length-extension risk check; AES-ECB/IV/nonce flaw detector. |
| **`osint`** | `osint` | 25 | JPEG/PNG/WebP/TIFF EXIF, GPS (`DMS -> Decimal` + OSM/Google Maps links), XMP, IPTC `APP13`, `MakerNote`, `IFD1` thumbnail & Base64-in-metadata extraction; PDF (including UTF-16BE), OOXML/ODF (`docProps`, `comments.xml`, `.rels` links), and `.eml` header/hop analysis; Discord/Twitter Snowflake & UUIDv1 decoders; email, `@handle`, IP, BSSID/WiGLE, DDM/DMS/W3W/PlusCode/MGRS & wallet extractors; read-only `.git` history inspection; opt-in DNS/DMARC, RDAP, `crt.sh`, Wayback CDX, GitHub profile/public events, and Nominatim/Overpass geo-to-IP pivots. |
| **`forensics`** | `forensics` | 30 | PNG chunk/`IHDR` CRC dimension-repair/LSB/EOF extractor; BMP LSB; WAV PCM LSB & trailing-chunk check; GIF comments/EOF; JPEG/PDF trailing-EOF check; zero-width Unicode & whitespace SNOW steganography; PCAP & PCAPNG deep parser including tampered Section Header magic recovery (DNS hex-subdomain exfil, ICMP stream, HTTP, USB HID keyboard keystrokes); raw local-header fallback on malformed ZIP archives, embedded ZIP carving (`--carve-dir`), and `.git`-in-archive flagging; SQLite & disk/filesystem signature inspection (MBR, GPT, ext2/3/4, NTFS, FAT32, ISO9660); memory-dump triage (`PAGEDU64` / `Linux version`). |
| **`web`** | `web` | 35 | JWT decoder & `alg=none`/`exp` audit; HTML comments, hidden inputs, source-map references, client-side API routes, JS `atob()` & `String.fromCharCode()` decoding; static web source security linter covering **SQLi, XSS, SSTI, SSRF, IDOR, Auth/Loose Equality, File Upload, and LFI/Path Traversal**; optional passive HTTP GET header/cookie check (`--allow-network`). |
| **`rev`** | `rev` | 40 | ELF32/ELF64, PE32/PE32+ (overlay + `.rsrc`), and Mach-O 32/64 parser; **Intel HEX firmware decoder**; **PyInstaller CArchive** auto-unpacker; `.NET` (`BSJB` `#US`/`#Strings`), Python `.pyc` (`marshal` + `dis`), Java `.class`/`.jar` constant pool, WebAssembly `.wasm`, Android `.dex`/`.apk` (`assets/` + `lib/*.so`), Lua `.luac`, React Native Hermes, and Godot `.pck` (`GDPC`) extractors; UPX/Go/Rust/anti-debug fingerprinting; x86/x64 stack-string immediate decoder; hex/decimal byte-array & `.rodata` XOR / `add` / `sub` / `rol` / `ror` recovery. |
| **`pwn`** | `pwn` | 45 | Pure-Python ELF hardening & internals auditor (`NX`, `PIE`, `RELRO`, `Canary`, `FORTIFY_SOURCE`, Intel `CET` `IBT`/`SHSTK`, `RWX` segments/sections, `.symtab`/`.dynsym` functions, `GLIBC_2.xx`, `.comment` compiler info, `.init_array`, `PT_INTERP`, `RPATH`/`RUNPATH`, categorized risky C symbols, compiler flag recommendations); PE `ASLR`/`HighEntropyVA`/`DEP`/`CFG`/`NoSEH`/`/GS`/`RWX`/DLL audit; static C/C++ memory-safety linter (buffer-size mismatch, dangling `free()`, `atoi` lengths, off-by-one, `gets`/`strcpy`/format-strings); Dockerfile/sandbox config auditor. |
| **`misc`** | `misc` | 55 | Bounded **Brainfuck** & **Ook!** esoteric interpreter; PowerShell `-EncodedCommand` (UTF-16LE Base64), Bash `$'\x..'` / octal escapes & `echo \| base64 -d` deobfuscator; Unicode codepoint decoder; ASCII/Unicode QR matrix detector + optional `zbarimg` wrapper; Nmap open-port extraction. |

---

## CLI Reference & Examples

### 1. Analyze Challenges (`analyze`)

```powershell
# Universal triage + all matching plugins with expected flag prefix
uv run python -m ctf_tool analyze .\challenge.png --flag-prefix CTF

# Analyze an entire folder, restricting to specific categories, and export JSON
uv run python -m ctf_tool analyze .\chall_dir -c crypto,forensics --json -o report.json

# Carve embedded payloads (e.g., ZIP hidden inside an image) to a folder
uv run python -m ctf_tool analyze .\carrier.png --carve-dir .\carved_out

# Inline ciphertext, token, or C/Python snippet
uv run python -m ctf_tool analyze -t "eyJhbGciOiJub25lIn0.eyJmbGFnIjoiQ1RGe2p3dH0ifQ." --flag-prefix CTF

# Inspect a local git challenge repo
uv run python -m ctf_tool analyze --git-dir .\leaked_repo --flag-prefix CTF

# Opt-in passive OSINT & HTTP inspection (DNS, RDAP, crt.sh, Wayback, GitHub, Nominatim/Overpass)
uv run python -m ctf_tool analyze .\photo.jpg --domain example.com --handle someuser --allow-network
```

### 2. Quick Layered Decoder (`decode`)

```powershell
# Decode multi-layer encodings inline or from a file
uv run python -m ctf_tool decode "SU5LRU02M0lNVldHWTMyN081WFhFM0RFUFU9PT09PT0=" --flag-prefix CTF
uv run python -m ctf_tool decode .\cipher.txt --flag-prefix CTF
```

### 3. Post-CTF Writeup Knowledge Base (`kb`)

Index local Markdown writeups or clone public GitHub writeup archives into a local SQLite FTS5 knowledge base (`~/.ctf_tool/writeups.db` by default):

```powershell
# Sync recommended public GitHub CTF writeup repositories (requires --allow-network)
uv run python -m ctf_tool kb sync-github --recommended --allow-network

# Or sync any specific GitHub owner/repo
uv run python -m ctf_tool kb sync-github p4-team/ctf --allow-network

# Or ingest a local folder of Markdown/text writeups
uv run python -m ctf_tool kb ingest .\my_writeups --event MyCTF2026

# Search curated playbook cards + indexed writeups
uv run python -m ctf_tool kb search "rsa wiener"
uv run python -m ctf_tool kb search "png ihdr"

# View KB statistics or fetch recent CTFtime events
uv run python -m ctf_tool kb stats
uv run python -m ctf_tool kb ctftime-events --limit 10 --allow-network
```

### 4. Benchmark Against NYU_CTF_Bench (`benchmark`)

Evaluate category classification, findings coverage, and offline auto-recovery against a local checkout of [NYU_CTF_Bench](https://github.com/NYU-LLM-CTF/NYU_CTF_Bench):

```powershell
# Evaluate all 57 development challenges (offline, zero leakage of test split)
uv run python -m ctf_tool benchmark .\NYU_CTF_Bench --split development

# Filter specific categories or export JSON metrics
uv run python -m ctf_tool benchmark .\NYU_CTF_Bench --split development -c crypto,forensics -o dev_metrics.json
```

---

## Extending with Custom Plugins

Drop any `.py` file containing a `BasePlugin` subclass into a directory and pass `--plugin-dir`:

```python
# my_plugins/custom.py
from ctf_tool.core.models import ChallengeContext, Finding, PluginResult
from ctf_tool.plugins.base import BasePlugin


class MyCustomPlugin(BasePlugin):
    name = "custom"
    category = "misc"
    description = "Custom challenge helper"
    priority = 60

    def applies_to(self, ctx: ChallengeContext) -> bool:
        return bool(ctx.artifacts or ctx.text)

    def run(self, ctx: ChallengeContext) -> PluginResult:
        return PluginResult(
            plugin_name=self.name,
            category=self.category,
            ran=True,
            findings=[Finding(plugin=self.name, title="Checked", detail="Custom check complete")],
        )
```

```powershell
uv run python -m ctf_tool analyze .\challenge.bin --plugin-dir .\my_plugins
```

---

## Repository Layout

```text
CTF-Tool/
├── pyproject.toml
├── README.md
├── ctf_tool/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py                 # CLI entrypoint (`analyze`, `decode`, `list-plugins`, `kb`, `benchmark`)
│   ├── core/
│   │   ├── benchmark.py       # NYU_CTF_Bench offline evaluation harness
│   │   ├── classifier.py      # Heuristic challenge category classifier (text + artifacts + archives)
│   │   ├── flag.py            # Regex & encoded prefix flag matcher
│   │   ├── kb.py              # Curated playbook + SQLite FTS5 writeup KB + GitHub/CTFtime sync
│   │   ├── models.py          # Context, Artifact, Finding, PluginResult, RunReport
│   │   ├── registry.py        # Built-in & external plugin loader
│   │   ├── runner.py          # Triage -> plugin pipeline -> playbook matcher
│   │   └── triage.py          # Magic bytes, entropy, hashes, strings, embedded sigs, archives
│   └── plugins/
│       ├── base.py            # BasePlugin interface
│       ├── crypto.py          # Encodings, XOR, RSA/Rabin, Vigenere, LCG, ECDSA, Hash/AES audits
│       ├── forensics.py       # Image/audio/text steg, PCAP/PCAPNG, carving, disk/SQLite, memory
│       ├── misc.py            # Brainfuck/Ook!, shell deobfuscation, QR/Nmap artifacts
│       ├── osint.py           # EXIF/GPS/XMP/IPTC/MakerNote, PDF/OOXML/EML, IDs, Git, passive OSINT
│       ├── pwn.py             # ELF/PE hardening & internals, C/C++ memory linter, sandbox audit
│       ├── rev.py             # Native/bytecode/runtime parsers, stack-strings, rodata XOR/shift/rot
│       └── web.py             # JWT, HTML/JS artifacts, static SQLi/XSS/SSTI/SSRF/LFI/IDOR/Upload audit
└── tests/                     # Pytest suite covering triage, KB, CLI, and all 7 plugins
```

---

## Running Tests

```powershell
uv run --with pytest pytest -v
```

---

## Scope & Responsible Use

`ctf-tool` is designed for **CTF competitions, defensive binary/code auditing, forensics triage, and security education**. Network lookups are disabled by default unless `--allow-network` is explicitly passed, and the `web` and `pwn` plugins perform passive inspection and defensive static auditing rather than generating offensive exploit payloads or running active attacks.

---

## License

Licensed under the [MIT License](LICENSE).
