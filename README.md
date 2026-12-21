# CTF-Tool

A modular, zero-dependency Python 3.11+ CLI framework for Jeopardy-style CTF **triage, decoding, forensics extraction, and static analysis**.

## Architecture

- **Universal Triage (`ctf_tool/core/triage.py`)**: Magic-byte file detection, Shannon entropy, SHA256/MD5 hashes, ASCII/UTF-16LE string extraction, flag regex + encoded prefix hints, embedded signature scanning, and safe ZIP/TAR metadata listing.
- **Plugin System (`ctf_tool/plugins/`)**:
  - `crypto`: Recursive BFS encoding pipeline (Base64, Base64+Zlib, Base32, Base85/ASCII85, UUencode, Hex, Binary, Decimal/Octal ASCII, Morse, Baconian, Polybius, URL, ROT13/ROT47/Caesar, Atbash, Affine, Reverse, Rail Fence), Vigenère auto-solver, single-byte & repeating-key XOR (+ known-prefix crib), hardened RSA/Rabin solver (PEM keys, prime/square `n`, leaked `dp`, CRT, Common Modulus, Håstad Broadcast, small `e` & power-of-2 Tonelli-Shanks, shared GCD, Wiener, Fermat, Pollard `p-1` & rho, optional FactorDB), LCG recovery, ECDSA nonce reuse, Hash ID & length-extension risk check, and AES flaw/ECB-block detector.
  - `osint`: Pure-Python JPEG/PNG/WebP/TIFF EXIF/GPS/XMP/IPTC/MakerNote parser, PDF/Office/EML metadata extractor, Discord/Twitter Snowflake ID & UUIDv1 decoder, email/handle/URL/IP/BSSID/coordinate/wallet entity extractor, read-only `.git` history inspector, and opt-in passive DNS/DMARC/RDAP/crt.sh/Wayback/GitHub & Nominatim/Overpass geo-to-IP lookups (`--allow-network`).
  - `forensics`: Pure-Python PNG chunk/`IHDR` CRC dimension-repair/LSB extractor, BMP LSB, WAV PCM LSB & trailing-chunk inspector, GIF comment/trailer inspector, JPEG/PDF trailing-EOF detector, zero-width Unicode & whitespace SNOW stego decoder, PCAP/PCAPNG deep parser (DNS hex exfil, ICMP stream, HTTP, USB HID keyboard keystrokes), embedded ZIP carving (`--carve-dir`), SQLite & disk/filesystem signature inspector (MBR/GPT/ext4/NTFS/FAT32/ISO9660), and memory-dump triage.
  - `web`: JWT decoder & audit, HTML comment, hidden input, source-map, API route, and JS `atob()`/`String.fromCharCode()` decoder, static web source security linter (SQLi, XSS, SSTI, SSRF, IDOR, Auth, File Upload, LFI/Path Traversal), and optional passive HTTP GET header audit (`--allow-network`).
  - `rev`: Pure-Python ELF32/ELF64, PE32/PE32+ (+ overlay & anti-debug checks), and Mach-O 32/64 parser; **PyInstaller CArchive** auto-unpacker; `.NET` (`BSJB` `#US`/`#Strings`), Python `.pyc` (`marshal` + `dis`), Java `.class`/`.jar` constant pool, WebAssembly `.wasm`, Android `.dex`/`.apk` (`assets/` + `lib/*.so`), Lua `.luac`, React Native Hermes, and Godot `.pck` (`GDPC`) extractors; x86/x64 stack-string immediate decoder; hex/decimal byte-array & `.rodata` XOR / `add` / `sub` / `rol` / `ror` flag recovery.
  - `pwn`: Pure-Python ELF hardening & internals auditor (`NX`, `PIE`, `RELRO`, `Canary`, `FORTIFY_SOURCE`, Intel `CET` `IBT`/`SHSTK`, `RWX` segments/sections, `.symtab`/`.dynsym` function table, `GLIBC_2.xx` & `.comment` compiler fingerprinting, `.init_array`, `PT_INTERP`, `RPATH`/`RUNPATH`, categorized risky C APIs, and recommended compiler hardening flags), PE32/PE32+ mitigation & `RWX`/DLL checker, static C/C++ memory-safety linter, and Dockerfile/sandbox config auditor.
  - `misc`: Bounded Brainfuck & Ook! esoteric language interpreter, PowerShell `-EncodedCommand` (UTF-16LE Base64) & Bash ANSI-C/base64 script deobfuscator, Unicode codepoint decoder, ASCII/Unicode QR matrix & `zbarimg` barcode helper, and Nmap/networking artifact extractor.
- **Writeup Knowledge Base (`ctf_tool/core/kb.py`)**: Built-in curated post-CTF technique playbook across all major categories (Crypto, OSINT, Forensics, Web, Rev, Pwn, Misc/Blockchain/Cloud/Hardware) automatically matched during `analyze`, plus SQLite FTS5 indexing (`kb ingest` / `kb search` / `kb sync-github`) and optional CTFtime event listing (`kb ctftime-events --allow-network`).
- **Custom Plugins**: Drop any `.py` subclass of `BasePlugin` into a folder and load it with `--plugin-dir`.

## Usage

Run directly with `uv` (or install via `pip install -e .`):

```powershell
# List registered plugins
uv run python -m ctf_tool list-plugins

# Analyze challenge files with an expected flag prefix
uv run python -m ctf_tool analyze .\challenge.png --flag-prefix CTF

# Decode layered text inline
uv run python -m ctf_tool decode "SU5LRU02M0lNVldHWTMyN081WFhFM0RFUFU9PT09PT0=" --flag-prefix CTF

# Run specific categories and output JSON
uv run python -m ctf_tool analyze .\challenge.bin -c rev,pwn --json -o report.json
```

## Extending with Custom Plugins

Create `my_plugins/custom.py`:

```python
from ctf_tool.core.models import ChallengeContext, Finding, PluginResult
from ctf_tool.plugins.base import BasePlugin


class MyCustomPlugin(BasePlugin):
    name = "custom"
    category = "misc"
    description = "Custom challenge helper"

    def applies_to(self, ctx: ChallengeContext) -> bool:
        return bool(ctx.artifacts)

    def run(self, ctx: ChallengeContext) -> PluginResult:
        return PluginResult(
            plugin_name=self.name,
            category=self.category,
            ran=True,
            findings=[Finding(plugin=self.name, title="Checked", detail="Done")],
        )
```

Then run:

```powershell
uv run python -m ctf_tool analyze .\file.bin --plugin-dir .\my_plugins
```
