"""CTF Writeup Knowledge Base: curated technique playbook, local writeup indexer, and CTFtime event sync."""

from __future__ import annotations

import json
import re
import shutil
import sqlite3
import subprocess
import tempfile
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ctf_tool.core.models import FileArtifact, Finding

DEFAULT_KB_PATH = Path.home() / ".ctf_tool" / "writeups.db"

_TOOL_NAMES = (
    "ghidra", "ida", "radare2", "r2", "gdb", "pwndbg", "pwntools", "angr", "z3",
    "binwalk", "exiftool", "steghide", "zsteg", "stegsolve", "tshark", "wireshark",
    "volatility", "john", "hashcat", "cyberchef", "rsactftool", "jadx", "ilspy",
    "uncompyle6", "upx", "checksec", "readelf", "objdump", "strings", "sqli",
)


@dataclass(slots=True)
class TechniqueCard:
    """Curated post-CTF writeup technique rule mapped to triage/plugin signals."""

    id: str
    category: str
    title: str
    triggers: tuple[str, ...]
    summary: str
    next_steps: tuple[str, ...]


# Distilled from recurring Jeopardy CTF writeup patterns across all categories.
CURATED_PLAYBOOK: tuple[TechniqueCard, ...] = (
    TechniqueCard(
        id="crypto-rsa-weak",
        category="crypto",
        title="RSA Weak Parameter Checklist",
        triggers=("rsa", "modulus", "n =", "e =", "ciphertext"),
        summary="Most CTF RSA writeups exploit small e, close primes, shared primes across keys, small d, or smooth (p-1).",
        next_steps=(
            "Check e=3 / small e integer root (or Hastad broadcast if multiple ciphertexts share e).",
            "Compute GCD across any multiple moduli n_i; run Fermat (close primes) and Pollard p-1 (smooth p-1).",
            "Check Wiener's attack for oversized e (small d) or look up n on FactorDB.",
        ),
    ),
    TechniqueCard(
        id="crypto-xor-repeating",
        category="crypto",
        title="XOR Keystream / Repeating-Key Recovery",
        triggers=("xor", "high entropy", "cipher", "key"),
        summary="Repeated-key XOR and reused stream-cipher keystreams leak via Index of Coincidence and known-plaintext cribbing.",
        next_steps=(
            "Crib-drag known flag prefix (e.g., `CTF{`) across the ciphertext to reveal key bytes.",
            "Estimate key length using normalized Hamming distance / Index of Coincidence, then solve each column by frequency.",
        ),
    ),
    TechniqueCard(
        id="crypto-prng-state",
        category="crypto",
        title="Weak PRNG (MT19937 / LCG) Recovery",
        triggers=("random", "mt19937", "seed", "lcg", "prng"),
        summary="Python `random` (MT19937) and linear congruential generators are predictable from consecutive outputs or timestamp seeds.",
        next_steps=(
            "Check if `random.seed(int(time.time()))` was used around the challenge timestamp.",
            "Collect 624 consecutive 32-bit outputs (MT19937) or 3+ consecutive outputs (LCG) to recover internal state.",
        ),
    ),
    TechniqueCard(
        id="forensics-png-steg",
        category="forensics",
        title="PNG Forensics & Steganography Checklist",
        triggers=("png image", "png", "ihdr", "idat", "trailing bytes"),
        summary="PNG writeups commonly hide data in chunk metadata, truncated height (IHDR CRC mismatch), LSB bit-planes, or appended EOF archives.",
        next_steps=(
            "Verify IHDR CRC (tampered width/height hides lower image regions).",
            "Inspect LSB planes across R/G/B/A channels, `tEXt`/`zTXt` chunks, and bytes appended after `IEND`.",
        ),
    ),
    TechniqueCard(
        id="forensics-pcap",
        category="forensics",
        title="PCAP / Network Capture Investigation",
        triggers=("pcap", "pcapng", "packet"),
        summary="CTF PCAPs frequently hide flags in reconstructed TCP streams, HTTP file transfers, DNS subdomains, or ICMP payloads.",
        next_steps=(
            "Follow TCP/UDP streams and export HTTP objects (`tshark --export-objects http`).",
            "Inspect DNS query subdomains or ICMP data lengths for hex/base64-encoded exfiltration.",
        ),
    ),
    TechniqueCard(
        id="forensics-zip-tricks",
        category="forensics",
        title="ZIP Archive Tricks & Metadata",
        triggers=("zip archive", "zip_entries", "encrypted"),
        summary="CTF ZIP challenges often use false encryption flags, archive comments, or small-file CRC32 matching / known-plaintext.",
        next_steps=(
            "Check if encryption flag bits are spoofed (false-flag encryption) and inspect ZIP comments.",
            "For tiny encrypted files (<=6 bytes), check whether CRC32 can match candidate plaintexts.",
        ),
    ),
    TechniqueCard(
        id="forensics-wav-audio",
        category="forensics",
        title="Audio / WAV Forensics",
        triggers=("riff container", "wav", "flac", "ogg", "mp3"),
        summary="Audio CTF challenges hide flags in LSB sample bits, appended chunks, DTMF tones, or visual spectrogram art.",
        next_steps=(
            "Check LSB of PCM samples and inspect trailing bytes past the `data` chunk.",
            "View the audio spectrogram (e.g., Audacity / Sonic Visualiser) for drawn text or Morse code.",
        ),
    ),
    TechniqueCard(
        id="rev-binary-static",
        category="rev",
        title="ELF / PE Reverse Engineering Workflow",
        triggers=("elf binary", "pe/dos executable", "upx", "check_flag"),
        summary="Reversing challenges commonly use stack strings, simple XOR/arithmetic transforms, UPX packing, or constraint checks solvable via Z3/angr.",
        next_steps=(
            "If packed (`UPX!`), unpack first before static inspection.",
            "Locate main/validation logic in Ghidra/radare2 and model multi-byte constraints in Z3 or angr.",
        ),
    ),
    TechniqueCard(
        id="rev-bytecode",
        category="rev",
        title="Bytecode & Managed Runtime Reversing",
        triggers=(".pyc", "python", "java", ".class", ".jar", "wasm", ".net"),
        summary="Interpreted/VM challenges (.pyc, .jar, .NET, WASM) retain rich symbol names and decompile cleanly.",
        next_steps=(
            "Use version-matched decompilers (`pycdc`/`uncompyle6` for .pyc, `jadx`/`cfr` for Java, `ilspycmd` for .NET, `wasm2wat` for WASM).",
        ),
    ),
    TechniqueCard(
        id="pwn-mitigations",
        category="pwn",
        title="ELF Mitigation Profile Guide",
        triggers=("nx=", "pie=", "relro=", "canary="),
        summary="Binary mitigations determine which memory-safety bugs are directly reachable and what information leaks are required.",
        next_steps=(
            "Compare `NX`, `PIE`, `RELRO`, and `Canary` status alongside imported functions (`gets`, `printf`, `system`).",
            "Review stack-frame layout, format-string usage, and integer/bounds checks in the source or disassembly.",
        ),
    ),
    TechniqueCard(
        id="web-jwt-and-client",
        category="web",
        title="Web Token & Client-Side Artifact Audit",
        triggers=("jwt", "html comment", "source map", "atob", "fromcharcode"),
        summary="Web writeups frequently uncover forgotten HTML comments, exposed `.map` source maps, client-side JS logic, or misconfigured JWT claims.",
        next_steps=(
            "Inspect source maps (`*.js.map`), `robots.txt`, `.well-known/`, and hidden form inputs.",
            "Verify JWT algorithm validation (`alg: none` rejection, asymmetric/symmetric key separation, `exp` checks).",
        ),
    ),
    TechniqueCard(
        id="osint-geolocation",
        category="osint",
        title="OSINT Image & Geolocation Walkthrough",
        triggers=("exif", "gps", "coordinates", "jpeg", "openstreetmap", "xmp"),
        summary="Geolocation CTFs combine EXIF/XMP metadata with visual clues: sun/shadow angles, utility poles, road markings, bollards, signage, and Overpass Turbo queries.",
        next_steps=(
            "Inspect EXIF GPS/DateTimeOriginal/Model and XMP Creator/History first.",
            "Cross-reference architectural features, street signs, language/script, and sun azimuth (SunCalc) with Overpass Turbo / OpenStreetMap.",
        ),
    ),
    TechniqueCard(
        id="osint-handles-domains",
        category="osint",
        title="OSINT Identity, Domain, CT Logs & Wayback Pivoting",
        triggers=("email", "handle", "dns", "crt.sh", "wayback", "github", "git commit"),
        summary="Username/domain OSINT writeups pivot across Git commit emails, DNS TXT/SPF records, Certificate Transparency SANs, and Wayback Machine archives.",
        next_steps=(
            "Check `.git` history (`git log`) for author emails/names and deleted secrets.",
            "Query DNS TXT records, `crt.sh` Certificate Transparency logs, Wayback Machine CDX, and public GitHub user gists/repos.",
        ),
    ),
    TechniqueCard(
        id="osint-ids-docs-chain",
        category="osint",
        title="OSINT Document Metadata, Snowflakes, UUIDv1 & Blockchain",
        triggers=("snowflake", "uuidv1", "pdf_", "office_", "blockchain", "eth=", "btc="),
        summary="Document & timeline OSINT challenges leak author names/software in PDF/Office XML, creation times in Discord/Twitter Snowflakes, MACs in UUIDv1, and wallet flows on explorers.",
        next_steps=(
            "Extract PDF Info/XMP and Office `docProps/core.xml` author/company fields.",
            "Decode 64-bit Snowflake IDs and UUIDv1 timestamps/MACs to correlate event timelines.",
        ),
    ),
    TechniqueCard(
        id="crypto-aes-ecc-lattice",
        category="crypto",
        title="AES Modes, ECC & Lattice CTF Walkthrough",
        triggers=("ecb", "cbc", "iv", "nonce", "elliptic", "curve", "lattice", "lll"),
        summary="Beyond RSA, crypto CTFs test ECB block-shuffling, CBC bit-flipping/padding oracles, CTR nonce reuse, invalid/anomalous ECC curves, and LLL biased-nonce/knapsack reductions.",
        next_steps=(
            "Check for identical 16-byte ciphertext blocks (ECB) or reused stream/CTR nonces (XOR ciphertexts).",
            "For ECC, verify curve order factors (Pohlig-Hellman), p == order (Smart's attack), or point-on-curve validation.",
        ),
    ),
    TechniqueCard(
        id="forensics-disk-memory-usb",
        category="forensics",
        title="Disk Image, Memory Dump & USB HID Forensics",
        triggers=("sqlite", "ext4", "ntfs", "vmem", "volatility", "usb", "keyboard", "hid"),
        summary="Advanced forensics walkthroughs recover deleted files from disk images/MFT, inspect Volatility `pslist`/`cmdline`/`filescan`, or decode USB HID keystrokes from PCAPs.",
        next_steps=(
            "For PCAPs with USB URB traffic, extract `usb.capdata` / `usbhid.data` and map HID scan codes to keystrokes.",
            "For memory dumps, list processes (`pslist`), command lines (`cmdline`), and scan file objects (`filescan`).",
        ),
    ),
    TechniqueCard(
        id="rev-mobile-wasm-antidebug",
        category="rev",
        title="Mobile (APK), WebAssembly & Anti-Debug Walkthrough",
        triggers=("apk", "android", "dex", "wasm", "ptrace", "upx"),
        summary="Modern reversing CTFs use Android APKs (`classes.dex` + native `.so`), WebAssembly (`wasm2wat`), Go/Rust symbols, or `ptrace`/timing anti-debug checks.",
        next_steps=(
            "Decompile APK DEX via `jadx` and inspect `AndroidManifest.xml` / `res/values/strings.xml`.",
            "Convert `.wasm` to `.wat` (`wasm2wat`) and inspect data sections/export functions.",
        ),
    ),
    TechniqueCard(
        id="misc-blockchain-cloud-hw",
        category="misc",
        title="Blockchain, Container Layers & Hardware/RF Walkthrough",
        triggers=("solidity", "contract", "docker", "tar_entries", "uart", "spi", "i2c", "saleae"),
        summary="Modern Misc/Cloud/HW CTFs hide flags in Solidity `private` storage slots, deleted Docker image layers, or logic-analyzer UART/SPI/I2C captures.",
        next_steps=(
            "For container tarballs, inspect each layer tarball in `manifest.json` (files deleted in later layers remain in earlier layers).",
            "For hardware captures, decode UART baud rate / SPI MOSI-MISO / I2C frames into ASCII bytes.",
        ),
    ),
    TechniqueCard(
        id="web-server-side-sinks",
        category="web",
        title="Web Server-Side Security Checklist (SQLi/XSS/SSTI/SSRF/LFI/Upload/IDOR)",
        triggers=("sql injection", "ssti", "ssrf", "lfi", "path traversal", "file upload", "idor"),
        summary="Web source audits check unparameterized SQL queries, template string rendering, unsanitized file paths/uploads, SSRF URL fetches, and missing object-level authorization.",
        next_steps=(
            "Verify parameterized SQL queries, template context escaping, canonicalized file-path prefix checks, and server-side ownership validation.",
        ),
    ),
    TechniqueCard(
        id="crypto-hash-length-ext",
        category="crypto",
        title="Hash Identification & Length-Extension Audit",
        triggers=("md5", "sha-1", "sha-256", "bcrypt", "argon2", "length-extension"),
        summary="Crypto hash challenges test algorithm identification, salted vs unsalted formats, and Merkle-Damgard H(secret || msg) length-extension weaknesses.",
        next_steps=(
            "Replace `H(secret + msg)` MAC constructions with `HMAC(secret, msg)`.",
        ),
    ),
    TechniqueCard(
        id="misc-qr-scripts-esolangs",
        category="misc",
        title="Misc Scripting, Esoteric Languages & QR/Barcode Guide",
        triggers=("brainfuck", "ook!", "powershell", "nmap", "qr-style", "zbarimg"),
        summary="Misc challenges commonly wrap flags in Brainfuck/Ook!, PowerShell UTF-16LE Base64, Bash ANSI-C escapes, ASCII QR matrices, or Nmap/network logs.",
        next_steps=(
            "decode shell wrappers first, run bounded Brainfuck/Ook! interpreters, or render ASCII QR matrices to PNG for scanning.",
        ),
    ),
    TechniqueCard(
        id="web-portswigger-advanced",
        category="web",
        title="PortSwigger Academy Server/Client Security Audit",
        triggers=("deserialization", "xxe", "prototype pollution", "command injection", "cors", "oauth", "csrf", "kid", "jku", "x-forwarded-host"),
        summary="Modern web security audits cover insecure deserialization, XXE, JS prototype pollution, JWT header injections (`kid`/`jku`), OAuth `state`/`redirect_uri`, CORS credentials, and Host header trust.",
        next_steps=(
            "Verify `yaml.safe_load`/JSON over `pickle`/`unserialize`, disable XML external entities (`defusedxml`), and guard `__proto__` keys.",
            "Validate JWT `alg` & header parameters (`kid`/`jku`), OAuth `state`/allowlisted `redirect_uri`, and strict `SameSite`/`HttpOnly` cookies.",
        ),
    ),
    TechniqueCard(
        id="crypto-ecc-gcm-zkp",
        category="crypto",
        title="CryptoHack ECC, AES-GCM & Interactive Protocol Checklist",
        triggers=("elliptic", "curve", "point", "aes", "gcm", "nonce", "signature", "sage", "chal.py"),
        summary="Modern crypto CTFs (e.g., CryptoHack) focus on elliptic curve order factorization, invalid-curve/Smart's attacks, AES-GCM forbidden nonce reuse, CBC padding/bit-flip, and Fiat-Shamir / ZKP challenges.",
        next_steps=(
            "Inspect server source (`chal.py`) for curve parameters `(p, a, b)`, order smoothness, reused nonces across signatures, or `AES.MODE_ECB`/`CTR`/`GCM` nonce handling.",
        ),
    ),
    TechniqueCard(
        id="pwn-heap-linux-internals",
        category="pwn",
        title="pwn.college Linux Internals & Heap Audit Checklist",
        triggers=("malloc", "free", "tcache", "libc.so", "ld-2", "seccomp", "dockerfile", "strcpy", "gets"),
        summary="Binary auditing & pwn.college archives examine libc allocator assumptions (`free` without NULLing, size checks), seccomp filters, setuid/sandbox setups, and stack/integer bounds.",
        next_steps=(
            "Audit `malloc`/`calloc`/`realloc`/`free` lifetimes for dangling pointers, signed integer comparisons before unsigned lengths, and `seccomp`/SUID boundaries.",
        ),
    ),
    TechniqueCard(
        id="forensics-keepass-ad",
        category="forensics",
        title="KeePass (.kdbx) & Active Directory Domain Forensics",
        triggers=("keepass", "kdbx", "domain controller", "evtx", "ntds", "kerberos"),
        summary="Enterprise & vault forensics challenges center on KeePass (.kdbx) master-password/keyfile cracking and Active Directory event log / NTDS.dit credential artifacts.",
        next_steps=(
            "Inspect `.kdbx` headers (version/KDF) with `keepass2john`, or correlate Windows Event IDs (4624/4625/4688/4768) in `.evtx` captures.",
        ),
    ),
    TechniqueCard(
        id="misc-pyjail-sandbox",
        category="misc",
        title="Python Jail / WasmJail / Sandbox Audit Checklist",
        triggers=("pyjail", "nsjail", "eval(", "exec(", "blacklist", "whitelist"),
        summary="Jail challenges constrain builtins, AST nodes, or `nsjail` syscalls while running dynamic Python/JS/Wasm evaluation.",
        next_steps=(
            "Review `nsjail.cfg` mount/syscall policies and Python `eval`/`exec` AST filters for unintended builtins or inherited object paths.",
        ),
    ),
)


def match_playbook(
    artifacts: list[FileArtifact],
    findings: list[Finding],
    text: str | None = None,
) -> list[TechniqueCard]:
    """Match curated writeup technique cards against observed triage and plugin signals."""
    corpus_parts: list[str] = []
    if text:
        corpus_parts.append(text.lower())
    for art in artifacts:
        corpus_parts.append(art.magic_type.lower())
        corpus_parts.append(art.path.name.lower())
        corpus_parts.extend(s.lower() for s in art.strings_preview)
        if art.metadata:
            corpus_parts.append(json.dumps(art.metadata).lower())
    for f in findings:
        corpus_parts.append(f.title.lower())
        if "high entropy payload" not in f.title.lower():
            corpus_parts.append(f.detail.lower())

    corpus = "\n".join(corpus_parts)
    matched: list[TechniqueCard] = []
    for card in CURATED_PLAYBOOK:
        for trig in card.triggers:
            if len(trig) <= 4 and trig.isalpha():
                if re.search(rf"\b{re.escape(trig)}\b", corpus):
                    matched.append(card)
                    break
            elif trig in corpus:
                matched.append(card)
                break
    return matched


class WriteupKB:
    """SQLite FTS5-backed local knowledge base for post-CTF writeups."""

    def __init__(self, db_path: Path = DEFAULT_KB_PATH) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)

    def _init_db(self) -> None:
        new_cols = {
            "technique": "TEXT NOT NULL DEFAULT ''",
            "artifacts": "TEXT NOT NULL DEFAULT ''",
            "methodology": "TEXT NOT NULL DEFAULT ''",
            "solver_script": "TEXT NOT NULL DEFAULT ''",
            "dependencies": "TEXT NOT NULL DEFAULT ''",
            "verification_status": "TEXT NOT NULL DEFAULT 'unverified'",
            "difficulty": "TEXT NOT NULL DEFAULT 'unknown'",
            "source_attribution": "TEXT NOT NULL DEFAULT ''",
            "license_info": "TEXT NOT NULL DEFAULT ''",
            "challenge_fingerprint": "TEXT NOT NULL DEFAULT ''",
        }
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS writeups (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_path TEXT UNIQUE NOT NULL,
                    event TEXT NOT NULL,
                    category TEXT NOT NULL,
                    title TEXT NOT NULL,
                    tools TEXT NOT NULL,
                    body TEXT NOT NULL,
                    technique TEXT NOT NULL DEFAULT '',
                    artifacts TEXT NOT NULL DEFAULT '',
                    methodology TEXT NOT NULL DEFAULT '',
                    solver_script TEXT NOT NULL DEFAULT '',
                    dependencies TEXT NOT NULL DEFAULT '',
                    verification_status TEXT NOT NULL DEFAULT 'unverified',
                    difficulty TEXT NOT NULL DEFAULT 'unknown',
                    source_attribution TEXT NOT NULL DEFAULT '',
                    license_info TEXT NOT NULL DEFAULT '',
                    challenge_fingerprint TEXT NOT NULL DEFAULT ''
                )
                """
            )
            existing_cols = {row[1] for row in conn.execute("PRAGMA table_info(writeups)").fetchall()}
            for col_name, col_def in new_cols.items():
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE writeups ADD COLUMN {col_name} {col_def}")
            conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS writeups_fts USING fts5(
                    title, event, category, tools, body,
                    content='writeups',
                    content_rowid='id'
                )
                """
            )
            conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS writeups_ai AFTER INSERT ON writeups BEGIN
                    INSERT INTO writeups_fts(rowid, title, event, category, tools, body)
                    VALUES (new.id, new.title, new.event, new.category, new.tools, new.body);
                END;
                """
            )
            conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS writeups_ad AFTER DELETE ON writeups BEGIN
                    INSERT INTO writeups_fts(writeups_fts, rowid, title, event, category, tools, body)
                    VALUES ('delete', old.id, old.title, old.event, old.category, old.tools, old.body);
                END;
                """
            )
            conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS writeups_au AFTER UPDATE ON writeups BEGIN
                    INSERT INTO writeups_fts(writeups_fts, rowid, title, event, category, tools, body)
                    VALUES ('delete', old.id, old.title, old.event, old.category, old.tools, old.body);
                    INSERT INTO writeups_fts(rowid, title, event, category, tools, body)
                    VALUES (new.id, new.title, new.event, new.category, new.tools, new.body);
                END;
                """
            )

    @staticmethod
    def _infer_category(path: Path, body: str) -> str:
        combined = (str(path).lower() + "\n" + body[:800].lower())
        for cat in ("crypto", "forensics", "rev", "pwn", "web", "osint", "misc"):
            if re.search(rf"\b{cat}\b", combined):
                return cat
        if "reverse" in combined or "reversing" in combined:
            return "rev"
        if "binary" in combined or "exploit" in combined:
            return "pwn"
        if "stego" in combined or "pcap" in combined:
            return "forensics"
        return "misc"

    @staticmethod
    def _extract_title(path: Path, body: str) -> str:
        for line in body.splitlines():
            stripped = line.strip()
            if stripped.startswith("#"):
                return stripped.lstrip("#").strip()[:140]
        return path.stem

    @staticmethod
    def _extract_tools(body: str) -> list[str]:
        lower = body.lower()
        return [t for t in _TOOL_NAMES if re.search(rf"\b{re.escape(t)}\b", lower)]

    @staticmethod
    def _extract_code_and_deps(body: str) -> tuple[str, str]:
        py_blocks = re.findall(r"```(?:python|py|sage)\r?\n(.*?)```", body, re.DOTALL | re.IGNORECASE)
        solver_script = py_blocks[0].strip()[:8000] if py_blocks else ""
        deps: list[str] = []
        for imp in re.findall(r"(?:from|import)\s+([A-Za-z0-9_]+)", solver_script):
            if imp not in deps:
                deps.append(imp)
        return solver_script, ", ".join(deps[:15])

    @staticmethod
    def _extract_methodology_and_technique(body: str, title: str) -> tuple[str, str]:
        paras = [
            " ".join(line.strip() for line in p.splitlines() if not line.strip().startswith("#") and not line.strip().startswith("```"))
            for p in re.split(r"\r?\n\s*\r?\n", body)
        ]
        non_empty = [p.strip() for p in paras if len(p.strip()) >= 20]
        methodology = " ".join(non_empty[:2])[:600]
        low = (title + " " + body[:1200]).lower()
        tech = "general"
        for label in (
            "rsa", "hastad", "wiener", "ecb", "cbc", "gcm", "ecc", "lll", "xor", "mt19937",
            "sqli", "xss", "ssti", "ssrf", "lfi", "jwt", "xxe", "prototype pollution",
            "pcap", "stego", "ihdr", "fat16", "fat32", "volatility", "rop", "heap", "format string",
        ):
            if label in low:
                tech = label
                break
        return tech, methodology

    @staticmethod
    def _detect_license(root: Path) -> str:
        for lic_name in ("LICENSE", "LICENSE.md", "LICENSE.txt"):
            cand = root / lic_name
            if cand.is_file():
                head = cand.read_text(encoding="utf-8", errors="ignore")[:300]
                if "MIT License" in head:
                    return "MIT"
                if "Apache License" in head:
                    return "Apache-2.0"
                if "GNU GENERAL PUBLIC" in head:
                    return "GPL"
                return head.splitlines()[0].strip()[:80]
        return "unspecified"

    def upsert_entry(
        self,
        *,
        source_path: str,
        event: str,
        category: str,
        title: str,
        body: str,
        tools: str = "",
        technique: str = "",
        artifacts: str = "",
        methodology: str = "",
        solver_script: str = "",
        dependencies: str = "",
        verification_status: str = "unverified",
        difficulty: str = "unknown",
        source_attribution: str = "",
        license_info: str = "",
        challenge_fingerprint: str = "",
    ) -> None:
        """Insert or update a structured writeup/technique record."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO writeups(
                    source_path, event, category, title, tools, body,
                    technique, artifacts, methodology, solver_script, dependencies,
                    verification_status, difficulty, source_attribution, license_info, challenge_fingerprint
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(source_path) DO UPDATE SET
                    event=excluded.event,
                    category=excluded.category,
                    title=excluded.title,
                    tools=excluded.tools,
                    body=excluded.body,
                    technique=excluded.technique,
                    artifacts=excluded.artifacts,
                    methodology=excluded.methodology,
                    solver_script=excluded.solver_script,
                    dependencies=excluded.dependencies,
                    verification_status=excluded.verification_status,
                    difficulty=excluded.difficulty,
                    source_attribution=excluded.source_attribution,
                    license_info=excluded.license_info,
                    challenge_fingerprint=excluded.challenge_fingerprint
                """,
                (
                    source_path, event, category, title, tools, body[:100_000],
                    technique, artifacts, methodology, solver_script, dependencies,
                    verification_status, difficulty, source_attribution, license_info, challenge_fingerprint,
                ),
            )

    def ingest_directory(
        self,
        root: Path,
        event_name: str | None = None,
        source_attribution: str = "",
        license_info: str | None = None,
    ) -> int:
        """Recursively index Markdown/text CTF writeups and structured solver metadata."""
        if not root.is_dir():
            raise FileNotFoundError(f"Writeup directory not found: {root}")
        detected_lic = license_info or self._detect_license(root)
        count = 0
        for path in sorted(root.rglob("*")):
            if not path.is_file() or path.suffix.lower() not in {".md", ".markdown", ".txt", ".rst"}:
                continue
            if path.name.lower() in {"license", "license.md", "license.txt"}:
                continue
            body = path.read_text(encoding="utf-8", errors="ignore")
            if len(body.strip()) < 40:
                continue
            rel = str(path.resolve())
            rel_parts = path.relative_to(root).parts
            ev = event_name or (rel_parts[0] if len(rel_parts) > 1 else root.name)
            cat = self._infer_category(path, body)
            title = self._extract_title(path, body)
            tools = ", ".join(self._extract_tools(body))
            technique, methodology = self._extract_methodology_and_technique(body, title)
            solver_script, dependencies = self._extract_code_and_deps(body)
            sibling_files = [
                f.name for f in sorted(path.parent.iterdir())
                if f.is_file() and f != path and f.suffix.lower() not in {".md", ".markdown"}
            ][:10]
            diff = "easy" if "beginner" in body[:500].lower() or "easy" in body[:500].lower() else (
                "hard" if "hard" in body[:500].lower() else "unknown"
            )
            fp = path.parent.name.lower() if path.name.lower() in {"readme.md", "writeup.md"} else path.stem.lower()
            self.upsert_entry(
                source_path=rel,
                event=ev,
                category=cat,
                title=title,
                tools=tools,
                body=body,
                technique=technique,
                artifacts=", ".join(sibling_files),
                methodology=methodology,
                solver_script=solver_script,
                dependencies=dependencies,
                verification_status="verified" if solver_script else "reference-only",
                difficulty=diff,
                source_attribution=source_attribution or ev,
                license_info=detected_lic,
                challenge_fingerprint=fp,
            )
            count += 1
        return count

    def search(
        self,
        query: str,
        limit: int = 10,
        exclude_challenge_ids: set[str] | None = None,
        redact_flags: bool = False,
    ) -> list[dict[str, Any]]:
        """Search curated playbook cards and structured writeups (with benchmark leakage guard)."""
        excluded = {x.lower() for x in (exclude_challenge_ids or set())}
        flag_redact_re = re.compile(r"[A-Za-z0-9_]{2,16}\{[^}\r\n]{3,128}\}")
        results: list[dict[str, Any]] = []
        q_lower = query.lower().strip()
        for card in CURATED_PLAYBOOK:
            hay = (
                f"{card.category} {card.title} {card.summary} "
                f"{' '.join(card.triggers)} {' '.join(card.next_steps)}"
            ).lower()
            if q_lower in hay or any(tok in hay for tok in q_lower.split()):
                results.append(
                    {
                        "source": "curated-playbook",
                        "category": card.category,
                        "title": card.title,
                        "event": "built-in",
                        "tools": "",
                        "technique": card.id,
                        "dependencies": "stdlib",
                        "verification_status": "verified",
                        "license_info": "MIT",
                        "snippet": card.summary,
                    }
                )

        # Sanitize FTS5 query tokens
        tokens = [re.sub(r"[^A-Za-z0-9_]", "", t) for t in query.split()]
        tokens = [t for t in tokens if t]
        if tokens:
            fts_query = " OR ".join(f'"{t}"' for t in tokens)
            with self._connect() as conn:
                rows = conn.execute(
                    """
                    SELECT w.category, w.title, w.event, w.tools, w.source_path,
                           w.technique, w.artifacts, w.methodology, w.solver_script,
                           w.dependencies, w.verification_status, w.difficulty,
                           w.source_attribution, w.license_info, w.challenge_fingerprint,
                           snippet(writeups_fts, 4, '[', ']', '...', 24)
                    FROM writeups_fts
                    JOIN writeups w ON w.id = writeups_fts.rowid
                    WHERE writeups_fts MATCH ?
                    LIMIT ?
                    """,
                    (fts_query, limit * 3),
                ).fetchall()
                for row in rows:
                    (
                        cat, title, ev, tools, src_path, tech, arts, meth,
                        script, deps, vstat, diff, attr, lic, fp, snip
                    ) = row
                    if excluded and (fp in excluded or any(ex in src_path.lower() or ex in title.lower() for ex in excluded)):
                        continue
                    out_snip = flag_redact_re.sub("[REDACTED_FLAG]", snip) if redact_flags else snip
                    results.append(
                        {
                            "source": src_path,
                            "category": cat,
                            "title": title,
                            "event": ev,
                            "tools": tools,
                            "technique": tech,
                            "artifacts": arts,
                            "methodology": meth,
                            "has_solver_script": bool(script),
                            "dependencies": deps,
                            "verification_status": vstat,
                            "difficulty": diff,
                            "source_attribution": attr,
                            "license_info": lic,
                            "snippet": out_snip,
                        }
                    )
                    if len(results) >= limit:
                        break
        return results[:limit]

    def stats(self) -> dict[str, Any]:
        """Return counts of curated cards and indexed writeups by category."""
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM writeups").fetchone()[0]
            rows = conn.execute(
                "SELECT category, COUNT(*) FROM writeups GROUP BY category ORDER BY COUNT(*) DESC"
            ).fetchall()
        return {
            "db_path": str(self.db_path),
            "curated_cards": len(CURATED_PLAYBOOK),
            "indexed_writeups": total,
            "by_category": {cat: cnt for cat, cnt in rows},
        }


def fetch_ctftime_recent_events(limit: int = 15) -> list[dict[str, Any]]:
    """Fetch recent/upcoming CTF events metadata from the official CTFtime v1 API."""
    url = f"https://ctftime.org/api/v1/events/?limit={int(limit)}"
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "ctf-tool/0.1 (https://github.com/ninadgowdru/CTF-Tool)",
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:  # noqa: S310
            data = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        raise RuntimeError(f"CTFtime API request failed: {exc}") from exc

    events: list[dict[str, Any]] = []
    for item in data:
            events.append(
                {
                    "id": item.get("id"),
                    "title": item.get("title"),
                    "format": item.get("format"),
                    "start": item.get("start"),
                    "finish": item.get("finish"),
                    "ctftime_url": item.get("ctftime_url"),
                    "url": item.get("url"),
                }
            )
    return events


RECOMMENDED_WRITEUP_REPOS: tuple[str, ...] = (
    "p4-team/ctf",
    "cryptohack/ctf_archive",
    "pwncollege/ctf-archive",
    "sajjadium/ctf-archives",
    "picoCTF/ctf-primer",
    "ctfs/write-ups-2017",
    "ctfs/write-ups-2016",
)

ADDITIONAL_CORPUS_REPOS: tuple[str, ...] = (
    "nautilus-institute/quals-2022",
    "WolvSec/WolvCTF-2025-Challenges-Public",
    "SniperOJ/Jeopardy-Writeups",
    "0x4m4/BloodCodeCTF",
    "Septyem/My-Public-CTF-Challenges",
    "CUCTF/ctf-writeups",
)


def sync_github_writeup_repo(repo_slug: str, kb: WriteupKB, cache_dir: Path | None = None) -> int:
    """Download/clone a public GitHub CTF writeup repository (owner/repo) and ingest it into WriteupKB."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo_slug.strip()):
        raise ValueError(f"Invalid GitHub repo slug (expected owner/repo): {repo_slug!r}")

    target_root = cache_dir or (DEFAULT_KB_PATH.parent / "repos")
    target_root.mkdir(parents=True, exist_ok=True)
    repo_dir = target_root / repo_slug.replace("/", "__")

    if shutil.which("git"):
        if (repo_dir / ".git").is_dir():
            proc = subprocess.run(
                ["git", "-C", str(repo_dir), "pull", "--ff-only"],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"git pull failed: {proc.stderr.strip()}")
        else:
            if repo_dir.exists():
                shutil.rmtree(repo_dir)
            proc = subprocess.run(
                ["git", "clone", "--depth", "1", f"https://github.com/{repo_slug}.git", str(repo_dir)],
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"git clone failed: {proc.stderr.strip()}")
        return kb.ingest_directory(repo_dir, event_name=repo_slug)

    # Fallback without git CLI: GitHub archive zipball
    zip_url = f"https://api.github.com/repos/{repo_slug}/zipball"
    req = urllib.request.Request(
        zip_url,
        headers={"User-Agent": "ctf-tool/0.2 (https://github.com/ninadgowdru/CTF-Tool)"},
    )
    with tempfile.TemporaryDirectory() as tmp:
        zpath = Path(tmp) / "repo.zip"
        with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310
            zpath.write_bytes(resp.read())
        if repo_dir.exists():
            shutil.rmtree(repo_dir)
        repo_dir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(zpath, "r") as zf:
            for member in zf.infolist():
                if member.is_dir():
                    continue
                target = (repo_dir / member.filename).resolve()
                if not str(target).startswith(str(repo_dir.resolve())):
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(member) as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst)
    return kb.ingest_directory(repo_dir, event_name=repo_slug)
