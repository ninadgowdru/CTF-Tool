"""CTF Writeup Knowledge Base: curated technique playbook, local writeup indexer, and CTFtime event sync."""

from __future__ import annotations

import json
import re
import sqlite3
import urllib.error
import urllib.request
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
        corpus_parts.append(f.detail.lower())

    corpus = "\n".join(corpus_parts)
    matched: list[TechniqueCard] = []
    for card in CURATED_PLAYBOOK:
        if any(trig in corpus for trig in card.triggers):
            matched.append(card)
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
                    body TEXT NOT NULL
                )
                """
            )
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

    def ingest_directory(self, root: Path, event_name: str | None = None) -> int:
        """Recursively index Markdown/text CTF writeups from a local directory."""
        if not root.is_dir():
            raise FileNotFoundError(f"Writeup directory not found: {root}")
        count = 0
        with self._connect() as conn:
            for path in sorted(root.rglob("*")):
                if not path.is_file() or path.suffix.lower() not in {".md", ".markdown", ".txt", ".rst"}:
                    continue
                if path.name.lower() in {"license", "license.md"}:
                    continue
                body = path.read_text(encoding="utf-8", errors="ignore")
                if len(body.strip()) < 40:
                    continue
                rel = str(path.resolve())
                ev = event_name or (path.relative_to(root).parts[0] if len(path.relative_to(root).parts) > 1 else root.name)
                cat = self._infer_category(path, body)
                title = self._extract_title(path, body)
                tools = ", ".join(self._extract_tools(body))
                conn.execute(
                    """
                    INSERT INTO writeups(source_path, event, category, title, tools, body)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(source_path) DO UPDATE SET
                        event=excluded.event,
                        category=excluded.category,
                        title=excluded.title,
                        tools=excluded.tools,
                        body=excluded.body
                    """,
                    (rel, ev, cat, title, tools, body[:100_000]),
                )
                count += 1
        return count

    def search(self, query: str, limit: int = 10) -> list[dict[str, Any]]:
        """Search both curated playbook cards and ingested local writeups."""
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
                           snippet(writeups_fts, 4, '[', ']', '...', 24)
                    FROM writeups_fts
                    JOIN writeups w ON w.id = writeups_fts.rowid
                    WHERE writeups_fts MATCH ?
                    LIMIT ?
                    """,
                    (fts_query, limit),
                ).fetchall()
                for cat, title, ev, tools, src_path, snip in rows:
                    results.append(
                        {
                            "source": src_path,
                            "category": cat,
                            "title": title,
                            "event": ev,
                            "tools": tools,
                            "snippet": snip,
                        }
                    )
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
