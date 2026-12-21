"""Heuristic Challenge Classifier mapping descriptions and file artifacts to CTF categories."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ctf_tool.core.models import FileArtifact

_KEYWORD_WEIGHTS: dict[str, tuple[tuple[str, float], ...]] = {
    "crypto": (
        ("rsa", 3.0), ("aes", 3.0), ("xor", 2.5), ("cipher", 2.5), ("ciphertext", 3.0),
        ("encrypt", 2.0), ("decrypt", 2.0), ("modulus", 3.0), ("prime", 2.0),
        ("rot13", 3.5), ("caesar", 3.5), ("substitution", 3.0), ("vigenere", 3.5),
        ("elliptic", 3.0), ("ellipticcurve", 3.5), ("ecdsa", 3.0), ("lcg", 3.0), ("prng", 2.5), ("hash", 2.0),
        ("md5", 2.5), ("sha256", 2.5), ("base64", 1.5), ("padding oracle", 3.0),
        ("ecb", 2.5), ("certificate", 2.5), ("getprime", 3.0), ("bytes_to_long", 3.0),
        ("legendre_symbol", 3.5), ("polynomialring", 3.5), ("small_roots", 3.5), (".lll(", 3.5),
        ("zmod(", 3.0), ("gf(", 2.5), ("lfsr", 3.5), ("stream cipher", 3.0),
        ("keystream", 3.0), ("biginteger", 3.0),
    ),
    "forensics": (
        ("pcap", 3.5), ("pcapng", 4.0), ("wireshark", 3.5), ("packet", 2.5), ("stego", 3.0),
        ("steganography", 3.0), ("lsb", 3.0), ("memory", 2.5), ("volatility", 3.5),
        ("disk", 2.5), ("harddrive", 3.5), ("hard drive", 3.5), ("filesystem", 2.5),
        ("carve", 3.0), ("deleted", 2.0), ("corrupt", 2.5), ("malformed", 2.5),
        ("broken", 2.0), ("autopsy", 3.5), ("git fsck", 4.0), ("rdef", 3.0),
        ("evidence", 2.5), ("apt1", 3.0), ("wav", 2.5), ("audio", 2.0),
        ("spectrogram", 3.0), ("usb", 2.0), ("dump", 2.0), ("forensic", 3.0),
        ("sqlite", 2.0), ("keepass", 3.5), ("kdbx", 3.5), ("domain controller", 3.5),
        ("active directory", 3.5), ("evtx", 3.5), ("ntds", 3.5), ("kerberos", 3.0),
    ),
    "web": (
        ("http://", 2.5), ("https://", 2.5), ("website", 3.0), ("webapp", 3.0),
        ("web", 2.0), ("sql", 2.5), ("sqli", 3.5), ("xss", 3.5), ("ssti", 3.5),
        ("ssrf", 3.5), ("jwt", 3.0), ("cookie", 2.5), ("session", 2.0),
        ("flask", 2.5), ("php", 2.5), ("login", 2.0), ("admin", 1.5),
        ("upload", 2.0), ("lfi", 3.5), ("path traversal", 3.0), ("html", 2.0),
    ),
    "rev": (
        ("reverse", 3.0), ("reversing", 3.0), ("decompile", 3.0), ("ghidra", 3.0),
        ("disassemble", 3.0), ("keygen", 3.0), ("crackme", 3.0), ("obfuscat", 2.5),
        ("bytecode", 3.0), ("wasm", 3.0), ("apk", 3.0), ("android", 2.5),
        (".pyc", 3.0), ("pyinstaller", 3.0), ("flag checker", 3.0), ("assembly", 2.5),
    ),
    "pwn": (
        ("buffer overflow", 3.5), ("bof", 3.5), ("rop", 3.5), ("shellcode", 3.5),
        ("format string", 3.5), ("canary", 3.0), ("aslr", 3.0), ("nx", 2.5),
        ("heap", 3.0), ("tcache", 3.5), ("uaf", 3.5), ("use-after-free", 3.5),
        ("libc", 3.0), ("pwntools", 3.0), ("nc ", 2.0), ("pwn", 3.5),
        ("exploit", 2.5), ("overflow", 2.5), ("segfault", 2.5),
        ("setresgid", 3.0), ("gets(", 3.0), ("strcpy(", 2.5), ("malloc(", 2.0),
        ("instancer", 2.0),
    ),
    "osint": (
        ("osint", 4.0), ("geolocation", 3.5), ("exif", 3.0), ("gps", 3.0),
        ("coordinates", 3.0), ("camera", 2.0), ("photo", 2.0), ("taken", 1.5),
        ("where was", 3.0), ("which city", 3.0), ("which airport", 3.5),
        ("flight", 2.5), ("took off", 2.5), ("social media", 3.0),
        ("username", 2.5), ("whois", 3.0), ("wayback", 3.0), ("domain", 2.0),
    ),
    "misc": (
        ("brainfuck", 3.5), ("esoteric", 3.0), ("qr", 3.0), ("barcode", 3.0),
        ("jail", 3.5), ("pyjail", 3.5), ("nsjail", 3.5), ("sandbox", 2.0),
        ("eval(", 2.0), ("exec(", 2.0), ("blacklist", 2.5), ("whitelist", 2.5),
        ("gdb", 2.5), ("calculator", 2.5), ("bash", 2.0), ("powershell", 2.5),
        ("nmap", 2.5), ("puzzle", 2.0), ("maze", 2.0), ("game", 2.0),
    ),
}


@dataclass(slots=True)
class ClassificationResult:
    """Predicted CTF category, scores, top-K candidates, and rationale signals."""

    primary_category: str
    scores: dict[str, float] = field(default_factory=dict)
    signals: list[str] = field(default_factory=list)
    top_categories: list[str] = field(default_factory=list)


def classify_challenge(
    text: str | None,
    artifacts: list[FileArtifact],
    url: str | None = None,
) -> ClassificationResult:
    """Classify a CTF challenge into a primary category using text and artifact signals."""
    scores: dict[str, float] = {cat: 0.0 for cat in _KEYWORD_WEIGHTS}
    signals: list[str] = []

    corpus = (text or "").lower()
    if corpus:
        for cat, rules in _KEYWORD_WEIGHTS.items():
            for kw, weight in rules:
                if len(kw) <= 3 and kw.isalpha():
                    hit = bool(re.search(rf"\b{re.escape(kw)}\b", corpus))
                else:
                    hit = kw in corpus
                if hit:
                    scores[cat] += weight
                    signals.append(f"kw:{kw}->{cat}")

    has_native_bin = any(
        any(tok in a.magic_type.lower() for tok in ("elf", "pe/", "mach-o"))
        for a in artifacts
    )
    has_c_src = any(a.path.suffix.lower() in {".c", ".cpp"} for a in artifacts)
    if url:
        low_url = url.lower()
        if low_url.startswith(("http://", "https://")):
            scores["web"] += 3.5
            scores["osint"] += 1.0
            signals.append("url->web")
        elif low_url.startswith(("tcp://", "nc://", "remote://")):
            if has_native_bin:
                scores["pwn"] += 2.0
                signals.append("remote_port+bin->pwn")
        else:
            scores["web"] += 2.0
            signals.append("url->web")

    has_non_media_code = any(
        a.path.suffix.lower() in {".py", ".sage", ".c", ".cpp", ".php", ".html", ".css", ".js", ".ts"}
        or a.path.name.lower() in {"dockerfile", "makefile", "nsjail.cfg"}
        or "elf" in a.magic_type.lower()
        for a in artifacts
    )

    seen_tags: dict[str, int] = {}

    def _add(cat: str, pts: float, tag: str) -> None:
        count = seen_tags.get(tag, 0)
        seen_tags[tag] = count + 1
        if count == 0:
            scores[cat] += pts
            signals.append(tag)
        elif count == 1:
            # Damp repeated same-extension/type artifacts so 5x .js or 3x .py don't dominate
            scores[cat] += min(0.5, pts * 0.25)

    for art in artifacts:
        m = art.magic_type.lower()
        sfx = art.path.suffix.lower()
        stem_low = art.path.stem.lower()
        is_text_like = "text" in m or "ascii" in m

        if any(t in m for t in ("pcap", "sqlite", "keepass", "disk/filesystem", "matroska", "mp4/", "avi video", "pdf document")):
            _add("forensics", 4.0, f"file:{art.magic_type}->forensics")
        elif any(t in m for t in ("png", "wav", "gif", "bmp", "mp3", "flac", "ogg", "beos resource")):
            _add("forensics", 3.5, f"file:{art.magic_type}->forensics")
        elif "jpeg" in m or "tiff" in m or "webp" in m:
            if has_non_media_code:
                _add("forensics", 1.5, f"file:{art.magic_type}->forensics")
                _add("osint", 1.0, f"file:{art.magic_type}->osint")
            else:
                _add("forensics", 3.0, f"file:{art.magic_type}->forensics")
                _add("osint", 2.0, f"file:{art.magic_type}->osint")
        elif "intel hex" in m:
            _add("rev", 4.0, "file:intel_hex->rev")
        elif "elf" in m or "pe/" in m or "mach-o" in m:
            _add("rev", 3.0, f"file:{art.magic_type}->rev")
            _add("pwn", 2.5, f"file:{art.magic_type}->pwn")
        elif any(t in m for t in ("python bytecode", "java .class", "webassembly", "android dex", "lua", "hermes", "godot")):
            _add("rev", 4.0, f"file:{art.magic_type}->rev")
        elif sfx in {".apk", ".jar", ".class", ".dex", ".java", ".s", ".asm", ".pyc", ".wasm", ".luac", ".pck", ".v", ".sv", ".vhd", ".vhdl"}:
            _add("rev", 4.0 if sfx in {".v", ".sv", ".vhd", ".vhdl"} else 3.5, f"ext:{sfx}->rev")
        elif sfx in {".php", ".js", ".ts", ".jsx", ".tsx", ".css", ".scss"}:
            _add("web", 3.0, f"ext:{sfx}->web")
        elif sfx in {".html", ".htm"}:
            _add("web", 1.5, f"ext:{sfx}->web")
        elif sfx in {".c", ".cpp", ".h"}:
            if any(tok in stem_low for tok in ("lfsr", "cipher", "caesar", "crypto", "biginteger")):
                _add("crypto", 3.5, f"stem:{stem_low}->crypto")
            else:
                _add("pwn", 3.0 if has_native_bin else 2.5, f"ext:{sfx}->pwn")
                _add("rev", 1.5, f"ext:{sfx}->rev")
        elif sfx == ".sage":
            _add("crypto", 4.0, "ext:.sage->crypto")
        elif sfx == ".py":
            _add("crypto", 2.0, "ext:.py->crypto")
            _add("web", 1.0, "ext:.py->web")
        elif sfx in {".eml"}:
            _add("osint", 3.5, "ext:.eml->osint")

        if any(tok in art.path.name.lower() for tok in ("libc.so", "ld-2.", "ld-linux")) or art.path.name == ".init":
            _add("pwn", 3.5, "pwn_env_bundle->pwn")

        if sfx in {".pcap", ".pcapng", ".cap", ".img", ".dd", ".raw", ".vmdk", ".mem", ".vmem", ".dmp", ".rdef"}:
            _add("forensics", 3.5, f"ext:{sfx}->forensics")
        elif not is_text_like and sfx in {".mp4", ".avi", ".mkv", ".mov", ".pdf"}:
            _add("forensics", 3.5, f"media:{sfx}->forensics")
        elif not is_text_like and m == "binary/unknown data" and sfx and sfx not in {".bin", ".dat", ".enc", ".stfu"}:
            _add("rev", 2.5, f"custom_bin:{sfx}->rev")
        elif is_text_like and art.strings_preview and re.fullmatch(r"[A-Za-z0-9+/=_-]{32,}", art.strings_preview[0]):
            _add("crypto", 3.5, "b64_text->crypto")

        if any(tok in stem_low for tok in ("lfsr", "cipher", "caesar", "rsa", "aes", "ecdsa", "elgamal")):
            _add("crypto", 2.5, f"name:{stem_low}->crypto")
        if any(tok in stem_low for tok in ("obfusc", "deobfusc", "crackme")):
            _add("rev", 3.0, f"name:{stem_low}->rev")
        if "nsjail" in art.path.name.lower() or "jail" in art.path.name.lower():
            if has_native_bin or (has_c_src and "nsjail" in art.path.name.lower()):
                _add("pwn", 3.5, "nsjail+bin_or_c->pwn")
            else:
                _add("misc", 4.0, "name:jail->misc")
        if ".exe." in art.path.name.lower() or sfx == ".exe":
            _add("rev", 3.5, "ext:.exe->rev")

        if "archive_error" in art.metadata:
            scores["forensics"] += 4.0
            signals.append("archive_error->forensics")

        archive_entries = (
            list(art.metadata.get("zip_entries", []))
            + list(art.metadata.get("tar_entries", []))
            + list(art.metadata.get("zip_raw_entries", []))
        )
        if archive_entries:
            entry_names = [str(e.get("name", "")).lower() for e in archive_entries]
            if any(
                n.endswith((".img", ".dd", ".raw", ".vmdk", ".pcap", ".pcapng", ".mem", ".vmem"))
                or "/hooks/" in n
                or "/.git/" in n
                or n.startswith(".git/")
                for n in entry_names
            ):
                scores["forensics"] += 4.5
                signals.append("archive_entries->forensics")
            elif any(
                n.endswith((".php", ".html", ".htm", ".tpl", ".jinja", ".ejs", ".js", ".tsx", ".jsx", "dockerfile", "package.json"))
                or "templates/" in n
                for n in entry_names
            ):
                scores["web"] += 4.0
                signals.append("archive_entries->web")
            elif any(n.endswith((".dex", ".class")) or n == "androidmanifest.xml" for n in entry_names):
                scores["rev"] += 4.5
                signals.append("archive_entries->rev")
            elif any(n.endswith(".sage") for n in entry_names) or (
                any(n.endswith(".py") for n in entry_names) and any("output" in n or "cipher" in n or "gcm" in n for n in entry_names)
            ):
                scores["crypto"] += 4.5
                signals.append("archive_entries->crypto")

    ranked = sorted(scores.items(), key=lambda item: item[1], reverse=True)
    primary = ranked[0][0] if ranked and ranked[0][1] > 0 else "misc"
    top_cats = [primary]
    for cat, val in ranked:
        if cat not in top_cats and val > 0:
            top_cats.append(cat)
        if len(top_cats) >= 3:
            break
    for fallback in ("misc", "forensics", "crypto", "rev"):
        if len(top_cats) >= 3:
            break
        if fallback not in top_cats:
            top_cats.append(fallback)
    return ClassificationResult(
        primary_category=primary,
        scores={k: round(v, 2) for k, v in ranked if v > 0},
        signals=signals[:15],
        top_categories=top_cats,
    )
