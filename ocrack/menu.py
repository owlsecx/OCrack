from __future__ import annotations

import os
import sys
import time
import traceback
from typing import List

from . import deps_compat
from .deps_compat import BCRYPT_AVAILABLE, READLINE_AVAILABLE
from .theme import C, c, cprint
from .logging_ import LOG
from .ui import (
    banner,
    clear,
    disclaimer,
    hline,
    pause,
    print_header,
    prompt,
    row,
    section,
)
from .strength import analyze_password
from .mutation import mutate
from .wordlist import BUILTIN_WORDS, find_wordlists, load_wordlist
from .report import CrackResult, REPORT
from .modules import (
    _export_prompt,
    module_batch,
    module_benchmark,
    module_brute,
    module_combinator,
    module_dict,
    module_extract_hashes,
    module_generator,
    module_hybrid,
    module_identify,
    module_markov,
    module_mask,
    module_mutator,
    module_strength,
    module_wordlist_tools,
    show_help,
)
from .autocrack import module_auto
from .potfile import show_potfile

# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  MAIN MENU                                                                   ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

# ────────────────────────────────────────────────────────────────────
#  MODULE 15 : Unix Crypt Cracker
# ────────────────────────────────────────────────────────────────────
def _identify_crypt(h: str) -> str:
    if h.startswith(("$2a$", "$2b$", "$2y$")):
        return "bcrypt"
    if h.startswith("$6$"):
        return "sha512crypt"
    if h.startswith("$5$"):
        return "sha256crypt"
    if h.startswith("$1$"):
        return "md5crypt"
    if h.startswith("$y$"):
        return "yescrypt"
    if h.startswith("$7$"):
        return "scrypt"
    if len(h) == 13 and "$" not in h:
        return "descrypt"
    return "unknown"


def _crypt_verifier(h: str, scheme: str):
    """Return a callable(word)->bool that checks a candidate against hash h,
    or None if this system cannot verify the scheme."""
    if scheme == "bcrypt":
        if not BCRYPT_AVAILABLE:
            return None
        hb = h.encode()
        return lambda w: deps_compat._bcrypt.checkpw(w.encode("utf-8", "replace"), hb)
    try:
        import crypt as _crypt_mod
    except ImportError:
        return None
    # crypt.crypt(word, full_hash) re-derives using the embedded salt/params.
    try:
        if _crypt_mod.crypt("owlsec-probe", h) is None:
            return None
    except Exception:
        return None
    return lambda w: _crypt_mod.crypt(w, h) == h


def module_unix_crypt():
    print_header("Unix Crypt Cracker",
                 "Crack /etc/shadow-style hashes: md5crypt $1$ · sha256 $5$ · sha512 $6$ · bcrypt · DES")
    disclaimer()

    hash_val = prompt("Target crypt hash").strip()
    if not hash_val:
        return

    scheme = _identify_crypt(hash_val)
    row("Scheme", scheme)
    if scheme == "unknown":
        LOG.error("Could not recognise this crypt scheme.")
        return

    verify = _crypt_verifier(hash_val, scheme)
    if verify is None:
        if scheme == "bcrypt":
            LOG.error("bcrypt verification needs the 'bcrypt' module, which is not installed.")
        else:
            LOG.error("This system's crypt(3) cannot verify the detected scheme.")
        return

    found_wl = find_wordlists()
    if found_wl:
        LOG.info("Found wordlists on system:")
        for i, wp in enumerate(found_wl[:5], 1):
            cprint(f"    [{i}] {wp}")

    wl_path = prompt("Wordlist file (Enter = built-in)").strip().strip('"')
    wordlist: List[str] = list(BUILTIN_WORDS)
    if wl_path and os.path.isfile(wl_path):
        custom = load_wordlist(wl_path)
        wordlist = list(dict.fromkeys(wordlist + custom))
        LOG.info(f"Loaded {len(custom):,} words from {wl_path}")

    if prompt("Apply basic mutations? [Y/N]", "N").strip().upper() == "Y":
        extra: List[str] = []
        for w in wordlist[:500]:
            extra.extend(mutate(w, level=1))
        wordlist = list(dict.fromkeys(wordlist + extra))

    section(f"Cracking [{scheme}]")
    row("Wordlist size", f"{len(wordlist):,}")
    if scheme in ("bcrypt", "sha512crypt", "yescrypt", "scrypt"):
        LOG.warn("This scheme is deliberately slow; large wordlists will take time.")
    cprint()

    t0 = time.time()
    cracked = None
    tried = 0
    for w in wordlist:
        tried += 1
        try:
            if verify(w):
                cracked = w
                break
        except Exception:
            continue
    elapsed = round(time.time() - t0, 3)

    section("Result")
    row("Tried", f"{tried:,} passwords")
    row("Time",  f"{elapsed}s")
    row("Speed", f"{int(tried / max(elapsed, 0.001)):,}/s")
    found = {}
    if cracked is not None:
        row("Status",    "CRACKED !", val_color=C.RED + C.BOLD)
        row("Plaintext", cracked,     val_color=C.RED + C.BOLD)
        row("Scheme",    scheme.upper())
        strength = analyze_password(cracked)
        row("Pw Score", f"{strength.score}/100  [{strength.label}]", val_color=C.YELLOW)
        found = {hash_val: {"plaintext": cracked, "algo": scheme}}
    else:
        row("Status", "Not found in wordlist", val_color=C.GREEN)

    cprint()
    REPORT.add(CrackResult(
        module="unix_crypt", target=hash_val, found=found,
        tried=tried, elapsed=elapsed,
        metadata={"scheme": scheme, "wordlist": wl_path},
    ))
    _export_prompt()


MENU_ITEMS = [
    ("1",  "Hash Identifier",        "Detect hash type automatically",                module_identify),
    ("2",  "Dictionary Attack",      "Wordlist + mutation rules",                      module_dict),
    ("3",  "Brute Force",            "Exhaustive charset-based search",                module_brute),
    ("4",  "Mask Attack",            "Hashcat-compatible mask patterns",               module_mask),
    ("5",  "Rule Mutator",           "Generate mutated wordlist from file",            module_mutator),
    ("6",  "Hash Generator",         "All hash types for input text",                  module_generator),
    ("7",  "Batch Crack",            "Crack multiple hashes from file",                module_batch),
    ("8",  "Hybrid Attack",          "Wordlist + mask combined",                       module_hybrid),
    ("9",  "Markov Chain Attack",    "Statistical password generation",                module_markov),
    ("10", "Combinator Attack",      "Combine two wordlists",                          module_combinator),
    ("11", "Password Analyzer",      "Entropy & crack-time estimation",                module_strength),
    ("12", "Benchmark",              "Hash throughput per algorithm",                  module_benchmark),
    ("13", "Wordlist Tools",         "Sort, filter, merge wordlists",                  module_wordlist_tools),
    ("14", "Hash Extractor",         "Extract hashes from files",                      module_extract_hashes),
    ("15", "Unix Crypt Cracker",    "Crack $1$/$5$/$6$/bcrypt/DES shadow hashes",      module_unix_crypt),
    ("A",  "Auto-Crack",            "Smart multi-stage attack chain",                 module_auto),
    ("P",  "Potfile",               "Show cracked-hash cache",                        show_potfile),
]


def main_menu():
    if READLINE_AVAILABLE:
        deps_compat.readline.set_completer(lambda t, s: None)

    while True:
        clear()
        banner()
        disclaimer()

        col1 = MENU_ITEMS[:7]
        col2 = MENU_ITEMS[7:]

        cprint(c("  ATTACK MODULES", C.YELLOW + C.BOLD) +
               "  " * 18 + c("ANALYSIS & TOOLS", C.YELLOW + C.BOLD))
        hline()

        for i in range(max(len(col1), len(col2))):
            left  = col1[i] if i < len(col1) else None
            right = col2[i] if i < len(col2) else None
            left_str  = (c(f"[{left[0]:>2}]", C.GREEN) + "  " + c(left[1].ljust(22), C.WHITE) + c("─ " + left[2], C.DIM)[:28]) if left else ""
            right_str = (c(f"[{right[0]:>2}]", C.CYAN)  + "  " + c(right[1].ljust(22), C.WHITE) + c("─ " + right[2], C.DIM)[:28]) if right else ""
            cprint(f"  {left_str:<58}  {right_str}")

        hline()
        cprint(c("  [H]", C.YELLOW) + "  Help / Algorithms   " +
               c("  [E]", C.YELLOW) + f"  Export Session ({len(REPORT.results)} ops)   " +
               c("  [0]", C.RED) + "  Exit")
        hline()

        try:
            ch = input(c("\n  [»] Select: ", C.CYAN)).strip().upper()
        except EOFError:
            ch = "0"

        if ch == "0":
            LOG.close()
            cprint(c("\n  [✔] OCrack terminated. Stay ethical — owlsec.org\n", C.GREEN))
            sys.exit(0)
        elif ch == "H":
            clear(); banner(); show_help(); pause()
        elif ch == "E":
            if REPORT.results:
                _export_prompt()
            else:
                LOG.warn("No operations recorded yet.")
            pause()
        else:
            for num, name, _, fn in MENU_ITEMS:
                if ch == num:
                    try:
                        fn()
                    except KeyboardInterrupt:
                        cprint(c("\n  [!] Module interrupted.", C.YELLOW))
                    except Exception as e:
                        LOG.error(f"Module error: {e}")
                        if os.environ.get("OCRACK_DEBUG"):
                            traceback.print_exc()
                    pause()
                    break
            else:
                LOG.warn("Invalid choice. Press H for help.")
                time.sleep(0.8)


