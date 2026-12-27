from __future__ import annotations

import os
import string
from typing import Dict, List, Optional, Set

from .theme import C
from .ui import confirm, print_header, prompt, row, section
from .logging_ import LOG
from .hashing import identify_hash
from .wordlist import BUILTIN_WORDS, find_wordlists, load_wordlist
from .mask import mask_count
from .mutation import mutate, rule_apply
from .report import CrackResult, REPORT
from .session import _cracker_brute, _cracker_dict, _cracker_mask

# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  RULE FILES  (hashcat/john-style named rules — v2.0)                        ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

def load_rules(path: str) -> List[str]:
    """Load named mutation rules from a file (one per line, '#' = comment)."""
    rules: List[str] = []
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    rules.append(line)
    except OSError as e:
        LOG.error(f"Cannot read rules file: {e}")
    return rules


def expand_with_rules(words: List[str], rules: List[str], cap: int = 0) -> List[str]:
    """Expand a wordlist by applying every rule to every word (deduplicated)."""
    if not rules:
        return list(words)
    out: List[str] = []
    seen: Set[str] = set()
    for w in words:
        for variant in [w] + rule_apply(w, rules):
            if variant not in seen:
                seen.add(variant)
                out.append(variant)
                if cap and len(out) >= cap:
                    return out
    return out


# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  AUTO-CRACK  (smart multi-stage attack chain — v2.0)                        ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

AUTO_MASKS: List[str] = [
    "?d?d?d?d",
    "?d?d?d?d?d?d",
    "?l?l?l?l",
    "?l?l?l?l?d?d",
    "?u?l?l?l?d?d",
    "?l?l?l?l?l?l",
    "?d?d?d?d?d?d?d?d",
]


def auto_crack(hash_val: str, extra_wordlists: Optional[List[str]] = None,
               rules: Optional[List[str]] = None, deep: bool = False) -> Optional[Dict]:
    """Smart attack chain: potfile -> dictionary -> mutation -> masks -> short brute."""
    from .potfile import potfile_lookup  # local import avoids any import cycle

    hash_val = hash_val.strip()
    label, algos = identify_hash(hash_val)
    section("Auto-Crack")
    row("Hash", hash_val[:56])
    row("Type", label, val_color=C.GREEN)
    if algos:
        row("Algos", ", ".join(algos[:6]))

    # Stage 0 — potfile cache
    plain = potfile_lookup(hash_val)
    if plain is not None:
        LOG.ok(f"Found in potfile: {plain}")
        return {"plaintext": plain, "algo": "potfile", "stage": "potfile"}

    # Stage 1 — dictionary (built-ins + discovered system wordlists)
    LOG.info("Stage 1/4 — dictionary (built-ins + system wordlists)...")
    wl = list(BUILTIN_WORDS)
    for p in (extra_wordlists or []):
        if os.path.isfile(p):
            wl = list(dict.fromkeys(wl + load_wordlist(p, limit=200000)))
    found, _, _ = _cracker_dict.crack([hash_val], wl, progress=True)
    if found:
        info = next(iter(found.values()))
        LOG.ok(f"Cracked (dictionary): {info['plaintext']}")
        return {**info, "stage": "dictionary"}

    # Stage 2 — mutation / rules
    LOG.info("Stage 2/4 — mutation rules...")
    base = wl if deep else wl[:2000]
    if rules:
        mutated = expand_with_rules(base, rules, cap=300000)
    else:
        mutated = []
        for w in base:
            mutated.extend(mutate(w, level=2))
        mutated = list(dict.fromkeys(mutated))
    found, _, _ = _cracker_dict.crack([hash_val], mutated, progress=True)
    if found:
        info = next(iter(found.values()))
        LOG.ok(f"Cracked (mutation): {info['plaintext']}")
        return {**info, "stage": "mutation"}

    # Stage 3 — common masks
    LOG.info("Stage 3/4 — common masks...")
    budget = 50_000_000 if deep else 5_000_000
    for m in AUTO_MASKS:
        if mask_count(m) > budget:
            continue
        res, _, _ = _cracker_mask.crack(hash_val, m)
        if res:
            LOG.ok(f"Cracked (mask {m}): {res['plaintext']}")
            return {**res, "stage": f"mask {m}"}

    # Stage 4 — short brute force
    LOG.info("Stage 4/4 — short brute force...")
    cs = string.ascii_lowercase + string.digits
    res, _, _ = _cracker_brute.crack(hash_val, cs, max_len=(5 if deep else 4), min_len=1)
    if res:
        LOG.ok(f"Cracked (brute): {res['plaintext']}")
        return {**res, "stage": "brute"}

    LOG.warn("Auto-crack exhausted all stages — not found.")
    return None


def module_auto():
    """Interactive wrapper for the auto-crack chain."""
    print_header("Auto-Crack", "Smart multi-stage attack")
    h = prompt("Target hash").strip()
    if not h:
        LOG.warn("No hash provided.")
        return
    wls = find_wordlists()
    if wls:
        LOG.info(f"Discovered {len(wls)} system wordlist(s).")
    deep = confirm("Deep mode (slower, larger search space)?")
    res = auto_crack(h, extra_wordlists=wls, deep=deep)
    REPORT.add(CrackResult(module="auto", target=h,
                           found={h: res} if res else {},
                           metadata={"stage": res.get("stage") if res else None}))
