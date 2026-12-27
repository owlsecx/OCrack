from __future__ import annotations

import argparse
import os
import string
import textwrap
from typing import List

from .theme import C, c, cprint
from .logging_ import LOG
from .ui import banner
from .hashing import generate_all_hashes, identify_hash
from .mutation import mutate
from .wordlist import BUILTIN_WORDS, find_wordlists, load_wordlist
from .report import CrackResult, REPORT
from .session import _cracker_dict, _cracker_mask
from .autocrack import auto_crack, expand_with_rules, load_rules
from .potfile import potfile_lookup, potfile_precheck, set_potfile, show_potfile
from .menu import main_menu
from . import signals  # noqa: F401  (registers signal handlers at import)

# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  CLI ENTRY POINT                                                             ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

def build_argparser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ocrack",
        description="OCrack v2.0.0 — Professional Hash & Password Cracker — owlsec.org",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""
        Examples:
          ocrack -i 5f4dcc3b5aa765d61d8327deb882cf99
          ocrack -H 5f4dcc3b5aa765d61d8327deb882cf99 -w rockyou.txt -m
          ocrack -g "P@ssword123"
          ocrack -b hashes.txt -w rockyou.txt -t 8 -o report.json
          ocrack -M 5f4dcc3b5aa765d61d8327deb882cf99 --mask "?l?l?l?l?d?d"
        """)
    )
    p.add_argument("-H", "--hash",    metavar="HASH",  help="Target hash to crack")
    p.add_argument("-w", "--wordlist",metavar="FILE",  help="Wordlist file")
    p.add_argument("-m", "--mutate",  action="store_true", help="Apply mutation rules to wordlist")
    p.add_argument("-b", "--batch",   metavar="FILE",  help="File with multiple hashes")
    p.add_argument("-g", "--gen",     metavar="TEXT",  help="Generate all hash types for TEXT")
    p.add_argument("-i", "--identify",metavar="HASH",  help="Identify hash type")
    p.add_argument("-M", "--mask",    metavar="MASK",  help="Mask attack (use with -H)")
    p.add_argument("-o", "--output",  metavar="FILE",  help="Save JSON report to FILE")
    p.add_argument("-t", "--threads", metavar="N",     type=int, default=4, help="Threads (default: 4)")
    p.add_argument("--log",           metavar="FILE",  help="Write log to FILE")
    p.add_argument("--min-len",       metavar="N",     type=int, default=1, help="Brute force min length")
    p.add_argument("--max-len",       metavar="N",     type=int, default=6, help="Brute force max length")
    p.add_argument("--charset",       metavar="CHARS", default=string.ascii_lowercase + string.digits,
                                      help="Brute force charset")
    p.add_argument("-A", "--auto",    metavar="HASH",  help="Auto-crack: smart multi-stage attack")
    p.add_argument("--rules",         metavar="FILE",  help="Apply a rules file to the wordlist")
    p.add_argument("--deep",          action="store_true", help="Auto-crack deep mode (larger search)")
    p.add_argument("--show",          action="store_true", help="Show cracked hashes from the potfile")
    p.add_argument("--potfile",       metavar="FILE",  help="Use a custom potfile path")
    p.add_argument("--no-potfile",    action="store_true", help="Disable potfile read/write")
    p.add_argument("--no-color",      action="store_true", help="Disable colors")
    p.add_argument("--version",       action="version", version="OCrack v2.0.0 — owlsec.org")
    return p


def main():
    p    = build_argparser()
    args = p.parse_args()

    if args.no_color:
        # Monkey-patch colors off
        for attr in dir(C):
            if not attr.startswith("_") and isinstance(getattr(C, attr), str):
                setattr(C, attr, "")

    if args.log:
        LOG.set_logfile(args.log)

    if args.no_potfile:
        set_potfile(enabled=False)
    if args.potfile:
        set_potfile(path=args.potfile)

    _cracker_dict.threads = args.threads
    ran = False

    # ── Show potfile
    if args.show:
        show_potfile()
        ran = True

    # ── Auto-crack
    if args.auto:
        banner()
        rules = load_rules(args.rules) if args.rules else None
        wls = find_wordlists()
        if args.wordlist and os.path.isfile(args.wordlist):
            wls = [args.wordlist] + wls
        res = auto_crack(args.auto, extra_wordlists=wls, rules=rules, deep=args.deep)
        if args.output:
            REPORT.add(CrackResult(module="auto", target=args.auto,
                                   found={args.auto: res} if res else {},
                                   metadata={"stage": res.get("stage") if res else None}))
            REPORT.export_json(args.output)
        ran = True

    # ── Identify
    if args.identify:
        label, algos = identify_hash(args.identify)
        cprint(c("  Hash  : ", C.CYAN) + args.identify[:64])
        cprint(c("  Type  : ", C.CYAN) + c(label, C.GREEN))
        if algos:
            cprint(c("  Algos : ", C.CYAN) + ", ".join(algos))
        ran = True

    # ── Generate
    if args.gen:
        hashes = generate_all_hashes(args.gen)
        for algo, h in hashes.items():
            cprint(c(algo.ljust(14), C.CYAN) + h)
        if args.output:
            REPORT.add(CrackResult(module="generator", metadata={"input": args.gen, "hashes": hashes}))
            REPORT.export_json(args.output)
        ran = True

    # ── Mask attack
    if args.hash and args.mask:
        banner()
        label, _ = identify_hash(args.hash)
        LOG.info(f"Mask attack on {label}")
        found, tried, elapsed = _cracker_mask.crack(args.hash, args.mask)
        if found:
            LOG.crack(args.hash, found["plaintext"], found["algo"])
        else:
            LOG.warn("Not found.")
        if args.output:
            REPORT.add(CrackResult(module="mask", target=args.hash, found={args.hash: found} if found else {}, tried=tried, elapsed=elapsed))
            REPORT.export_json(args.output)
        ran = True

    # ── Dictionary crack
    elif args.hash:
        banner()
        cached = potfile_lookup(args.hash)
        if cached is not None:
            LOG.ok(f"Found in potfile: {cached}")
        else:
            wl: List[str] = list(BUILTIN_WORDS)
            if args.wordlist and os.path.isfile(args.wordlist):
                wl = list(dict.fromkeys(wl + load_wordlist(args.wordlist)))
            if args.rules:
                wl = expand_with_rules(wl, load_rules(args.rules), cap=500000)
            elif args.mutate:
                mutated: List[str] = []
                for w in wl[:500]:
                    mutated.extend(mutate(w, level=2))
                wl = list(dict.fromkeys(wl + mutated))
            LOG.info(f"Cracking with {len(wl):,} words, {args.threads} threads")
            found, tried, elapsed = _cracker_dict.crack([args.hash], wl, progress=True)
            if found:
                for h, info in found.items():
                    LOG.crack(h, info["plaintext"], info["algo"])
            else:
                LOG.warn("Not found in wordlist.")
            if args.output:
                REPORT.add(CrackResult(module="dict", target=args.hash, found=found, tried=tried, elapsed=elapsed))
                REPORT.export_json(args.output)
        ran = True

    # ── Batch
    if args.batch:
        banner()
        hashes: List[str] = []
        with open(args.batch, errors="ignore") as f:
            hashes = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        total_h = len(hashes)
        cached, hashes = potfile_precheck(hashes)
        for h, info in cached.items():
            LOG.ok(f"[potfile] {h[:40]} => {info['plaintext']}")
        wl = list(BUILTIN_WORDS)
        if args.wordlist and os.path.isfile(args.wordlist):
            wl = list(dict.fromkeys(wl + load_wordlist(args.wordlist)))
        if args.rules:
            wl = expand_with_rules(wl, load_rules(args.rules), cap=500000)
        elif args.mutate:
            mutated = []
            for w in wl[:300]:
                mutated.extend(mutate(w, level=2))
            wl = list(dict.fromkeys(wl + mutated))
        LOG.info(f"Batch: {len(hashes)} hashes | {len(wl):,} words | {args.threads} threads")
        found, tried, elapsed = _cracker_dict.crack(hashes, wl, progress=True) if hashes else ({}, 0, 0.0)
        for h, info in found.items():
            LOG.crack(h, info["plaintext"], info["algo"])
        found.update(cached)
        LOG.ok(f"Cracked {len(found)}/{total_h} in {elapsed}s")
        if args.output:
            REPORT.add(CrackResult(module="batch", found=found, tried=tried, elapsed=elapsed))
            REPORT.export_json(args.output)
        ran = True

    if not ran:
        try:
            main_menu()
        except KeyboardInterrupt:
            cprint(c("\n\n  [✔] OCrack stopped. — owlsec.org\n", C.YELLOW))


