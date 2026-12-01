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
from .wordlist import BUILTIN_WORDS, load_wordlist
from .report import CrackResult, REPORT
from .session import _cracker_dict, _cracker_mask
from .menu import main_menu
from . import signals  # noqa: F401  (registers signal handlers at import)

# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  CLI ENTRY POINT                                                             ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

def build_argparser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ocrack",
        description="OCrack v1.0 — Professional Hash & Password Cracker — owlsec.org",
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
    p.add_argument("--no-color",      action="store_true", help="Disable colors")
    p.add_argument("--version",       action="version", version="OCrack v1.0 — owlsec.org")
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

    _cracker_dict.threads = args.threads
    ran = False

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
        wl: List[str] = list(BUILTIN_WORDS)
        if args.wordlist and os.path.isfile(args.wordlist):
            wl = list(dict.fromkeys(wl + load_wordlist(args.wordlist)))
        if args.mutate:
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
        wl = list(BUILTIN_WORDS)
        if args.wordlist and os.path.isfile(args.wordlist):
            wl = list(dict.fromkeys(wl + load_wordlist(args.wordlist)))
        if args.mutate:
            mutated = []
            for w in wl[:300]:
                mutated.extend(mutate(w, level=2))
            wl = list(dict.fromkeys(wl + mutated))
        LOG.info(f"Batch: {len(hashes)} hashes | {len(wl):,} words | {args.threads} threads")
        found, tried, elapsed = _cracker_dict.crack(hashes, wl, progress=True)
        for h, info in found.items():
            LOG.crack(h, info["plaintext"], info["algo"])
        LOG.ok(f"Cracked {len(found)}/{len(hashes)} in {elapsed}s")
        if args.output:
            REPORT.add(CrackResult(module="batch", found=found, tried=tried, elapsed=elapsed))
            REPORT.export_json(args.output)
        ran = True

    if not ran:
        try:
            main_menu()
        except KeyboardInterrupt:
            cprint(c("\n\n  [✔] OCrack stopped. — owlsec.org\n", C.YELLOW))


