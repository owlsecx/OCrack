from __future__ import annotations

import math
import os
import re
import string
import time
from collections import Counter
from typing import List

from .theme import C, _term_width, c, cprint
from .logging_ import LOG
from .ui import confirm, disclaimer, hline, print_header, prompt, row, section
from .hashing import compute_hash, generate_all_hashes, identify_hash
from .strength import analyze_password
from .mutation import mutate
from .mask import mask_count
from .markov import MarkovChain
from .wordlist import BUILTIN_WORDS, find_wordlists, load_wordlist
from .report import CrackResult, REPORT
from .session import (
    _cracker_brute,
    _cracker_combinator,
    _cracker_dict,
    _cracker_hybrid,
    _cracker_mask,
)

# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  MODULES                                                                     ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

# ────────────────────────────────────────────────────────────────────
#  MODULE 1 : Hash Identifier
# ────────────────────────────────────────────────────────────────────
def module_identify():
    print_header("Hash Identifier", "Auto-detect hash algorithm from pattern")
    LOG.info("Enter hashes one per line. Empty line to finish.")
    cprint()
    hashes: List[str] = []
    while True:
        h = input(c("  [»] Hash: ", C.CYAN)).strip()
        if not h:
            break
        hashes.append(h)

    if not hashes:
        LOG.warn("No hashes entered.")
        return

    section("Analysis Results")
    hline()
    header = ("  " + c("│", C.YELLOW) + "  " +
              c("HASH".ljust(38), C.DIM + C.BOLD) +
              c("LEN".ljust(5), C.DIM + C.BOLD) +
              c("DETECTED TYPE", C.DIM + C.BOLD))
    cprint(header)
    hline()

    for h in hashes:
        label, algos = identify_hash(h)
        clr = C.RED if label == "Unknown" else C.GREEN
        display = h[:36] + "..." if len(h) > 36 else h
        cprint("  " + c("│", C.YELLOW) + "  " +
               c(display.ljust(38), C.DIM) +
               c(str(len(h)).ljust(5), C.DIM) +
               c(label, clr))
        if algos:
            cprint("  " + c("│", C.YELLOW) + "      " +
                   c("→ Crack with: " + ", ".join(algos), C.GREY))
    hline()

    # Entropy analysis on hash
    cprint()
    section("Hash Entropy")
    for h in hashes:
        ent = len(h) * math.log2(16) if re.match(r'^[a-f0-9]+$', h, re.I) else len(h) * math.log2(95)
        cprint("  " + c("│", C.YELLOW) + "  " +
               c(h[:32] + "...", C.DIM) + "  " +
               c(f"{ent:.0f} bits", C.CYAN))


# ────────────────────────────────────────────────────────────────────
#  MODULE 2 : Dictionary Attack
# ────────────────────────────────────────────────────────────────────
def module_dict():
    print_header("Dictionary Attack", "Wordlist + mutation rules")
    disclaimer()

    hash_val = prompt("Target hash").strip()
    if not hash_val:
        return
    label, algos = identify_hash(hash_val)
    row("Detected type", label)
    row("Crackable with", ", ".join(algos) if algos else "auto-detect")

    # Auto-suggest wordlists
    found_wl = find_wordlists()
    if found_wl:
        LOG.info("Found wordlists on system:")
        for i, p in enumerate(found_wl[:5], 1):
            cprint(f"    [{i}] {p}")

    wl_path = prompt("Wordlist file (Enter = built-in)").strip().strip('"')
    mut_level = prompt("Mutation level [0=none, 1=basic, 2=extended, 3=full]", "1").strip()
    mut_level = int(mut_level) if mut_level.isdigit() else 1
    threads = prompt("Threads", "4").strip()
    threads = int(threads) if threads.isdigit() else 4
    _cracker_dict.threads = threads

    # Build wordlist
    wordlist: List[str] = list(BUILTIN_WORDS)
    if wl_path and os.path.isfile(wl_path):
        custom = load_wordlist(wl_path)
        wordlist = list(dict.fromkeys(wordlist + custom))
        LOG.info(f"Loaded {len(custom):,} words from {wl_path}")

    if mut_level > 0:
        LOG.info(f"Generating mutations (level {mut_level})...")
        mutated: List[str] = []
        limit = {1: 200, 2: 500, 3: 1000}.get(mut_level, 200)
        for w in wordlist[:limit]:
            mutated.extend(mutate(w, level=mut_level))
        wordlist = list(dict.fromkeys(wordlist + mutated))
        LOG.info(f"Total wordlist size: {len(wordlist):,}")

    section(f"Cracking [{label}]")
    row("Wordlist size", f"{len(wordlist):,}")
    row("Threads",       str(threads))
    cprint()

    found, tried, elapsed = _cracker_dict.crack([hash_val], wordlist, progress=True)

    section("Result")
    row("Tried",   f"{tried:,} passwords")
    row("Time",    f"{elapsed}s")
    row("Speed",   f"{int(tried/max(elapsed,0.001)):,}/s")
    if found:
        for h, info in found.items():
            row("Status",    "CRACKED !", val_color=C.RED + C.BOLD)
            row("Plaintext", info["plaintext"], val_color=C.RED + C.BOLD)
            row("Algorithm", info["algo"].upper())
            # Strength analysis of cracked password
            strength = analyze_password(info["plaintext"])
            row("Pw Score",  f"{strength.score}/100  [{strength.label}]", val_color=C.YELLOW)
    else:
        row("Status", "Not found in wordlist", val_color=C.GREEN)

    cprint()
    REPORT.add(CrackResult(
        module="dictionary", target=hash_val, found=found,
        tried=tried, elapsed=elapsed,
        metadata={"wordlist": wl_path, "mutations": mut_level}
    ))
    _export_prompt()


# ────────────────────────────────────────────────────────────────────
#  MODULE 3 : Brute Force
# ────────────────────────────────────────────────────────────────────
def module_brute():
    print_header("Brute Force Attack", "Exhaustive charset-based search")
    disclaimer()

    hash_val = prompt("Target hash").strip()
    if not hash_val:
        return
    label, _ = identify_hash(hash_val)
    row("Detected type", label)

    cprint()
    cprint(c("  Charset presets:", C.YELLOW + C.BOLD))
    presets = [
        ("1", "Digits only (0-9)",                  string.digits),
        ("2", "Lowercase (a-z)",                     string.ascii_lowercase),
        ("3", "Uppercase (A-Z)",                     string.ascii_uppercase),
        ("4", "Alpha (a-z, A-Z)",                    string.ascii_letters),
        ("5", "Alphanum (a-z, A-Z, 0-9)",            string.ascii_letters + string.digits),
        ("6", "Mixed (a-z, 0-9)",                    string.ascii_lowercase + string.digits),
        ("7", "Full printable (all ASCII)",          string.ascii_letters + string.digits + string.punctuation),
        ("8", "Hex (0-9, a-f)",                      "0123456789abcdef"),
        ("9", "Custom charset",                      ""),
    ]
    for num, desc, _ in presets:
        cprint("  " + c(f"[{num}]", C.CYAN) + "  " + desc)

    cprint()
    choice = prompt("Charset").strip()
    charset = string.ascii_lowercase + string.digits
    for num, _, cs in presets:
        if choice == num:
            charset = cs
            if num == "9":
                charset = prompt("Enter custom charset")
            break

    min_len = int(prompt("Min length", "1").strip() or "1")
    max_len = int(prompt("Max length", "6").strip() or "6")

    total = sum(len(set(charset)) ** l for l in range(min_len, max_len + 1))
    section("Brute Force Config")
    row("Charset",   f"{charset[:40]}{'...' if len(charset)>40 else ''}")
    row("Charset sz",str(len(set(charset))))
    row("Min len",   str(min_len))
    row("Max len",   str(max_len))
    row("Combos",    f"{total:,}")

    if total > 50_000_000:
        LOG.warn(f"Large search space ({total:,} combinations). This may take a long time.")
        if not confirm("Continue"):
            return

    cprint()
    found, tried, elapsed = _cracker_brute.crack(hash_val, charset, max_len, min_len)

    section("Result")
    row("Tried",  f"{tried:,}")
    row("Time",   f"{elapsed}s")
    row("Speed",  f"{int(tried/max(elapsed,0.001)):,}/s")
    if found:
        row("Status",    "CRACKED !", val_color=C.RED + C.BOLD)
        row("Plaintext", found["plaintext"], val_color=C.RED + C.BOLD)
        row("Algorithm", found["algo"].upper())
    else:
        row("Status", "Not found", val_color=C.GREEN)

    cprint()
    REPORT.add(CrackResult(
        module="brute_force", target=hash_val, found={hash_val: found} if found else {},
        tried=tried, elapsed=elapsed,
        metadata={"charset": charset, "min": min_len, "max": max_len}
    ))
    _export_prompt()


# ────────────────────────────────────────────────────────────────────
#  MODULE 4 : Mask Attack
# ────────────────────────────────────────────────────────────────────
def module_mask():
    print_header("Mask Attack", "Hashcat-compatible mask patterns")
    disclaimer()

    cprint(c("  Mask tokens:", C.YELLOW + C.BOLD))
    cprint("  " + c("?l", C.CYAN) + " = lowercase a-z   " +
           c("?u", C.CYAN) + " = uppercase A-Z   " +
           c("?d", C.CYAN) + " = digits 0-9")
    cprint("  " + c("?s", C.CYAN) + " = symbols          " +
           c("?a", C.CYAN) + " = all printable    " +
           c("?h", C.CYAN) + " = hex [0-9a-f]")
    cprint()
    cprint("  Examples:")
    cprint("  " + c("?u?l?l?l?d?d?d?d", C.WHITE) + "  →  Word1234 style")
    cprint("  " + c("?d?d?d?d?d?d", C.WHITE)      + "      →  6-digit PIN")
    cprint("  " + c("?l?l?l?l?l?l?d?s", C.WHITE)  + "  →  6 lower + digit + symbol")
    cprint()

    hash_val = prompt("Target hash").strip()
    if not hash_val:
        return
    label, _ = identify_hash(hash_val)
    row("Detected type", label)

    mask = prompt("Mask").strip()
    if not mask:
        LOG.error("No mask provided.")
        return

    total = mask_count(mask)
    row("Mask",   mask)
    row("Combos", f"{total:,}")

    if total > 100_000_000:
        LOG.warn(f"Very large mask space: {total:,}")
        if not confirm("Continue"):
            return

    cprint()
    found, tried, elapsed = _cracker_mask.crack(hash_val, mask)

    section("Result")
    row("Tried",  f"{tried:,}")
    row("Time",   f"{elapsed}s")
    if found:
        row("Status",    "CRACKED !", val_color=C.RED + C.BOLD)
        row("Plaintext", found["plaintext"], val_color=C.RED + C.BOLD)
        row("Algorithm", found["algo"].upper())
    else:
        row("Status", "Not found", val_color=C.GREEN)

    REPORT.add(CrackResult(
        module="mask", target=hash_val, found={hash_val: found} if found else {},
        tried=tried, elapsed=elapsed, metadata={"mask": mask}
    ))
    cprint()
    _export_prompt()


# ────────────────────────────────────────────────────────────────────
#  MODULE 5 : Rule Mutator
# ────────────────────────────────────────────────────────────────────
def module_mutator():
    print_header("Rule Mutator", "Generate mutated wordlist from input")

    wl_path = prompt("Input wordlist").strip().strip('"')
    if not wl_path or not os.path.isfile(wl_path):
        LOG.error("File not found.")
        return

    words = load_wordlist(wl_path, limit=10000)
    LOG.info(f"Loaded {len(words):,} words.")

    level = int(prompt("Mutation level [1/2/3]", "2").strip() or "2")
    out_path = prompt("Output file", "mutated_wordlist.txt").strip()

    LOG.info("Generating mutations...")
    mutated: List[str] = []
    limit = {1: 300, 2: 1000, 3: 3000}.get(level, 1000)
    for i, word in enumerate(words[:limit]):
        mutated.extend(mutate(word, level=level))
        if i % 100 == 0:
            print(c(f"  Processing: {i:,}/{min(limit,len(words)):,}", C.DIM), end="\r", flush=True)
    print(" " * 60, end="\r")
    mutated = list(dict.fromkeys(mutated))  # dedup, preserve order

    with open(out_path, "w", encoding="utf-8", errors="ignore") as f:
        for w in mutated:
            f.write(w + "\n")

    section("Mutation Summary")
    row("Input words",   f"{len(words):,}")
    row("Mutated words", f"{len(mutated):,}")
    row("Level",         str(level))
    row("Saved to",      out_path)

    REPORT.add(CrackResult(
        module="mutator", metadata={"input": wl_path, "output": out_path,
                                    "input_count": len(words), "output_count": len(mutated)}
    ))


# ────────────────────────────────────────────────────────────────────
#  MODULE 6 : Hash Generator
# ────────────────────────────────────────────────────────────────────
def module_generator():
    print_header("Hash Generator", "Generate all hash types for input text")

    text = input(c("  [»] Input text (hidden? [Y/N]): ", C.CYAN)).strip().upper() == "Y"
    if text:
        import getpass
        text = getpass.getpass(c("  [»] Input: ", C.CYAN))
    else:
        text = input(c("  [»] Input: ", C.CYAN))

    if not text:
        return

    hashes = generate_all_hashes(text)
    section("Generated Hashes")
    hline()
    for algo, h in hashes.items():
        cprint("  " + c("│", C.YELLOW) + "  " +
               c(algo.ljust(14), C.CYAN) +
               c(h[:80], C.WHITE))
    hline()

    strength = analyze_password(text)
    section("Input Strength Analysis")
    row("Length",     str(strength.length))
    row("Entropy",    f"{strength.entropy_bits} bits")
    row("Charset sz", str(strength.charset_size))
    row("Crack time", strength.crack_time_est)
    score_clr = C.RED if strength.score < 40 else (C.YELLOW if strength.score < 70 else C.GREEN)
    row("Score",      f"{strength.score}/100  [{strength.label}]", val_color=score_clr)
    if strength.suggestions:
        section("Suggestions")
        for s in strength.suggestions:
            cprint("  " + c("│", C.YELLOW) + "  " + c("→ " + s, C.YELLOW))

    REPORT.add(CrackResult(module="generator", metadata={"input": "[hidden]", "hashes": hashes}))
    cprint()
    _export_prompt()


# ────────────────────────────────────────────────────────────────────
#  MODULE 7 : Batch Crack
# ────────────────────────────────────────────────────────────────────
def module_batch():
    print_header("Batch Hash Cracker", "Crack multiple hashes from file")
    disclaimer()

    hash_file = prompt("File with hashes (one per line)").strip().strip('"')
    if not hash_file or not os.path.isfile(hash_file):
        LOG.error("File not found.")
        return

    hashes: List[str] = []
    with open(hash_file, errors="ignore") as f:
        for line in f:
            h = line.strip()
            if h and not h.startswith("#") and not h.startswith("//"):
                hashes.append(h)
    LOG.info(f"Loaded {len(hashes)} hashes.")

    wl_path = prompt("Wordlist (Enter = built-in)").strip().strip('"')
    mut_level = int(prompt("Mutation level [0-3]", "1") or "1")
    threads = int(prompt("Threads", "4") or "4")
    _cracker_dict.threads = threads

    wordlist = list(BUILTIN_WORDS)
    if wl_path and os.path.isfile(wl_path):
        wordlist = list(dict.fromkeys(wordlist + load_wordlist(wl_path)))

    if mut_level > 0:
        LOG.info("Applying mutations...")
        mutated = []
        for w in wordlist[:300]:
            mutated.extend(mutate(w, level=mut_level))
        wordlist = list(dict.fromkeys(wordlist + mutated))

    section(f"Cracking {len(hashes)} hashes | {len(wordlist):,} words")
    cprint()
    found, tried, elapsed = _cracker_dict.crack(hashes, wordlist, progress=True)

    section("Batch Results")
    row("Hashes",  len(hashes))
    row("Cracked", len(found), val_color=C.RED + C.BOLD if found else C.GREEN)
    row("Tried",   f"{tried:,}")
    row("Time",    f"{elapsed}s")
    row("Speed",   f"{int(tried/max(elapsed,0.001)):,}/s")
    hline()
    for h, info in found.items():
        cprint("  " + c("│ CRACKED", C.RED + C.BOLD) + "  " +
               c(h[:35], C.DIM) + "  →  " +
               c(info["plaintext"], C.WHITE) +
               c(f"  [{info['algo'].upper()}]", C.YELLOW))

    REPORT.add(CrackResult(
        module="batch", target=hash_file, found=found,
        tried=tried, elapsed=elapsed,
        metadata={"hash_count": len(hashes), "cracked": len(found)}
    ))
    cprint()
    _export_prompt()


# ────────────────────────────────────────────────────────────────────
#  MODULE 8 : Hybrid Attack
# ────────────────────────────────────────────────────────────────────
def module_hybrid():
    print_header("Hybrid Attack", "Wordlist + Mask appended or prepended")
    disclaimer()

    hash_val = prompt("Target hash").strip()
    if not hash_val:
        return
    label, _ = identify_hash(hash_val)
    row("Detected", label)

    wl_path = prompt("Wordlist (Enter = built-in)").strip().strip('"')
    mask    = prompt("Mask (e.g., ?d?d?d?d)").strip()
    mode    = prompt("Mode [append/prepend]", "append").strip().lower()
    if mode not in ("append", "prepend"):
        mode = "append"

    wordlist = list(BUILTIN_WORDS)
    if wl_path and os.path.isfile(wl_path):
        wordlist = list(dict.fromkeys(wordlist + load_wordlist(wl_path, limit=50000)))

    section(f"Hybrid [{mode}] | {len(wordlist):,} words | mask: {mask}")
    cprint()
    found, tried, elapsed = _cracker_hybrid.crack([hash_val], wordlist, mask, mode)

    section("Result")
    row("Tried",  f"{tried:,}")
    row("Time",   f"{elapsed}s")
    if found:
        for h, info in found.items():
            row("Status",    "CRACKED !", val_color=C.RED + C.BOLD)
            row("Plaintext", info["plaintext"], val_color=C.RED + C.BOLD)
            row("Algorithm", info["algo"].upper())
    else:
        row("Status", "Not found", val_color=C.GREEN)

    REPORT.add(CrackResult(
        module="hybrid", target=hash_val, found=found,
        tried=tried, elapsed=elapsed,
        metadata={"mask": mask, "mode": mode}
    ))
    cprint()
    _export_prompt()


# ────────────────────────────────────────────────────────────────────
#  MODULE 9 : Markov Chain Attack
# ────────────────────────────────────────────────────────────────────
def module_markov():
    print_header("Markov Chain Attack", "Statistical password generation from training corpus")

    hash_val = prompt("Target hash").strip()
    if not hash_val:
        return
    label, _ = identify_hash(hash_val)
    row("Detected", label)

    wl_path = prompt("Training wordlist").strip().strip('"')
    if not wl_path or not os.path.isfile(wl_path):
        LOG.error("Training wordlist not found.")
        return

    order   = int(prompt("Markov order [1-4]", "2") or "2")
    n_words = int(prompt("Candidates to generate", "50000") or "50000")
    min_len = int(prompt("Min length", "4") or "4")
    max_len = int(prompt("Max length", "12") or "12")

    LOG.info("Training Markov model...")
    train_words = load_wordlist(wl_path, limit=100000)
    mc = MarkovChain(order=order)
    mc.train(train_words)
    LOG.info(f"Model trained on {len(train_words):,} words.")

    LOG.info(f"Generating {n_words:,} candidates...")
    candidates = mc.generate(min_len=min_len, max_len=max_len, n=n_words)
    LOG.info(f"Generated {len(candidates):,} unique candidates.")

    section("Cracking")
    cprint()
    found, tried, elapsed = _cracker_dict.crack([hash_val], candidates, progress=True)

    section("Result")
    row("Tried",  f"{tried:,}")
    row("Time",   f"{elapsed}s")
    if found:
        for h, info in found.items():
            row("Status",    "CRACKED !", val_color=C.RED + C.BOLD)
            row("Plaintext", info["plaintext"], val_color=C.RED + C.BOLD)
            row("Algorithm", info["algo"].upper())
    else:
        row("Status", "Not found", val_color=C.GREEN)

    REPORT.add(CrackResult(
        module="markov", target=hash_val, found=found,
        tried=tried, elapsed=elapsed,
        metadata={"order": order, "candidates": len(candidates)}
    ))
    cprint()
    _export_prompt()


# ────────────────────────────────────────────────────────────────────
#  MODULE 10 : Combinator Attack
# ────────────────────────────────────────────────────────────────────
def module_combinator():
    print_header("Combinator Attack", "Combine two wordlists (wl1 + wl2)")
    disclaimer()

    hash_val = prompt("Target hash").strip()
    if not hash_val:
        return
    label, _ = identify_hash(hash_val)
    row("Detected", label)

    wl1 = prompt("Wordlist 1").strip().strip('"')
    wl2 = prompt("Wordlist 2 (Enter = same as #1)").strip().strip('"') or wl1
    sep = prompt("Separator (Enter = none)", "")

    if not wl1 or not os.path.isfile(wl1):
        LOG.error("Wordlist 1 not found.")
        return

    list1 = load_wordlist(wl1, limit=5000)
    list2 = load_wordlist(wl2, limit=5000) if os.path.isfile(wl2) else list1

    row("List 1 size", f"{len(list1):,}")
    row("List 2 size", f"{len(list2):,}")
    row("Max combos",  f"{len(list1)*len(list2):,}")
    row("Separator",   repr(sep))

    cprint()
    found, tried, elapsed = _cracker_combinator.crack([hash_val], list1, list2, sep)

    section("Result")
    row("Tried",  f"{tried:,}")
    row("Time",   f"{elapsed}s")
    if found:
        for h, info in found.items():
            row("Status",    "CRACKED !", val_color=C.RED + C.BOLD)
            row("Plaintext", info["plaintext"], val_color=C.RED + C.BOLD)
            row("Algorithm", info["algo"].upper())
    else:
        row("Status", "Not found", val_color=C.GREEN)

    REPORT.add(CrackResult(
        module="combinator", target=hash_val, found=found,
        tried=tried, elapsed=elapsed
    ))
    cprint()
    _export_prompt()


# ────────────────────────────────────────────────────────────────────
#  MODULE 11 : Password Strength Analyzer
# ────────────────────────────────────────────────────────────────────
def module_strength():
    print_header("Password Strength Analyzer", "Entropy & crack-time estimation")

    import getpass
    hide = input(c("  [»] Hide input? [Y/N]: ", C.CYAN)).strip().upper() == "Y"
    if hide:
        pwd = getpass.getpass(c("  [»] Password: ", C.CYAN))
    else:
        pwd = input(c("  [»] Password: ", C.CYAN))

    if not pwd:
        return

    s = analyze_password(pwd)
    section("Strength Report")

    # Score bar
    bar_len = 40
    filled = int(bar_len * s.score / 100)
    if s.score < 40:
        bar_clr = C.RED
    elif s.score < 70:
        bar_clr = C.YELLOW
    else:
        bar_clr = C.GREEN
    bar = "█" * filled + "░" * (bar_len - filled)

    cprint("  " + c("│", C.YELLOW) + "  " + c(bar, bar_clr) + c(f"  {s.score}/100", C.BOLD))
    cprint()
    row("Label",      s.label, val_color=bar_clr)
    row("Length",     s.length)
    row("Charset sz", s.charset_size)
    row("Entropy",    f"{s.entropy_bits} bits")
    row("Crack time", s.crack_time_est, val_color=C.RED if s.score < 50 else C.GREEN)

    if s.suggestions:
        section("Recommendations")
        for sug in s.suggestions:
            cprint("  " + c("│", C.YELLOW) + "  " + c("→ " + sug, C.YELLOW))


# ────────────────────────────────────────────────────────────────────
#  MODULE 12 : Benchmark
# ────────────────────────────────────────────────────────────────────
def module_benchmark():
    print_header("Benchmark", "Hash throughput per algorithm")

    dur = float(prompt("Duration per algorithm (seconds)", "3") or "3")
    LOG.info(f"Benchmarking {dur}s per algorithm...")
    cprint()

    data = b"BenchmarkPassword1234!XYZ"
    algos = [
        ("MD5",      "md5"),
        ("SHA-1",    "sha1"),
        ("SHA-256",  "sha256"),
        ("SHA-512",  "sha512"),
        ("SHA3-256", "sha3_256"),
        ("BLAKE2b",  "blake2b"),
        ("NTLM",     "ntlm"),
    ]

    section("Results (thousands/second)")
    hline()
    for label, algo in algos:
        count = 0
        end_t = time.time() + dur
        text  = "BenchmarkPassword1234!XYZ"
        while time.time() < end_t:
            compute_hash(algo, text)
            compute_hash.cache_clear()
            count += 1
        kps = count / dur / 1000
        bar_len = int(min(kps / 10, 40))
        bar = "█" * bar_len
        cprint("  " + c("│", C.YELLOW) + "  " +
               c(label.ljust(12), C.CYAN) +
               c(bar.ljust(42), C.GREEN) +
               c(f"{kps:.1f} k/s", C.WHITE))
    hline()


# ────────────────────────────────────────────────────────────────────
#  MODULE 13 : Wordlist Tools
# ────────────────────────────────────────────────────────────────────
def module_wordlist_tools():
    print_header("Wordlist Tools", "Sort, deduplicate, filter, combine wordlists")

    cprint(c("  Operations:", C.YELLOW + C.BOLD))
    ops = [
        ("1", "Deduplicate & sort"),
        ("2", "Filter by length"),
        ("3", "Filter by pattern (regex)"),
        ("4", "Merge two wordlists"),
        ("5", "Count & statistics"),
        ("6", "Convert encoding"),
    ]
    for num, desc in ops:
        cprint("  " + c(f"[{num}]", C.CYAN) + "  " + desc)
    cprint()

    choice = prompt("Operation").strip()

    if choice == "1":
        path = prompt("Wordlist").strip().strip('"')
        out  = prompt("Output", "deduped.txt")
        words = load_wordlist(path)
        words = sorted(set(words))
        with open(out, "w", encoding="utf-8") as f:
            f.write("\n".join(words))
        LOG.ok(f"Saved {len(words):,} unique words → {out}")

    elif choice == "2":
        path    = prompt("Wordlist").strip().strip('"')
        min_len = int(prompt("Min length", "4") or "4")
        max_len = int(prompt("Max length", "20") or "20")
        out     = prompt("Output", "filtered.txt")
        words   = [w for w in load_wordlist(path) if min_len <= len(w) <= max_len]
        with open(out, "w", encoding="utf-8") as f:
            f.write("\n".join(words))
        LOG.ok(f"Saved {len(words):,} words → {out}")

    elif choice == "3":
        path    = prompt("Wordlist").strip().strip('"')
        pattern = prompt("Regex pattern")
        out     = prompt("Output", "filtered.txt")
        try:
            rx = re.compile(pattern)
            words = [w for w in load_wordlist(path) if rx.search(w)]
            with open(out, "w", encoding="utf-8") as f:
                f.write("\n".join(words))
            LOG.ok(f"Saved {len(words):,} matching words → {out}")
        except re.error as e:
            LOG.error(f"Invalid regex: {e}")

    elif choice == "4":
        p1   = prompt("Wordlist 1").strip().strip('"')
        p2   = prompt("Wordlist 2").strip().strip('"')
        out  = prompt("Output", "merged.txt")
        w1   = load_wordlist(p1)
        w2   = load_wordlist(p2)
        merged = list(dict.fromkeys(w1 + w2))
        with open(out, "w", encoding="utf-8") as f:
            f.write("\n".join(merged))
        LOG.ok(f"Merged {len(merged):,} unique words → {out}")

    elif choice == "5":
        path = prompt("Wordlist").strip().strip('"')
        words = load_wordlist(path)
        lengths = [len(w) for w in words]
        section("Statistics")
        row("Total words",  f"{len(words):,}")
        row("Unique",       f"{len(set(words)):,}")
        row("Min length",   min(lengths) if lengths else 0)
        row("Max length",   max(lengths) if lengths else 0)
        row("Avg length",   f"{sum(lengths)/max(len(lengths),1):.1f}")
        top = Counter(words).most_common(5)
        section("Top 5 repeated")
        for word, cnt in top:
            row(word, f"× {cnt}")

    elif choice == "6":
        path = prompt("Wordlist").strip().strip('"')
        enc  = prompt("Source encoding", "latin-1")
        out  = prompt("Output", "converted.txt")
        words = load_wordlist(path, encoding=enc)
        with open(out, "w", encoding="utf-8") as f:
            f.write("\n".join(words))
        LOG.ok(f"Converted {len(words):,} words → {out}")

    else:
        LOG.warn("Invalid option.")


# ────────────────────────────────────────────────────────────────────
#  MODULE 14 : Hash File Extractor
# ────────────────────────────────────────────────────────────────────
def module_extract_hashes():
    print_header("Hash Extractor", "Extract hashes from text files, /etc/shadow, /etc/passwd")

    sources = [
        ("1", "Text file (raw)"),
        ("2", "/etc/shadow  (Linux shadow file)"),
        ("3", "/etc/passwd  (old-style Unix crypt)"),
        ("4", "SAM/NTDS dump (username:hash)"),
        ("5", "Custom regex extraction"),
    ]
    cprint(c("  Source type:", C.YELLOW + C.BOLD))
    for n, d in sources:
        cprint("  " + c(f"[{n}]", C.CYAN) + "  " + d)
    cprint()

    choice = prompt("Source type").strip()
    path   = prompt("File path").strip().strip('"')

    if not path or not os.path.isfile(path):
        LOG.error("File not found.")
        return

    extracted: List[str] = []

    if choice == "1":
        # Raw extraction using all hash regexes
        with open(path, errors="ignore") as f:
            content = f.read()
        patterns = [
            r'\b[a-f0-9]{32}\b',   # MD5/NTLM
            r'\b[a-f0-9]{40}\b',   # SHA1
            r'\b[a-f0-9]{64}\b',   # SHA256
            r'\b[a-f0-9]{128}\b',  # SHA512
            r'\$2[aby]\$\d{2}\$.{53}',  # bcrypt
            r'\$[156]\$[^\s:]+',   # Unix crypt
        ]
        for pat in patterns:
            found = re.findall(pat, content, re.IGNORECASE)
            extracted.extend(found)

    elif choice == "2":
        # /etc/shadow format: user:hash:...
        with open(path, errors="ignore") as f:
            for line in f:
                parts = line.strip().split(":")
                if len(parts) >= 2 and parts[1] not in ("", "x", "!", "!!", "*"):
                    cprint("  " + c("│", C.YELLOW) + "  " +
                           c(parts[0].ljust(20), C.CYAN) + c(parts[1], C.WHITE))
                    extracted.append(parts[1])

    elif choice == "3":
        # /etc/passwd old style
        with open(path, errors="ignore") as f:
            for line in f:
                parts = line.strip().split(":")
                if len(parts) >= 2 and len(parts[1]) == 13:
                    cprint("  " + c("│", C.YELLOW) + "  " +
                           c(parts[0].ljust(20), C.CYAN) + c(parts[1], C.WHITE))
                    extracted.append(parts[1])

    elif choice == "4":
        # username:LM:NTLM::: format (pwdump)
        with open(path, errors="ignore") as f:
            for line in f:
                parts = line.strip().split(":")
                if len(parts) >= 4:
                    user = parts[0]
                    lm   = parts[2] if parts[2] not in ("", "aad3b435b51404eeaad3b435b51404ee") else None
                    ntlm = parts[3] if parts[3] not in ("", "31d6cfe0d16ae931b73c59d7e0c089c0") else None
                    if lm:
                        cprint("  " + c("│ LM  ", C.YELLOW) + c(user.ljust(20), C.CYAN) + c(lm, C.WHITE))
                        extracted.append(lm)
                    if ntlm:
                        cprint("  " + c("│ NTLM", C.YELLOW) + c(user.ljust(20), C.CYAN) + c(ntlm, C.WHITE))
                        extracted.append(ntlm)

    elif choice == "5":
        pattern = prompt("Regex pattern")
        try:
            rx = re.compile(pattern)
            with open(path, errors="ignore") as f:
                content = f.read()
            extracted = rx.findall(content)
        except re.error as e:
            LOG.error(f"Invalid regex: {e}")
            return

    # Deduplicate
    extracted = list(dict.fromkeys(extracted))
    section("Extraction Summary")
    row("Extracted hashes", len(extracted))

    if extracted:
        out = prompt("Save to file", "extracted_hashes.txt")
        with open(out, "w", encoding="utf-8") as f:
            for h in extracted:
                f.write(h + "\n")
        LOG.ok(f"Saved {len(extracted)} hashes → {out}")

        if confirm("Crack these hashes now?"):
            # Redirect to batch with extracted list
            wl_path = prompt("Wordlist (Enter = built-in)").strip().strip('"')
            wordlist = list(BUILTIN_WORDS)
            if wl_path and os.path.isfile(wl_path):
                wordlist = list(dict.fromkeys(wordlist + load_wordlist(wl_path)))
            found, tried, elapsed = _cracker_dict.crack(extracted, wordlist, progress=True)
            section("Results")
            row("Cracked", f"{len(found)}/{len(extracted)}")
            for h, info in found.items():
                LOG.crack(h, info["plaintext"], info["algo"])


# ────────────────────────────────────────────────────────────────────
#  EXPORT PROMPT
# ────────────────────────────────────────────────────────────────────
def _export_prompt():
    choice = input(c("  [?] Export? [J]SON / [T]ext / [C]SV / [N]o: ", C.YELLOW)).strip().upper()
    if choice == "J":
        REPORT.export_json()
    elif choice == "T":
        REPORT.export_txt()
    elif choice == "C":
        REPORT.export_csv()


# ────────────────────────────────────────────────────────────────────
#  HELP
# ────────────────────────────────────────────────────────────────────
def show_help():
    w = min(_term_width(), 80)
    cprint()
    cprint(c("╔" + "═" * (w - 2) + "╗", C.CYAN))
    cprint(c("║  OCrack v2.0.0 — Full Feature Guide" + " " * (w - 37) + "║", C.CYAN + C.BOLD))
    cprint(c("╠" + "═" * (w - 2) + "╣", C.CYAN))

    sections = [
        ("ATTACK MODULES", [
            " [1]  Hash Identifier       — Detect hash type & suggest algorithms",
            " [2]  Dictionary Attack     — Wordlist + optional mutation rules",
            " [3]  Brute Force           — Full charset exhaustive search",
            " [4]  Mask Attack           — Hashcat-compatible mask patterns",
            " [5]  Rule Mutator          — Generate mutated wordlist from file",
            " [6]  Hash Generator        — All hash types for any input text",
            " [7]  Batch Crack           — Crack multiple hashes from file",
            " [8]  Hybrid Attack         — Wordlist + mask (append/prepend)",
            " [9]  Markov Chain          — Statistical model-based generation",
            " [10] Combinator            — Combine two wordlists",
        ]),
        ("ANALYSIS & TOOLS", [
            " [11] Password Strength     — Entropy + crack-time estimation",
            " [12] Benchmark             — Hash throughput measurement",
            " [13] Wordlist Tools        — Sort, deduplicate, filter, merge",
            " [14] Hash Extractor        — Extract from shadow/SAM/text files",
        ]),
        ("SUPPORTED ALGORITHMS", [
            " MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512",
            " SHA3-256, SHA3-512, BLAKE2s, BLAKE2b",
            " NTLM, LM, MD4 (Windows / AD)",
            " MySQL3, MySQL5, RIPEMD-160",
            " bcrypt (detect only), Argon2 (detect only)",
            " Base64, HMAC-SHA256",
        ]),
        ("MASK TOKENS", [
            " ?l = a-z       ?u = A-Z       ?d = 0-9",
            " ?s = symbols   ?a = all       ?h = hex",
            " Example: ?u?l?l?l?d?d  = Abc12 style",
        ]),
        ("CLI FLAGS", [
            " -H  Target hash          -w  Wordlist file",
            " -m  Apply mutations      -b  Batch hash file",
            " -g  Generate hashes      -i  Identify hash",
            " -M  Mask attack          -o  Output report",
            " -t  Threads              --log  Log file",
        ]),
    ]

    for title, lines in sections:
        cprint(c("║  ┌─ " + title + " " * (w - 8 - len(title)) + "║", C.YELLOW + C.BOLD))
        for line in lines:
            pad = w - 5 - len(line)
            cprint(c("║", C.CYAN) + c("  │  " + line, C.WHITE) + " " * max(pad, 0) + c("║", C.CYAN))
        cprint(c("║" + " " * (w - 2) + "║", C.CYAN))

    cprint(c("╚" + "═" * (w - 2) + "╝", C.CYAN))
    cprint()


