from __future__ import annotations

import random
import re
from typing import Dict, List, Set

# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  MUTATION ENGINE  (Extended Rules)                                           ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

LEET_MAP: Dict[str, str] = {
    "a": "4", "e": "3", "i": "1", "o": "0",
    "s": "5", "t": "7", "b": "8", "g": "9",
    "l": "1", "z": "2", "q": "9", "h": "#",
}

LEET_MAP_REVERSE: Dict[str, str] = {v: k for k, v in LEET_MAP.items()}

COMMON_SUFFIXES = [
    "1", "12", "123", "1234", "12345", "123456",
    "!", "!!", "@", "#", "$", ".", "_", "-",
    "1!", "1@", "2!", "123!", "1234!",
    "00", "01", "99", "69", "007",
    "2023", "2024", "2025",
] + [str(y) for y in range(1970, 2026)]

COMMON_PREFIXES = ["!", "@", "#", "1", "2", "the", "my", "your", "our"]


def _leet(word: str, partial: bool = False) -> str:
    result = list(word.lower())
    for i, ch in enumerate(result):
        if ch in LEET_MAP:
            if not partial or random.random() > 0.4:
                result[i] = LEET_MAP[ch]
    return "".join(result)


def mutate(word: str, level: int = 2) -> List[str]:
    """
    Generate mutations of a word.
    Level 1 = basic, 2 = extended, 3 = full
    """
    m: Set[str] = set()
    m.add(word)
    w = word.strip()

    # Basic case transforms
    m.add(w.lower())
    m.add(w.upper())
    m.add(w.capitalize())
    m.add(w.title())
    m.add(w[::-1])

    # Toggle case
    toggled = "".join(c.upper() if c.islower() else c.lower() for c in w)
    m.add(toggled)

    # Leet speak (full and partial)
    m.add(_leet(w))
    m.add(_leet(w.capitalize()))

    # Reverse leet
    rl = w.lower()
    for k, v in LEET_MAP_REVERSE.items():
        rl = rl.replace(k, v)
    m.add(rl)

    # Suffixes
    for suf in COMMON_SUFFIXES:
        m.add(w + suf)
        m.add(w.lower() + suf)
        m.add(w.capitalize() + suf)

    if level >= 2:
        # Prefixes
        for pre in COMMON_PREFIXES:
            m.add(pre + w)
            m.add(pre + w.lower())

        # Duplicate
        m.add(w + w)
        m.add(w.lower() + w.lower())

        # Space/separator replacements
        for sep in ["", "_", "-", ".", "!"]:
            m.add(w.replace(" ", sep))

        # Uppercase first & last
        if len(w) > 1:
            m.add(w[0].upper() + w[1:])
            m.add(w[:-1] + w[-1].upper())

        # Remove vowels
        m.add(re.sub(r'[aeiou]', '', w, flags=re.IGNORECASE))

        # Insert year between word parts
        for y in ["2024", "2025", "1234"]:
            mid = len(w) // 2
            m.add(w[:mid] + y + w[mid:])

    if level >= 3:
        # Character repetition
        for i, ch in enumerate(w):
            m.add(w[:i] + ch * 3 + w[i+1:])

        # Keyboard walks
        for shift_row in ["qwerty", "asdfgh", "zxcvbn", "12345678", "!@#$%^&*"]:
            for start in range(len(shift_row) - 3):
                segment = shift_row[start:start+4]
                m.add(w + segment)
                m.add(segment + w)

        # Padded variants
        for pad in ["0000", "1111", "9999"]:
            m.add(pad + w)
            m.add(w + pad)

    return list(m)


def rule_apply(word: str, rules: List[str]) -> List[str]:
    """Apply named rules to a word."""
    out: Set[str] = {word}
    for rule in rules:
        r = rule.strip().lower()
        if r == "capitalize": out.add(word.capitalize())
        elif r == "upper":    out.add(word.upper())
        elif r == "lower":    out.add(word.lower())
        elif r == "reverse":  out.add(word[::-1])
        elif r == "leet":     out.add(_leet(word))
        elif r == "double":   out.add(word + word)
        elif r == "toggle":   out.add("".join(c.swapcase() for c in word))
        elif r.startswith("append:"):
            out.add(word + rule.split(":", 1)[1])
        elif r.startswith("prepend:"):
            out.add(rule.split(":", 1)[1] + word)
        elif r.startswith("insert:"):
            parts = rule.split(":", 2)
            if len(parts) == 3:
                pos = int(parts[1]) if parts[1].isdigit() else 0
                out.add(word[:pos] + parts[2] + word[pos:])
    return list(out)


