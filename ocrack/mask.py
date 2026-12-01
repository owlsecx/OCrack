from __future__ import annotations

import itertools
import string
from typing import Dict, Iterator, List

# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  MASK ENGINE (Hashcat-compatible)                                            ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

MASK_CHARSETS: Dict[str, str] = {
    "?l": string.ascii_lowercase,
    "?u": string.ascii_uppercase,
    "?d": string.digits,
    "?s": string.punctuation,
    "?a": string.ascii_letters + string.digits + string.punctuation,
    "?h": "0123456789abcdef",
    "?H": "0123456789ABCDEF",
}


def mask_to_charsets(mask: str) -> List[str]:
    """Parse mask string into list of charsets per position."""
    charsets = []
    i = 0
    while i < len(mask):
        if mask[i] == '?' and i + 1 < len(mask):
            code = mask[i:i+2]
            cs = MASK_CHARSETS.get(code)
            if cs:
                charsets.append(cs)
                i += 2
                continue
        charsets.append(mask[i])
        i += 1
    return charsets


def mask_generator(mask: str) -> Iterator[str]:
    """Yield all candidates matching a mask."""
    charsets = mask_to_charsets(mask)
    if not charsets:
        return
    for combo in itertools.product(*charsets):
        yield "".join(combo)


def mask_count(mask: str) -> int:
    """Total number of candidates for a mask."""
    charsets = mask_to_charsets(mask)
    count = 1
    for cs in charsets:
        count *= len(set(cs))
    return count


