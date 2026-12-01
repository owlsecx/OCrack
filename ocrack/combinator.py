from __future__ import annotations

from typing import Iterator, List

# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  COMBINATOR ENGINE                                                           ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

def combinator(list1: List[str], list2: List[str],
               sep: str = "",
               max_pairs: int = 500_000) -> Iterator[str]:
    """Generate all combinations of two wordlists."""
    count = 0
    for w1 in list1:
        for w2 in list2:
            if count >= max_pairs:
                return
            yield w1 + sep + w2
            count += 1


