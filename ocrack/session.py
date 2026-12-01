from __future__ import annotations

from .crackers import (
    BruteForceCracker,
    CombinatorCracker,
    DictCracker,
    HybridCracker,
    MaskCracker,
)

# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  SESSION                                                                     ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

_cracker_dict    = DictCracker(threads=4)
_cracker_brute   = BruteForceCracker()
_cracker_mask    = MaskCracker()
_cracker_hybrid  = HybridCracker()
_cracker_combinator = CombinatorCracker()

