from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .theme import C, c, cprint
from .ui import print_header
from .logging_ import LOG

# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  POTFILE  (persistent crack cache — v2.0)                                   ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

OCRACK_HOME = Path.home() / ".ocrack"
POTFILE_PATH = OCRACK_HOME / "ocrack.potfile"

_POTFILE_ENABLED: bool = True
_POTFILE_OVERRIDE: Optional[str] = None


def set_potfile(*, enabled: Optional[bool] = None, path: Optional[str] = None) -> None:
    """Configure potfile behaviour from the CLI."""
    global _POTFILE_ENABLED, _POTFILE_OVERRIDE
    if enabled is not None:
        _POTFILE_ENABLED = enabled
    if path is not None:
        _POTFILE_OVERRIDE = path


def _potfile_path() -> Path:
    return Path(_POTFILE_OVERRIDE).expanduser() if _POTFILE_OVERRIDE else POTFILE_PATH


def potfile_lookup(h: str) -> Optional[str]:
    """Return the cached plaintext for hash *h*, or None if never cracked."""
    if not _POTFILE_ENABLED:
        return None
    p = _potfile_path()
    if not p.exists():
        return None
    key = h.strip().lower()
    try:
        with open(p, encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.rstrip("\n\r")
                if ":" not in line:
                    continue
                hh, _, plain = line.partition(":")
                if hh.strip().lower() == key:
                    return plain
    except OSError:
        pass
    return None


def potfile_add(h: str, plaintext: str, algo: str = "") -> None:
    """Append a cracked hash to the potfile (deduplicated)."""
    if not _POTFILE_ENABLED:
        return
    key = h.strip()
    if not key or potfile_lookup(key) is not None:
        return
    try:
        OCRACK_HOME.mkdir(parents=True, exist_ok=True)
        with open(_potfile_path(), "a", encoding="utf-8") as f:
            f.write(f"{key}:{plaintext}\n")
    except OSError:
        pass


def potfile_entries() -> List[Tuple[str, str]]:
    """Return all (hash, plaintext) pairs currently in the potfile."""
    p = _potfile_path()
    out: List[Tuple[str, str]] = []
    if not p.exists():
        return out
    try:
        with open(p, encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.rstrip("\n\r")
                if ":" in line:
                    hh, _, plain = line.partition(":")
                    out.append((hh, plain))
    except OSError:
        pass
    return out


def potfile_precheck(hashes: List[str]) -> Tuple[Dict[str, Dict], List[str]]:
    """Split *hashes* into already-known (from potfile) and still-remaining."""
    hits: Dict[str, Dict] = {}
    remaining: List[str] = []
    for h in hashes:
        plain = potfile_lookup(h)
        if plain is not None:
            hits[h.strip()] = {"plaintext": plain, "algo": "potfile",
                               "tried": 0, "elapsed": 0.0}
        else:
            remaining.append(h)
    return hits, remaining


def show_potfile():
    """Display every cracked hash cached in the potfile."""
    entries = potfile_entries()
    print_header("Potfile", str(_potfile_path()))
    if not entries:
        LOG.warn("Potfile is empty — no hashes cracked yet.")
        return
    for hh, plain in entries:
        cprint("  " + c(hh[:48].ljust(50), C.DIM) + c(plain, C.GREEN))
    LOG.ok(f"{len(entries)} cracked hash(es) cached.")
