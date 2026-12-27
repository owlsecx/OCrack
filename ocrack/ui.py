from __future__ import annotations

import os
from typing import Any

from .theme import C, _term_width, c, cprint

# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  UI PRIMITIVES                                                               ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

def banner():
    w = min(_term_width(), 82)
    art = r"""
   ██████╗  ██████╗██████╗  █████╗  ██████╗██╗  ██╗
  ██╔═══██╗██╔════╝██╔══██╗██╔══██╗██╔════╝██║ ██╔╝
  ██║   ██║██║     ██████╔╝███████║██║     █████╔╝
  ██║   ██║██║     ██╔══██╗██╔══██║██║     ██╔═██╗
  ╚██████╔╝╚██████╗██║  ██║██║  ██║╚██████╗██║  ██╗
   ╚═════╝  ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝"""
    cprint(c(art, C.CYAN))
    cprint(c("  ─" * (w // 2), C.CYAN))
    cprint(c("  Password & Hash Cracker  v2.0.0  — Debian Linux OS Edition", C.MAGENTA + C.BOLD))
    cprint(c("  Dictionary | Brute Force | Mask | Hybrid | PCFG | Markov | Rules", C.WHITE))
    cprint()
    cprint(c("  Author  : ", C.DIM) + c("khaled.s.haddad", C.CYAN) +
           c("   |   Website : ", C.DIM) + c("owlsec.org", C.CYAN))
    cprint(c("  " + "─" * (w - 4), C.CYAN))
    cprint()


def disclaimer():
    cprint(c("  ╔" + "═" * 60 + "╗", C.YELLOW))
    cprint(c("  ║", C.YELLOW) + c("  ⚠  FOR AUTHORIZED SECURITY TESTING ONLY               ", C.BOLD + C.YELLOW) + c("  ║", C.YELLOW))
    cprint(c("  ║", C.YELLOW) + c("  Use only on hashes you own or have written permission  ", C.WHITE) + c("  ║", C.YELLOW))
    cprint(c("  ╚" + "═" * 60 + "╝", C.YELLOW))
    cprint()


def print_header(title: str, sub: str = ""):
    w = min(_term_width(), 80)
    cprint()
    cprint(c("  ╔" + "═" * (w - 4) + "╗", C.CYAN))
    cprint(c("  ║  ", C.CYAN) + c(title.ljust(w - 6), C.BOLD + C.WHITE) + c("║", C.CYAN))
    if sub:
        cprint(c("  ║  ", C.CYAN) + c(sub.ljust(w - 6), C.DIM) + c("║", C.CYAN))
    cprint(c("  ╚" + "═" * (w - 4) + "╝", C.CYAN))
    cprint()


def section(title: str):
    cprint()
    cprint(c("  ┌─ " + title, C.YELLOW + C.BOLD))


def row(key: str, val: Any, width: int = 20, val_color: str = None):
    vc = val_color or C.WHITE
    pad = max(width - len(str(key)), 1)
    cprint("  " + c("│", C.YELLOW) + "  " +
           c(str(key) + ":" + " " * pad, C.CYAN) +
           c(str(val), vc))


def hline():
    cprint(c("  " + "─" * (min(_term_width(), 80) - 4), C.DIM))


def progress_bar(done: int, total: int, width: int = 30, label: str = "") -> str:
    pct = min(int((done / max(total, 1)) * 100), 100)
    filled = int(width * pct / 100)
    bar = "█" * filled + "░" * (width - filled)
    return f"[{bar}] {pct:3d}% {label}"


def pause():
    input(c("\n  [↩] Press Enter to return...", C.YELLOW))


def clear():
    os.system("cls" if os.name == "nt" else "clear")


def confirm(prompt: str = "Continue?") -> bool:
    ans = input(c(f"\n  [?] {prompt} [Y/N]: ", C.YELLOW)).strip().upper()
    return ans == "Y"


def prompt(msg: str, default: str = "") -> str:
    hint = f" [{default}]" if default else ""
    val = input(c(f"  [»] {msg}{hint}: ", C.CYAN)).strip()
    return val if val else default


