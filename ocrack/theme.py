from __future__ import annotations

import re
import shutil
import sys
from typing import Any

# ─── Terminal size ────────────────────────────────────────────────────────────
def _term_width() -> int:
    return shutil.get_terminal_size((80, 24)).columns

# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  COLORS & THEME                                                              ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

class C:
    RED       = "\033[91m"
    GREEN     = "\033[92m"
    YELLOW    = "\033[93m"
    CYAN      = "\033[96m"
    WHITE     = "\033[97m"
    BOLD      = "\033[1m"
    RESET     = "\033[0m"
    MAGENTA   = "\033[95m"
    BLUE      = "\033[94m"
    DIM       = "\033[2m"
    UNDERLINE = "\033[4m"
    ORANGE    = "\033[38;5;208m"
    GREY      = "\033[90m"
    BLINK     = "\033[5m"

    @staticmethod
    def strip(text: str) -> str:
        ansi_escape = re.compile(r'\033\[[0-9;]*m')
        return ansi_escape.sub('', text)

    @staticmethod
    def supports() -> bool:
        return hasattr(sys.stdout, 'isatty') and sys.stdout.isatty()


def c(text: Any, *colors: str) -> str:
    if not C.supports():
        return str(text)
    return "".join(colors) + str(text) + C.RESET

def cprint(*args, **kwargs):
    print(*args, **kwargs)

