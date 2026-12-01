from __future__ import annotations

import datetime
import os
from typing import Any, Optional

from .theme import C, c, cprint

# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  LOGGING                                                                     ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

class ColorLogger:
    def __init__(self, name: str = "ocrack"):
        self.name = name
        self._log_file: Optional[str] = None
        self._fh: Optional[Any] = None

    def set_logfile(self, path: str):
        self._log_file = path
        self._fh = open(path, "a", encoding="utf-8")

    def _write(self, prefix: str, msg: str, color_code: str):
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        clean = C.strip(str(msg))
        line = f"[{ts}] {prefix} {clean}"
        if self._fh:
            self._fh.write(line + "\n")
            self._fh.flush()
        cprint(c(f"  {prefix}", color_code) + " " + str(msg))

    def info(self, msg: str):
        self._write("[*]", msg, C.CYAN)

    def ok(self, msg: str):
        self._write("[✔]", msg, C.GREEN)

    def warn(self, msg: str):
        self._write("[!]", msg, C.YELLOW)

    def error(self, msg: str):
        self._write("[✘]", msg, C.RED)

    def debug(self, msg: str):
        if os.environ.get("OCRACK_DEBUG"):
            self._write("[D]", msg, C.GREY)

    def crack(self, hash_str: str, plain: str, algo: str):
        self._write("[CRACKED]",
                    c(f"{hash_str[:32]}{'...' if len(hash_str)>32 else ''}  →  ", C.DIM) +
                    c(plain, C.RED + C.BOLD) +
                    c(f"  [{algo.upper()}]", C.YELLOW),
                    C.RED + C.BOLD)

    def close(self):
        if self._fh:
            self._fh.close()


LOG = ColorLogger()

