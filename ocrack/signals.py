from __future__ import annotations

import signal
import sys

from .theme import C, c, cprint
from .logging_ import LOG

# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  SIGNAL HANDLING                                                             ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

def _handle_signal(sig, frame):
    cprint(c("\n\n  [!] Signal received. Exiting cleanly...\n", C.YELLOW))
    LOG.close()
    sys.exit(0)

signal.signal(signal.SIGINT,  _handle_signal)
signal.signal(signal.SIGTERM, _handle_signal)
