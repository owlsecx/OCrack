from __future__ import annotations

import os
import sys
import traceback

from . import signals  # noqa: F401  (registers signal handlers at import)
from .cli import main
from .logging_ import LOG
from .theme import C, c, cprint

if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:
        cprint(c(f"\n  [✘] Fatal error: {e}", C.RED))
        if os.environ.get("OCRACK_DEBUG"):
            traceback.print_exc()
        sys.exit(1)
