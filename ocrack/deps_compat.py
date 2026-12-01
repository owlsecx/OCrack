from __future__ import annotations


# ─── Optional dependencies (graceful degradation) ────────────────────────────
try:
    import multiprocessing
    MP_AVAILABLE = True
except ImportError:
    MP_AVAILABLE = False

try:
    from concurrent.futures import ThreadPoolExecutor, ProcessPoolExecutor, as_completed
    FUTURES_AVAILABLE = True
except ImportError:
    FUTURES_AVAILABLE = False

try:
    import readline
    READLINE_AVAILABLE = True
except ImportError:
    READLINE_AVAILABLE = False

try:
    import bcrypt as _bcrypt
    BCRYPT_AVAILABLE = True
except ImportError:
    BCRYPT_AVAILABLE = False

try:
    import argon2 as _argon2
    ARGON2_AVAILABLE = True
except ImportError:
    ARGON2_AVAILABLE = False
