from __future__ import annotations

import itertools
import queue
import threading
import time
from abc import ABC, abstractmethod
from typing import Dict, List, Optional, Tuple

from .theme import C, _term_width, c
from .logging_ import LOG
from .hashing import try_all_algos
from .mask import mask_count, mask_generator, mask_to_charsets
from .combinator import combinator
from .stats import CrackStats
from .potfile import potfile_add

# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  CRACKER ENGINE                                                              ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

class BaseCracker(ABC):
    def __init__(self, threads: int = 4):
        self.threads = max(1, min(threads, 32))
        self._found: Dict[str, Dict] = {}
        self._lock  = threading.Lock()
        self._stop  = threading.Event()
        self.stats  = CrackStats()

    @abstractmethod
    def crack(self, *args, **kwargs): ...

    def _record(self, h_orig: str, plaintext: str, algo: str):
        new = False
        with self._lock:
            if h_orig not in self._found:
                self._found[h_orig] = {
                    "plaintext": plaintext,
                    "algo":      algo,
                    "tried":     self.stats.tried,
                    "elapsed":   round(self.stats.elapsed, 3),
                }
                self.stats.cracked += 1
                new = True
        if new:
            LOG.crack(h_orig, plaintext, algo)
            potfile_add(h_orig, plaintext, algo)


class DictCracker(BaseCracker):
    """Multi-threaded dictionary attack."""

    def crack(self, hashes: List[str], wordlist: List[str],
              progress: bool = True) -> Tuple[Dict, int, float]:
        self._found = {}
        self._stop  = threading.Event()
        self.stats  = CrackStats(total=len(wordlist))

        targets   = {h.strip().lower(): h.strip() for h in hashes}
        remaining = dict(targets)

        wq: queue.Queue = queue.Queue()
        for word in wordlist:
            wq.put(word)

        def worker():
            while not self._stop.is_set():
                try:
                    word = wq.get(timeout=0.3)
                except queue.Empty:
                    break
                try:
                    with self._lock:
                        self.stats.tried += 1
                        if not remaining:
                            self._stop.set()
                            wq.task_done()
                            return
                        rem_copy = dict(remaining)

                    for h_lower, h_orig in rem_copy.items():
                        algo = try_all_algos(word, h_lower)
                        if algo:
                            self._record(h_orig, word, algo)
                            with self._lock:
                                remaining.pop(h_lower, None)
                                if not remaining:
                                    self._stop.set()
                except Exception:
                    pass
                finally:
                    try:
                        wq.task_done()
                    except Exception:
                        pass

        workers = []
        for _ in range(min(self.threads, 16)):
            t = threading.Thread(target=worker, daemon=True)
            t.start()
            workers.append(t)

        try:
            while any(t.is_alive() for t in workers):
                if progress:
                    self.stats.update_speed()
                    bar = self.stats.render_bar()
                    print(c("  " + bar, C.DIM), end="\r", flush=True)
                time.sleep(0.1)
        except KeyboardInterrupt:
            self._stop.set()
            LOG.warn("Interrupted by user.")

        for t in workers:
            t.join(timeout=2)
        print(" " * (_term_width() - 2), end="\r")
        return self._found, self.stats.tried, round(self.stats.elapsed, 2)


class BruteForceCracker(BaseCracker):
    """Single-threaded brute force (itertools product)."""

    def crack(self, hash_val: str, charset: str, max_len: int,
              min_len: int = 1) -> Tuple[Optional[Dict], int, float]:
        hash_val = hash_val.strip().lower()
        self._stop = threading.Event()
        self.stats = CrackStats()
        found = None
        tried = 0

        cs = list(dict.fromkeys(charset))  # deduplicate, preserve order
        total = sum(len(cs) ** l for l in range(min_len, max_len + 1))
        self.stats.total = total

        for length in range(min_len, max_len + 1):
            if self._stop.is_set():
                break
            count_this = len(cs) ** length
            LOG.info(f"Length {length}: {count_this:,} candidates...")
            try:
                for combo in itertools.product(cs, repeat=length):
                    if self._stop.is_set():
                        break
                    candidate = "".join(combo)
                    tried += 1
                    self.stats.tried = tried
                    self.stats.update_speed()

                    algo = try_all_algos(candidate, hash_val)
                    if algo:
                        found = {"plaintext": candidate, "algo": algo, "tried": tried}
                        potfile_add(hash_val, candidate, algo)
                        self._stop.set()
                        break

                    if tried % 50000 == 0:
                        bar = self.stats.render_bar()
                        print(c("  " + bar, C.DIM), end="\r", flush=True)

            except KeyboardInterrupt:
                self._stop.set()
                LOG.warn("Interrupted.")
                break

        print(" " * (_term_width() - 2), end="\r")
        return found, tried, round(self.stats.elapsed, 2)


class MaskCracker(BaseCracker):
    """Mask-based attack (Hashcat-compatible masks)."""

    def crack(self, hash_val: str, mask: str) -> Tuple[Optional[Dict], int, float]:
        hash_val = hash_val.strip().lower()
        self._stop = threading.Event()
        self.stats = CrackStats(total=mask_count(mask))
        found = None
        tried = 0

        try:
            for candidate in mask_generator(mask):
                if self._stop.is_set():
                    break
                tried += 1
                self.stats.tried = tried
                self.stats.update_speed()
                algo = try_all_algos(candidate, hash_val)
                if algo:
                    found = {"plaintext": candidate, "algo": algo, "tried": tried}
                    potfile_add(hash_val, candidate, algo)
                    self._stop.set()
                    break
                if tried % 100000 == 0:
                    print(c("  " + self.stats.render_bar(), C.DIM), end="\r", flush=True)
        except KeyboardInterrupt:
            self._stop.set()
            LOG.warn("Interrupted.")

        print(" " * (_term_width() - 2), end="\r")
        return found, tried, round(self.stats.elapsed, 2)


class HybridCracker(BaseCracker):
    """Hybrid: wordlist + mask appended/prepended."""

    def crack(self, hashes: List[str], wordlist: List[str],
              mask: str, mode: str = "append") -> Tuple[Dict, int, float]:
        self._found = {}
        self._stop  = threading.Event()
        targets     = {h.strip().lower(): h.strip() for h in hashes}
        remaining   = dict(targets)
        charsets    = mask_to_charsets(mask)

        def gen():
            for word in wordlist:
                for suffix in itertools.product(*[list(set(cs)) for cs in charsets]):
                    s = "".join(suffix)
                    if mode == "append":
                        yield word + s
                    else:
                        yield s + word

        tried = 0
        try:
            for candidate in gen():
                if self._stop.is_set():
                    break
                tried += 1
                for h_lower, h_orig in list(remaining.items()):
                    algo = try_all_algos(candidate, h_lower)
                    if algo:
                        self._record(h_orig, candidate, algo)
                        remaining.pop(h_lower, None)
                        if not remaining:
                            self._stop.set()
                if tried % 100000 == 0:
                    print(c(f"  Tried: {tried:,}", C.DIM), end="\r", flush=True)
        except KeyboardInterrupt:
            self._stop.set()
            LOG.warn("Interrupted.")

        print(" " * (_term_width() - 2), end="\r")
        return self._found, tried, round(time.time() - self.stats.start_time, 2)


class CombinatorCracker(BaseCracker):
    """Combinator: wl1 + wl2 attack."""

    def crack(self, hashes: List[str], wordlist1: List[str],
              wordlist2: List[str], sep: str = "") -> Tuple[Dict, int, float]:
        self._found = {}
        self._stop  = threading.Event()
        targets     = {h.strip().lower(): h.strip() for h in hashes}
        remaining   = dict(targets)
        tried = 0

        try:
            for candidate in combinator(wordlist1, wordlist2, sep):
                if self._stop.is_set():
                    break
                tried += 1
                for h_lower, h_orig in list(remaining.items()):
                    algo = try_all_algos(candidate, h_lower)
                    if algo:
                        self._record(h_orig, candidate, algo)
                        remaining.pop(h_lower, None)
                        if not remaining:
                            self._stop.set()
                if tried % 100000 == 0:
                    print(c(f"  Tried: {tried:,}", C.DIM), end="\r", flush=True)
        except KeyboardInterrupt:
            self._stop.set()
            LOG.warn("Interrupted.")

        print(" " * (_term_width() - 2), end="\r")
        return self._found, tried, round(time.time() - self.stats.start_time, 2)


