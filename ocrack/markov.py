from __future__ import annotations

import random
from collections import Counter, defaultdict
from typing import Dict, List

# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  MARKOV CHAIN GENERATOR                                                      ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

class MarkovChain:
    """Simple n-gram Markov chain for password generation."""

    def __init__(self, order: int = 2):
        self.order = order
        self.model: Dict[str, Counter] = defaultdict(Counter)
        self.starts: Counter = Counter()

    def train(self, words: List[str]):
        for word in words:
            w = word.strip()
            if len(w) < self.order + 1:
                continue
            self.starts[w[:self.order]] += 1
            for i in range(len(w) - self.order):
                ctx = w[i:i + self.order]
                nxt = w[i + self.order]
                self.model[ctx][nxt] += 1

    def generate(self, min_len: int = 4, max_len: int = 12, n: int = 1000) -> List[str]:
        if not self.starts:
            return []
        results: List[str] = []
        starts = list(self.starts.keys())
        weights = [self.starts[s] for s in starts]

        def weighted_choice(items, wts):
            total = sum(wts)
            r = random.uniform(0, total)
            upto = 0
            for item, w in zip(items, wts):
                upto += w
                if upto >= r:
                    return item
            return items[-1]

        for _ in range(n):
            word = weighted_choice(starts, weights)
            for _ in range(max_len - self.order):
                ctx = word[-self.order:]
                if ctx not in self.model:
                    break
                choices = list(self.model[ctx].keys())
                wts = [self.model[ctx][c] for c in choices]
                word += weighted_choice(choices, wts)
                if len(word) >= max_len:
                    break
            if min_len <= len(word) <= max_len:
                results.append(word)

        return list(set(results))


