from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import List

# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  STATISTICS TRACKER                                                          ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

@dataclass
class CrackStats:
    start_time: float = field(default_factory=time.time)
    tried: int = 0
    cracked: int = 0
    total: int = 0
    speed_samples: List[float] = field(default_factory=list)
    _last_tried: int = 0
    _last_time: float = field(default_factory=time.time)

    def update_speed(self):
        now = time.time()
        dt = now - self._last_time
        if dt > 0.5:
            speed = (self.tried - self._last_tried) / dt
            self.speed_samples.append(speed)
            if len(self.speed_samples) > 20:
                self.speed_samples.pop(0)
            self._last_tried = self.tried
            self._last_time = now

    @property
    def avg_speed(self) -> float:
        if not self.speed_samples:
            return 0.0
        return sum(self.speed_samples) / len(self.speed_samples)

    @property
    def elapsed(self) -> float:
        return time.time() - self.start_time

    @property
    def eta(self) -> str:
        if self.avg_speed <= 0 or self.total <= 0:
            return "N/A"
        remaining = (self.total - self.tried) / self.avg_speed
        if remaining < 60:
            return f"{remaining:.0f}s"
        elif remaining < 3600:
            return f"{remaining/60:.0f}m"
        else:
            return f"{remaining/3600:.1f}h"

    def render_bar(self, width: int = 30) -> str:
        pct = min(int(self.tried / max(self.total, 1) * 100), 100)
        filled = int(width * pct / 100)
        bar = "█" * filled + "░" * (width - filled)
        speed_str = f"{self.avg_speed/1000:.1f}k/s" if self.avg_speed >= 1000 else f"{self.avg_speed:.0f}/s"
        return (f"[{bar}] {pct:3d}% "
                f"| {self.tried:,}/{max(self.total,1):,} "
                f"| {speed_str} "
                f"| ETA:{self.eta} "
                f"| ✔{self.cracked}")


