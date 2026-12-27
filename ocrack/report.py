from __future__ import annotations

import datetime
import json
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List

from .logging_ import LOG

# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  REPORT ENGINE                                                               ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

@dataclass
class CrackResult:
    module:    str
    timestamp: str = field(default_factory=lambda: datetime.datetime.now().isoformat())
    target:    Any = None
    found:     Dict = field(default_factory=dict)
    tried:     int  = 0
    elapsed:   float = 0.0
    metadata:  Dict = field(default_factory=dict)


class ReportEngine:
    def __init__(self):
        self.results: List[CrackResult] = []

    def add(self, result: CrackResult):
        self.results.append(result)

    def export_json(self, path: str = None) -> str:
        ts   = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        path = path or f"ocrack_report_{ts}.json"
        data = {
            "tool":      "OCrack v2.0.0",
            "author":    "khaled.s.haddad",
            "website":   "owlsec.org",
            "generated": datetime.datetime.now().isoformat(),
            "results":   [asdict(r) for r in self.results],
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False, default=str)
        LOG.ok(f"JSON report saved: {path}")
        return path

    def export_txt(self, path: str = None) -> str:
        ts   = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        path = path or f"ocrack_report_{ts}.txt"
        lines = [
            "=" * 70,
            "  OCrack v2.0.0 — Report — owlsec.org",
            f"  Generated : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "=" * 70,
            "",
        ]
        for r in self.results:
            lines.append(f"[{r.module.upper()}] {r.timestamp}")
            lines.append(f"  Tried  : {r.tried:,}")
            lines.append(f"  Elapsed: {r.elapsed}s")
            if r.found:
                for h, info in r.found.items():
                    lines.append(f"  CRACKED: {h[:40]}  →  {info.get('plaintext','')}  [{info.get('algo','')}]")
            else:
                lines.append("  Result : Not found")
            lines.append("")
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        LOG.ok(f"Text report saved: {path}")
        return path

    def export_csv(self, path: str = None) -> str:
        ts   = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        path = path or f"ocrack_report_{ts}.csv"
        with open(path, "w", encoding="utf-8") as f:
            f.write("module,hash,plaintext,algo,tried,elapsed,timestamp\n")
            for r in self.results:
                if r.found:
                    for h, info in r.found.items():
                        f.write(
                            f"{r.module},{h},{info.get('plaintext','')},{info.get('algo','')},{r.tried},{r.elapsed},{r.timestamp}\n"
                        )
                else:
                    f.write(f"{r.module},{r.target},,,,{r.tried},{r.elapsed},{r.timestamp}\n")
        LOG.ok(f"CSV report saved: {path}")
        return path


REPORT = ReportEngine()

