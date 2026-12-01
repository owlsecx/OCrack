from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import List

# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  ENTROPY & PASSWORD ANALYSIS                                                 ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

@dataclass
class PasswordStrength:
    password: str
    length: int
    entropy_bits: float
    charset_size: int
    crack_time_est: str
    score: int          # 0-100
    label: str
    suggestions: List[str]


def analyze_password(password: str) -> PasswordStrength:
    """Analyze password entropy and strength."""
    length = len(password)
    charset = 0
    if re.search(r'[a-z]', password): charset += 26
    if re.search(r'[A-Z]', password): charset += 26
    if re.search(r'[0-9]', password): charset += 10
    if re.search(r'[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>\/?]', password): charset += 32
    if charset == 0: charset = 1
    entropy = length * math.log2(max(charset, 1))

    # Crack time at 1 billion hashes/sec
    combos = charset ** length
    seconds = combos / 1_000_000_000
    if seconds < 1:
        crack_time = "Instant"
    elif seconds < 60:
        crack_time = f"{seconds:.1f} seconds"
    elif seconds < 3600:
        crack_time = f"{seconds/60:.1f} minutes"
    elif seconds < 86400:
        crack_time = f"{seconds/3600:.1f} hours"
    elif seconds < 31536000:
        crack_time = f"{seconds/86400:.0f} days"
    elif seconds < 31536000 * 100:
        crack_time = f"{seconds/31536000:.0f} years"
    else:
        crack_time = "Centuries"

    # Score
    score = min(int(entropy / 1.28), 100)
    if length < 8:   score = max(score - 30, 0)
    if length >= 16: score = min(score + 10, 100)

    if score < 20:   label = "Very Weak"
    elif score < 40: label = "Weak"
    elif score < 60: label = "Fair"
    elif score < 80: label = "Strong"
    else:            label = "Very Strong"

    suggestions = []
    if length < 12:  suggestions.append("Use at least 12 characters")
    if not re.search(r'[A-Z]', password): suggestions.append("Add uppercase letters")
    if not re.search(r'[0-9]', password): suggestions.append("Add numbers")
    if not re.search(r'[^a-zA-Z0-9]', password): suggestions.append("Add special characters")
    if len(set(password)) < length // 2:   suggestions.append("Use more unique characters")

    return PasswordStrength(
        password=password, length=length, entropy_bits=round(entropy, 2),
        charset_size=charset, crack_time_est=crack_time,
        score=score, label=label, suggestions=suggestions
    )


