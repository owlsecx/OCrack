from __future__ import annotations

import os
from typing import List, Set

from .logging_ import LOG

# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  BUILT-IN WORDLIST                                                           ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

BUILTIN_WORDS: List[str] = [
    # Top common passwords
    "password", "123456", "12345678", "qwerty", "abc123", "monkey",
    "1234567", "letmein", "trustno1", "dragon", "baseball", "iloveyou",
    "master", "sunshine", "ashley", "bailey", "passw0rd", "shadow",
    "123123", "654321", "superman", "qazwsx", "michael", "football",
    "batman", "admin", "root", "toor", "pass", "test", "1234",
    "welcome", "login", "hello", "princess", "solo", "qwerty123",
    "666666", "111111", "1q2w3e4r", "zxcvbn", "password1", "password123",
    "p@ssword", "p@ss123", "P@ssw0rd", "P@ssword1", "Admin@123", "admin123",
    "changeme", "default", "123456789", "1234567890", "000000", "999999",
    "123321", "121212", "123qwe", "qwertyuiop", "asdfghjkl", "zxcvbnm",
    "1qaz2wsx", "q1w2e3r4", "a1b2c3d4", "pass@123", "secret", "oracle",
    "postgres", "mysql", "redis", "mongo", "elastic", "cisco", "cisco123",
    "ubnt", "raspberry", "alpine", "openssl", "system", "network", "server",
    "user", "guest", "invalid", "nobody", "temp", "testing", "qweasd",
    "password!", "password1!", "P@$$w0rd", "Passw0rd!", "Admin1234",
    "1qazXSW@", "P@$$word1", "abc@123", "secure", "security", "office",
    "manager", "director", "chairman", "executive", "computer", "internet",
    "mouse", "keyboard", "monitor", "laptop", "desktop", "windows",
    "linux", "ubuntu", "debian", "kali", "parrot", "arch", "fedora",
    "centos", "redhat", "macos", "android", "iphone", "apple", "google",
    "facebook", "twitter", "amazon", "microsoft", "samsung", "huawei",
    # CTF/security common
    "flag", "ctf", "hacker", "hack", "exploit", "payload", "shell",
    "reverse", "pwned", "pwnme", "getshell", "rootme", "hackit",
    "0day", "zeroday", "vuln", "rce", "sqli", "xss", "lfi", "rfi",
    # Names
    "john", "jane", "bob", "alice", "charlie", "david", "michael",
    "jessica", "sarah", "melissa", "jennifer", "ashley", "daniel",
    "james", "robert", "william", "joseph", "thomas", "christopher",
    # Arabic names (common)
    "ahmed", "mohammed", "ali", "omar", "ibrahim", "khalid", "hassan",
    "hussein", "mustafa", "yusuf", "khaled", "tariq", "walid", "nasser",
    "sami", "faisal", "abdallah", "rahman", "kareem", "samir",
    # Numbers
    "123", "1234", "12345", "111111", "222222", "333333", "777777",
    "password2024", "password2025", "admin2024", "admin2025",
]


# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  WORDLIST LOADER & DEDUPLICATION                                             ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

def load_wordlist(path: str, limit: int = 0, encoding: str = "utf-8") -> List[str]:
    """Load wordlist from file, return deduplicated list."""
    words: List[str] = []
    seen: Set[str] = set()
    try:
        with open(path, encoding=encoding, errors="ignore") as f:
            for line in f:
                w = line.rstrip("\n\r")
                if w and w not in seen:
                    seen.add(w)
                    words.append(w)
                    if limit and len(words) >= limit:
                        break
    except OSError as e:
        LOG.error(f"Cannot open wordlist: {e}")
    return words


def find_wordlists() -> List[str]:
    """Auto-discover common wordlist locations on Debian/Kali."""
    candidates = [
        "/usr/share/wordlists/rockyou.txt",
        "/usr/share/wordlists/fasttrack.txt",
        "/usr/share/wordlists/dirb/common.txt",
        "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
        "/usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-1000.txt",
        "/usr/share/seclists/Passwords/xato-net-10-million-passwords-100.txt",
        "/opt/wordlists/rockyou.txt",
        "rockyou.txt",
        "wordlist.txt",
    ]
    return [p for p in candidates if os.path.exists(p)]


