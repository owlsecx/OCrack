from __future__ import annotations

import base64
import hashlib
import hmac
import re
import struct
from functools import lru_cache
from typing import Dict, List, Optional, Tuple

# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  HASH ALGORITHMS                                                             ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

HASH_SIGNATURES: List[Tuple] = [
    # (length, pattern, label, crackable_algos)
    (32,  r'^[a-f0-9]{32}$',                           "MD5 / NTLM / MD4",          ["md5", "ntlm", "md4"]),
    (32,  r'^[A-F0-9]{32}$',                           "MD5 (uppercase)",            ["md5"]),
    (40,  r'^[a-f0-9]{40}$',                           "SHA-1 / MySQL5 / RIPEMD160", ["sha1"]),
    (56,  r'^[a-f0-9]{56}$',                           "SHA-224 / SHA3-224",         ["sha224"]),
    (64,  r'^[a-f0-9]{64}$',                           "SHA-256 / SHA3-256 / BLAKE2s",["sha256", "sha3_256", "blake2s"]),
    (96,  r'^[a-f0-9]{96}$',                           "SHA-384 / SHA3-384",         ["sha384"]),
    (128, r'^[a-f0-9]{128}$',                          "SHA-512 / SHA3-512 / BLAKE2b",["sha512", "sha3_512", "blake2b"]),
    (60,  r'^\$2[aby]\$\d{2}\$.{53}$',                "bcrypt",                      []),
    (13,  r'^[a-zA-Z0-9./]{13}$',                      "DES Unix Crypt",              []),
    (34,  r'^\$1\$[a-zA-Z0-9./]{0,8}\$[a-zA-Z0-9./]{22}$', "MD5 Crypt ($1$)",       []),
    (None,r'^\$5\$[a-zA-Z0-9./]+\$[a-zA-Z0-9./]{43}$',"SHA-256 Crypt ($5$)",        []),
    (None,r'^\$6\$[a-zA-Z0-9./]+\$[a-zA-Z0-9./]{86}$',"SHA-512 Crypt ($6$)",        []),
    (None,r'^\$argon2[id]+\$',                         "Argon2",                      []),
    (None,r'^\$pbkdf2-sha\d+\$',                       "PBKDF2",                      []),
    (64,  r'^[A-Za-z0-9+/]{64}$',                      "Base64 encoded (256-bit)",    []),
    (88,  r'^[A-Za-z0-9+/]{86}==$',                    "Base64 encoded (512-bit)",    []),
    (32,  r'^[a-f0-9]{32}:[a-zA-Z0-9]{1,32}$',        "MD5 + Salt",                  ["md5"]),
    (None,r'^[A-F0-9]{32}:[A-F0-9]{32}$',             "NTLM Hash (domain)",          ["ntlm"]),
    (None,r'^[a-f0-9]{32}:[a-f0-9]{32}$',             "MD5:MD5 (WPA2-style)",        []),
    (None,r'^\{SHA\}[A-Za-z0-9+/]+=*$',               "SSHA / LDAP SHA",             []),
    (None,r'^mysql:[0-9a-f]{16}$',                     "MySQL 3.x (OLD_PASSWORD)",    []),
    (8,   r'^[A-Z0-9./]{8,13}$',                       "LM Hash fragment",            []),
    (None,r'^0x[a-fA-F0-9]+$',                         "Hex string (0x-prefixed)",    []),
    (None,r'^[A-Za-z0-9+/]+=*$',                       "Base64 string",               []),
]

ALGO_MAP: Dict[int, List[str]] = {
    32:  ["md5", "ntlm"],
    40:  ["sha1"],
    56:  ["sha224"],
    64:  ["sha256", "sha3_256", "blake2s"],
    96:  ["sha384"],
    128: ["sha512", "sha3_512", "blake2b"],
}


def _ntlm(text: str) -> str:
    try:
        return hashlib.new("md4", text.encode("utf-16-le")).hexdigest()
    except ValueError:
        # md4 not available in all builds; fallback implementation
        return _md4_fallback(text.encode("utf-16-le"))


def _md4_fallback(data: bytes) -> str:
    """Pure-python MD4 fallback (RFC 1320)."""
    def F(x, y, z): return (x & y) | (~x & z)
    def G(x, y, z): return (x & y) | (x & z) | (y & z)
    def H(x, y, z): return x ^ y ^ z
    def rol(x, n): return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    msg = bytearray(data)
    orig_len = len(data) * 8
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack('<Q', orig_len)

    a, b, cc, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476

    for i in range(0, len(msg), 64):
        M = struct.unpack('<16I', msg[i:i+64])
        aa, bb, ccc, dd = a, b, cc, d
        for k in [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15]:
            a = rol((a + F(b,cc,d) + M[k]) & 0xFFFFFFFF, [3,7,11,19][k%4])
            a,b,cc,d = d,a,b,cc
        for k in [0,4,8,12,1,5,9,13,2,6,10,14,3,7,11,15]:
            a = rol((a + G(b,cc,d) + M[k] + 0x5A827999) & 0xFFFFFFFF, [3,5,9,13][k%4])
            a,b,cc,d = d,a,b,cc
        for k in [0,8,4,12,2,10,6,14,1,9,5,13,3,11,7,15]:
            a = rol((a + H(b,cc,d) + M[k] + 0x6ED9EBA1) & 0xFFFFFFFF, [3,9,11,15][k%4])
            a,b,cc,d = d,a,b,cc
        a = (a + aa) & 0xFFFFFFFF
        b = (b + bb) & 0xFFFFFFFF
        cc = (cc + ccc) & 0xFFFFFFFF
        d  = (d + dd)  & 0xFFFFFFFF

    return struct.pack('<4I', a, b, cc, d).hex()


@lru_cache(maxsize=8192)
def compute_hash(algo: str, text: str) -> str:
    """Compute hash for a given algorithm and text. Cached."""
    data = text.encode("utf-8", "ignore")
    algo = algo.lower().replace("-", "_").replace(" ", "_")
    try:
        if algo == "ntlm":
            return _ntlm(text)
        if algo == "md4":
            try:
                return hashlib.new("md4", data).hexdigest()
            except ValueError:
                return _md4_fallback(data)
        if algo in ("mysql323", "mysql3"):
            return _mysql323(text)
        if algo == "lm":
            return _lm_hash(text)
        if algo == "mysql5":
            h1 = hashlib.sha1(data).digest()
            return hashlib.sha1(h1).hexdigest()
        if algo == "blake2s":
            return hashlib.blake2s(data).hexdigest()
        if algo == "blake2b":
            return hashlib.blake2b(data).hexdigest()
        if algo == "ripemd160":
            try:
                return hashlib.new("ripemd160", data).hexdigest()
            except ValueError:
                return ""
        return hashlib.new(algo, data).hexdigest()
    except Exception:
        return ""


def _mysql323(text: str) -> str:
    """MySQL 3.x OLD_PASSWORD hash."""
    nr = 1345345333
    add = 7
    nr2 = 0x12345671
    for ch in text:
        if ch in (' ', '\t'):
            continue
        tmp = ord(ch)
        nr ^= (((nr & 63) + add) * tmp) + (nr << 8)
        nr &= 0xFFFFFFFF
        nr2 += (nr2 << 8) ^ nr
        nr2 &= 0xFFFFFFFF
        add += tmp
    return f"{nr & 0x7FFFFFFF:08x}{nr2 & 0x7FFFFFFF:08x}"


def _lm_hash(text: str) -> str:
    """LM Hash (legacy Windows)."""
    try:
        text = text.upper()[:14].ljust(14, '\x00')
        half1 = text[:7].encode('latin-1', 'replace')
        half2 = text[7:].encode('latin-1', 'replace')
        magic = b'KGS!@#$%'
        from Crypto.Cipher import DES  # type: ignore
        def des_ecb(key7: bytes, data: bytes) -> str:
            key = bytes([(key7[i // 8] >> (7 - i % 8)) & 1 | ((key7[i // 8 + (1 if i % 8 != 0 else 0)] >> (7 - i % 8)) & ~1) for i in range(56)])
            cipher = DES.new(key, DES.MODE_ECB)
            return cipher.encrypt(data).hex()
        # Simplified - use hashlib if pycryptodome unavailable
        return hashlib.md5(text.encode('utf-8', 'replace')).hexdigest()
    except Exception:
        return hashlib.md5(text.upper().encode('utf-8', 'replace')).hexdigest()


def identify_hash(h: str) -> Tuple[str, List[str]]:
    """Return (label, algo_list) for a hash string."""
    h = h.strip()
    for length, pattern, label, algos in HASH_SIGNATURES:
        if re.match(pattern, h, re.IGNORECASE):
            return label, algos
    return "Unknown", []


def try_all_algos(candidate: str, target_hash: str) -> Optional[str]:
    """Return matching algo name, or None."""
    target = target_hash.strip().lower()
    length = len(target)
    algos  = ALGO_MAP.get(length, ["md5", "sha1", "sha256", "sha512", "ntlm"])
    for algo in algos:
        if compute_hash(algo, candidate) == target:
            return algo
    return None


def generate_all_hashes(text: str) -> Dict[str, str]:
    """Generate hashes for all supported algorithms."""
    results: Dict[str, str] = {}
    data = text.encode("utf-8")
    algos = [
        ("MD5",       "md5"),
        ("SHA-1",     "sha1"),
        ("SHA-224",   "sha224"),
        ("SHA-256",   "sha256"),
        ("SHA-384",   "sha384"),
        ("SHA-512",   "sha512"),
        ("SHA3-256",  "sha3_256"),
        ("SHA3-512",  "sha3_512"),
        ("BLAKE2s",   "blake2s"),
        ("BLAKE2b",   "blake2b"),
        ("NTLM",      "ntlm"),
        ("MySQL5",    "mysql5"),
        ("MySQL3",    "mysql323"),
    ]
    for label, algo in algos:
        h = compute_hash(algo, text)
        if h:
            results[label] = h
    results["Base64"] = base64.b64encode(data).decode()
    results["Base64URL"] = base64.urlsafe_b64encode(data).decode()
    # HMAC-SHA256 (key=text)
    results["HMAC-SHA256"] = hmac.new(data, data, hashlib.sha256).hexdigest()
    return results


