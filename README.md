<h1 align="center">🦉 OCrack</h1>

<p align="center"><b>Professional Hash & Password Cracker</b><br/>
Dictionary · Brute-force · Mask · Hybrid · Combinator · Markov · Mutation rules · Unix crypt</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OPass-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OPass"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OCrack/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use Ocrack only on hashes and systems you own or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **Ocrack is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

Ocrack is an interactive terminal hash and password cracker for penetration
testing and CTF work. It identifies a hash, then attacks it with a dictionary
(plus mutation rules), brute force, a Hashcat-style mask, a hybrid of wordlist
and mask, a combinator of two wordlists, or a Markov-chain generator. It hashes
text across many algorithms, analyses password strength and entropy, cracks
Unix `crypt` shadow hashes (`$1$`/`$5$`/`$6$`/bcrypt/DES), benchmarks throughput,
and extracts hashes from files. Everything runs from a menu, or straight from
the command line for scripting, with JSON report export.

---

## 💭 Why I built this

Password auditing means juggling a dozen tricks — identify the hash, try a
wordlist, add mutation rules, fall back to a mask, benchmark how fast an
algorithm even is. I wanted one self-contained tool that does all of that from
a single menu, works on a stock Python with no mandatory third-party packages,
and can also be driven from the command line for a quick identify-and-crack in a
script. That is Ocrack.

— Khaled.s.Haddad

---

## ✨ Features

- **15 modules** from one menu: hash identifier, dictionary, brute force, mask,
  rule mutator, hash generator, batch crack, hybrid, Markov chain, combinator,
  password analyzer, benchmark, wordlist tools, hash extractor, Unix crypt cracker
- **Many algorithms** — MD5, SHA-1/224/256/384/512, SHA3-256/512, BLAKE2s/BLAKE2b,
  NTLM, MySQL3/MySQL5, LM, MySQL323, plus Base64 / HMAC-SHA256 generation
- **Dictionary attack** with a built-in wordlist and optional external wordlists
- **Mutation engine** — leet, case, affixes and rule-based transforms
- **Brute force** with configurable charset and length range
- **Mask attack** — Hashcat-compatible `?l?u?d?s` patterns
- **Hybrid & combinator** attacks, and a **Markov-chain** statistical generator
- **Unix crypt cracker** for `$1$` / `$5$` / `$6$` / bcrypt / DES shadow hashes
- **Hash identifier** — detects type from length and pattern
- **Password analyzer** — entropy and crack-time estimation
- **Benchmark** — hash throughput per algorithm
- **Wordlist tools** — sort, filter, merge, deduplicate
- **Threaded cracking** with a live progress view and **JSON report** export
- **Auto-crack** — smart multi-stage attack (`-A`): potfile → wordlist + rules → masks, with `--deep` for a larger search
- **Potfile** — cracked hashes are remembered in `~/.ocrack` and skipped on the next run (`--show`, `--potfile`, `--no-potfile`)
- **Rule files** — apply an external Hashcat-style rules file to the wordlist (`--rules`)
- **CLI mode** — `-i` identify, `-g` generate, `-H` crack, `-A` auto, `-b` batch, `-M` mask
- Pure Python standard library; optionally uses `bcrypt` / `argon2-cffi` when installed

---

## ⚙️ Requirements

- **Linux**
- From source: Python 3.8+ (standard library)
- Optional: [bcrypt](https://pypi.org/project/bcrypt/) and
  [argon2-cffi](https://pypi.org/project/argon2-cffi/) for those crypt schemes —
  Ocrack degrades gracefully when they are not installed

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `Ocrack` from the
[v2.0.0 release](https://github.com/owlsecx/OCrack/releases/tag/v2.0.0):

```bash
chmod +x Ocrack
./Ocrack
```

**From source:**

```bash
git clone https://github.com/owlsecx/OCrack.git
cd OCrack
pip install .          # installs the `Ocrack` command
# or run it without installing:
python3 -m ocrack
```

---

## 🚀 Usage

Launch `Ocrack` with no arguments for the interactive menu, or drive it from the
command line:

```bash
# identify a hash
Ocrack -i 5f4dcc3b5aa765d61d8327deb882cf99

# dictionary crack with mutation
Ocrack -H 5f4dcc3b5aa765d61d8327deb882cf99 -w rockyou.txt -m

# generate every hash type for a string
Ocrack -g "P@ssword123"

# batch crack to a JSON report
Ocrack -b hashes.txt -w rockyou.txt -t 8 -o report.json

# mask attack
Ocrack -M 5f4dcc3b5aa765d61d8327deb882cf99 --mask "?l?l?l?l?d?d"

# auto-crack: potfile → wordlist + rules → masks
Ocrack -A 5f4dcc3b5aa765d61d8327deb882cf99 -w rockyou.txt --rules best64.rule

# show everything cracked so far (from the potfile)
Ocrack --show
```

---

## 🗂️ Project layout

```
ocrack/
  cli.py          command-line entry point & argument handling
  menu.py         interactive main menu & Unix crypt cracker
  modules.py      interactive attack/analysis modules
  crackers.py     dictionary / brute / mask / hybrid / combinator engines
  hashing.py      hash algorithms & identification
  mutation.py     leet / rule mutation engine
  mask.py         Hashcat-compatible mask engine
  markov.py       Markov-chain generator
  combinator.py   combinator engine
  wordlist.py     built-in wordlist & loader
  strength.py     entropy & password-strength analysis
  benchmark.py    throughput benchmark
  report.py       JSON report engine
  stats.py        crack statistics tracker
  session.py      shared cracker instances
  signals.py      clean signal handling
  ui.py           terminal UI primitives
  logging_.py     colour logger
  theme.py        colours & theme
  deps_compat.py  optional-dependency shim (bcrypt / argon2 / readline)
```

---

## 🔍 Transparency

Ocrack is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It only hashes and cracks the input you give it, on your machine — it never
contacts the network. Verify it yourself — read `crackers.py` and `hashing.py`.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OCrack/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
