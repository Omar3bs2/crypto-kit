# CryptoKit — Interactive Cryptography Lab (RSA · DES · SHA-1)

A standalone, zero-dependency, offline-friendly web application that demonstrates **RSA**, **DES**, and **SHA-1** step-by-step, with a live synchronized **Code** panel that highlights the exact corresponding lines of the original Python implementations as you step through each algorithm.

## Features

- **RSA (Asymmetric Encryption & Decryption)**
  - `is_prime` verification, `n = p * q`, Euler's totient `φ(n) = (p-1)(q-1)`, `gcd(φ(n), e) = 1` Euclidean trace, Extended Euclidean Algorithm for `d = e⁻¹ mod φ(n)`.
  - Square-and-Multiply modular exponentiation trace for both Encryption (`C = M^e mod n`) and Decryption (`M = C^d mod n`).
- **DES (Symmetric 64-Bit Block Cipher)**
  - Full key schedule trace (`PC-1`, circular shifts, `PC-2` generating `K1..K16`).
  - Both **Encryption (`K1→K16`)** and **Decryption (`K16→K1`)** scenarios with one-click round-trip verification.
  - Inspectable Feistel round function `F(R, K)` for any round 1–16 and **interactive 8 S-Box 4×16 matrix lookups** (outer bits = row, inner 4 bits = column).
- **SHA-1 (One-Way 160-Bit Cryptographic Hash)**
  - Steps 1–12 matching `sha1_step_by_step.py`: ASCII → Binary → Padding (`1` + zeros + 64-bit length) → 16 words → 80-word schedule → `H0` → 80 rounds → final 160-bit digest.
  - **Integrity Verify** scenario demonstrating why SHA-1 has no decryption, complete with bit-diff **Avalanche Effect** percentage and hex diff highlighting.
  - Cross-checked against the browser's native Web Crypto `crypto.subtle.digest('SHA-1', ...)`.
- **Synchronized `Code` Button**: Highlights and auto-scrolls to the exact Python source lines for the active step (`Full File` and `Step Only` views).
- **Oral Exam Guide (`Guide`)**: Comparison table, Python function cheat sheet, and expected Q&A in English and Arabic.
- **Presentation Controls**: `Prev` / `Play` / `Next`, `Show All` toggle, Light/Dark theme, Arabic notes toggle (`عربي`), and keyboard shortcuts (`←`, `→`, `Space`, `C`).

## Usage

Open `index.html` directly in any modern browser — no build step or internet connection required!

### Optional: GitHub Pages
Enable **Settings → Pages → Deploy from branch (`main` / root)** to share a live link.
