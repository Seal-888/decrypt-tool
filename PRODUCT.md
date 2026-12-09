# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users
- Security and development practitioners who, on the job, need to check ciphertext, tokens, or certificate private keys, or to analyze an outage or integration failure where "it won't decrypt."
- CTF players and cryptography learners who experiment by changing algorithm, mode, IV position, and encoding.
- It is opened on work PCs (including offline, network-separated environments) and personal PCs alike.

## Product Purpose
Put IV, ciphertext, and key (or a password, RSA private key, or token) in and get the plaintext back. When the settings are unknown, it tries combinations and ranks the candidates. Success means a user who doesn't know the format can go from pasting the input to finding a readable result without leaving the page.

## Positioning
- Offline single HTML file plus a Python CLI with the same features, producing identical results (parity verified by tests).
- Covers Korean-specific formats: ARIA, SEED, and the accredited/financial certificate signPri.key.
- Automatic settings search: shows candidates ranked by score, and turns the chosen candidate straight into a CLI command and a settings form.

## Operating Context
- Paste values from logs, API responses, or config files, or open a file.
- Moves between HTML and CLI (the auto-search result is shown as a CLI command).
- Released publicly on GitHub (Seal-888/decrypt-tool, MIT).

## Capabilities and Constraints
- The single file must work offline. External fonts, CDNs, and network requests are not allowed (blocked by CSP `default-src 'none'`).
- Six tabs: symmetric key, RSA, hybrid, password, token, auto search. The core logic is in decrypt-core.js; the UI is in template.html, built by build.py.
- No encryption feature (decryption and analysis only).

## Brand Commitments
- Name: Decrypt Tool. An open-source tool separate from the blog "정보보호 한잔"; it does not use the blog's branding.
- Korean UI.

## Evidence on Hand
- README.md, SECURITY.md, test vectors. No user reviews, usage numbers, or adopting organizations; do not invent any.

## Product Principles
- Clarity of input and result comes first. Show the length, format, and failure reason of each value right away.
- Everything is processed inside the browser, and the screen makes that trust visible.
- Strong guesses are labeled as guesses and confirmed results as confirmed (score 100 vs. estimated).

## Accessibility & Inclusion
- Keyboard-only use (tabs, Ctrl+Enter). Color contrast WCAG AA.
