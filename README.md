# Depot

A small private portfolio app (installable web app).

- The code in this repository contains **no personal data**.
- All data lives in `data.enc`, encrypted with AES-256-GCM. The key comes from a passphrase via PBKDF2-SHA256 (`key.json` holds the salt and iteration count). Without the passphrase the file cannot be read.
- The app decrypts the data only on the user's device (WebCrypto). No trackers, no external requests.

## Updates

- **Every weeknight** a GitHub Actions job (`.github/workflows/update.yml`) runs `tools/fetch.py` on GitHub's servers: end-of-day prices from Yahoo Finance, cross-checked with Stooq; the EUR/USD reference rate from the European Central Bank. **On Saturdays** it also refreshes analyst data. No personal computer needs to be on.
- The job reads the passphrase from the repository secret `DEPOT_PASS`. Its log prints only counts, never names or values; `status.json` shows the result of the last run.
- **Content updates** (news, explanations, suggestions) arrive through `inbox/`: they are sealed with the public key in `inbox.pub`, and only the nightly job, which holds the private key inside the encrypted data, can open them. Whoever writes them never sees the portfolio. See `tools/inbox.py`.
- `tools/crypt.py` implements the encryption; `tools/update.py` merges data by hand.

## Setup

1. Settings → Secrets and variables → Actions → New repository secret: `DEPOT_PASS` = the app passphrase.
2. Settings → Pages → Build and deployment → Source: **GitHub Actions**. The same workflow publishes the app after every data update and every code change.
3. Actions → *update data* → *Run workflow* once to test; then check `status.json`.

© 2026 Amir. All rights reserved. Third-party parts: d3 (ISC licence, `lib/d3-LICENSE.txt`), Vazirmatn font (SIL Open Font License, `fonts/Vazirmatn-OFL.txt`).
