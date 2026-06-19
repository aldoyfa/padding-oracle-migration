# Padding Oracle Session Cookie Lab

This repository accompanies the paper **"Padding Oracle Attack on AES-CBC
Encrypted Web Session Cookies and Migration to AES-GCM Authenticated Tokens."**
It is an intentionally vulnerable, local-only research prototype. Do not point
the attack code at systems you do not own or have explicit permission to test.

## Components

- `padding_oracle_lab/tokens.py`: AES-256-CBC, CBC Encrypt-then-MAC, and
  AES-256-GCM token codecs.
- `padding_oracle_lab/attack.py`: bytewise PKCS#7 padding-oracle recovery.
- `padding_oracle_lab/app.py`: Flask endpoints `POST /login`, `GET /profile`,
  and `GET /health`.
- `padding_oracle_lab/experiments.py`: reproducible attack, mutation, size,
  and performance experiments.
- `padding_oracle_lab/plots.py`: publication figures generated from raw CSV.
- `tests/`: unit, negative, attack, and Flask integration tests.

## Reproduce

Create an isolated environment and install the pinned dependency ranges:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
```

Run the tests and full paper experiment:

```powershell
python -m pytest -q
python -m padding_oracle_lab.experiments --profile full --output-dir results
python -m padding_oracle_lab.plots --results results --output-dir figures
```

The full profile runs 10 attacks each for 2, 4, and 8 ciphertext blocks, five
attacks for 16 blocks, 1,000 mutations per scheme, and five benchmark rounds of
10,000 operations. The fixed seed is stored in `results/metadata.json`. The
research keys are deterministic and public; they must never be reused outside
this lab.

For a fast smoke test, replace `--profile full` with `--profile quick`.

## Local Web Demonstration

```powershell
$env:TOKEN_MODE = 'cbc-leaky'
python -m padding_oracle_lab.app
```

Supported modes are `cbc-leaky`, `cbc-unified`, `etm`, and `gcm`. The app binds
to `127.0.0.1:5000`. The `secure=False` cookie setting exists only because this
is a local HTTP demonstration; a deployed application must use HTTPS and a
`Secure` cookie.