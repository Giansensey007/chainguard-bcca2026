# ChainGuard: BCCA 2026 Camera-Ready Artifact

<!-- After enabling this repo on zenodo.org and publishing the v1.0.0 release, replace ZENODO_DOI below with the assigned DOI. -->
<!-- [![DOI](https://zenodo.org/badge/DOI/ZENODO_DOI.svg)](https://doi.org/ZENODO_DOI) -->

Reproducible experimental pipeline for **ChainGuard: A Blockchain-Based Immutable Audit Framework for LLM Inference with EU AI Act Compliance** (BCCA 2026, Paper ID `2620975460`).

The script runs the camera-ready evaluation on Ethereum Sepolia:

- 100 live blockchain commits + independent verification
- 2,000 adversarial trials (deletion, modification, replay, chain-regeneration)
- Comparisons vs Hash-Chain, CT-Merkle, SQLite, and LogStamping
- Bootstrap / Wilson CIs, Welch’s *t*, Cohen’s *d*, L2 cost sensitivity
- Publication figures (PDF/PNG), Excel workbooks, and summary artefacts

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # then edit credentials
```

Required environment variables:

| Variable | Description |
|---|---|
| `SEPOLIA_PRIVATE_KEY` | Funded Sepolia account key |
| `SEPOLIA_RPC_URL` | Optional; defaults to `https://rpc.sepolia.org` |

```bash
export SEPOLIA_PRIVATE_KEY=0xYOUR_KEY
export SEPOLIA_RPC_URL=https://rpc.sepolia.org   # optional
python chainguard.py
```

Artefacts are written under `outputs/` (gitignored).

## Results

The camera-ready run is archived under `results/`:

- `chainguard_summary.txt`: full results summary
- `chainguard_results.xlsx`: multi-sheet workbook (TDR, latency, gas, L2 costs, statistics)
- `experiment.log`: complete run log
- `figures/`: all paper figures (PDF and PNG)
- `data/`: raw records, checkpoints, verification cache, and the local IPFS store

## Determinism

`SEED = 20260707` fixes randomised attack selection for reproducible adversarial evaluation after the live anchoring phase.

## License

MIT, see [LICENSE](LICENSE).
