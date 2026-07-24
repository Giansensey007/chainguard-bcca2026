# ChainGuard: BCCA 2026 Camera-Ready Artifact

<!-- After enabling this repo on zenodo.org and publishing the v1.0.0 release, replace ZENODO_DOI below with the assigned DOI. -->
<!-- [![DOI](https://zenodo.org/badge/DOI/ZENODO_DOI.svg)](https://doi.org/ZENODO_DOI) -->

Reproducible experimental pipeline for **ChainGuard: A Blockchain-Based Immutable Audit Framework for LLM Inference with EU AI Act Compliance** (BCCA 2026, Paper ID `2620975460`).

The script runs the camera-ready evaluation on Ethereum Sepolia:

- 100 live blockchain commits + independent verification
- 2,000 adversarial trials (deletion, modification, replay, chain-regeneration)
- Comparisons vs Hash-Chain, CT-Merkle, SQLite, and LogStamping
- Bootstrap / Wilson CIs, Welch's *t*, Cohen's *d*, L2 cost sensitivity
- Publication figures (PDF/PNG), Excel workbooks, and summary artefacts

## Prerequisites

- Python 3.10 or newer
- A Sepolia account funded with test ETH (the full run consumes about 11.3M gas: contract deployment plus 100 commits)
- Internet access at runtime: `py-solc-x` downloads solc 0.8.20 on first run, and `transformers` downloads the GPT-2 (124M) weights from the Hugging Face Hub
- Expect roughly 30-35 minutes wall-clock for the full pipeline (dominated by Sepolia block confirmations)

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # then fill in your credentials
```

The script reads `.env` from its own directory at startup; already-exported environment variables take precedence.

| Variable | Description |
|---|---|
| `SEPOLIA_PRIVATE_KEY` | Funded Sepolia account key (required) |
| `SEPOLIA_RPC_URL` | Optional; defaults to `https://rpc.sepolia.org` |

```bash
python chainguard.py
```

Artefacts are written under `outputs/` (gitignored).

## Results

The camera-ready run is archived under `results/`:

- `chainguard_summary.txt`: full results summary
- `chainguard_results.xlsx`: multi-sheet workbook (TDR, latency, gas, L2 costs, statistics)
- `experiment.log`: complete run log
- `figures/`: `fig1` through `fig8` correspond one-to-one to Figures 1-8 of
  the paper (PDF and PNG): `fig1` audit-pipeline architecture, `fig2` TDR
  heatmap, `fig3` per-attack detection bars, `fig4` latency decomposition,
  `fig5` latency CDF, `fig6` confirmation-time series, `fig7` gas time
  series, `fig8` L1 vs L2 cost. `fig9` (overhead distribution) and `fig10`
  (effect-size forest plot) are supplementary analyses not shown in the paper.
- `data/`: raw records, checkpoints, verification cache, and the local IPFS store

## Determinism

`SEED = 20260707` fixes randomised attack selection for reproducible adversarial evaluation after the live anchoring phase.

## License

MIT, see [LICENSE](LICENSE).
