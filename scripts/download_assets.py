#!/usr/bin/env python3
"""
Download CyberAI ML model weights, inference datasets, and MITRE ATT&CK STIX data.

By default, downloads:
  1. MITRE ATT&CK Enterprise STIX bundle -> backend/enterprise-attack.json
  2. Model weights & inference artifacts from Hugging Face Space/Repo
     (override with --hf-repo or HF_ASSETS_BASE_URL env var).

Usage:
    python scripts/download_assets.py --check
    python scripts/download_assets.py
"""
import argparse
import os
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKEND = ROOT / "backend"

MITRE_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
)
DEFAULT_HF_BASE = os.environ.get(
    "HF_ASSETS_BASE_URL",
    "https://huggingface.co/spaces/benzmehdi/cyber/resolve/main",
)

HF_ASSETS = [
    # HDFS LSTM
    "models/lstm_final.keras",
    "models/vocab.pkl",
    # SSH Auth CNN-BiLSTM-Attention
    "models/ssh_model.keras",
    "models/ssh_vocab.pkl",
    "models/ssh_label_encoder.pkl",
    # UEBA Insider Threat MultiScale CNN-BiLSTM
    "models/ueba_model.keras",
    "models/ueba_scaler.pkl",
    "models/ueba_label_encoder.pkl",
    "models/ueba_feature_cols.pkl",
    # Network Three-Stage Pipeline (LightGBM + XGBoost + PyTorch Autoencoder)
    "artifacts/network/feature_cols_final.pkl",
    "artifacts/network/scaler.pkl",
    "artifacts/network/label_encoder.pkl",
    "artifacts/network/label_encoder_stage2.pkl",
    "artifacts/network/lightgbm_model.txt",
    "artifacts/network/xgb_stage2_attack_classifier.json",
    "artifacts/network/autoencoder.pt",
    "artifacts/network/zero_day_threshold.pkl",
    "artifacts/network/inference_set.parquet",
    # Pre-computed & replay inference data
    "data/inference_samples.txt",
    "data/inference_labels.csv",
    "data/ssh_inference_samples.txt",
    "data/ssh_inference_results.json",
    "data/ueba_inference_results.json",
]


def download_file(urls: list[str], dest: Path, force: bool = False) -> bool:
    if dest.exists() and not force:
        print(f"  [SKIP] {dest.relative_to(ROOT)} (already exists)")
        return True
    dest.parent.mkdir(parents=True, exist_ok=True)
    last_exc = None
    for url in urls:
        print(f"  [GET ] {url} -> {dest.relative_to(ROOT)}")
        try:
            urllib.request.urlretrieve(url, dest)
            return True
        except Exception as exc:
            last_exc = exc
    print(f"  [FAIL] {dest.relative_to(ROOT)}: {last_exc}")
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Check or download CyberAI assets.")
    parser.add_argument("--check", action="store_true", help="Only report missing files without downloading.")
    parser.add_argument("--force", action="store_true", help="Re-download existing files.")
    parser.add_argument("--base-url", default=DEFAULT_HF_BASE, help="Base URL for backend assets.")
    args = parser.parse_args()

    base = args.base_url.rstrip("/")
    all_targets = [([MITRE_URL], BACKEND / "enterprise-attack.json")] + [
        ([f"{base}/backend/{rel}", f"{base}/{rel}"], BACKEND / rel) for rel in HF_ASSETS
    ]

    if args.check:
        missing = 0
        for _, dest in all_targets:
            status = "OK     " if dest.exists() else "MISSING"
            if not dest.exists():
                missing += 1
            print(f"  [{status}] {dest.relative_to(ROOT)}")
        print(f"\nMissing: {missing}/{len(all_targets)}")
        return 1 if missing else 0

    print("Downloading CyberAI ML assets and MITRE ATT&CK knowledge base...")
    ok = True
    for urls, dest in all_targets:
        if not download_file(urls, dest, force=args.force):
            ok = False

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
