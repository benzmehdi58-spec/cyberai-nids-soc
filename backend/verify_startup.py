#!/usr/bin/env python3
"""
Verify that model artifacts, inference datasets, and environment configuration
are in place before starting or deploying the CyberAI backend.
Usage: python verify_startup.py
"""
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
print(f"Working directory: {HERE}\n")

try:
    from dotenv import load_dotenv
    load_dotenv(HERE / ".env")
    load_dotenv(ROOT / ".env")
except ImportError:
    pass

# ── Model & data artifacts ───────────────────────────────────────────────────
artifacts = [
    HERE / "models" / "vocab.pkl",
    HERE / "models" / "lstm_final.keras",
    HERE / "models" / "ssh_model.keras",
    HERE / "models" / "ssh_vocab.pkl",
    HERE / "models" / "ssh_label_encoder.pkl",
    HERE / "models" / "ueba_model.keras",
    HERE / "models" / "ueba_scaler.pkl",
    HERE / "models" / "ueba_label_encoder.pkl",
    HERE / "models" / "ueba_feature_cols.pkl",
    HERE / "artifacts" / "network" / "feature_cols_final.pkl",
    HERE / "artifacts" / "network" / "scaler.pkl",
    HERE / "artifacts" / "network" / "label_encoder.pkl",
    HERE / "artifacts" / "network" / "label_encoder_stage2.pkl",
    HERE / "artifacts" / "network" / "lightgbm_model.txt",
    HERE / "artifacts" / "network" / "xgb_stage2_attack_classifier.json",
    HERE / "artifacts" / "network" / "autoencoder.pt",
    HERE / "artifacts" / "network" / "zero_day_threshold.pkl",
    HERE / "artifacts" / "network" / "inference_set.parquet",
    HERE / "data" / "inference_samples.txt",
    HERE / "data" / "inference_labels.csv",
    HERE / "data" / "ssh_inference_results.json",
    HERE / "data" / "ssh_inference_samples.txt",
    HERE / "data" / "ueba_inference_results.json",
]

print("── Artifact checks ─────────────────────────────────────────")
all_ok = True
for path in artifacts:
    exists = path.exists()
    size   = path.stat().st_size if exists else 0
    status = "OK   " if exists else "MISSING"
    size_str = f"{size/1024:.1f} KB" if exists else "—"
    print(f"  [{status}] {path.relative_to(HERE)!s:<55} {size_str}")
    if not exists:
        all_ok = False

# ── Environment variables ────────────────────────────────────────────────────
print("\n── Environment variable checks ─────────────────────────────")
openrouter_key = os.environ.get("OPENROUTER_API_KEY")
anthropic_key  = os.environ.get("ANTHROPIC_API_KEY")
print(f"  [{'OK   ' if openrouter_key else 'WARN '}] OPENROUTER_API_KEY (required for AI SOC Agent & Analyst Chat)")
print(f"  [{'OK   ' if anthropic_key else 'OPT  '}] ANTHROPIC_API_KEY (optional for RAGAnalyzer vulnerability synthesis)")

# ── Port configuration check (cross-platform) ────────────────────────────────
print("\n── Port configuration check ────────────────────────────────")
run_server_text = (HERE / "run_server.py").read_text(encoding="utf-8")
if 'os.environ.get("PORT"' in run_server_text:
    print("  [OK   ] Dynamic PORT env var configured in run_server.py (default 8000, HF Spaces 7860)")
else:
    print("  [WARN ] PORT env var handling not found in run_server.py")

print()
if all_ok:
    print("✓ All required model and data artifacts are present.")
else:
    print("✗ Fix the MISSING artifacts above before starting the server.")
    sys.exit(1)
