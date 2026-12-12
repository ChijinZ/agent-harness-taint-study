"""Local inputs and generated files shared by the study scripts."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OPENCLAW_DIR = ROOT / "openclaw"
RAW = ROOT / "data" / "raw"
PROCESSED = ROOT / "data" / "processed"
OUTPUTS = ROOT / "outputs"
