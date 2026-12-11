"""Shared settings for the whole pipeline (paths, time windows, colours)."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw"
PROCESSED = ROOT / "data" / "processed"
OUT = ROOT / "outputs"
FIG = OUT / "figures"
for p in (RAW, PROCESSED, OUT, FIG):
    p.mkdir(parents=True, exist_ok=True)

SEED = 42
START_UTC = "2026-11-02 00:00:00"   # first day of the simulated logs
DAYS = 3

WINDOW = "15min"          # correlation window (entity = source IP)
SESSION_LOOKBACK_MIN = 60  # how far back to look for a login when filling a missing web IP

INTERNAL_PREFIX = "10."
SERVERS = {"web": "10.0.1.10", "ssh": "10.0.1.20", "db": "10.0.1.30", "vpn": "10.0.1.40"}

# Colours (validated categorical palette, fixed order)
C_FW, C_AUTH, C_WEB = "#257de0", "#f47230", "#00b894"
C_ATTACK, C_BENIGN, C_GREY = "#ec4647", "#9aa5b1", "#666666"
SOURCE_COLORS = {"firewall": C_FW, "auth": C_AUTH, "web": C_WEB}
