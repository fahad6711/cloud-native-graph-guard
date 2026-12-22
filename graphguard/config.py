"""Central settings. Risk levels follow the Zero-Trust table in the project report."""

import os
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODEL_PATH = Path(os.environ.get("GG_MODEL_PATH", ROOT / "models" / "graphguard.pt"))
PATH_MODEL_PATH = Path(os.environ.get("GG_PATH_MODEL_PATH", ROOT / "models" / "attack_path.pt"))
PATH_TRAIN_WINDOWS = 300
PATH_TRAIN_EPOCHS = 40
REPORTS_DIR = ROOT / "reports"

# Length of the sliding analysis window (simulated minutes).
WINDOW_MINUTES = 10

# A node or edge at or above this risk raises an alert.
ALERT_THRESHOLD = 0.6

# Zero-Trust risk-based decision levels (see report, Step 7).
RISK_RATE_LIMIT = 0.60   # medium: slow down
RISK_REAUTH = 0.75       # high: ask the owner to log in again (OTP)
RISK_BLOCK = 0.85        # very high: block the token
RATE_LIMIT_PER_MINUTE = 30

# Risk given to graph structure the model has never seen.
NOVEL_EDGE_RISK = 0.70   # a service calling an endpoint it never called before
SHADOW_RISK = 0.90       # an undocumented endpoint that answers successfully

# Training defaults.
TRAIN_WINDOWS = 60
CALIBRATION_WINDOWS = 20
TRAIN_EPOCHS = 60
N_USERS = 40

# Live server.
PORT = int(os.environ.get("GG_PORT", "8000"))
WEBHOOK_URL = os.environ.get("GG_WEBHOOK_URL", f"http://127.0.0.1:{PORT}/gateway/rules")
# Shared secret for signing webhooks. Set GG_WEBHOOK_SECRET on both sides in a real deployment.
WEBHOOK_SECRET = os.environ.get("GG_WEBHOOK_SECRET") or secrets.token_hex(16)
ISTIO_NAMESPACE = os.environ.get("GG_ISTIO_NAMESPACE", "quickcart")
DB_PATH = os.environ.get("GG_DB_PATH")  # e.g. data/graphguard.db to persist live telemetry
TICK_SECONDS = 1.0         # real seconds between simulation ticks
TICK_SIM_SECONDS = 20      # simulated seconds per tick
ANALYZE_EVERY_TICKS = 2
CONFIRM_ANALYSES = 3      # behavioural verdicts must repeat this many analyses in a row

# Shadow mode (GG_SHADOW=1): every decision is logged and shown, none is applied to traffic.
SHADOW_MODE = os.environ.get("GG_SHADOW", "").strip().lower() in ("1", "true", "yes", "on")
# Gateway rules expire after this many seconds unless the decision is made again (0 = never).
RULE_TTL_SECONDS = float(os.environ.get("GG_RULE_TTL", "3600"))
