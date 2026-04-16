"""
FinOps Engine configuration.
All values are read from environment variables with sensible defaults.
"""
import os
from pathlib import Path

# ── Inventory Engine connection ───────────────────────────────────────────────
# The running inventory engine base URL (no trailing slash).
# Override with INVENTORY_ENGINE_URL env var in production.
INVENTORY_ENGINE_URL: str = os.getenv("INVENTORY_ENGINE_URL", "http://localhost:8022")

# HTTP timeout (seconds) for the long-running POST /scan call
INVENTORY_SCAN_TIMEOUT: int = int(os.getenv("INVENTORY_SCAN_TIMEOUT", "300"))

# HTTP timeout (seconds) for paginated GET /assets calls
INVENTORY_FETCH_TIMEOUT: int = int(os.getenv("INVENTORY_FETCH_TIMEOUT", "60"))

# Number of assets to fetch per page
INVENTORY_PAGE_SIZE: int = int(os.getenv("INVENTORY_PAGE_SIZE", "500"))

# ── Mock inventory (for local development without a live Inventory Engine) ────
# Set USE_MOCK_INVENTORY=true when the Inventory Engine is not reachable.
# The engine will use built-in sample assets instead of calling the real API.
USE_MOCK_INVENTORY: bool = os.getenv("USE_MOCK_INVENTORY", "false").lower() in ("1", "true", "yes")

# ── File-based inventory (for real data without running the Inventory Engine) ─
# Set USE_FILE_INVENTORY=true and point INVENTORY_FILE_PATH to a JSON file
# produced by fetch_real_assets.py.  The file must contain:
#   { "assets": [ ...cspm_asset.v1 dicts... ] }
# or a bare list of asset dicts.
USE_FILE_INVENTORY: bool = os.getenv("USE_FILE_INVENTORY", "false").lower() in ("1", "true", "yes")
INVENTORY_FILE_PATH: str = os.getenv("INVENTORY_FILE_PATH", "assets.json")

# ── Rules directory ───────────────────────────────────────────────────────────
RULES_DIR: Path = Path(__file__).parent / "rules"
