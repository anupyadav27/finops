"""
finops_engine.py — FinOps Engine

Main orchestrator that wires together all modules:
  1. trigger_inventory_scan()  — ask inventory engine to collect cloud resources
  2. fetch_inventory_assets()  — read the normalized asset list
  3. load_rules()              — load YAML cost optimization rules
  4. match_rules_to_assets()   — apply rules against inventory
  5. generate_recommendations()— produce structured, sorted recommendations

Entry point for both the CLI (main.py) and any future FastAPI integration.
"""

import logging
from typing import Any, Dict, List, Optional

from engine.inventory_client import fetch_inventory_assets, trigger_inventory_scan
from engine.recommender import generate_recommendations, summarize
from engine.rule_engine import match_rules_to_assets
from engine.rule_loader import load_rules

logger = logging.getLogger(__name__)


def run(
    account_id: str,
    provider: str,
    tenant_id: str,
    regions: Optional[List[str]] = None,
    trigger_scan: bool = True,
    scan_run_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Execute a full FinOps analysis pass for a single cloud account.

    Args:
        account_id:   Cloud account / subscription / project ID.
        provider:     Cloud provider — "aws", "azure", or "gcp".
        tenant_id:    Tenant identifier used by the inventory engine.
        regions:      Optional list of regions to scope the scan.
        trigger_scan: When True, ask the inventory engine to run a fresh scan
                      before reading assets.  Set False to analyse an existing
                      scan without re-triggering collection.
        scan_run_id:  Optional scan_run_id to read a specific past scan.

    Returns:
        {
          "account_id":              str,
          "provider":                str,
          "tenant_id":               str,
          "total_assets_scanned":    int,
          "total_rules_evaluated":   int,
          "summary":                 { total, by_severity, by_finops_category },
          "scan_result":             dict | None,
          "recommendations":         [ ...recommendation dicts... ],
        }
    """
    provider = provider.lower()
    scan_result: Optional[Dict[str, Any]] = None

    # ── Step 1: optionally trigger a fresh inventory scan ─────────────────────
    if trigger_scan:
        logger.info(
            "=== Step 1/4: Triggering inventory scan | account=%s provider=%s ===",
            account_id,
            provider,
        )
        scan_result = trigger_inventory_scan(account_id, provider, tenant_id, regions)
        # Use the scan_run_id returned by the engine so we read the exact same scan
        if not scan_run_id and scan_result:
            scan_run_id = scan_result.get("scan_run_id")
    else:
        logger.info("=== Step 1/4: Skipping scan trigger (trigger_scan=False) ===")

    # ── Step 2: read inventory assets ─────────────────────────────────────────
    logger.info(
        "=== Step 2/4: Fetching inventory assets | account=%s scan_run_id=%s ===",
        account_id,
        scan_run_id,
    )
    assets = fetch_inventory_assets(
        account_id=account_id,
        tenant_id=tenant_id,
        provider=provider,
        scan_run_id=scan_run_id,
    )
    logger.info("Fetched %d assets", len(assets))

    # ── Step 3: load YAML cost optimization rules ─────────────────────────────
    logger.info("=== Step 3/4: Loading YAML rules | provider=%s ===", provider)
    rules = load_rules(provider=provider)
    logger.info("Loaded %d rules", len(rules))

    # ── Step 4: match rules → assets → recommendations ────────────────────────
    logger.info("=== Step 4/4: Matching rules to assets ===")
    matches = match_rules_to_assets(assets, rules)
    recommendations = generate_recommendations(matches)

    result = {
        "account_id": account_id,
        "provider": provider,
        "tenant_id": tenant_id,
        "total_assets_scanned": len(assets),
        "total_rules_evaluated": len(rules),
        "summary": summarize(recommendations),
        "scan_result": scan_result,
        "recommendations": recommendations,
    }

    logger.info(
        "=== FinOps analysis complete | account=%s assets=%d rules=%d recommendations=%d ===",
        account_id,
        len(assets),
        len(rules),
        len(recommendations),
    )
    return result
