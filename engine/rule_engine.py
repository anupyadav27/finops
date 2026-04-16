"""
rule_engine.py — FinOps Engine

Matches inventory assets (from the Inventory Engine) against cost optimization
rules (loaded from YAML files) and returns a list of (asset, rule) matches.

Matching logic
──────────────
Rules have two key fields:
  provider: aws | azure | gcp
  resource: vm | disk | storage | network | disk_snapshot | image

Inventory assets have:
  provider:       aws | azure | gcp
  resource_type:  ec2.instance | s3.bucket | compute.disk | …

The RESOURCE_TYPE_MAP translates inventory resource_type strings into the
FinOps resource category used in rules, enabling provider-aware matching.
"""

import logging
from typing import Any, Dict, List, Optional, Tuple

from engine.condition_evaluator import evaluate_condition

logger = logging.getLogger(__name__)


# ── Inventory resource_type → FinOps resource category ───────────────────────
# Keys are (provider, finops_resource_category).
# Values are substrings that may appear in an inventory asset's resource_type.
# Matching is case-insensitive substring check — order within each list matters
# only when a type could match multiple categories (most specific first).

RESOURCE_TYPE_MAP: Dict[str, Dict[str, List[str]]] = {
    "aws": {
        "vm": [
            "ec2.instance",
        ],
        "disk": [
            "ec2.volume",
            "ebs.volume",
        ],
        "storage": [
            "s3.bucket",
        ],
        "disk_snapshot": [
            "ec2.snapshot",
        ],
        "image": [
            "ec2.image",
            "ec2.ami",
        ],
        "network": [
            "ec2.elastic-ip",
            "ec2.address",
            "ec2.security-group",
            "ec2.vpc",
            "ec2.subnet",
            "ec2.internet-gateway",
            "ec2.nat-gateway",
        ],
    },
    "azure": {
        "vm": [
            "microsoft.compute/virtualmachines",
            "compute.virtualmachine",
            "compute/virtualmachines",
        ],
        "disk": [
            "microsoft.compute/disks",
            "compute.disk",
            "compute/disks",
        ],
        "storage": [
            "microsoft.storage/storageaccounts",
            "storage.storageaccount",
        ],
        "disk_snapshot": [
            "microsoft.compute/snapshots",
            "compute.snapshot",
        ],
        "network": [
            "microsoft.network/publicipaddresses",
            "microsoft.network/virtualnetworks",
            "network.publicipaddress",
        ],
    },
    "gcp": {
        "vm": [
            "compute.instance",
            "compute_engine.instance",
        ],
        "disk": [
            "compute.disk",
            "compute_engine.disk",
        ],
        "storage": [
            "storage.bucket",
        ],
        "disk_snapshot": [
            "compute.snapshot",
            "compute_engine.snapshot",
        ],
        "network": [
            "compute.address",
            "compute_engine.address",
            "compute.externalipaddress",
        ],
    },
}


def _resolve_finops_resource(provider: str, resource_type: str) -> Optional[str]:
    """
    Map an inventory asset's (provider, resource_type) to a FinOps resource category.
    Returns None when no mapping is found (asset is not covered by any rule category).
    """
    provider_map = RESOURCE_TYPE_MAP.get(provider.lower(), {})
    rt_lower = resource_type.lower()

    for category, patterns in provider_map.items():
        for pattern in patterns:
            if pattern in rt_lower:
                return category

    return None


def _evaluate_condition(asset: Dict[str, Any], rule: Dict[str, Any]) -> bool:
    """Delegate to the YAML-driven evaluate_condition from condition_evaluator."""
    return evaluate_condition(asset, rule)




def match_rules_to_assets(
    assets: List[Dict[str, Any]],
    rules: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    For every asset, find all cost optimization rules that apply to it.

    Matching criteria:
      1. rule.provider == asset.provider
      2. rule.resource  == finops_resource_category(asset.resource_type)
      3. evaluate_condition(asset, rule) is True   ← YAML-driven metadata condition check

    Returns a list of match dicts:
      {
        "asset": { …inventory asset… },
        "rule":  { …finops rule… },
      }
    """
    if not assets:
        logger.warning("No assets to match — inventory may be empty")
        return []
    if not rules:
        logger.warning("No rules loaded — check the rules/ directory")
        return []

    # Pre-index rules by (provider, resource) for O(1) lookup per asset
    rule_index: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for rule in rules:
        key = (
            (rule.get("provider") or "").lower(),
            (rule.get("resource") or "").lower(),
        )
        if key[0] and key[1]:
            rule_index.setdefault(key, []).append(rule)

    matches: List[Dict[str, Any]] = []
    unmatched_types: set = set()
    skipped_by_condition: int = 0

    for asset in assets:
        provider = (asset.get("provider") or "").lower()
        resource_type = (asset.get("resource_type") or "").lower()

        if not provider or not resource_type:
            continue

        finops_resource = _resolve_finops_resource(provider, resource_type)
        if finops_resource is None:
            unmatched_types.add(f"{provider}::{resource_type}")
            continue

        applicable_rules = rule_index.get((provider, finops_resource), [])
        for rule in applicable_rules:
            if _evaluate_condition(asset, rule):
                matches.append({"asset": asset, "rule": rule})
            else:
                skipped_by_condition += 1

    if unmatched_types:
        logger.debug(
            "%d asset resource types have no FinOps rule mapping: %s",
            len(unmatched_types),
            sorted(unmatched_types)[:10],  # log only first 10 to avoid noise
        )

    logger.info(
        "Rule matching complete | assets=%d rules=%d matches=%d skipped_by_condition=%d",
        len(assets),
        len(rules),
        len(matches),
        skipped_by_condition,
    )
    return matches
