"""
recommender.py — FinOps Engine

Converts (asset, rule) match pairs into structured cost optimization
recommendations sorted by severity.

Output schema per recommendation
─────────────────────────────────
{
  "recommendation_id":  "<rule_name>::<resource_uid>",
  "rule_name":          "ec2-underutilized-instance",
  "rule_source_file":   "aws/ec2_cost_optimization.yaml",
  "provider":           "aws",
  "account_id":         "588989875114",
  "region":             "us-east-1",
  "resource_type":      "ec2.instance",
  "resource_uid":       "arn:aws:ec2:…",
  "resource_name":      "my-server",
  "tags":               {},
  "finops_category":    "waste_elimination",
  "severity":           "high",
  "description":        "…",
  "details":            "…action steps…",
  "estimated_savings":  "Up to 100% of VM cost …",
  "generated_at":       "2026-04-12T10:00:00+00:00"
}
"""

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List

logger = logging.getLogger(__name__)

_SEVERITY_ORDER: Dict[str, int] = {"high": 0, "medium": 1, "low": 2}


def generate_recommendations(
    matches: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Build a sorted list of cost optimization recommendations from rule matches.

    Args:
        matches: Output of rule_engine.match_rules_to_assets() — list of
                 {"asset": {...}, "rule": {...}} dicts.

    Returns:
        Deduplicated recommendations sorted high → medium → low severity.
    """
    if not matches:
        return []

    generated_at = datetime.now(timezone.utc).isoformat()
    seen_ids: set = set()
    recommendations: List[Dict[str, Any]] = []

    for match in matches:
        asset = match["asset"]
        rule = match["rule"]
        action = rule.get("action") or {}

        rule_name = rule.get("name", "unknown-rule")
        resource_uid = asset.get("resource_uid", asset.get("resource_id", "unknown"))

        rec_id = f"{rule_name}::{resource_uid}"
        if rec_id in seen_ids:
            continue  # skip exact duplicates
        seen_ids.add(rec_id)

        recommendations.append(
            {
                "recommendation_id": rec_id,
                "rule_name": rule_name,
                "rule_source_file": rule.get("_source_file"),
                "provider": asset.get("provider"),
                "account_id": asset.get("account_id"),
                "region": asset.get("region"),
                "resource_type": asset.get("resource_type"),
                "resource_uid": resource_uid,
                "resource_name": asset.get("name"),
                "tags": asset.get("tags") or {},
                "finops_category": rule.get("finops_category"),
                "severity": action.get("severity", "low"),
                "description": rule.get("description", ""),
                "details": (action.get("details") or "").strip(),
                "estimated_savings": action.get("estimated_savings"),
                "generated_at": generated_at,
            }
        )

    recommendations.sort(
        key=lambda r: _SEVERITY_ORDER.get(r.get("severity", "low"), 3)
    )

    high = sum(1 for r in recommendations if r["severity"] == "high")
    medium = sum(1 for r in recommendations if r["severity"] == "medium")
    low = sum(1 for r in recommendations if r["severity"] == "low")
    logger.info(
        "Recommendations generated | total=%d high=%d medium=%d low=%d",
        len(recommendations),
        high,
        medium,
        low,
    )

    return recommendations


def summarize(recommendations: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Return a compact summary dict suitable for logging or API responses."""
    by_category: Dict[str, int] = {}
    by_severity: Dict[str, int] = {}

    for rec in recommendations:
        cat = rec.get("finops_category", "unknown")
        sev = rec.get("severity", "unknown")
        by_category[cat] = by_category.get(cat, 0) + 1
        by_severity[sev] = by_severity.get(sev, 0) + 1

    return {
        "total": len(recommendations),
        "by_severity": by_severity,
        "by_finops_category": by_category,
    }
