#!/usr/bin/env python3
"""
test_connection.py — End-to-end pipeline connection test with mock data

Tests the full chain:
  Discovery (mock) → Inventory Client → Rule Engine → Recommender → Report

No external services, databases, or cloud credentials required.
Forces USE_MOCK_INVENTORY=true internally so the Inventory Engine HTTP server
does not need to be running.

Usage:
    python3 test_connection.py
    python3 test_connection.py --provider aws
    python3 test_connection.py --verbose
"""

import argparse
import json
import os
import sys
import textwrap
import traceback
from typing import Any, Dict, List, Optional

# ── Force mock mode before importing any engine module ────────────────────────
os.environ["USE_MOCK_INVENTORY"] = "true"
os.environ.setdefault("USE_FILE_INVENTORY", "false")

# ── Now safe to import engine modules ─────────────────────────────────────────
from engine.inventory_client import (
    _mock_fetch_assets,
    _mock_trigger_scan,
    fetch_inventory_assets,
    trigger_inventory_scan,
)
from engine.recommender import generate_recommendations, summarize
from engine.rule_engine import match_rules_to_assets
from engine.rule_loader import load_rules
from engine.finops_engine import run as finops_run

# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

PASS = "  [PASS]"
FAIL = "  [FAIL]"
SKIP = "  [SKIP]"
SEP  = "=" * 70

_results: List[Dict[str, Any]] = []   # accumulates per-step results


def _record(name: str, passed: bool, detail: str = "") -> None:
    _results.append({"name": name, "passed": passed, "detail": detail})
    status = PASS if passed else FAIL
    print(f"{status}  {name}")
    if detail:
        for line in textwrap.wrap(detail, 66):
            print(f"         {line}")


def _section(title: str) -> None:
    print()
    print(SEP)
    print(f"  {title}")
    print(SEP)


# ─────────────────────────────────────────────────────────────────────────────
# Step 1 — Inventory Client (simulates discovery → inventory hand-off)
# ─────────────────────────────────────────────────────────────────────────────

def test_inventory_client(provider: str, verbose: bool) -> List[Dict[str, Any]]:
    _section(f"Step 1 — Inventory Client  [provider={provider}]")
    print("  Simulates: Discovery Engine writes assets → Inventory Engine exposes them")
    print()

    # 1a. Trigger scan
    try:
        scan_result = trigger_inventory_scan(
            account_id="123456789012",
            provider=provider,
            tenant_id="test-tenant",
        )
        ok = (
            isinstance(scan_result, dict)
            and "scan_run_id" in scan_result
            and scan_result.get("status") == "completed"
        )
        _record(
            f"trigger_inventory_scan({provider})",
            ok,
            f"scan_run_id={scan_result.get('scan_run_id')}  "
            f"total_assets={scan_result.get('total_assets')}",
        )
    except Exception as exc:
        _record(f"trigger_inventory_scan({provider})", False, str(exc))
        return []

    # 1b. Fetch assets
    try:
        assets = fetch_inventory_assets(
            account_id="123456789012",
            tenant_id="test-tenant",
            provider=provider,
        )
        ok = isinstance(assets, list) and len(assets) > 0
        _record(
            f"fetch_inventory_assets({provider})",
            ok,
            f"Returned {len(assets)} asset(s): "
            + ", ".join(
                f"{a['resource_type']} ({a['resource_id'][:20]}…)" for a in assets[:3]
            ),
        )
        if not ok:
            _record(f"fetch_inventory_assets({provider})", False, "No assets returned")
            return []
    except Exception as exc:
        _record(f"fetch_inventory_assets({provider})", False, str(exc))
        return []

    # 1c. Validate cspm_asset.v1 schema fields
    required_fields = {"schema_version", "provider", "account_id", "region",
                       "resource_type", "resource_id", "resource_uid", "metadata"}
    bad = [a for a in assets if not required_fields.issubset(a.keys())]
    _record(
        "Asset schema validation (cspm_asset.v1)",
        len(bad) == 0,
        f"All {len(assets)} assets have required fields"
        if not bad
        else f"{len(bad)} asset(s) missing fields: {[b.get('resource_id') for b in bad[:3]]}",
    )

    if verbose:
        print()
        print("  Sample asset:")
        sample = json.dumps(assets[0], indent=4, default=str)
        for line in sample.splitlines():
            print(f"    {line}")

    return assets


# ─────────────────────────────────────────────────────────────────────────────
# Step 2 — Rule Loader
# ─────────────────────────────────────────────────────────────────────────────

def test_rule_loader(provider: str, verbose: bool) -> List[Dict[str, Any]]:
    _section(f"Step 2 — Rule Loader  [provider={provider}]")
    print("  Loads YAML cost optimization rules from rules/<provider>/")
    print()

    try:
        rules = load_rules(provider=provider)
        ok = isinstance(rules, list) and len(rules) > 0
        _record(
            f"load_rules({provider})",
            ok,
            f"Loaded {len(rules)} rule(s) from rules/{provider}/",
        )
        if not ok:
            return []
    except Exception as exc:
        _record(f"load_rules({provider})", False, str(exc))
        traceback.print_exc()
        return []

    # Validate required rule fields
    required_rule_fields = {"name", "description", "provider", "resource"}
    bad = [r for r in rules if not required_rule_fields.issubset(r.keys())]
    _record(
        "Rule schema validation",
        len(bad) == 0,
        f"All {len(rules)} rule(s) have required fields"
        if not bad
        else f"{len(bad)} rule(s) missing fields: {[r.get('name','?') for r in bad[:3]]}",
    )

    if verbose:
        by_resource: Dict[str, int] = {}
        for r in rules:
            res = r.get("resource", "unknown")
            by_resource[res] = by_resource.get(res, 0) + 1
        print()
        print("  Rules by resource type:")
        for res, cnt in sorted(by_resource.items()):
            print(f"    {res:<20} {cnt:>3} rule(s)")

    return rules


# ─────────────────────────────────────────────────────────────────────────────
# Step 3 — Rule Engine (matching)
# ─────────────────────────────────────────────────────────────────────────────

def test_rule_engine(
    assets: List[Dict[str, Any]],
    rules: List[Dict[str, Any]],
    verbose: bool,
) -> List[Dict[str, Any]]:
    _section("Step 3 — Rule Engine  [match rules → assets]")
    print("  Maps each inventory asset to applicable cost-optimization rules")
    print()

    if not assets or not rules:
        _record("match_rules_to_assets", False, "Skipped — no assets or rules from previous steps")
        return []

    try:
        matches = match_rules_to_assets(assets, rules)
        ok = isinstance(matches, list)
        _record(
            "match_rules_to_assets",
            ok,
            f"{len(matches)} match(es) found for {len(assets)} asset(s) × {len(rules)} rule(s)",
        )
    except Exception as exc:
        _record("match_rules_to_assets", False, str(exc))
        traceback.print_exc()
        return []

    # Verify each match has both asset and rule
    bad = [m for m in matches if "asset" not in m or "rule" not in m]
    _record(
        "Match structure validation",
        len(bad) == 0,
        f"All {len(matches)} match dicts contain 'asset' and 'rule' keys",
    )

    if verbose and matches:
        print()
        print("  First 5 matches:")
        for m in matches[:5]:
            a = m["asset"]
            r = m["rule"]
            print(f"    [{r.get('name','')}]  →  {a.get('resource_type','')} ({a.get('resource_id','')[:28]})")

    return matches


# ─────────────────────────────────────────────────────────────────────────────
# Step 4 — Recommender
# ─────────────────────────────────────────────────────────────────────────────

def test_recommender(
    matches: List[Dict[str, Any]],
    verbose: bool,
) -> List[Dict[str, Any]]:
    _section("Step 4 — Recommender  [generate recommendations]")
    print("  Converts rule matches into structured, de-duplicated recommendations")
    print()

    if not matches:
        _record("generate_recommendations", False, "Skipped — no matches from previous step")
        return []

    try:
        recommendations = generate_recommendations(matches)
        ok = isinstance(recommendations, list)
        _record(
            "generate_recommendations",
            ok,
            f"Generated {len(recommendations)} recommendation(s) from {len(matches)} match(es)",
        )
    except Exception as exc:
        _record("generate_recommendations", False, str(exc))
        traceback.print_exc()
        return []

    # Validate output schema
    req_fields = {
        "recommendation_id", "rule_name", "provider", "account_id",
        "region", "resource_type", "resource_uid", "severity",
        "finops_category", "description", "generated_at",
    }
    bad = [r for r in recommendations if not req_fields.issubset(r.keys())]
    _record(
        "Recommendation schema validation",
        len(bad) == 0,
        f"All {len(recommendations)} recommendations have required fields"
        if not bad
        else f"{len(bad)} recommendation(s) missing fields",
    )

    # Check sorting (high → medium → low)
    sev_order = {"high": 0, "medium": 1, "low": 2}
    orders = [sev_order.get(r.get("severity", "low"), 3) for r in recommendations]
    sorted_ok = orders == sorted(orders)
    _record("Recommendations sorted by severity", sorted_ok)

    # Summary
    summary = summarize(recommendations)
    _record(
        "summarize()",
        "total" in summary and "by_severity" in summary and "by_finops_category" in summary,
        f"total={summary['total']}  by_severity={summary.get('by_severity')}",
    )

    if verbose and recommendations:
        print()
        print("  Recommendations:")
        for rec in recommendations:
            sev = rec.get("severity", "?").upper()
            rule = rec.get("rule_name", "?")
            uid  = rec.get("resource_uid", "?")[:48]
            savings = rec.get("estimated_savings") or "n/a"
            print(f"    [{sev:6}] {rule}")
            print(f"           Resource: {uid}")
            print(f"           Savings:  {savings}")
            print()

    return recommendations


# ─────────────────────────────────────────────────────────────────────────────
# Step 5 — Full pipeline end-to-end (via finops_engine.run)
# ─────────────────────────────────────────────────────────────────────────────

def test_full_pipeline(provider: str, verbose: bool) -> None:
    _section(f"Step 5 — Full End-to-End Pipeline  [provider={provider}]")
    print("  Calls finops_engine.run() — the same path used by main.py")
    print("  Chain: mock discovery → inventory client → rule engine → recommender")
    print()

    try:
        result = finops_run(
            account_id="123456789012",
            provider=provider,
            tenant_id="test-tenant",
            trigger_scan=True,
        )

        ok = (
            isinstance(result, dict)
            and "recommendations" in result
            and "summary" in result
            and "total_assets_scanned" in result
        )
        _record(
            "finops_engine.run() returned valid result",
            ok,
            f"assets_scanned={result.get('total_assets_scanned')}  "
            f"rules_evaluated={result.get('total_rules_evaluated')}  "
            f"recommendations={result.get('summary', {}).get('total', 0)}",
        )

        # Check scan_result propagation (discovery → inventory link)
        scan_result = result.get("scan_result") or {}
        _record(
            "Scan result propagated (discovery→inventory link)",
            bool(scan_result.get("scan_run_id")),
            f"scan_run_id={scan_result.get('scan_run_id')}  "
            f"status={scan_result.get('status')}  "
            f"total_assets={scan_result.get('total_assets')}",
        )

        summary = result.get("summary", {})
        _record(
            "FinOps summary generated",
            summary.get("total", 0) >= 0,
            str(summary),
        )

        if verbose:
            print()
            print("  Full result structure:")
            safe_result = {
                k: v for k, v in result.items() if k != "recommendations"
            }
            safe_result["recommendations_count"] = len(result.get("recommendations", []))
            for line in json.dumps(safe_result, indent=4, default=str).splitlines():
                print(f"    {line}")

    except Exception as exc:
        _record("finops_engine.run()", False, str(exc))
        traceback.print_exc()


# ─────────────────────────────────────────────────────────────────────────────
# Final report
# ─────────────────────────────────────────────────────────────────────────────

def print_final_report() -> int:
    print()
    print(SEP)
    print("  CONNECTION TEST REPORT")
    print(SEP)

    total  = len(_results)
    passed = sum(1 for r in _results if r["passed"])
    failed = total - passed

    for r in _results:
        icon = "OK " if r["passed"] else "ERR"
        print(f"  [{icon}]  {r['name']}")

    print()
    print(f"  Passed : {passed}/{total}")
    print(f"  Failed : {failed}/{total}")
    print()

    if failed == 0:
        print("  All connections verified! The three engines are properly wired:")
        print()
        print("    Discovery Engine  (mock assets)         --> [OK]")
        print("    Inventory Client  (fetch_inventory_assets) --> [OK]")
        print("    Rule Engine       (match_rules_to_assets)  --> [OK]")
        print("    Recommender       (generate_recommendations)--> [OK]")
        print("    Full Pipeline     (finops_engine.run)       --> [OK]")
    else:
        print("  Some checks failed. Fix the [ERR] items above before deploying.")

    print(SEP)
    return 1 if failed > 0 else 0


# ─────────────────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────────────────

def main() -> int:
    parser = argparse.ArgumentParser(
        description="End-to-end connection test for Discovery → Inventory → FinOps pipeline"
    )
    parser.add_argument(
        "--provider",
        choices=["aws", "azure", "gcp", "all"],
        default="all",
        help="Provider to test (default: all)",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        default=False,
        help="Print sample assets and detailed recommendation output",
    )
    args = parser.parse_args()

    providers = ["aws", "azure", "gcp"] if args.provider == "all" else [args.provider]

    print()
    print(SEP)
    print("  FinOps Pipeline Connection Test  (mock data, no external services)")
    print(SEP)
    print()
    print(f"  Providers under test : {providers}")
    print(f"  Inventory mode       : MOCK  (USE_MOCK_INVENTORY=true)")
    print(f"  Rules directory      : rules/")
    print()

    for provider in providers:
        print()
        print(f"{'=' * 70}")
        print(f"  PROVIDER: {provider.upper()}")
        print(f"{'=' * 70}")

        # Steps 1-4 per provider
        assets  = test_inventory_client(provider, args.verbose)
        rules   = test_rule_loader(provider, args.verbose)
        matches = test_rule_engine(assets, rules, args.verbose)
        _       = test_recommender(matches, args.verbose)

    # Step 5 — one full pipeline pass (using aws as the representative provider)
    test_full_pipeline(providers[0], args.verbose)

    return print_final_report()


if __name__ == "__main__":
    sys.exit(main())
