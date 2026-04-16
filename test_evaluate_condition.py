"""
test_evaluate_condition.py — Validates YAML-driven condition evaluation

Loads real-format test assets from test_assets_real.json, loads AWS rules,
runs match_rules_to_assets() (which calls condition_evaluator.evaluate_condition),
and asserts that specific rules fire / do NOT fire on the expected assets.

Usage:
    python test_evaluate_condition.py
"""

import json
import os
import sys

# Ensure the workspace root is on the path
_ROOT = os.path.dirname(os.path.abspath(__file__))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from engine.rule_loader import load_rules
from engine.rule_engine import match_rules_to_assets


# ── Load test assets ──────────────────────────────────────────────────────────

_ASSETS_FILE = os.path.join(_ROOT, "test_assets_real.json")


def _load_assets():
    with open(_ASSETS_FILE) as f:
        data = json.load(f)
    # test_assets_real.json stores assets under the top-level "assets" key
    if isinstance(data, list):
        return data
    return data.get("assets", data)


# ── Test cases ────────────────────────────────────────────────────────────────
# Each entry maps:
#   asset_id      → resource_id of the asset in test_assets_real.json
#   should_fire   → rule names that MUST appear in matches for this asset
#   should_not    → rule names that must NOT appear in matches for this asset

TEST_CASES = [
    {
        "label": "prod-api-server (68% CPU, full tags, c5.xlarge)",
        "asset_id": "i-0abc1111111111111",
        "should_fire": [],
        "should_not": [
            "ec2-underutilized-instance",        # 68 % > 5 % threshold
            "ec2-missing-cost-allocation-tags",  # all required tags present
        ],
    },
    {
        "label": "dev-worker-idle (2.1% CPU, dev env, only env tag, m4.xlarge)",
        "asset_id": "i-0bbb2222222222222",
        "should_fire": [
            "ec2-underutilized-instance",        # 2.1 % < 5 % and running
            "ec2-missing-cost-allocation-tags",  # only 'Environment' tag present
            "ec2-instance-scheduler-missing",    # dev env but no Schedule tag
            "ec2-previous-generation-instance",  # m4 is previous gen
        ],
        "should_not": [],
    },
    {
        "label": "qa-bastion (stopped 62 days, t2.micro, basic tags)",
        "asset_id": "i-0ccc3333333333333",
        "should_fire": [
            "ec2-stopped-instance-long-term",    # stopped + 62 days > 30
            "ec2-previous-generation-instance",  # t2 is previous gen
        ],
        "should_not": [
            "ec2-underutilized-instance",        # stopped → cpu_utilization=None → on_null:skip
        ],
    },
    {
        "label": "batch-processor (51% CPU, r4.2xlarge, full tags)",
        "asset_id": "i-0ddd4444444444444",
        "should_fire": [
            "ec2-previous-generation-instance",  # r4 is previous gen
        ],
        "should_not": [
            "ec2-underutilized-instance",        # 51 % > 5 % threshold
            "ec2-missing-cost-allocation-tags",  # all required tags present
        ],
    },
    {
        "label": "unattached EBS volume (200 GB)",
        "asset_id": "vol-0eee5555555555555",
        "should_fire": [
            "ec2-unattached-ebs-volume",         # attached=False
            "ec2-oversized-ebs-volume",          # 200 GB > 100 GB threshold
        ],
        "should_not": [],
    },
    {
        "label": "attached EBS volume (500 GB)",
        "asset_id": "vol-0fff6666666666666",
        "should_fire": [
            "ec2-oversized-ebs-volume",          # 500 GB > 100 GB threshold
        ],
        "should_not": [
            "ec2-unattached-ebs-volume",         # attached=True → should NOT fire
        ],
    },
    {
        "label": "unassociated Elastic IP",
        "asset_id": "eipalloc-0aaa111122223333",
        "should_fire": [
            "ec2-unattached-elastic-ip",         # associated=False
        ],
        "should_not": [],
    },
    {
        "label": "associated Elastic IP",
        "asset_id": "eipalloc-0bbb444455556666",
        "should_fire": [],
        "should_not": [
            "ec2-unattached-elastic-ip",         # associated=True → should NOT fire
        ],
    },
    {
        "label": "prod-app-logs (no lifecycle, 120-day cold data, no cost tags)",
        "asset_id": "prod-app-logs-2024",
        "should_fire": [
            "s3-bucket-no-lifecycle-policy",     # lifecycle_policy=False
            "s3-standard-storage-cold-data",     # last_accessed=120 > 90, 15200 GB >= 10
            "s3-bucket-missing-cost-allocation-tags",  # only env tag present
        ],
        "should_not": [],
    },
    {
        "label": "prod-backups (has lifecycle, fully tagged except DataClassification)",
        "asset_id": "prod-backups-bucket",
        "should_fire": [
            "s3-bucket-missing-cost-allocation-tags",  # DataClassification tag absent
        ],
        "should_not": [
            "s3-bucket-no-lifecycle-policy",          # lifecycle_policy=True
        ],
    },
    {
        "label": "ml-training-datasets (intelligent tiering enabled, large bucket)",
        "asset_id": "ml-training-datasets",
        "should_fire": [],
        "should_not": [
            "s3-intelligent-tiering-not-enabled",     # intelligent_tiering_enabled=True
        ],
    },
    {
        "label": "dev-test-scratch-bucket (versioning=Enabled, no lifecycle)",
        "asset_id": "dev-test-scratch-bucket",
        "should_fire": [
            "s3-versioning-without-noncurrent-expiry",  # versioning=Enabled, lifecycle=False
        ],
        "should_not": [],
    },
]


# ── Runner ────────────────────────────────────────────────────────────────────

def _build_fired_map(assets, matches):
    """Returns {resource_id: set(rule_names)} for all matches."""
    fired = {}
    for m in matches:
        rid = m["asset"]["resource_id"]
        rname = m["rule"].get("name", "")
        fired.setdefault(rid, set()).add(rname)
    return fired


def run_tests():
    print("=" * 70)
    print("test_evaluate_condition.py — YAML-driven condition evaluation test")
    print("=" * 70)

    # Load assets
    try:
        assets = _load_assets()
    except FileNotFoundError:
        print(f"[ERROR] {_ASSETS_FILE} not found. Run the pipeline once first.")
        sys.exit(1)

    print(f"\nLoaded {len(assets)} assets from test_assets_real.json")

    # Load AWS rules (load_rules() takes an optional provider filter)
    aws_rules = load_rules("aws")
    print(f"Loaded {len(aws_rules)} AWS rules")

    # Run matching
    matches = match_rules_to_assets(assets, aws_rules)
    print(f"Total rule matches: {len(matches)}\n")

    # Build lookup: resource_id → set of fired rule names
    fired_map = _build_fired_map(assets, matches)

    # --- Run assertions ---
    passed = 0
    failed = 0
    total = 0

    for tc in TEST_CASES:
        aid = tc["asset_id"]
        label = tc["label"]
        fired_rules = fired_map.get(aid, set())

        print(f"[{aid}] {label}")
        print(f"  Fired rules: {sorted(fired_rules) or '(none)'}")

        # Check should_fire
        for rule in tc["should_fire"]:
            total += 1
            if rule in fired_rules:
                print(f"  PASS  SHOULD fire  → {rule}")
                passed += 1
            else:
                print(f"  FAIL  SHOULD fire  → {rule}  (did NOT fire — check evaluate: block)")
                failed += 1

        # Check should_not
        for rule in tc["should_not"]:
            total += 1
            if rule not in fired_rules:
                print(f"  PASS  should NOT fire → {rule}")
                passed += 1
            else:
                print(f"  FAIL  should NOT fire → {rule}  (fired incorrectly — condition not filtering)")
                failed += 1

        print()

    # --- Summary ---
    print("=" * 70)
    print(f"RESULTS: {passed}/{total} passed   {failed} failed")
    if failed == 0:
        print("ALL TESTS PASSED — YAML-driven evaluate: conditions working correctly")
    else:
        print("SOME TESTS FAILED — review evaluate: blocks in YAML rule files")
    print("=" * 70)

    return failed == 0


if __name__ == "__main__":
    ok = run_tests()
    sys.exit(0 if ok else 1)
