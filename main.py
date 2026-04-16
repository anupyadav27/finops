"""
main.py — FinOps Engine CLI entry point

Usage:
  python main.py --account-id 588989875114 --provider aws --tenant-id my-tenant

  # Skip re-triggering scan (use existing inventory data):
  python main.py --account-id 588989875114 --provider aws --tenant-id my-tenant --no-scan

  # Scope to specific regions:
  python main.py --account-id 588989875114 --provider aws --tenant-id my-tenant \
                 --regions us-east-1 ap-south-1

  # Write output to a specific file:
  python main.py --account-id 588989875114 --provider aws --tenant-id my-tenant \
                 --output /tmp/finops_report.json
"""

import argparse
import json
import logging
import sys

from engine.finops_engine import run

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s — %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)
logger = logging.getLogger("finops.main")


def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="FinOps Engine — Cloud Cost Optimization Rule Evaluator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument(
        "--account-id",
        required=True,
        help="Cloud account / subscription / project ID",
    )
    p.add_argument(
        "--provider",
        required=True,
        choices=["aws", "azure", "gcp"],
        help="Cloud provider",
    )
    p.add_argument(
        "--tenant-id",
        required=True,
        help="Tenant identifier (used by the inventory engine)",
    )
    p.add_argument(
        "--regions",
        nargs="*",
        metavar="REGION",
        help="Optional list of regions to scope the scan (default: all regions)",
    )
    p.add_argument(
        "--no-scan",
        action="store_true",
        default=False,
        help="Skip inventory scan trigger and use existing inventory data",
    )
    p.add_argument(
        "--scan-run-id",
        default=None,
        help="Read a specific past scan run instead of the latest",
    )
    p.add_argument(
        "--output",
        default="recommendations.json",
        help="Path to write the JSON recommendations report (default: recommendations.json)",
    )
    return p.parse_args()


def main() -> None:
    args = _parse_args()

    logger.info(
        "Starting FinOps Engine | account=%s provider=%s tenant=%s trigger_scan=%s",
        args.account_id,
        args.provider,
        args.tenant_id,
        not args.no_scan,
    )

    result = run(
        account_id=args.account_id,
        provider=args.provider,
        tenant_id=args.tenant_id,
        regions=args.regions or None,
        trigger_scan=not args.no_scan,
        scan_run_id=args.scan_run_id,
    )

    # Write JSON report
    with open(args.output, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2, default=str)

    # Print human-readable summary to stdout
    summary = result["summary"]
    by_sev = summary.get("by_severity", {})
    by_cat = summary.get("by_finops_category", {})

    print("\n" + "=" * 60)
    print("  FinOps Analysis Complete")
    print("=" * 60)
    print(f"  Account ID   : {result['account_id']}")
    print(f"  Provider     : {result['provider']}")
    print(f"  Assets scanned   : {result['total_assets_scanned']}")
    print(f"  Rules evaluated  : {result['total_rules_evaluated']}")
    print(f"  Recommendations  : {summary['total']}")
    print()
    print("  By severity:")
    print(f"    🔴 High   : {by_sev.get('high', 0)}")
    print(f"    🟡 Medium : {by_sev.get('medium', 0)}")
    print(f"    🟢 Low    : {by_sev.get('low', 0)}")
    print()
    print("  By FinOps category:")
    for cat, count in sorted(by_cat.items(), key=lambda x: -x[1]):
        print(f"    {cat:<28} : {count}")
    print()

    # Print top-5 high-severity recommendations
    high_recs = [r for r in result["recommendations"] if r.get("severity") == "high"]
    if high_recs:
        print("  Top high-severity recommendations:")
        for rec in high_recs[:5]:
            print(f"    [{rec['rule_name']}] {rec['resource_uid']}")
            print(f"      Savings: {rec['estimated_savings']}")
        if len(high_recs) > 5:
            print(f"    … and {len(high_recs) - 5} more")
        print()

    print(f"  Full report written to: {args.output}")
    print("=" * 60)


if __name__ == "__main__":
    sys.exit(main())
