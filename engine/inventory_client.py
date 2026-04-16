"""
inventory_client.py — FinOps Engine

Thin client that talks to the threat-engine Inventory Engine API.
Responsibilities:
  1. trigger_inventory_scan()  — POST /api/v1/inventory/scan
  2. fetch_inventory_assets()  — GET  /api/v1/inventory/assets (auto-paginated)

The FinOps engine NEVER calls cloud provider APIs directly.
All resource data comes exclusively from the Inventory Engine.
"""

import logging
from typing import Any, Dict, List, Optional

import requests

from config import (
    INVENTORY_ENGINE_URL,
    INVENTORY_FETCH_TIMEOUT,
    INVENTORY_FILE_PATH,
    INVENTORY_PAGE_SIZE,
    INVENTORY_SCAN_TIMEOUT,
    USE_FILE_INVENTORY,
    USE_MOCK_INVENTORY,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Mock asset catalogue
# Used when USE_MOCK_INVENTORY=true (Inventory Engine is not reachable).
# Assets follow the cspm_asset.v1 schema.  The metadata block carries the
# signal fields that FinOps rules evaluate (cpu_utilization, attached, etc.).
# ---------------------------------------------------------------------------
_MOCK_ASSETS: List[Dict[str, Any]] = [
    # ── AWS ────────────────────────────────────────────────────────────────
    {
        "schema_version": "cspm_asset.v1",
        "provider": "aws",
        "account_id": "123456789012",
        "region": "us-east-1",
        "resource_type": "ec2.instance",
        "resource_id": "i-0aaa111111111aaaa",
        "resource_uid": "arn:aws:ec2:us-east-1:123456789012:instance/i-0aaa111111111aaaa",
        "name": "prod-web-01",
        "tags": {"Environment": "production", "Team": "platform"},
        "metadata": {
            "instance_type": "m5.xlarge",
            "state": "running",
            "cpu_utilization": 4.2,          # idle — should trigger underutilized rule
            "launch_time": "2025-09-01T00:00:00Z",
        },
    },
    {
        "schema_version": "cspm_asset.v1",
        "provider": "aws",
        "account_id": "123456789012",
        "region": "us-east-1",
        "resource_type": "ec2.instance",
        "resource_id": "i-0bbb222222222bbbb",
        "resource_uid": "arn:aws:ec2:us-east-1:123456789012:instance/i-0bbb222222222bbbb",
        "name": "prod-api-02",
        "tags": {},                           # missing cost tags
        "metadata": {
            "instance_type": "c5.2xlarge",
            "state": "running",
            "cpu_utilization": 72.5,         # healthy — should NOT trigger underutilized
            "launch_time": "2025-11-15T00:00:00Z",
        },
    },
    {
        "schema_version": "cspm_asset.v1",
        "provider": "aws",
        "account_id": "123456789012",
        "region": "us-east-1",
        "resource_type": "ec2.instance",
        "resource_id": "i-0ccc333333333cccc",
        "resource_uid": "arn:aws:ec2:us-east-1:123456789012:instance/i-0ccc333333333cccc",
        "name": "dev-bastion",
        "tags": {"Environment": "dev"},
        "metadata": {
            "instance_type": "m4.large",      # previous generation
            "state": "stopped",
            "cpu_utilization": None,
            "stop_time": "2025-10-01T00:00:00Z",  # stopped > 30 days
            "stopped_days": 92,
        },
    },
    {
        "schema_version": "cspm_asset.v1",
        "provider": "aws",
        "account_id": "123456789012",
        "region": "us-east-1",
        "resource_type": "ec2.volume",
        "resource_id": "vol-0ddd444444444dddd",
        "resource_uid": "arn:aws:ec2:us-east-1:123456789012:volume/vol-0ddd444444444dddd",
        "name": "orphaned-data-vol",
        "tags": {},
        "metadata": {
            "size_gb": 500,
            "volume_type": "gp2",
            "state": "available",
            "attached": False,               # unattached — should trigger unattached EBS rule
        },
    },
    {
        "schema_version": "cspm_asset.v1",
        "provider": "aws",
        "account_id": "123456789012",
        "region": "us-east-1",
        "resource_type": "s3.bucket",
        "resource_id": "my-app-logs-bucket",
        "resource_uid": "arn:aws:s3:::my-app-logs-bucket",
        "name": "my-app-logs-bucket",
        "tags": {},
        "metadata": {
            "size_gb": 8200,
            "storage_class": "STANDARD",
            "lifecycle_policy": False,       # no lifecycle — cold data sits in STANDARD
            "intelligent_tiering_enabled": False,
            "last_accessed_days": 95,
        },
    },
    # ── Azure ───────────────────────────────────────────────────────────────
    {
        "schema_version": "cspm_asset.v1",
        "provider": "azure",
        "account_id": "sub-aaaabbbb-1111-2222-3333-ccccddddeeee",
        "region": "eastus",
        "resource_type": "microsoft.compute/virtualmachines",
        "resource_id": "/subscriptions/sub-aaaabbbb/resourceGroups/prod-rg/providers/Microsoft.Compute/virtualMachines/prod-vm-01",
        "resource_uid": "/subscriptions/sub-aaaabbbb/resourceGroups/prod-rg/providers/Microsoft.Compute/virtualMachines/prod-vm-01",
        "name": "prod-vm-01",
        "tags": {"env": "production"},
        "metadata": {
            "vm_size": "Standard_D8s_v3",
            "power_state": "running",
            "cpu_utilization": 6.1,          # idle — underutilized
            "hybrid_benefit": False,         # Windows without AHUB
            "os_type": "Windows",
        },
    },
    {
        "schema_version": "cspm_asset.v1",
        "provider": "azure",
        "account_id": "sub-aaaabbbb-1111-2222-3333-ccccddddeeee",
        "region": "eastus",
        "resource_type": "microsoft.compute/virtualmachines",
        "resource_id": "/subscriptions/sub-aaaabbbb/resourceGroups/dev-rg/providers/Microsoft.Compute/virtualMachines/dev-vm-01",
        "resource_uid": "/subscriptions/sub-aaaabbbb/resourceGroups/dev-rg/providers/Microsoft.Compute/virtualMachines/dev-vm-01",
        "name": "dev-vm-01",
        "tags": {},
        "metadata": {
            "vm_size": "Standard_D4s_v2",    # previous generation (v2)
            "power_state": "deallocated",
            "cpu_utilization": None,
            "deallocated_days": 45,          # deallocated > 30 days
            "auto_shutdown_enabled": False,
        },
    },
    {
        "schema_version": "cspm_asset.v1",
        "provider": "azure",
        "account_id": "sub-aaaabbbb-1111-2222-3333-ccccddddeeee",
        "region": "westeurope",
        "resource_type": "microsoft.compute/disks",
        "resource_id": "/subscriptions/sub-aaaabbbb/resourceGroups/prod-rg/providers/Microsoft.Compute/disks/orphaned-disk-01",
        "resource_uid": "/subscriptions/sub-aaaabbbb/resourceGroups/prod-rg/providers/Microsoft.Compute/disks/orphaned-disk-01",
        "name": "orphaned-disk-01",
        "tags": {},
        "metadata": {
            "disk_size_gb": 256,
            "sku": "Premium_LRS",
            "attached": False,               # unattached managed disk
            "disk_state": "Unattached",
        },
    },
    # ── GCP ────────────────────────────────────────────────────────────────
    {
        "schema_version": "cspm_asset.v1",
        "provider": "gcp",
        "account_id": "my-gcp-project-id",
        "region": "us-central1",
        "resource_type": "compute.instance",
        "resource_id": "projects/my-gcp-project-id/zones/us-central1-a/instances/gcp-vm-001",
        "resource_uid": "projects/my-gcp-project-id/zones/us-central1-a/instances/gcp-vm-001",
        "name": "gcp-vm-001",
        "tags": {"env": "staging"},
        "metadata": {
            "machine_type": "n1-standard-8",
            "status": "RUNNING",
            "cpu_utilization": 3.8,          # idle — should trigger right-sizing
            "preemptible": False,
        },
    },
    {
        "schema_version": "cspm_asset.v1",
        "provider": "gcp",
        "account_id": "my-gcp-project-id",
        "region": "us-central1",
        "resource_type": "compute.disk",
        "resource_id": "projects/my-gcp-project-id/zones/us-central1-a/disks/orphaned-disk-gcp",
        "resource_uid": "projects/my-gcp-project-id/zones/us-central1-a/disks/orphaned-disk-gcp",
        "name": "orphaned-disk-gcp",
        "tags": {},
        "metadata": {
            "size_gb": 200,
            "disk_type": "pd-ssd",
            "attached": False,               # unattached persistent disk
            "last_attached_days": 120,
        },
    },
]


# ---------------------------------------------------------------------------
# File-based asset catalogue
# Used when USE_FILE_INVENTORY=true — reads assets from a JSON file produced
# by fetch_real_assets.py. Enables real-data testing without Inventory Engine.
# File format: { "assets": [...] }  or a bare list of asset dicts.
# ---------------------------------------------------------------------------

def _file_trigger_scan(account_id: str, provider: str) -> Dict[str, Any]:
    import json
    import os

    count = 0
    if os.path.exists(INVENTORY_FILE_PATH):
        with open(INVENTORY_FILE_PATH, encoding="utf-8") as f:
            data = json.load(f)
        assets = data.get("assets", data) if isinstance(data, dict) else data
        count = sum(1 for a in assets if a.get("provider", "").lower() == provider.lower())
    logger.info(
        "[FILE] Inventory scan skipped — reading from %s | provider=%s assets=%d",
        INVENTORY_FILE_PATH, provider, count,
    )
    return {
        "scan_run_id": f"file-scan-{provider}",
        "status": "completed",
        "total_assets": count,
    }


def _file_fetch_assets(account_id: str, provider: Optional[str]) -> List[Dict[str, Any]]:
    import json
    import os

    if not os.path.exists(INVENTORY_FILE_PATH):
        logger.error(
            "[FILE] Asset file not found: %s — run fetch_real_assets.py first",
            INVENTORY_FILE_PATH,
        )
        return []
    with open(INVENTORY_FILE_PATH, encoding="utf-8") as f:
        data = json.load(f)
    assets = data.get("assets", data) if isinstance(data, dict) else data
    if provider:
        assets = [a for a in assets if a.get("provider", "").lower() == provider.lower()]
    logger.info(
        "[FILE] Loaded %d assets from %s | provider=%s",
        len(assets), INVENTORY_FILE_PATH, provider,
    )
    return assets


def _mock_trigger_scan(account_id: str, provider: str) -> Dict[str, Any]:
    count = sum(1 for a in _MOCK_ASSETS if a["provider"] == provider.lower())
    logger.info("[MOCK] Inventory scan | account=%s provider=%s assets=%d", account_id, provider, count)
    return {
        "scan_run_id": "mock-scan-run-001",
        "status": "completed",
        "total_assets": count,
    }


def _mock_fetch_assets(account_id: str, provider: Optional[str]) -> List[Dict[str, Any]]:
    if provider:
        result = [a for a in _MOCK_ASSETS if a["provider"] == provider.lower()]
    else:
        result = list(_MOCK_ASSETS)
    logger.info("[MOCK] Returning %d mock assets | provider=%s", len(result), provider)
    return result


def trigger_inventory_scan(
    account_id: str,
    provider: str,
    tenant_id: str,
    regions: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Trigger an inventory scan for the given cloud account via the Inventory Engine API.

    POST /api/v1/inventory/scan
    Body:
      {
        "tenant_id":  "<tenant>",
        "providers":  ["aws"],          # or "azure" / "gcp"
        "accounts":   ["123456789012"],
        "regions":    ["us-east-1"]     # optional
      }

    Returns the Inventory Engine scan result dict, e.g.:
      {
        "scan_run_id": "inv_xyz789",
        "status":      "completed",
        "total_assets": 150,
        ...
      }
    """
    if USE_FILE_INVENTORY:
        return _file_trigger_scan(account_id, provider)
    if USE_MOCK_INVENTORY:
        return _mock_trigger_scan(account_id, provider)

    url = f"{INVENTORY_ENGINE_URL}/api/v1/scan"
    payload: Dict[str, Any] = {
        "tenant_id": tenant_id,
        "providers": [provider.lower()],
        "accounts": [account_id],
    }
    if regions:
        payload["regions"] = regions

    logger.info("Triggering inventory scan | account=%s provider=%s url=%s", account_id, provider, url)
    resp = requests.post(url, json=payload, timeout=INVENTORY_SCAN_TIMEOUT)
    resp.raise_for_status()

    result = resp.json()
    logger.info(
        "Inventory scan complete | scan_run_id=%s total_assets=%s status=%s",
        result.get("scan_run_id"),
        result.get("total_assets"),
        result.get("status"),
    )
    return result


def fetch_inventory_assets(
    account_id: str,
    tenant_id: str,
    provider: Optional[str] = None,
    scan_run_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Fetch all inventory assets for an account from the Inventory Engine (auto-paginated).

    GET /api/v1/inventory/assets
    Query params: tenant_id, account_id, provider, scan_run_id, limit, offset

    Each asset record has the cspm_asset.v1 schema:
      {
        "schema_version": "cspm_asset.v1",
        "provider":       "aws",
        "account_id":     "588989875114",
        "region":         "us-east-1",
        "resource_type":  "ec2.instance",
        "resource_id":    "i-0abc123",
        "resource_uid":   "arn:aws:ec2:us-east-1:588989875114:instance/i-0abc123",
        "name":           "my-server",
        "tags":           {},
        "metadata":       {}
      }

    Returns a flat list of all asset dicts.
    """
    if USE_FILE_INVENTORY:
        return _file_fetch_assets(account_id, provider)
    if USE_MOCK_INVENTORY:
        return _mock_fetch_assets(account_id, provider)

    url = f"{INVENTORY_ENGINE_URL}/api/v1/inventory/assets"
    assets: List[Dict[str, Any]] = []
    offset = 0

    logger.info("Fetching inventory assets | account=%s provider=%s", account_id, provider)

    while True:
        params: Dict[str, Any] = {
            "tenant_id": tenant_id,
            "account_id": account_id,
            "limit": INVENTORY_PAGE_SIZE,
            "offset": offset,
        }
        if provider:
            params["provider"] = provider.lower()
        if scan_run_id:
            params["scan_run_id"] = scan_run_id

        resp = requests.get(url, params=params, timeout=INVENTORY_FETCH_TIMEOUT)
        resp.raise_for_status()

        data = resp.json()
        batch: List[Dict[str, Any]] = data.get("assets", [])
        assets.extend(batch)

        logger.debug("Fetched page | offset=%d count=%d total=%d", offset, len(batch), data.get("total", "?"))

        if not data.get("has_more", False):
            break
        offset += INVENTORY_PAGE_SIZE

    logger.info("Total assets fetched | count=%d account=%s", len(assets), account_id)
    return assets
