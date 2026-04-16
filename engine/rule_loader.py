"""
rule_loader.py — FinOps Engine

Loads and parses all YAML cost optimization rules from the rules/ directory.
Each YAML file may contain multiple rules under a top-level `rules:` key.
Individual rule files (one rule per file) are also supported.

Returned rule dict is the content of the `rule:` block, enriched with
a `_source_file` key (relative path from rules/) for traceability.
"""

import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from config import RULES_DIR

logger = logging.getLogger(__name__)


def load_rules(provider: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Load all YAML cost optimization rules.

    Args:
        provider: If given (e.g. "aws", "azure", "gcp"), load only rules from
                  the matching provider sub-directory.  When None, load all rules.

    Returns:
        Flat list of rule dicts, each containing fields like:
          name, description, provider, resource, finops_category, condition, action, …
    """
    if not RULES_DIR.exists():
        logger.warning("Rules directory not found: %s", RULES_DIR)
        return []

    if provider:
        search_root = RULES_DIR / provider.lower()
        if not search_root.exists():
            logger.warning("No rules directory for provider '%s' at %s", provider, search_root)
            return []
    else:
        search_root = RULES_DIR

    rules: List[Dict[str, Any]] = []

    for yaml_file in sorted(search_root.rglob("*.yaml")):
        file_rules = _parse_yaml_file(yaml_file)
        rules.extend(file_rules)

    logger.info("Loaded %d rules from %s", len(rules), search_root)
    return rules


def _parse_yaml_file(yaml_file: Path) -> List[Dict[str, Any]]:
    """Parse a single YAML file and return a list of rule dicts."""
    try:
        with open(yaml_file, encoding="utf-8") as fh:
            content = yaml.safe_load(fh)
    except Exception as exc:
        logger.warning("Failed to parse %s: %s", yaml_file, exc)
        return []

    if not content:
        return []

    rules: List[Dict[str, Any]] = []
    relative_path = str(yaml_file.relative_to(RULES_DIR))

    # Format A: top-level `rules:` list (consolidated files)
    #   rules:
    #     - rule:
    #         name: ...
    if "rules" in content:
        for entry in content["rules"]:
            rule = entry.get("rule", entry)  # handle both `- rule: {...}` and `- {...}`
            if isinstance(rule, dict) and rule.get("name"):
                rule["_source_file"] = relative_path
                rules.append(rule)

    # Format B: single rule at top level (individual per-rule files)
    #   name: ...
    #   description: ...
    elif content.get("name"):
        content["_source_file"] = relative_path
        rules.append(content)

    return rules
