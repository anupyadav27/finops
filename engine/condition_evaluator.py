"""
condition_evaluator.py — Data-driven YAML condition evaluator

Reads the ``evaluate:`` block embedded in a rule's ``condition:`` section and
evaluates every check against an inventory asset's metadata / tags.

──────────────────────────────────────────────────────────────────────────────
evaluate: DSL
──────────────────────────────────────────────────────────────────────────────

A rule's condition can have an ``evaluate:`` list.  Each entry is a check dict:

    evaluate:
      - field: metadata.cpu_utilization   # dot-path: metadata.X | tags.X | tags
        op: lt                            # operator (see table below)
        param: cpu_threshold_percent      # key in condition.parameters → resolved as comparison value
        on_null: skip                     # what to do when field is null:
                                          #   "skip" = rule does NOT fire (default for numeric checks)
                                          #   "pass" = ignore this check, continue to next

      - field: metadata.state
        op: eq
        value: running                    # literal comparison value

All checks are AND-ed.  The rule fires only when every check returns True.
If ``evaluate:`` is absent, the evaluator returns True (conservative default —
the rule fires for all matching assets).

──────────────────────────────────────────────────────────────────────────────
Supported operators
──────────────────────────────────────────────────────────────────────────────

  eq / ne                   Equality / inequality (case-insensitive for strings)
  lt / le / gt / ge         Numeric comparison
  is_true / is_false        Boolean truthiness check
  is_null / not_null        Null / presence check
  in_list                   Field value is in param/values list
  not_in_list               Field value is NOT in param/values list
  missing_required_keys     Tag dict is missing one or more keys from param/values list
  missing_key               Tag dict is missing the single key named by param/value
  env_tag_in                Any of tag_keys tag values is in param/values list
  family_in                 AWS instance_type family (before first ".") in param/values list
  family_not_in             AWS instance_type family NOT in param/values list
  startswith_any            String starts with any item in param/values list
  endswith_any              String ends with any item in param/values list
  contains_any              String contains any item from param/values list (case-insensitive)
"""

import logging
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


# ── Field resolution ─────────────────────────────────────────────────────────

def _resolve_field(asset: Dict[str, Any], field_path: str) -> Any:
    """
    Resolve a dot-path field reference from an asset dict.

    Examples
    --------
    "metadata.state"        →  asset["metadata"]["state"]
    "tags.Environment"      →  asset["tags"]["Environment"]
    "tags"                  →  asset["tags"]  (whole dict)
    "metadata.cpu_utilization" → asset["metadata"]["cpu_utilization"]
    """
    parts = field_path.split(".", 1)
    root = parts[0]

    if root not in asset:
        return None

    node = asset[root]
    if len(parts) == 1:
        return node

    if not isinstance(node, dict):
        return None
    return node.get(parts[1])


# ── Value resolution ─────────────────────────────────────────────────────────

def _scalar(check: Dict[str, Any], params: Dict[str, Any]) -> Any:
    """Return scalar comparison value: prefers check.param over check.value."""
    if "param" in check:
        return params.get(check["param"])
    return check.get("value")


def _list_val(check: Dict[str, Any], params: Dict[str, Any]) -> List:
    """Return list comparison value from check.values or check.param."""
    if "values" in check:
        return list(check["values"])
    if "param" in check:
        v = params.get(check["param"])
        if isinstance(v, list):
            return v
        if v is not None:
            return [str(v)]
    return []


# ── Single check execution ────────────────────────────────────────────────────

def _run_check(
    field_val: Any,
    op: str,
    check: Dict[str, Any],
    params: Dict[str, Any],
) -> bool:
    """
    Apply one operator check and return True (passes) / False (fails).

    Null handling: if field_val is None, behaviour is controlled by on_null:
      "skip" (default for numerical/equality ops) → return False (rule skipped)
      "pass"                                       → return True  (ignore check)
    """
    on_null = check.get("on_null", "skip")

    # ── Null handling ─────────────────────────────────────────────────────────
    if field_val is None:
        # is_null / not_null are special: they are specifically testing for None
        if op == "is_null":
            return True
        if op == "not_null":
            return False
        # All other ops: honour on_null
        return on_null != "skip"   # "pass" → True, "skip" → False

    # ── Boolean ops ───────────────────────────────────────────────────────────
    if op == "is_true":
        return bool(field_val)
    if op == "is_false":
        return not bool(field_val)
    if op == "is_null":
        return False   # field_val is not None at this point
    if op == "not_null":
        return True

    # ── Equality ──────────────────────────────────────────────────────────────
    sv = _scalar(check, params)

    if op == "eq":
        if isinstance(field_val, str) and isinstance(sv, str):
            return field_val.lower() == sv.lower()
        return field_val == sv

    if op == "ne":
        if isinstance(field_val, str) and isinstance(sv, str):
            return field_val.lower() != sv.lower()
        return field_val != sv

    # ── Numeric comparisons ───────────────────────────────────────────────────
    if op in ("lt", "le", "gt", "ge"):
        try:
            fv = float(field_val)
            cv = float(sv)
        except (TypeError, ValueError):
            return False
        return {"lt": fv < cv, "le": fv <= cv, "gt": fv > cv, "ge": fv >= cv}[op]

    # ── List membership ops ───────────────────────────────────────────────────
    lst = _list_val(check, params)
    str_lst = [str(x).lower() for x in lst]

    if op == "in_list":
        fv_str = str(field_val).lower() if isinstance(field_val, (str, int, float)) else None
        return fv_str in str_lst if fv_str is not None else field_val in lst

    if op == "not_in_list":
        fv_str = str(field_val).lower() if isinstance(field_val, (str, int, float)) else str(field_val).lower()
        return fv_str not in str_lst

    # ── Tag-specific ops ──────────────────────────────────────────────────────
    if op == "missing_required_keys":
        # field_val should be the full tags / labels dict
        if not isinstance(field_val, dict):
            return True   # no tags → definitely missing
        return not all(k in field_val for k in lst)

    if op == "missing_key":
        # sv is a single key name string
        if not isinstance(field_val, dict):
            return True
        return str(sv) not in field_val if sv is not None else True

    if op == "env_tag_in":
        # Check if any of tag_keys tag values is in the non-prod list
        if not isinstance(field_val, dict):
            return False
        tag_keys = check.get("tag_keys", ["Environment", "env"])
        for tk in tag_keys:
            tv = str(field_val.get(tk, "")).lower()
            if tv and tv in str_lst:
                return True
        return False

    # ── String prefix / suffix / contains ops ─────────────────────────────────
    fstr = str(field_val).lower()

    if op == "startswith_any":
        return any(fstr.startswith(str(x).lower()) for x in lst)

    if op == "endswith_any":
        return any(fstr.endswith(str(x).lower()) for x in lst)

    if op == "contains_any":
        return any(str(x).lower() in fstr for x in lst)

    # ── AWS instance family ops ───────────────────────────────────────────────
    if op in ("family_in", "family_not_in"):
        # "m5.xlarge" → family "m5"
        family = fstr.split(".")[0]
        matched = family in str_lst
        return matched if op == "family_in" else not matched

    logger.warning("condition_evaluator: unknown op=%s (rule field=%s)", op, check.get("field"))
    return True   # unknown op → conservative (fire)


# ── Public API ────────────────────────────────────────────────────────────────

def evaluate_condition(asset: Dict[str, Any], rule: Dict[str, Any]) -> bool:
    """
    Evaluate a rule's ``condition.evaluate`` block against an inventory asset.

    Parameters
    ----------
    asset : dict
        A cspm_asset.v1 inventory record.
    rule : dict
        A parsed YAML rule dict (with optional condition.evaluate list).

    Returns
    -------
    bool
        True  — all checks passed; the rule should fire.
        False — at least one check failed; the rule should NOT fire.
        True  — (default) no evaluate block present; rule fires conservatively.
    """
    condition = rule.get("condition") or {}
    checks: List[Dict] = condition.get("evaluate") or []

    if not checks:
        # No evaluate block → fire for all assets matching provider+resource_type
        return True

    params: Dict[str, Any] = condition.get("parameters") or {}

    for check in checks:
        field_path = check.get("field", "")
        op = check.get("op", "")

        if not field_path or not op:
            logger.debug(
                "condition_evaluator: skipping malformed check in rule '%s': %s",
                rule.get("name", "?"),
                check,
            )
            continue

        field_val = _resolve_field(asset, field_path)

        if not _run_check(field_val, op, check, params):
            return False

    return True
