from typing import Any


def _diff_dicts(
    baseline: dict[str, Any],
    current: dict[str, Any],
    prefix: str = "",
) -> dict[str, list[dict[str, Any]]]:
    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []

    all_keys = sorted(set(baseline.keys()) | set(current.keys()))

    for key in all_keys:
        path = f"{prefix}.{key}" if prefix else str(key)

        if key not in baseline:
            added.append({"path": path, "value": current[key]})
        elif key not in current:
            removed.append({"path": path, "value": baseline[key]})
        else:
            old_val = baseline[key]
            new_val = current[key]

            if isinstance(old_val, dict) and isinstance(new_val, dict):
                nested = _diff_dicts(old_val, new_val, prefix=path)
                added.extend(nested["added"])
                removed.extend(nested["removed"])
                changed.extend(nested["changed"])
            elif old_val != new_val:
                changed.append({"path": path, "old": old_val, "new": new_val})

    return {"added": added, "removed": removed, "changed": changed}


def _diff_firewall_rules(
    baseline_rules: list[dict[str, Any]],
    current_rules: list[dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []

    base_by_id = {str(r.get("id")): r for r in baseline_rules if "id" in r}
    curr_by_id = {str(r.get("id")): r for r in current_rules if "id" in r}

    for rule_id, rule in curr_by_id.items():
        if rule_id not in base_by_id:
            added.append({"path": f"firewall_rules[{rule_id}]", "value": rule})

    for rule_id, rule in base_by_id.items():
        if rule_id not in curr_by_id:
            removed.append({"path": f"firewall_rules[{rule_id}]", "value": rule})

    for rule_id in sorted(set(base_by_id.keys()) & set(curr_by_id.keys())):
        if base_by_id[rule_id] != curr_by_id[rule_id]:
            changed.append(
                {
                    "path": f"firewall_rules[{rule_id}]",
                    "old": base_by_id[rule_id],
                    "new": curr_by_id[rule_id],
                }
            )

    return {"added": added, "removed": removed, "changed": changed}


def compute_diff(
    baseline: dict[str, Any],
    current: dict[str, Any],
) -> dict[str, list[dict[str, Any]]]:
    """Baseline ve mevcut konfigürasyon arasındaki farkı hesaplar."""
    # Firewall kurallarını ana sözlükten ayır, çünkü onları ID bazlı karşılaştıracağız.
    base_clean = {k: v for k, v in baseline.items() if k != "firewall_rules"}
    curr_clean = {k: v for k, v in current.items() if k != "firewall_rules"}

    diff = _diff_dicts(base_clean, curr_clean)

    rule_diff = _diff_firewall_rules(
        baseline.get("firewall_rules", []),
        current.get("firewall_rules", []),
    )

    for bucket in ("added", "removed", "changed"):
        diff[bucket].extend(rule_diff[bucket])

    return diff