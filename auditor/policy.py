from typing import Any


def _evaluate_item(change_type: str, item: dict[str, Any]) -> dict[str, Any]:
    path = str(item.get("path", ""))
    severity = "LOW"
    score = 1
    reason = "Standart yapılandırma değişikliği."

    # 1. Telnet açılması
    if path.endswith(".telnet.enabled") and item.get("new") is True:
        severity, score, reason = "CRITICAL", 10, "Güvensiz Telnet servisi aktif hale getirilmiş."

    # 2. SNMP community zayıf/varsayılan değer
    elif path.endswith(".snmp.community"):
        new_val = str(item.get("new", "")).lower()
        if new_val in {"public", "private"}:
            severity, score, reason = "CRITICAL", 9, f"SNMP community değeri varsayılan/riskli ('{item.get('new')}') yapılmış."
        else:
            severity, score, reason = "MEDIUM", 4, "SNMP community string değeri değiştirilmiş."

    # 3. SSH erişim listesine (allowed_vlans) VLAN eklenmesi
    elif path.endswith(".ssh.allowed_vlans") and change_type == "changed":
        old_vlans = set(item.get("old") or [])
        new_vlans = set(item.get("new") or [])
        added_vlans = sorted(new_vlans - old_vlans)
        if 40 in added_vlans:
            severity, score, reason = "CRITICAL", 9, "SSH erişim listesine Guest/izole VLAN (40) eklenmiş."
        elif added_vlans:
            severity, score, reason = "HIGH", 7, f"SSH erişim listesine yeni VLAN'lar eklenmiş: {added_vlans}."
        else:
            severity, score, reason = "MEDIUM", 4, "SSH izinli VLAN listesi güncellenmiş."

    # 4. Firewall kuralları
    elif path.startswith("firewall_rules["):
        if change_type == "removed":
            rule = item.get("value") or {}
            if str(rule.get("action", "")).upper() == "DENY":
                severity, score, reason = "CRITICAL", 9, "Engelleyici (DENY) güvenlik duvarı kuralı kaldırılmış."
            else:
                severity, score, reason = "HIGH", 6, "Güvenlik duvarı kuralı silinmiş."
        elif change_type == "added":
            rule = item.get("value") or {}
            action = str(rule.get("action", "")).upper()
            dst_vlan = rule.get("dst_vlan")
            if action == "ALLOW" and dst_vlan in {10, 50}:
                severity, score, reason = "CRITICAL", 9, f"Kritik hedef VLAN ({dst_vlan}) için ALLOW kuralı eklenmiş."
            elif action == "ALLOW":
                severity, score, reason = "HIGH", 7, "Yeni ALLOW güvenlik duvarı kuralı eklenmiş."
            else:
                severity, score, reason = "MEDIUM", 4, "Yeni güvenlik duvarı kuralı eklenmiş."
        elif change_type == "changed":
            severity, score, reason = "HIGH", 7, "Mevcut güvenlik duvarı kuralı değiştirilmiş."

    # 5. VLAN değişiklikleri
    elif path.startswith("vlans."):
        if change_type == "added":
            severity, score, reason = "MEDIUM", 5, "Baseline'da bulunmayan yeni bir VLAN tanımlanmış."
        elif change_type == "removed":
            severity, score, reason = "HIGH", 6, "Baseline'da tanımlı bir VLAN kaldırılmış."
        else:
            severity, score, reason = "MEDIUM", 4, "VLAN yapılandırması güncellenmiş."

    return {
        **item,
        "change_type": change_type,
        "severity": severity,
        "score": score,
        "reason": reason,
    }


def apply_policy(diff: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    """Farkları güvenlik politikalarına göre değerlendirir ve raporlar."""
    findings: list[dict[str, Any]] = []

    for change_type in ("added", "removed", "changed"):
        for item in diff.get(change_type, []):
            findings.append(_evaluate_item(change_type, item))

    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda x: (severity_order.get(x["severity"], 99), -x["score"], x["path"]))

    total_score = sum(f["score"] for f in findings)
    counts = {
        "CRITICAL": sum(1 for f in findings if f["severity"] == "CRITICAL"),
        "HIGH": sum(1 for f in findings if f["severity"] == "HIGH"),
        "MEDIUM": sum(1 for f in findings if f["severity"] == "MEDIUM"),
        "LOW": sum(1 for f in findings if f["severity"] == "LOW"),
    }

    if counts["CRITICAL"] > 0 or total_score >= 15:
        overall_status = "FAIL (CRITICAL DRIFT)"
    elif counts["HIGH"] > 0 or total_score >= 6:
        overall_status = "WARN (DRIFT DETECTED)"
    elif findings:
        overall_status = "NOTICE (MINOR DRIFT)"
    else:
        overall_status = "PASS (COMPLIANT)"

    return {
        "overall_status": overall_status,
        "total_risk_score": total_score,
        "counts": counts,
        "findings": findings,
    }