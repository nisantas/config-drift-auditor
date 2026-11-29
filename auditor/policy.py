from typing import Any


def _evaluate_item(change_type: str, item: dict[str, Any]) -> dict[str, Any]:
    path = str(item.get("path", ""))
    severity = "LOW"
    score = 1
    reason = "Standart yapılandırma değişikliği."

    # 1. Telnet açılması kritik risk
    if path.endswith(".telnet.enabled") and item.get("new") is True:
        severity = "CRITICAL"
        score = 10
        reason = "Güvensiz Telnet servisi aktif hale getirilmiş."

    # 2. SNMP community zayıf/varsayılan değer (public / private)
    elif path.endswith(".snmp.community"):
        new_val = str(item.get("new", "")).lower()
        if new_val in {"public", "private"}:
            severity = "CRITICAL"
            score = 9
            reason = f"SNMP community değeri varsayılan/riskli ('{item.get('new')}') yapılmış."
        else:
            severity = "MEDIUM"
            score = 4
            reason = "SNMP community string değeri değiştirilmiş."

    # 3. SSH erişim listesine (allowed_vlans) VLAN eklenmesi/değişmesi
    elif path.endswith(".ssh.allowed_vlans") and change_type == "changed":
        old_vlans = set(item.get("old") or [])
        new_vlans = set(item.get("new") or [])
        added_vlans = sorted(new_vlans - old_vlans)
        if 40 in added_vlans:
            severity = "CRITICAL"
            score = 9
            reason = "SSH erişim listesine Guest/izole VLAN (40) eklenmiş."
        elif added_vlans:
            severity = "HIGH"
            score = 7
            reason = f"SSH erişim listesine yeni VLAN'lar eklenmiş: {added_vlans}."
        else:
            severity = "MEDIUM"
            score = 4
            reason = "SSH izinli VLAN listesi güncellenmiş."

    # 4. Firewall kuralları
    elif path.startswith("firewall_rules["):
        if change_type == "removed":
            rule = item.get("value") or {}
            if str(rule.get("action", "")).upper() == "DENY":
                severity = "CRITICAL"
                score = 9
                reason = "Engelleyici (DENY) güvenlik duvarı kuralı kaldırılmış."
            else:
                severity = "HIGH"
                score = 6
                reason = "Güvenlik duvarı kuralı silinmiş."
        elif change_type == "added":
            rule = item.get("value") or {}
            action = str(rule.get("action", "")).upper()
            dst_vlan = rule.get("dst_vlan")
            if action == "ALLOW" and dst_vlan in {10, 50}:
                severity = "CRITICAL"
                score = 9
                reason = f"Kritik hedef VLAN ({dst_vlan}) için ALLOW kuralı eklenmiş."
            elif action == "ALLOW":
                severity = "HIGH"
                score = 7
                reason = "Yeni ALLOW güvenlik duvarı kuralı eklenmiş."
            else:
                severity = "MEDIUM"
                score = 4
                reason = "Yeni güvenlik duvarı kuralı eklenmiş."
        elif change_type == "changed":
            severity = "HIGH"
            score = 7
            reason = "Mevcut güvenlik duvarı kuralı değiştirilmiş."

    # 5. VLAN değişiklikleri
    elif path.startswith("vlans."):
        if change_type == "added":
            severity = "MEDIUM"
            score = 5
            reason = "Baseline'da bulunmayan yeni bir VLAN tanımlanmış."
        elif change_type == "removed":
            severity = "HIGH"
            score = 6
            reason = "Baseline'da tanımlı bir VLAN kaldırılmış."
        else:
            severity = "MEDIUM"
            score = 4
            reason = "VLAN yapılandırması güncellenmiş."

    return {
        **item,
        "change_type": change_type,
        "severity": severity,
        "score": score,
        "reason": reason,
    }


def apply_policy(diff: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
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