from auditor.policy import apply_policy

def test_policy_telnet_enabled():
    # Telnet açıldığında CRITICAL olmalı
    diff = {
        "added": [],
        "removed": [],
        "changed": [{"path": "services.telnet.enabled", "old": False, "new": True}]
    }
    result = apply_policy(diff)
    
    assert result["overall_status"] == "FAIL (CRITICAL DRIFT)"
    assert result["counts"]["CRITICAL"] == 1
    assert result["findings"][0]["score"] == 10

def test_policy_weak_snmp():
    # Zayıf SNMP (public) CRITICAL olmalı
    diff = {
        "added": [],
        "removed": [],
        "changed": [{"path": "services.snmp.community", "old": "secure", "new": "public"}]
    }
    result = apply_policy(diff)
    
    assert result["counts"]["CRITICAL"] == 1

def test_policy_compliant():
    # Değişiklik yoksa PASS olmalı
    diff = {"added": [], "removed": [], "changed": []}
    result = apply_policy(diff)
    
    assert result["overall_status"] == "PASS (COMPLIANT)"