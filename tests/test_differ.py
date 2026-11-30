from auditor.differ import compute_diff

def test_compute_diff_no_changes():
    baseline = {"device_name": "sw1", "vlans": {"10": "MGMT"}}
    current = {"device_name": "sw1", "vlans": {"10": "MGMT"}}
    diff = compute_diff(baseline, current)
    
    assert len(diff["added"]) == 0
    assert len(diff["removed"]) == 0
    assert len(diff["changed"]) == 0

def test_compute_diff_nested_changes():
    baseline = {"services": {"ssh": {"enabled": True, "port": 22}}}
    current = {"services": {"ssh": {"enabled": True, "port": 2222}}}
    diff = compute_diff(baseline, current)
    
    assert len(diff["changed"]) == 1
    assert diff["changed"][0]["path"] == "services.ssh.port"
    assert diff["changed"][0]["old"] == 22
    assert diff["changed"][0]["new"] == 2222

def test_compute_diff_firewall_rules():
    baseline = {"firewall_rules": [{"id": "R1", "action": "DENY"}]}
    current = {"firewall_rules": [{"id": "R2", "action": "ALLOW"}]}
    diff = compute_diff(baseline, current)
    
    assert len(diff["added"]) == 1
    assert diff["added"][0]["path"] == "firewall_rules[R2]"
    assert len(diff["removed"]) == 1
    assert diff["removed"][0]["path"] == "firewall_rules[R1]"