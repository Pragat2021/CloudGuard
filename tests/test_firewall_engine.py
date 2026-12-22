
import json
import pytest
import firewall_engine


@pytest.fixture
def test_rules(tmp_path, monkeypatch):
    rules = {
        "rules": [
            {
                "id": 1,
                "network": "192.168.1.0/24",
                "port": 443,
                "protocol": "TCP",
                "action": "ALLOW"
            }
        ]
    }

    rules_file = tmp_path / "rules.json"
    rules_file.write_text(json.dumps(rules))

    monkeypatch.setattr(
        firewall_engine,
        "RULES_FILE",
        rules_file
    )


def test_allowed_traffic(test_rules):
    result = firewall_engine.check_traffic(
        "192.168.1.50", 443, "TCP"
    )
    assert result == "ALLOW"


def test_blocked_traffic(test_rules):
    result = firewall_engine.check_traffic(
        "192.168.1.50", 3306, "TCP"
    )
    assert result == "BLOCK"


def test_invalid_ip(test_rules):
    result = firewall_engine.check_traffic(
        "999.999.999.999", 443, "TCP"
    )
    assert result == "INVALID IP"


def test_invalid_port(test_rules):
    result = firewall_engine.check_traffic(
        "192.168.1.50", 70000, "TCP"
    )
    assert result == "INVALID PORT"


def test_invalid_protocol(test_rules):
    result = firewall_engine.check_traffic(
        "192.168.1.50", 443, "ICMP"
    )
    assert result == "INVALID PROTOCOL"
