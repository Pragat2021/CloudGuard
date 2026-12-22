
import json
import pytest
import rule_manager


@pytest.fixture
def temporary_rules(tmp_path, monkeypatch):
    rules_file = tmp_path / "rules.json"

    initial_data = {"rules": []}

    rules_file.write_text(json.dumps(initial_data))

    monkeypatch.setattr(
        rule_manager,
        "RULES_FILE",
        rules_file
    )

    return rules_file


def test_valid_cidr_rule():
    valid, message = rule_manager.validate_rule(
        "192.168.5.0/24",
        8080,
        "TCP",
        "ALLOW"
    )

    assert valid is True


def test_invalid_cidr_rule():
    valid, message = rule_manager.validate_rule(
        "192.168.5.500/24",
        8080,
        "TCP",
        "ALLOW"
    )

    assert valid is False


def test_invalid_port_rule():
    valid, message = rule_manager.validate_rule(
        "192.168.5.0/24",
        99999,
        "TCP",
        "ALLOW"
    )

    assert valid is False


def test_duplicate_rule(temporary_rules):
    rule_manager.add_rule(
        "192.168.5.0/24",
        8080,
        "TCP",
        "ALLOW"
    )

    rule_manager.add_rule(
        "192.168.5.0/24",
        8080,
        "TCP",
        "ALLOW"
    )

    data = json.loads(temporary_rules.read_text())

    assert len(data["rules"]) == 1
