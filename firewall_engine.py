
import json
import ipaddress
import logging
from pathlib import Path

# Logging configuration
Path("logs").mkdir(exist_ok=True)

logging.basicConfig(
    filename="logs/cloudguard.log",
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)

RULES_FILE = Path(__file__).parent / "rules.json"


def load_rules():
    """Load firewall rules from JSON."""
    try:
        with RULES_FILE.open("r") as file:
            data = json.load(file)

        return data["rules"]

    except (FileNotFoundError, json.JSONDecodeError, KeyError) as error:
        logging.error("Failed to load firewall rules: %s", error)
        return []


def check_traffic(source_ip, port, protocol):
    """Evaluate traffic against configured firewall rules."""

    try:
        ip = ipaddress.ip_address(source_ip)
    except ValueError:
        logging.warning("Invalid source IP: %s", source_ip)
        return "INVALID IP"

    if not isinstance(port, int) or not 1 <= port <= 65535:
        logging.warning("Invalid port: %s", port)
        return "INVALID PORT"

    protocol = protocol.upper()

    if protocol not in ["TCP", "UDP"]:
        logging.warning("Invalid protocol: %s", protocol)
        return "INVALID PROTOCOL"

    rules = load_rules()

    for rule in rules:
        network = ipaddress.ip_network(rule["network"])

        if (
            ip in network
            and port == rule["port"]
            and protocol == rule["protocol"]
        ):
            decision = rule["action"]

            message = (
                f"Rule {rule['id']}: Traffic from {source_ip} "
                f"to port {port}/{protocol} was {decision}"
            )

            if decision == "ALLOW":
                logging.info(message)
            else:
                logging.warning(message)

            return decision

    logging.warning(
        "Traffic from %s to port %s/%s was BLOCK (no matching rule)",
        source_ip, port, protocol
    )

    return "BLOCK"


if __name__ == "__main__":

    print("\n========== CLOUDGUARD V6 ==========")

    source_ip = input("Enter source IP: ")
    protocol = input("Enter protocol (TCP/UDP): ")

    try:
        port = int(input("Enter destination port: "))

        result = check_traffic(source_ip, port, protocol)

        print("\nFirewall Decision:", result)

    except ValueError:
        print("Port must be an integer.")
        logging.warning("Invalid non-integer port input")

