
import json
import ipaddress
from pathlib import Path

# ==========================================
# CLOUDGUARD - RULE MANAGEMENT SYSTEM
# ==========================================

RULES_FILE = Path(__file__).parent / "rules.json"


# 1. LOAD FIREWALL RULES

def load_rules():
    try:
        with RULES_FILE.open("r") as file:
            data = json.load(file)

        if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
            raise ValueError("Invalid rules.json structure")

        return data

    except FileNotFoundError:
        print("Error: rules.json file not found.")
        return {"rules": []}

    except (json.JSONDecodeError, ValueError) as error:
        print(f"Error loading rules: {error}")
        return {"rules": []}


# 2. SAVE FIREWALL RULES

def save_rules(data):
    try:
        with RULES_FILE.open("w") as file:
            json.dump(data, file, indent=4)

        return True

    except OSError as error:
        print(f"Error saving rules: {error}")
        return False


# 3. VALIDATE FIREWALL RULE

def validate_rule(network, port, protocol, action):

    try:
        ipaddress.ip_network(network, strict=False)
    except ValueError:
        return False, "Invalid CIDR network."

    if not isinstance(port, int) or not 1 <= port <= 65535:
        return False, "Port must be between 1 and 65535."

    protocol = protocol.upper()
    action = action.upper()

    if protocol not in ["TCP", "UDP"]:
        return False, "Protocol must be TCP or UDP."

    if action not in ["ALLOW", "BLOCK"]:
        return False, "Action must be ALLOW or BLOCK."

    return True, "Validation successful."


# 4. DISPLAY FIREWALL RULES

def display_rules():

    data = load_rules()

    print("\n========== ACTIVE FIREWALL RULES ==========")

    if not data["rules"]:
        print("No firewall rules found.")
        return

    for rule in data["rules"]:
        print(
            f"ID: {rule['id']} | "
            f"Network: {rule['network']} | "
            f"Port: {rule['port']} | "
            f"Protocol: {rule['protocol']} | "
            f"Action: {rule['action']}"
        )

    print("============================================")


# 5. ADD FIREWALL RULE

def add_rule(network, port, protocol, action):

    valid, message = validate_rule(
        network, port, protocol, action
    )

    if not valid:
        print("Rule rejected:", message)
        return

    data = load_rules()

    network = str(ipaddress.ip_network(network, strict=False))
    protocol = protocol.upper()
    action = action.upper()

    # Prevent duplicate rules

    for rule in data["rules"]:
        if (
            rule["network"] == network
            and rule["port"] == port
            and rule["protocol"] == protocol
            and rule["action"] == action
        ):
            print("Duplicate rule already exists.")
            return

    new_id = max(
        (rule["id"] for rule in data["rules"]),
        default=0
    ) + 1

    new_rule = {
        "id": new_id,
        "network": network,
        "port": port,
        "protocol": protocol,
        "action": action
    }

    data["rules"].append(new_rule)

    if save_rules(data):
        print(f"Rule {new_id} added successfully.")


# 6. REMOVE FIREWALL RULE

def remove_rule(rule_id):

    data = load_rules()

    original_count = len(data["rules"])

    data["rules"] = [
        rule for rule in data["rules"]
        if rule["id"] != rule_id
    ]

    if len(data["rules"]) == original_count:
        print("Rule ID not found.")
        return

    if save_rules(data):
        print(f"Rule {rule_id} removed successfully.")


# 7. MAIN MENU

if __name__ == "__main__":

    while True:

        print("\n========== CLOUDGUARD RULE MANAGER ==========")
        print("1. Display Firewall Rules")
        print("2. Add Firewall Rule")
        print("3. Remove Firewall Rule")
        print("4. Exit")

        choice = input("Enter your choice: ")

        if choice == "1":

            display_rules()

        elif choice == "2":

            network = input("Enter source network (CIDR): ")
            port_input = input("Enter destination port: ")
            protocol = input("Enter protocol (TCP/UDP): ")
            action = input("Enter action (ALLOW/BLOCK): ")

            try:
                port = int(port_input)
                add_rule(network, port, protocol, action)

            except ValueError:
                print("Invalid port. Enter a whole number.")

        elif choice == "3":

            try:
                rule_id = int(input("Enter rule ID to remove: "))
                remove_rule(rule_id)

            except ValueError:
                print("Invalid rule ID.")

        elif choice == "4":

            print("CloudGuard Rule Manager shutting down.")
            break

        else:

            print("Invalid choice. Select 1, 2, 3 or 4.")
