
import ipaddress
import re
from pathlib import Path

import pandas as pd
import streamlit as st

from firewall_engine import check_traffic
from rule_manager import (
    load_rules as load_rule_data,
    save_rules,
    validate_rule,
)

BASE_DIR = Path(__file__).parent
LOG_FILE = BASE_DIR / "logs" / "cloudguard.log"

st.set_page_config(
    page_title="CloudGuard | Firewall Security",
    page_icon="🛡️",
    layout="wide",
)

# --------------------------------------------------
# DATA FUNCTIONS
# --------------------------------------------------

def get_rules():
    data = load_rule_data()
    return data.get("rules", [])


def get_logs():
    if not LOG_FILE.exists():
        return []

    try:
        return LOG_FILE.read_text(errors="replace").splitlines()
    except OSError:
        return []


def parse_logs(lines):
    events = []

    for line in lines:
        parts = line.split(" | ", 2)

        if len(parts) != 3:
            continue

        timestamp, severity, message = parts

        match = re.search(
            r"Traffic from (\S+) to port (\d+)/(TCP|UDP) was (ALLOW|BLOCK)",
            message,
        )

        source_ip = ""
        port = None
        protocol = ""
        decision = ""

        if match:
            source_ip = match.group(1)
            port = int(match.group(2))
            protocol = match.group(3)
            decision = match.group(4)

        events.append({
            "timestamp": timestamp,
            "severity": severity,
            "source_ip": source_ip,
            "port": port,
            "protocol": protocol,
            "decision": decision,
            "message": message,
        })

    return pd.DataFrame(
    events,
    columns=[
        "timestamp",
        "severity",
        "source_ip",
        "port",
        "protocol",
        "decision",
        "message",
    ],
)


def refresh_data():
    return parse_logs(get_logs())


# --------------------------------------------------
# HEADER
# --------------------------------------------------

st.title("🛡️ CloudGuard")
st.caption("Python-Based Cloud Firewall Security Simulator")

# --------------------------------------------------
# SIDEBAR
# --------------------------------------------------

st.sidebar.title("CloudGuard Navigation")

page = st.sidebar.radio(
    "Select a section",
    [
        "Overview",
        "Traffic Simulator",
        "Firewall Rules",
        "Security Logs",
    ],
)

if st.sidebar.button("🔄 Refresh Dashboard"):
    st.rerun()

st.sidebar.divider()
st.sidebar.caption("CloudGuard | Security Portfolio Project")

# Load current data
rules = get_rules()
events = refresh_data()

# --------------------------------------------------
# OVERVIEW
# --------------------------------------------------

if page == "Overview":

    st.header("Security Overview")

    allowed = len(events[events["decision"] == "ALLOW"])
    blocked = len(events[events["decision"] == "BLOCK"])
    warnings = len(events[events["severity"] == "WARNING"])
    errors = len(events[events["severity"] == "ERROR"])

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Firewall Rules", len(rules))
    col2.metric("Allowed Events", allowed)
    col3.metric("Blocked Events", blocked)
    col4.metric("Warning Events", warnings)

    st.subheader("Traffic Activity")

    traffic = pd.DataFrame({
        "Decision": ["ALLOW", "BLOCK"],
        "Events": [allowed, blocked],
    })

    st.bar_chart(traffic.set_index("Decision"))

    st.subheader("Security Severity")

    severity_data = pd.DataFrame({
        "Severity": ["INFO", "WARNING", "ERROR"],
        "Events": [
            len(events[events["severity"] == "INFO"]),
            warnings,
            errors,
        ],
    })

    st.bar_chart(severity_data.set_index("Severity"))

    st.subheader("Current Firewall Rules")

    if rules:
        st.dataframe(
            pd.DataFrame(rules),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No firewall rules configured.")

    st.caption(
        "CloudGuard evaluates simulated traffic against configured rules. "
        "It does not filter real network packets."
    )

# --------------------------------------------------
# TRAFFIC SIMULATOR
# --------------------------------------------------

elif page == "Traffic Simulator":

    st.header("Traffic Simulator")
    st.write("Test whether network traffic matches your firewall rules.")

    with st.form("traffic_form"):

        source_ip = st.text_input(
            "Source IP Address",
            placeholder="192.168.1.50",
        )

        port = st.number_input(
            "Destination Port",
            min_value=1,
            max_value=65535,
            value=443,
            step=1,
        )

        protocol = st.selectbox("Protocol", ["TCP", "UDP"])

        submitted = st.form_submit_button("Check Traffic")

    if submitted:

        decision = check_traffic(
            source_ip.strip(),
            int(port),
            protocol,
        )

        st.subheader("Firewall Decision")

        if decision == "ALLOW":
            st.success("✅ Traffic ALLOWED")

        elif decision == "BLOCK":
            st.error("🚫 Traffic BLOCKED")

        else:
            st.warning(f"Input result: {decision}")

# --------------------------------------------------
# FIREWALL RULE MANAGEMENT
# --------------------------------------------------

elif page == "Firewall Rules":

    st.header("Firewall Rule Management")

    rules = get_rules()

    st.subheader("Active Firewall Rules")

    if rules:
        st.dataframe(
            pd.DataFrame(rules),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No firewall rules found.")

    st.divider()
    st.subheader("Add a New Rule")

    with st.form("add_rule_form"):

        network = st.text_input(
            "Source Network (CIDR)",
            placeholder="192.168.2.0/24",
        )

        new_port = st.number_input(
            "Destination Port",
            min_value=1,
            max_value=65535,
            value=8080,
        )

        new_protocol = st.selectbox(
            "Protocol",
            ["TCP", "UDP"],
        )

        action = st.selectbox(
            "Firewall Action",
            ["ALLOW", "BLOCK"],
        )

        add_submitted = st.form_submit_button("Add Rule")

    if add_submitted:

        valid, message = validate_rule(
            network.strip(),
            int(new_port),
            new_protocol,
            action,
        )

        if not valid:
            st.error(message)

        else:
            canonical_network = str(
                ipaddress.ip_network(network.strip(), strict=False)
            )

            data = load_rule_data()
            existing_rules = data.get("rules", [])

            duplicate = any(
                rule["network"] == canonical_network
                and rule["port"] == int(new_port)
                and rule["protocol"] == new_protocol
                and rule["action"] == action
                for rule in existing_rules
            )

            if duplicate:
                st.warning("This rule already exists.")

            else:
                new_id = max(
                    (rule["id"] for rule in existing_rules),
                    default=0,
                ) + 1

                existing_rules.append({
                    "id": new_id,
                    "network": canonical_network,
                    "port": int(new_port),
                    "protocol": new_protocol,
                    "action": action,
                })

                if save_rules(data):
                    st.success(f"Rule {new_id} added successfully.")
                    st.rerun()
                else:
                    st.error("Could not save the rule.")

    st.divider()
    st.subheader("Remove a Rule")

    rules = get_rules()

    if rules:

        rule_ids = [rule["id"] for rule in rules]

        with st.form("remove_rule_form"):

            selected_id = st.selectbox(
                "Select Rule ID",
                rule_ids,
            )

            remove_submitted = st.form_submit_button(
                "Remove Selected Rule"
            )

        if remove_submitted:

            data = load_rule_data()
            original_count = len(data["rules"])

            data["rules"] = [
                rule for rule in data["rules"]
                if rule["id"] != selected_id
            ]

            if len(data["rules"]) < original_count:

                if save_rules(data):
                    st.success(f"Rule {selected_id} removed.")
                    st.rerun()
                else:
                    st.error("Could not save updated rules.")

            else:
                st.warning("Rule ID was not found.")

    else:
        st.info("No rules available to remove.")

# --------------------------------------------------
# SECURITY LOGS AND ANALYTICS
# --------------------------------------------------

elif page == "Security Logs":

    st.header("Security Event Monitoring")

    events = refresh_data()

    if events.empty:
        st.info("No security events found.")
    else:

        # Summary metrics
        total_events = len(events)
        allowed = len(events[events["decision"] == "ALLOW"])
        blocked = len(events[events["decision"] == "BLOCK"])
        warnings = len(events[events["severity"] == "WARNING"])

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Total Events", total_events)
        col2.metric("Allowed", allowed)
        col3.metric("Blocked", blocked)
        col4.metric("Warnings", warnings)

        st.divider()

        # Filters
        st.subheader("Search and Filter Events")

        col1, col2 = st.columns(2)

        with col1:
            severity_filter = st.selectbox(
                "Filter by Severity",
                ["ALL", "INFO", "WARNING", "ERROR"],
            )

        with col2:
            decision_filter = st.selectbox(
                "Filter by Decision",
                ["ALL", "ALLOW", "BLOCK", "OTHER"],
            )

        search_ip = st.text_input(
            "Search Source IP",
            placeholder="192.168.1.50",
        )

        filtered = events.copy()

        if severity_filter != "ALL":
            filtered = filtered[
                filtered["severity"] == severity_filter
            ]

        if decision_filter == "ALLOW":
            filtered = filtered[
                filtered["decision"] == "ALLOW"
            ]

        elif decision_filter == "BLOCK":
            filtered = filtered[
                filtered["decision"] == "BLOCK"
            ]

        elif decision_filter == "OTHER":
            filtered = filtered[
                filtered["decision"] == ""
            ]

        if search_ip.strip():
            filtered = filtered[
                filtered["message"].str.contains(
                    search_ip.strip(),
                    case=False,
                    na=False,
                    regex=False,
                )
            ]

        st.caption(f"Showing {len(filtered)} matching events.")

        # Structured event table
        st.subheader("Event Details")

        display_columns = [
            "timestamp",
            "severity",
            "source_ip",
            "port",
            "protocol",
            "decision",
            "message",
        ]

        st.dataframe(
            filtered[display_columns],
            use_container_width=True,
            hide_index=True,
        )

        # CSV export
        csv_data = filtered[display_columns].to_csv(index=False)

        st.download_button(
            label="📥 Download Filtered Logs as CSV",
            data=csv_data,
            file_name="cloudguard_security_logs.csv",
            mime="text/csv",
        )

        # Analytics
        st.divider()
        st.subheader("Security Analytics")

        chart_data = pd.DataFrame({
            "Decision": ["ALLOW", "BLOCK"],
            "Events": [allowed, blocked],
        })

        st.bar_chart(
            chart_data.set_index("Decision")
        )

        severity_chart = (
            events["severity"]
            .value_counts()
            .rename_axis("Severity")
            .to_frame("Events")
        )

        st.subheader("Events by Severity")
        st.bar_chart(severity_chart)

        st.caption(
            "Analytics are calculated from the local CloudGuard log file. "
            "WARNING events include blocked traffic and invalid inputs."
        )
