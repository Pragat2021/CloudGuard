# 🛡️ CloudGuard – Python-Based Cloud Firewall Security Simulator

CloudGuard is a Python-based firewall security simulator with an interactive Streamlit dashboard. It evaluates simulated network traffic against configurable firewall rules and records security events for monitoring and analysis.

**Project Status:** Active Development

## 🚀 Features

- CIDR-based source IP filtering
- TCP and UDP protocol filtering
- Destination port-based access control
- ALLOW and BLOCK firewall decisions
- Dynamic firewall rule management
- JSON-based rule configuration
- Input validation and error handling
- Security event logging
- Interactive Streamlit dashboard
- Security analytics and traffic visualization
- Search and filter security logs
- CSV export of filtered events
- Automated tests using pytest

## 🏗️ Project Architecture

```text
CloudGuard/
│
├── app.py
├── firewall_engine.py
├── rule_manager.py
├── rules.json
├── requirements.txt
├── README.md
├── .gitignore
│
├── logs/
│   └── cloudguard.log
│
└── tests/
    ├── test_firewall_engine.py
    └── test_rule_manager.py
```

## ⚙️ Technology Stack

- Python
- Streamlit
- Pandas
- JSON
- Logging
- Pytest
- Linux (Ubuntu)

## 📋 Installation

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd cloudguard
```

### 2. Create a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Run the dashboard

```bash
streamlit run app.py
```

Open `http://localhost:8501` in your browser.

## 🧪 Run Automated Tests

```bash
python -m pytest -v
```

Current test coverage includes:

- Allowed traffic
- Blocked traffic
- Invalid IP addresses
- Invalid destination ports
- Invalid protocols
- CIDR validation
- Duplicate rule detection

**Current result: 9 tests passed.**

## 🔍 How It Works

1. A user enters simulated network traffic details.
2. CloudGuard validates the source IP, destination port and protocol.
3. The firewall engine compares the traffic against configured rules.
4. The engine returns ALLOW or BLOCK.
5. Security events are recorded in the log file.
6. The Streamlit dashboard displays security activity and analytics.

## ⚠️ Important Disclaimer

CloudGuard is an educational firewall simulator. It evaluates simulated traffic against configured rules and does not inspect or filter actual network packets.

It is not a replacement for production firewalls or cloud-native security controls.

## 🎯 Learning Objectives

This project demonstrates practical understanding of:

- Network security fundamentals
- CIDR and IP address validation
- Firewall rule evaluation
- Python application development
- Security event logging
- Automated testing
- Interactive security dashboards

## 👨‍💻 Author

Developed as a hands-on Cloud Security learning and portfolio project.




## 🌐 Live Demo

**Try CloudGuard here:** https://cloudguard-firewall.streamlit.app

CloudGuard is deployed using Streamlit Community Cloud.

You can:
- Simulate network traffic.
- Test firewall ALLOW/BLOCK decisions.
- Manage firewall rules.
- Monitor security events.
- Filter and export security logs as CSV.

**Note:** This is a firewall simulator. It does not filter real network packets.
