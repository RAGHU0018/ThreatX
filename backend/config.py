"""Configuration constants for ThreatX — Automata-Powered Network Intrusion Detection System."""

import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_PATH = os.environ.get("THREATX_DB_PATH", os.path.join(BASE_DIR, "nids.db"))

# Configurable Network Event Alphabet: Σ = {F, S, P, E, D, X}
EVENT_ALPHABET = {
    "F": "Failed Login",
    "S": "Successful Login",
    "P": "Port Scanning",
    "E": "Privilege Escalation",
    "D": "Data Transfer",
    "X": "Unauthorized Access",
}

ALPHABET_SYMBOLS = tuple(EVENT_ALPHABET.keys())

ALLOWED_SEVERITIES = ("Critical", "High", "Medium", "Low")

# Initial educational demonstration attack signatures
DEFAULT_SIGNATURES = [
    {
        "name": "Brute Force Attack",
        "pattern": "FFF",
        "description": "Three consecutive failed login attempts",
        "severity": "High",
        "enabled": True,
    },
    {
        "name": "Port Scanning",
        "pattern": "PPP",
        "description": "Repeated port scanning events",
        "severity": "Medium",
        "enabled": True,
    },
    {
        "name": "Suspicious Login",
        "pattern": "FFS",
        "description": "Two failed logins followed by a successful login",
        "severity": "Medium",
        "enabled": True,
    },
    {
        "name": "Privilege Abuse",
        "pattern": "SE",
        "description": "Successful login followed by privilege escalation",
        "severity": "High",
        "enabled": True,
    },
    {
        "name": "Data Exfiltration",
        "pattern": "ED",
        "description": "Privilege escalation followed by data transfer",
        "severity": "Critical",
        "enabled": True,
    },
    {
        "name": "Unauthorized Access",
        "pattern": "XS",
        "description": "Unauthorized access followed by successful login",
        "severity": "Critical",
        "enabled": True,
    },
]
