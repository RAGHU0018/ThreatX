"""Integration tests for Flask REST API and SQLite persistence."""

import sys
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app


@pytest.fixture()
def client(tmp_path):
    db_file = tmp_path / "test_nids.db"
    app = create_app(db_path=str(db_file))
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def test_health_and_automaton_endpoints(client):
    res = client.get("/api/health")
    assert res.status_code == 200
    body = res.get_json()
    assert body["status"] == "ok"
    assert set(body["alphabet"].keys()) == {"F", "S", "P", "E", "D", "X"}

    auto_res = client.get("/api/automaton")
    assert auto_res.status_code == 200
    auto = auto_res.get_json()
    assert auto["formal_model"]["tuple"] == "M = (Q, Σ, δ, q0, F)"
    assert auto["formal_model"]["q0"] == 0
    assert len(auto["states"]) > 1
    assert len(auto["transition_table"]) == len(auto["states"])


def test_detect_overlapping_and_invalid_and_empty(client):
    # Valid overlapping scan: F F F S E D
    res = client.post("/api/detect", json={"sequence": "F F F S E D"})
    assert res.status_code == 200
    data = res.get_json()
    assert data["is_threat"] is True
    assert data["threat_count"] == 4
    assert len(data["alerts"]) == 4
    assert [m["attack_name"] for m in data["matches"]] == [
        "Brute Force Attack",
        "Suspicious Login",
        "Privilege Abuse",
        "Data Exfiltration",
    ]

    # Invalid symbol F Y P -> 400
    bad = client.post("/api/detect", json={"sequence": "F Y P"})
    assert bad.status_code == 400
    assert bad.get_json()["code"] == "INVALID_SYMBOL"

    # Empty sequence -> 400
    empty = client.post("/api/detect", json={"sequence": "   "})
    assert empty.status_code == 400
    assert empty.get_json()["code"] == "EMPTY_INPUT"


def test_signature_crud_rebuilds_automaton(client):
    # Create custom signature
    create_res = client.post(
        "/api/signatures",
        json={
            "name": "Exfil Probe",
            "pattern": "XED",
            "description": "Unauthorized access, privilege escalation, data transfer",
            "severity": "Critical",
            "enabled": True,
        },
    )
    assert create_res.status_code == 201
    sig_id = create_res.get_json()["signature"]["id"]

    # Duplicate pattern rejected with 409
    dup_res = client.post(
        "/api/signatures",
        json={"name": "Dup Probe", "pattern": "XED", "severity": "Low"},
    )
    assert dup_res.status_code == 409

    # Scan detects the new custom pattern
    scan_res = client.post("/api/detect", json={"sequence": "S X E D"})
    assert scan_res.status_code == 200
    names = [m["attack_name"] for m in scan_res.get_json()["matches"]]
    assert "Exfil Probe" in names
    assert "Data Exfiltration" in names

    # Disable signature -> no longer detected
    upd_res = client.put(f"/api/signatures/{sig_id}", json={"enabled": False})
    assert upd_res.status_code == 200
    scan_after_disable = client.post("/api/detect", json={"sequence": "X E D"})
    names_after = [m["attack_name"] for m in scan_after_disable.get_json()["matches"]]
    assert "Exfil Probe" not in names_after

    # Delete signature
    del_res = client.delete(f"/api/signatures/{sig_id}")
    assert del_res.status_code == 200


def test_simulation_alerts_dashboard_and_csv_export(client):
    sim_res = client.post(
        "/api/simulate", json={"mode": "overlapping_attacks", "auto_scan": True}
    )
    assert sim_res.status_code == 200
    sim = sim_res.get_json()
    assert sim["simulated"] is True
    assert sim["scan_result"]["threat_count"] == 4

    # Alerts listing & filtering & review
    alerts_res = client.get("/api/alerts?severity=Critical")
    assert alerts_res.status_code == 200
    critical_alerts = alerts_res.get_json()["alerts"]
    assert len(critical_alerts) >= 1
    alert_id = critical_alerts[0]["id"]

    rev_res = client.put(f"/api/alerts/{alert_id}/review", json={"status": "Reviewed"})
    assert rev_res.status_code == 200
    assert rev_res.get_json()["alert"]["status"] == "Reviewed"

    # Dashboard dynamic stats
    dash_res = client.get("/api/dashboard")
    assert dash_res.status_code == 200
    dash = dash_res.get_json()
    assert dash["total_scans_performed"] >= 1
    assert dash["threats_detected"] >= 4

    # Scan history & CSV export
    scans_res = client.get("/api/scans")
    assert scans_res.status_code == 200
    scan_id = scans_res.get_json()["scans"][0]["id"]

    single_scan = client.get(f"/api/scans/{scan_id}")
    assert single_scan.status_code == 200
    assert len(single_scan.get_json()["scan"]["transition_trace"]) > 0

    csv_res = client.get("/api/reports/export")
    assert csv_res.status_code == 200
    assert "text/csv" in csv_res.content_type
    assert "Scan ID,Input Sequence" in csv_res.get_data(as_text=True)

    # Reset demo data
    reset_res = client.post("/api/dashboard/reset")
    assert reset_res.status_code == 200
    assert reset_res.get_json()["dashboard"]["total_scans_performed"] == 0
