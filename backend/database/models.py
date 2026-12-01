"""Data access and persistence helpers for signatures, scans, alerts, and dashboard."""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Dict, List, Optional

from automata import ScanResult, SignaturePattern
from .db import get_connection, utc_now_iso


def _row_to_signature_dict(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "pattern": row["pattern"],
        "description": row["description"],
        "severity": row["severity"],
        "enabled": bool(row["enabled"]),
        "is_default": bool(row["is_default"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def list_signatures(db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            "SELECT * FROM signatures ORDER BY id ASC"
        ).fetchall()
        return [_row_to_signature_dict(r) for r in rows]
    finally:
        conn.close()


def get_signature(sig_id: int, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT * FROM signatures WHERE id = ?", (sig_id,)).fetchone()
        return _row_to_signature_dict(row) if row else None
    finally:
        conn.close()


def get_signature_patterns(db_path: Optional[str] = None) -> List[SignaturePattern]:
    """Return all signatures formatted as SignaturePattern objects for the DFA."""
    rows = list_signatures(db_path)
    return [
        SignaturePattern(
            id=r["id"],
            name=r["name"],
            pattern=r["pattern"],
            description=r["description"],
            severity=r["severity"],
            enabled=r["enabled"],
        )
        for r in rows
    ]


def create_signature(
    name: str,
    pattern: str,
    description: str,
    severity: str,
    enabled: bool = True,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    conn = get_connection(db_path)
    try:
        now = utc_now_iso()
        cur = conn.execute(
            """
            INSERT INTO signatures (name, pattern, description, severity, enabled, is_default, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, 0, ?, ?)
            """,
            (name, pattern, description, severity, 1 if enabled else 0, now, now),
        )
        conn.commit()
        row = conn.execute(
            "SELECT * FROM signatures WHERE id = ?", (cur.lastrowid,)
        ).fetchone()
        return _row_to_signature_dict(row)
    finally:
        conn.close()


def update_signature(
    sig_id: int,
    fields: Dict[str, Any],
    db_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    conn = get_connection(db_path)
    try:
        existing = conn.execute(
            "SELECT * FROM signatures WHERE id = ?", (sig_id,)
        ).fetchone()
        if not existing:
            return None

        name = fields.get("name", existing["name"])
        pattern = fields.get("pattern", existing["pattern"])
        description = fields.get("description", existing["description"])
        severity = fields.get("severity", existing["severity"])
        enabled = (
            1 if fields["enabled"] else 0
            if "enabled" in fields
            else existing["enabled"]
        )
        now = utc_now_iso()

        conn.execute(
            """
            UPDATE signatures
            SET name = ?, pattern = ?, description = ?, severity = ?, enabled = ?, updated_at = ?
            WHERE id = ?
            """,
            (name, pattern, description, severity, enabled, now, sig_id),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM signatures WHERE id = ?", (sig_id,)).fetchone()
        return _row_to_signature_dict(row)
    finally:
        conn.close()


def delete_signature(sig_id: int, db_path: Optional[str] = None) -> bool:
    conn = get_connection(db_path)
    try:
        cur = conn.execute("DELETE FROM signatures WHERE id = ?", (sig_id,))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def save_scan_and_alerts(
    scan_result: ScanResult,
    source: str = "manual",
    scenario_name: str = "",
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Persist a scan result and create alert rows for every detected match."""
    conn = get_connection(db_path)
    try:
        now = utc_now_iso()
        matches_payload = [m.to_dict() for m in scan_result.matches]
        trace_payload = [t.to_dict() for t in scan_result.transition_trace]

        cur = conn.execute(
            """
            INSERT INTO scans (
                input_sequence, event_count, is_threat, threat_count,
                detected_patterns_json, state_trace_json, processing_time_ms,
                source, scenario_name, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_result.input_sequence,
                scan_result.event_count,
                1 if scan_result.is_threat else 0,
                len(scan_result.matches),
                json.dumps(matches_payload),
                json.dumps(trace_payload),
                round(scan_result.processing_time_ms, 4),
                source,
                scenario_name,
                now,
            ),
        )
        scan_id = cur.lastrowid

        created_alerts: List[Dict[str, Any]] = []
        for match in scan_result.matches:
            # Verify signature_id still exists in DB (or NULL if transient)
            sig_id = match.signature_id
            if sig_id is not None:
                exists = conn.execute(
                    "SELECT 1 FROM signatures WHERE id = ?", (sig_id,)
                ).fetchone()
                if not exists:
                    sig_id = None

            alert_cur = conn.execute(
                """
                INSERT INTO alerts (
                    scan_id, signature_id, attack_name, pattern, matched_sequence,
                    start_pos, end_pos, severity, status, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Unreviewed', ?)
                """,
                (
                    scan_id,
                    sig_id,
                    match.attack_name,
                    match.pattern,
                    match.matched_sequence,
                    match.start_pos,
                    match.end_pos,
                    match.severity,
                    now,
                ),
            )
            alert_row = conn.execute(
                "SELECT * FROM alerts WHERE id = ?", (alert_cur.lastrowid,)
            ).fetchone()
            created_alerts.append(_row_to_alert_dict(alert_row))

        conn.commit()
        return {
            "scan_id": scan_id,
            "created_at": now,
            "alerts": created_alerts,
        }
    finally:
        conn.close()


def _row_to_scan_dict(row: sqlite3.Row, include_trace: bool = False) -> Dict[str, Any]:
    data = {
        "id": row["id"],
        "input_sequence": row["input_sequence"],
        "event_count": row["event_count"],
        "is_threat": bool(row["is_threat"]),
        "threat_count": row["threat_count"],
        "detected_patterns": json.loads(row["detected_patterns_json"]),
        "processing_time_ms": row["processing_time_ms"],
        "source": row["source"],
        "scenario_name": row["scenario_name"],
        "created_at": row["created_at"],
    }
    if include_trace:
        data["transition_trace"] = json.loads(row["state_trace_json"])
    return data


def list_scans(limit: int = 100, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [_row_to_scan_dict(r, include_trace=False) for r in rows]
    finally:
        conn.close()


def get_scan(scan_id: int, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return _row_to_scan_dict(row, include_trace=True) if row else None
    finally:
        conn.close()


def _row_to_alert_dict(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "scan_id": row["scan_id"],
        "signature_id": row["signature_id"],
        "attack_name": row["attack_name"],
        "pattern": row["pattern"],
        "matched_sequence": row["matched_sequence"],
        "start_pos": row["start_pos"],
        "end_pos": row["end_pos"],
        "severity": row["severity"],
        "status": row["status"],
        "created_at": row["created_at"],
        "reviewed_at": row["reviewed_at"],
    }


def list_alerts(
    severity: Optional[str] = None,
    attack_name: Optional[str] = None,
    date_prefix: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = 200,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    conn = get_connection(db_path)
    try:
        clauses: List[str] = []
        params: List[Any] = []
        if severity and severity != "All":
            clauses.append("severity = ?")
            params.append(severity)
        if attack_name and attack_name != "All":
            clauses.append("attack_name = ?")
            params.append(attack_name)
        if date_prefix:
            clauses.append("created_at LIKE ?")
            params.append(f"{date_prefix}%")
        if status and status != "All":
            clauses.append("status = ?")
            params.append(status)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM alerts {where_sql} ORDER BY id DESC LIMIT ?"
        params.append(limit)
        rows = conn.execute(sql, params).fetchall()
        return [_row_to_alert_dict(r) for r in rows]
    finally:
        conn.close()


def mark_alert_reviewed(
    alert_id: int, status: str = "Reviewed", db_path: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    conn = get_connection(db_path)
    try:
        existing = conn.execute(
            "SELECT * FROM alerts WHERE id = ?", (alert_id,)
        ).fetchone()
        if not existing:
            return None
        reviewed_at = utc_now_iso() if status == "Reviewed" else None
        conn.execute(
            "UPDATE alerts SET status = ?, reviewed_at = ? WHERE id = ?",
            (status, reviewed_at, alert_id),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return _row_to_alert_dict(row)
    finally:
        conn.close()


def get_dashboard_summary(db_path: Optional[str] = None) -> Dict[str, Any]:
    """Compute real-time dashboard statistics strictly from SQLite records."""
    conn = get_connection(db_path)
    try:
        scan_agg = conn.execute(
            """
            SELECT
                COUNT(*) AS total_scans,
                COALESCE(SUM(event_count), 0) AS total_events,
                COALESCE(SUM(CASE WHEN is_threat = 1 THEN 1 ELSE 0 END), 0) AS threat_scans,
                COALESCE(SUM(CASE WHEN is_threat = 0 THEN 1 ELSE 0 END), 0) AS safe_sequences,
                COALESCE(SUM(threat_count), 0) AS total_threats_detected
            FROM scans
            """
        ).fetchone()

        active_sigs = conn.execute(
            "SELECT COUNT(*) FROM signatures WHERE enabled = 1"
        ).fetchone()[0]
        total_sigs = conn.execute("SELECT COUNT(*) FROM signatures").fetchone()[0]
        unreviewed_alerts = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE status = 'Unreviewed'"
        ).fetchone()[0]

        attack_dist_rows = conn.execute(
            """
            SELECT attack_name, severity, COUNT(*) AS count
            FROM alerts
            GROUP BY attack_name, severity
            ORDER BY count DESC
            """
        ).fetchall()

        recent_alerts_rows = conn.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT 8"
        ).fetchall()

        recent_scans_rows = conn.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT 8"
        ).fetchall()

        activity_rows = conn.execute(
            """
            SELECT id, input_sequence, event_count, threat_count, is_threat, created_at
            FROM scans
            ORDER BY id DESC
            LIMIT 15
            """
        ).fetchall()

        total_scans = int(scan_agg["total_scans"])
        threat_scans = int(scan_agg["threat_scans"])
        detection_rate = (
            round((threat_scans / total_scans) * 100.0, 2) if total_scans > 0 else 0.0
        )

        # Chronological order for activity chart
        activity = [
            {
                "scan_label": f"Scan #{r['id']}",
                "events": r["event_count"],
                "threats": r["threat_count"],
                "timestamp": r["created_at"],
            }
            for r in reversed(activity_rows)
        ]

        return {
            "total_events_processed": int(scan_agg["total_events"]),
            "total_scans_performed": total_scans,
            "threats_detected": int(scan_agg["total_threats_detected"]),
            "threat_scans": threat_scans,
            "safe_sequences": int(scan_agg["safe_sequences"]),
            "active_signatures": int(active_sigs),
            "total_signatures": int(total_sigs),
            "threat_detection_rate": detection_rate,
            "unreviewed_alerts": int(unreviewed_alerts),
            "attack_distribution": [
                {
                    "attack_name": r["attack_name"],
                    "severity": r["severity"],
                    "count": r["count"],
                }
                for r in attack_dist_rows
            ],
            "event_activity": activity,
            "recent_alerts": [_row_to_alert_dict(r) for r in recent_alerts_rows],
            "recent_scans": [
                _row_to_scan_dict(r, include_trace=False) for r in recent_scans_rows
            ],
        }
    finally:
        conn.close()
