"""Security alerts and CSV report export routes."""

from __future__ import annotations

import csv
import io

from flask import Blueprint, Response, current_app, jsonify, request

from database.models import list_alerts, list_scans, mark_alert_reviewed

alerts_bp = Blueprint("alerts", __name__)


@alerts_bp.route("/api/alerts", methods=["GET"])
def handle_list_alerts():
    db_path = current_app.config["DB_PATH"]
    severity = request.args.get("severity")
    attack_name = request.args.get("attack_name")
    date_prefix = request.args.get("date")
    status = request.args.get("status")
    alerts = list_alerts(
        severity=severity,
        attack_name=attack_name,
        date_prefix=date_prefix,
        status=status,
        db_path=db_path,
    )
    return jsonify({"alerts": alerts})


@alerts_bp.route("/api/alerts/<int:alert_id>/review", methods=["PUT"])
def handle_review_alert(alert_id: int):
    db_path = current_app.config["DB_PATH"]
    data = request.get_json(silent=True) or {}
    new_status = str(data.get("status", "Reviewed")).strip()
    if new_status not in ("Reviewed", "Unreviewed"):
        return jsonify({"error": "Status must be 'Reviewed' or 'Unreviewed'."}), 400

    updated = mark_alert_reviewed(alert_id, status=new_status, db_path=db_path)
    if not updated:
        return jsonify({"error": f"Alert {alert_id} not found."}), 404
    return jsonify({"alert": updated})


@alerts_bp.route("/api/reports/export", methods=["GET"])
def handle_export_csv():
    db_path = current_app.config["DB_PATH"]
    scans = list_scans(limit=1000, db_path=db_path)

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "Scan ID",
            "Input Sequence",
            "Event Count",
            "Detection Result",
            "Threat Count",
            "Detected Attack Patterns",
            "Source",
            "Scenario",
            "Processing Time (ms)",
            "Timestamp (UTC)",
        ]
    )

    for scan in scans:
        patterns_summary = "; ".join(
            f"{m['attack_name']} ({m['pattern']} @ {m['start_pos']}-{m['end_pos']})"
            for m in scan["detected_patterns"]
        )
        writer.writerow(
            [
                scan["id"],
                scan["input_sequence"],
                scan["event_count"],
                "THREAT DETECTED" if scan["is_threat"] else "SAFE",
                scan["threat_count"],
                patterns_summary or "None",
                scan["source"],
                scan["scenario_name"] or "-",
                scan["processing_time_ms"],
                scan["created_at"],
            ]
        )

    csv_content = output.getvalue()
    return Response(
        csv_content,
        mimetype="text/csv",
        headers={
            "Content-Disposition": "attachment; filename=nids_scan_report.csv",
            "Cache-Control": "no-store",
        },
    )
