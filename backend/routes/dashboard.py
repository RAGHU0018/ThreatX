"""Dashboard, health, and automaton endpoints."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify

from config import EVENT_ALPHABET
from database import reset_demo_data
from database.models import get_dashboard_summary, get_signature_patterns

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/api/health", methods=["GET"])
def health_check():
    detector = current_app.config["DETECTOR"]
    return jsonify(
        {
            "status": "ok",
            "service": "ThreatX — Automata-Powered Network Intrusion Detection System",
            "alphabet": EVENT_ALPHABET,
            "automaton": detector.get_metrics(),
        }
    )


@dashboard_bp.route("/api/dashboard", methods=["GET"])
def get_dashboard():
    detector = current_app.config["DETECTOR"]
    db_path = current_app.config["DB_PATH"]
    summary = get_dashboard_summary(db_path=db_path)
    summary["automaton_metrics"] = detector.get_metrics()
    summary["alphabet"] = EVENT_ALPHABET
    return jsonify(summary)


@dashboard_bp.route("/api/dashboard/reset", methods=["POST"])
def reset_demo():
    detector = current_app.config["DETECTOR"]
    db_path = current_app.config["DB_PATH"]
    reset_demo_data(db_path=db_path)
    metrics = detector.rebuild(get_signature_patterns(db_path=db_path))
    summary = get_dashboard_summary(db_path=db_path)
    summary["automaton_metrics"] = metrics
    return jsonify({"message": "Demonstration data reset successfully.", "dashboard": summary})


@dashboard_bp.route("/api/automaton", methods=["GET"])
def get_automaton():
    detector = current_app.config["DETECTOR"]
    return jsonify(detector.get_automaton_dict())
