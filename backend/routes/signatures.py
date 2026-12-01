"""Attack signature CRUD routes with automatic DFA rebuild."""

from __future__ import annotations

import sqlite3

from flask import Blueprint, current_app, jsonify, request

from automata.trie import InvalidPatternError, validate_signature_pattern
from config import ALLOWED_SEVERITIES, EVENT_ALPHABET
from database.models import (
    create_signature,
    delete_signature,
    get_signature,
    get_signature_patterns,
    list_signatures,
    update_signature,
)

signatures_bp = Blueprint("signatures", __name__)


def _rebuild_detector() -> dict:
    detector = current_app.config["DETECTOR"]
    db_path = current_app.config["DB_PATH"]
    return detector.rebuild(get_signature_patterns(db_path=db_path))


@signatures_bp.route("/api/signatures", methods=["GET"])
def handle_list_signatures():
    detector = current_app.config["DETECTOR"]
    db_path = current_app.config["DB_PATH"]
    return jsonify(
        {
            "signatures": list_signatures(db_path=db_path),
            "alphabet": EVENT_ALPHABET,
            "automaton_metrics": detector.get_metrics(),
        }
    )


@signatures_bp.route("/api/signatures", methods=["POST"])
def handle_create_signature():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON request body."}), 400

    name = str(data.get("name", "")).strip()
    raw_pattern = data.get("pattern", "")
    description = str(data.get("description", "")).strip()
    severity = str(data.get("severity", "Medium")).strip().title()
    enabled = bool(data.get("enabled", True))

    if not name:
        return jsonify({"error": "Signature name is required."}), 400
    if severity not in ALLOWED_SEVERITIES:
        return (
            jsonify(
                {
                    "error": f"Invalid severity '{severity}'. Allowed values: {', '.join(ALLOWED_SEVERITIES)}."
                }
            ),
            400,
        )

    try:
        pattern = validate_signature_pattern(raw_pattern, tuple(EVENT_ALPHABET.keys()))
    except InvalidPatternError as exc:
        return jsonify({"error": str(exc)}), 400

    db_path = current_app.config["DB_PATH"]
    try:
        created = create_signature(
            name=name,
            pattern=pattern,
            description=description,
            severity=severity,
            enabled=enabled,
            db_path=db_path,
        )
    except sqlite3.IntegrityError:
        return (
            jsonify(
                {
                    "error": "A signature with this name or event pattern already exists."
                }
            ),
            409,
        )

    metrics = _rebuild_detector()
    return jsonify({"signature": created, "automaton_metrics": metrics}), 201


@signatures_bp.route("/api/signatures/<int:sig_id>", methods=["PUT"])
def handle_update_signature(sig_id: int):
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON request body."}), 400

    db_path = current_app.config["DB_PATH"]
    existing = get_signature(sig_id, db_path=db_path)
    if not existing:
        return jsonify({"error": f"Signature {sig_id} not found."}), 404

    updates = {}
    if "name" in data:
        name = str(data["name"]).strip()
        if not name:
            return jsonify({"error": "Signature name cannot be empty."}), 400
        updates["name"] = name

    if "pattern" in data:
        try:
            updates["pattern"] = validate_signature_pattern(
                data["pattern"], tuple(EVENT_ALPHABET.keys())
            )
        except InvalidPatternError as exc:
            return jsonify({"error": str(exc)}), 400

    if "description" in data:
        updates["description"] = str(data["description"]).strip()

    if "severity" in data:
        severity = str(data["severity"]).strip().title()
        if severity not in ALLOWED_SEVERITIES:
            return (
                jsonify(
                    {
                        "error": f"Invalid severity '{severity}'. Allowed values: {', '.join(ALLOWED_SEVERITIES)}."
                    }
                ),
                400,
            )
        updates["severity"] = severity

    if "enabled" in data:
        updates["enabled"] = bool(data["enabled"])

    try:
        updated = update_signature(sig_id, updates, db_path=db_path)
    except sqlite3.IntegrityError:
        return (
            jsonify(
                {
                    "error": "Another signature with this name or event pattern already exists."
                }
            ),
            409,
        )

    metrics = _rebuild_detector()
    return jsonify({"signature": updated, "automaton_metrics": metrics})


@signatures_bp.route("/api/signatures/<int:sig_id>", methods=["DELETE"])
def handle_delete_signature(sig_id: int):
    db_path = current_app.config["DB_PATH"]
    deleted = delete_signature(sig_id, db_path=db_path)
    if not deleted:
        return jsonify({"error": f"Signature {sig_id} not found."}), 404

    metrics = _rebuild_detector()
    return jsonify({"deleted_id": sig_id, "automaton_metrics": metrics})
