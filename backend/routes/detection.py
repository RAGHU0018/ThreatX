"""Intrusion detection, simulated traffic generation, and scan history routes."""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from typing import Dict, List

from flask import Blueprint, current_app, jsonify, request

from automata import EmptyInputError, InvalidSymbolError
from config import ALPHABET_SYMBOLS, EVENT_ALPHABET
from database.models import get_scan, list_scans, save_scan_and_alerts

detection_bp = Blueprint("detection", __name__)

SIMULATION_SCENARIOS: Dict[str, Dict[str, str]] = {
    "normal_login": {
        "label": "Normal Login Activity",
        "sequence": "S D S D S",
        "description": "Simulated legitimate user sessions with normal logins and data transfers.",
    },
    "brute_force": {
        "label": "Brute Force Attack",
        "sequence": "S F F F S D",
        "description": "Simulated repeated failed login attempts followed by access.",
    },
    "port_scanning": {
        "label": "Port Scanning",
        "sequence": "S P P P S D",
        "description": "Simulated reconnaissance burst of consecutive port scan events.",
    },
    "suspicious_login": {
        "label": "Suspicious Login",
        "sequence": "F F S D S",
        "description": "Simulated two failed logins immediately followed by a successful login.",
    },
    "privilege_escalation": {
        "label": "Privilege Escalation",
        "sequence": "S E S P D",
        "description": "Simulated successful login followed by elevated privilege activity.",
    },
    "data_exfiltration": {
        "label": "Data Exfiltration",
        "sequence": "S E D D S",
        "description": "Simulated privilege escalation immediately followed by data transfer.",
    },
    "overlapping_attacks": {
        "label": "Multiple Overlapping Attacks",
        "sequence": "F F F S E D",
        "description": "Classic overlapping chain triggering Brute Force, Suspicious Login, Privilege Abuse, and Data Exfiltration.",
    },
}


def _build_simulated_event_log(sequence: str) -> List[Dict[str, object]]:
    base_time = datetime.now(timezone.utc)
    log: List[Dict[str, object]] = []
    for idx, symbol in enumerate(sequence, start=1):
        ts = (base_time + timedelta(milliseconds=idx * 180)).strftime(
            "%Y-%m-%dT%H:%M:%S.%fZ"
        )
        log.append(
            {
                "position": idx,
                "symbol": symbol,
                "event_name": EVENT_ALPHABET.get(symbol, symbol),
                "simulated": True,
                "timestamp": ts,
            }
        )
    return log


@detection_bp.route("/api/detect", methods=["POST"])
def handle_detect():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or "sequence" not in data:
        return (
            jsonify(
                {
                    "error": "Request JSON must include a 'sequence' field.",
                    "code": "MISSING_SEQUENCE",
                }
            ),
            400,
        )

    raw_sequence = data.get("sequence")
    source = str(data.get("source", "manual")).strip() or "manual"
    scenario_name = str(data.get("scenario_name", "")).strip()

    detector = current_app.config["DETECTOR"]
    db_path = current_app.config["DB_PATH"]

    try:
        scan_result = detector.scan(raw_sequence)
    except EmptyInputError as exc:
        return jsonify({"error": str(exc), "code": "EMPTY_INPUT"}), 400
    except InvalidSymbolError as exc:
        return (
            jsonify(
                {
                    "error": str(exc),
                    "code": "INVALID_SYMBOL",
                    "symbol": exc.symbol,
                    "position": exc.position,
                }
            ),
            400,
        )

    persisted = save_scan_and_alerts(
        scan_result=scan_result,
        source=source,
        scenario_name=scenario_name,
        db_path=db_path,
    )

    payload = scan_result.to_dict()
    payload["scan_id"] = persisted["scan_id"]
    payload["created_at"] = persisted["created_at"]
    payload["alerts"] = persisted["alerts"]
    payload["automaton_metrics"] = detector.get_metrics()
    return jsonify(payload), 200


@detection_bp.route("/api/simulate", methods=["POST"])
def handle_simulate():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON request body."}), 400

    mode = str(data.get("mode", "overlapping_attacks")).strip()
    length = int(data.get("length", 12))
    length = max(3, min(length, 60))
    auto_scan = bool(data.get("auto_scan", False))

    detector = current_app.config["DETECTOR"]
    db_path = current_app.config["DB_PATH"]

    if mode in SIMULATION_SCENARIOS:
        scenario = SIMULATION_SCENARIOS[mode]
        sequence = scenario["sequence"].replace(" ", "")
        label = scenario["label"]
        description = scenario["description"]
    elif mode == "random_normal":
        # Generate random safe sequence guaranteed not to trigger active signatures
        safe_pool = ["S", "D", "P", "F", "X"]
        seq_chars: List[str] = []
        for _ in range(100):
            if len(seq_chars) >= length:
                break
            candidate = random.choice(safe_pool)
            trial = "".join(seq_chars) + candidate
            if not detector.scan(trial, record_trace=False).is_threat:
                seq_chars.append(candidate)
            else:
                # Fallback safe symbol
                for alt in ("D", "S", "P"):
                    if not detector.scan("".join(seq_chars) + alt, record_trace=False).is_threat:
                        seq_chars.append(alt)
                        break
        sequence = "".join(seq_chars) or "SDSD"
        label = "Random Simulated Normal Traffic"
        description = "SIMULATED benign event stream containing no configured attack patterns."
    elif mode == "random_suspicious":
        motifs = ["FFF", "PPP", "FFS", "SE", "ED", "XS", "FFFSED"]
        chosen = random.sample(motifs, k=min(2, len(motifs)))
        tokens: List[str] = []
        for m in chosen:
            tokens.append(random.choice(["S", "D"]))
            tokens.append(m)
        while len("".join(tokens)) < length:
            tokens.append(random.choice(ALPHABET_SYMBOLS))
        sequence = "".join(tokens)[: max(length, len("".join(tokens)))]
        label = "Random Simulated Suspicious Traffic"
        description = "SIMULATED network stream injected with random attack motifs."
    else:
        return (
            jsonify(
                {
                    "error": f"Unknown simulation mode '{mode}'.",
                    "available_modes": [
                        *SIMULATION_SCENARIOS.keys(),
                        "random_normal",
                        "random_suspicious",
                    ],
                }
            ),
            400,
        )

    event_log = _build_simulated_event_log(sequence)
    response: Dict[str, object] = {
        "simulated": True,
        "disclaimer": "SIMULATED TRAFFIC ONLY — No live network capture or real attack activity.",
        "mode": mode,
        "scenario_label": label,
        "description": description,
        "sequence": sequence,
        "spaced_sequence": " ".join(sequence),
        "event_count": len(sequence),
        "event_log": event_log,
    }

    if auto_scan:
        scan_result = detector.scan(sequence)
        persisted = save_scan_and_alerts(
            scan_result=scan_result,
            source="simulated",
            scenario_name=label,
            db_path=db_path,
        )
        scan_dict = scan_result.to_dict()
        scan_dict["scan_id"] = persisted["scan_id"]
        scan_dict["created_at"] = persisted["created_at"]
        scan_dict["alerts"] = persisted["alerts"]
        response["scan_result"] = scan_dict

    return jsonify(response), 200


@detection_bp.route("/api/scans", methods=["GET"])
def handle_list_scans():
    db_path = current_app.config["DB_PATH"]
    limit = request.args.get("limit", default=100, type=int)
    limit = max(1, min(limit, 500))
    return jsonify({"scans": list_scans(limit=limit, db_path=db_path)})


@detection_bp.route("/api/scans/<int:scan_id>", methods=["GET"])
def handle_get_scan(scan_id: int):
    db_path = current_app.config["DB_PATH"]
    scan = get_scan(scan_id, db_path=db_path)
    if not scan:
        return jsonify({"error": f"Scan {scan_id} not found."}), 404
    return jsonify({"scan": scan})
