"""Flask application factory and entry point."""

from __future__ import annotations

import logging
import os
import sys
from typing import Optional

from flask import Flask, jsonify, request

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

try:
    from flask_cors import CORS
except ImportError:
    CORS = None

from automata import IntrusionDetector
from config import DATABASE_PATH
from database import init_db
from database.models import get_signature_patterns
from routes.alerts import alerts_bp
from routes.dashboard import dashboard_bp
from routes.detection import detection_bp
from routes.signatures import signatures_bp


def create_app(db_path: Optional[str] = None) -> Flask:
    """Create and configure the Flask NIDS application."""
    app = Flask(__name__)
    resolved_db = db_path or DATABASE_PATH
    app.config["DB_PATH"] = resolved_db

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    if CORS is not None:
        CORS(app, resources={r"/api/*": {"origins": "*"}})
    else:
        @app.after_request
        def add_cors_headers(response):
            response.headers["Access-Control-Allow-Origin"] = "*"
            response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
            return response

    init_db(resolved_db)
    signatures = get_signature_patterns(resolved_db)
    app.config["DETECTOR"] = IntrusionDetector(signatures)

    app.register_blueprint(dashboard_bp)
    app.register_blueprint(signatures_bp)
    app.register_blueprint(detection_bp)
    app.register_blueprint(alerts_bp)

    @app.before_request
    def log_request():
        if request.path.startswith("/api"):
            app.logger.info("%s %s", request.method, request.path)

    @app.errorhandler(404)
    def not_found(_err):
        return jsonify({"error": "Endpoint not found."}), 404

    @app.errorhandler(500)
    def server_error(err):
        app.logger.exception("Unhandled server error: %s", err)
        return jsonify({"error": "Internal server error."}), 500

    return app


# Export Flask application for Vercel
app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
