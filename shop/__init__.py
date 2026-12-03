"""Application factory for the security-learning shop."""
import os
import secrets
from pathlib import Path

from flask import Flask, jsonify, request
from werkzeug.exceptions import HTTPException

from . import db, logging_setup

ROOT = Path(__file__).resolve().parent.parent


def create_app(mode="vulnerable", data_dir=None, log_dir=None):
    app = Flask(__name__)
    data_dir = Path(data_dir or os.environ.get("SHOP_DATA_DIR", ROOT / "data"))
    log_dir = Path(log_dir or os.environ.get("SHOP_LOG_DIR", ROOT / "logs"))
    data_dir.mkdir(parents=True, exist_ok=True)

    app.config.update(
        MODE=mode,
        SECURE=(mode == "secure"),
        DATABASE=str(data_dir / "shop.db"),
        SECRET_KEY=os.environ.get("SHOP_SECRET_KEY") or secrets.token_hex(32),
        MAX_CONTENT_LENGTH=64 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    app.extensions["login_failures"] = {}

    db.init_app(app)
    logging_setup.init_app(app, log_dir)

    from .api import bp as api_bp
    from .web import bp as web_bp

    app.register_blueprint(web_bp)
    app.register_blueprint(api_bp)

    @app.after_request
    def security_headers(response):
        if app.config["SECURE"]:
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Referrer-Policy"] = "no-referrer"
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; frame-ancestors 'none'; form-action 'self'"
            )
            response.headers["Cache-Control"] = "no-store"
        elif request.path.startswith("/api/"):
            # VULNERABLE: any website may read API responses.
            response.headers["Access-Control-Allow-Origin"] = "*"
            response.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
        return response

    @app.errorhandler(Exception)
    def handle_error(error):
        if isinstance(error, HTTPException):
            if request.path.startswith("/api/"):
                return jsonify(error=error.name.lower()), error.code
            return error
        logging_setup.log_event("server_error", "high", error=repr(error))
        # VULNERABLE: internal error details are returned to the client.
        detail = "internal server error" if app.config["SECURE"] else repr(error)
        return jsonify(error=detail), 500

    return app
