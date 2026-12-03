"""Structured logging.

logs/access.log           one JSON object per request
logs/security.log         one JSON object per security-relevant event
logs/access_combined.log  Apache combined format (GoAccess, fail2ban, etc.)

JSON encoding escapes newlines, so user input cannot forge extra log lines.
Passwords and tokens are redacted before anything is written.
"""
import json
import logging
import time
import uuid
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler

from flask import current_app, g, request

SENSITIVE_KEYS = {"password", "token", "csrf_token", "authorization"}
MAX_FIELD = 600


def _redact(value, depth=0):
    if depth > 5:
        return "..."
    if isinstance(value, dict):
        return {
            k: "***" if str(k).lower() in SENSITIVE_KEYS else _redact(v, depth + 1)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact(v, depth + 1) for v in value[:20]]
    return value


def _body_snippet():
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return ""
    data = request.get_json(silent=True)
    if data is None:
        data = request.form.to_dict()
    if not data:
        # Unparseable bodies are not stored: they could contain a password.
        return "<unparsed>" if request.content_length else ""
    return json.dumps(_redact(data), default=str)[:MAX_FIELD]


def _base_record():
    return {
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "request_id": g.get("request_id"),
        # remote_addr only: X-Forwarded-For is attacker-controlled without a trusted proxy.
        "src_ip": request.remote_addr,
        "method": request.method,
        "path": request.path[:MAX_FIELD],
        "user_id": g.get("user_id"),
    }


def _logger(app, name, path):
    logger = logging.getLogger(f"shop.{name}.{id(app)}")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    handler = RotatingFileHandler(path, maxBytes=5_000_000, backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    return logger


def _clf_safe(text):
    return "".join(
        c if 32 <= ord(c) < 127 and c not in '"\\' else f"\\x{ord(c) & 0xFF:02x}"
        for c in str(text)[:MAX_FIELD]
    )


def log_event(event, severity="info", **fields):
    record = _base_record()
    record.update(event=event, severity=severity, **_redact(fields))
    current_app.extensions["security_log"].info(json.dumps(record, default=str))


def init_app(app, log_dir):
    log_dir.mkdir(parents=True, exist_ok=True)
    app.extensions["access_log"] = _logger(app, "access", log_dir / "access.log")
    app.extensions["security_log"] = _logger(app, "security", log_dir / "security.log")
    app.extensions["combined_log"] = _logger(app, "combined", log_dir / "access_combined.log")

    @app.before_request
    def start_timer():
        g.request_id = uuid.uuid4().hex[:12]
        g.started = time.perf_counter()

    @app.after_request
    def write_access_log(response):
        record = _base_record()
        query = request.query_string.decode("utf-8", "replace")
        agent = request.headers.get("User-Agent", "")
        record.update(
            query=query[:MAX_FIELD],
            body=_body_snippet(),
            status=response.status_code,
            duration_ms=round((time.perf_counter() - g.get("started", time.perf_counter())) * 1000, 1),
            user_agent=agent[:MAX_FIELD],
            x_forwarded_for=request.headers.get("X-Forwarded-For", "")[:200],
        )
        app.extensions["access_log"].info(json.dumps(record))

        stamp = datetime.now(timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
        target = request.path + (f"?{query}" if query else "")
        app.extensions["combined_log"].info(
            f'{request.remote_addr} - - [{stamp}] "{request.method} {_clf_safe(target)} HTTP/1.1" '
            f'{response.status_code} {response.calculate_content_length() or 0} '
            f'"{_clf_safe(request.referrer or "-")}" "{_clf_safe(agent or "-")}"'
        )
        response.headers["X-Request-ID"] = g.get("request_id", "")
        return response
