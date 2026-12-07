"""Flask integration: every request passes through the shield BEFORE your own code runs."""
from __future__ import annotations

import ipaddress
from typing import Dict, List

from flask import Response, request

from .admin import make_admin_blueprint

MAX_JSON_ITEMS = 200


def client_ip(config) -> str:
    """The caller's address. X-Forwarded-For is used ONLY when trust_proxy is on (a proxy you control sets it)."""
    if config.trust_proxy:
        first = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        try:
            ipaddress.ip_address(first)
            return first
        except ValueError:
            pass
    return request.remote_addr or "0.0.0.0"


def _flatten(obj, label: str, out: Dict[str, List[str]], depth: int = 0):
    if len(out) > MAX_JSON_ITEMS or depth > 4:
        return
    if isinstance(obj, str):
        out.setdefault(label, []).append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _flatten(v, f"{label}.{k}", out, depth + 1)
    elif isinstance(obj, list):
        for v in obj[:50]:
            _flatten(v, label, out, depth + 1)


def collect_inputs(req) -> Dict[str, List[str]]:
    """Gather every place an attacker could put a payload. Password-like fields are skipped later by the detectors."""
    inputs: Dict[str, List[str]] = {}
    for key in req.args:
        inputs[f"query:{key}"] = req.args.getlist(key)
        inputs[f"query-key:{key}"] = [key]
    for key in req.form:
        inputs[f"form:{key}"] = req.form.getlist(key)
    if req.is_json:
        _flatten(req.get_json(silent=True), "json:body", inputs)
    referer = req.headers.get("Referer")
    if referer:
        inputs["header:referer"] = [referer]
    return inputs


def _page(status: int, title: str, ref: str = "") -> Response:
    body = (f"<!doctype html><title>{title}</title><body style=\"font-family:system-ui;padding:40px\">"
            f"<h1>{title}</h1><p>This request was stopped by HoneyShield.</p>"
            f"<p style=\"color:#666\">Reference: {ref or 'n/a'}</p></body>")
    resp = Response(body, status=status, mimetype="text/html")
    if status == 429:
        resp.headers["Retry-After"] = "10"
    return resp


def install(app, shield):
    """Attach the shield (and its hidden admin dashboard) to a Flask app."""
    app.extensions["honeyshield"] = shield
    app.register_blueprint(make_admin_blueprint(shield))

    @app.before_request
    def _shield_gate():
        if request.path.startswith("/_shield"):
            return None                                   # the admin area protects itself (token + local only)
        ip = client_ip(shield.config)
        if shield.config.is_allowlisted(ip):
            return None
        if shield.is_banned(ip):
            return _page(403, "Access temporarily blocked")
        limited = shield.check_rate(ip, request.method, request.path)
        if limited is not None:
            if limited.action == "ban":
                return _page(403, "Access temporarily blocked")
            return _page(429, "Too many requests", str(limited.event_id or ""))
        decision = shield.assess(ip, request.method, request.path, collect_inputs(request),
                                 request.headers.get("User-Agent", ""))
        if decision.action in ("block", "ban"):
            return _page(403, "Request blocked", str(decision.event_id or ""))
        return None
