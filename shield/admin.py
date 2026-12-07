"""Admin dashboard. Hidden (404) unless you present the admin token and (by default) connect from this computer."""
from __future__ import annotations

import hmac
from datetime import datetime, timezone

from flask import Blueprint, abort, jsonify, redirect, render_template_string, request, url_for

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>HoneyShield admin</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{font:14px/1.5 system-ui,Segoe UI,Arial,sans-serif;background:#0b1118;color:#e6edf5;margin:0;padding:24px}
h1{margin:0 0 4px}h2{margin:28px 0 8px;font-size:16px;color:#6fd3f5}
.muted{color:#8b9db3}.cards{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}
.card{background:#111a24;border:1px solid #223244;border-radius:8px;padding:12px 18px;min-width:120px}
.card b{display:block;font-size:26px}
table{border-collapse:collapse;width:100%;background:#111a24;border:1px solid #223244}
th,td{padding:6px 10px;border-bottom:1px solid #1c2a3a;text-align:left;vertical-align:top}
th{color:#8b9db3;font-weight:600;font-size:12px;text-transform:uppercase}
code{background:#0b1118;padding:1px 5px;border-radius:4px}
.block,.ban{color:#ff8a8a}.watch{color:#ffd37a}.rate_limit{color:#ffb36b}
button{background:#1d6f8e;color:#fff;border:0;border-radius:6px;padding:4px 10px;cursor:pointer}
</style></head><body>
<h1>HoneyShield</h1><p class="muted">Lab prototype. Times are UTC. Only blocked or suspicious requests are stored.</p>
<div class="cards">
  <div class="card"><b>{{ stats.active_bans }}</b>active bans</div>
  <div class="card"><b>{{ stats.events_by_action.get('block',0) }}</b>blocked requests</div>
  <div class="card"><b>{{ stats.events_by_action.get('ban',0) }}</b>bans triggered</div>
  <div class="card"><b>{{ stats.events_by_action.get('watch',0) }}</b>watched</div>
  <div class="card"><b>{{ stats.events_by_action.get('rate_limit',0) }}</b>rate-limited</div>
</div>
<h2>Attack categories</h2>
<p>{% for k,v in stats.events_by_category.items() %}<code>{{ k }}</code> {{ v }} &nbsp; {% else %}<span class="muted">none yet</span>{% endfor %}</p>
<h2>Active bans</h2>
<table><tr><th>IP</th><th>Source</th><th>Reason</th><th>Strikes</th><th>Expires (UTC)</th><th></th></tr>
{% for b in bans %}<tr><td><code>{{ b.ip }}</code></td><td>{{ b.source }}</td><td>{{ b.reason }}</td><td>{{ b.strikes }}</td><td>{{ when(b.expires_at) }}</td>
<td><form method="post" action="{{ url_for('shield_admin.unban') }}"><input type="hidden" name="ip" value="{{ b.ip }}"><input type="hidden" name="token" value="{{ token }}"><button>Unban</button></form></td></tr>
{% else %}<tr><td colspan="6" class="muted">no active bans</td></tr>{% endfor %}</table>
<h2>Recent events</h2>
<table><tr><th>Time (UTC)</th><th>IP</th><th>Action</th><th>Category</th><th>Score</th><th>Rules</th><th>Where / evidence</th></tr>
{% for e in events %}<tr><td>{{ when(e.ts) }}</td><td><code>{{ e.ip }}</code></td><td class="{{ e.action }}">{{ e.action }}</td><td>{{ e.category }}</td><td>{{ e.score }}</td><td>{{ e.rules }}</td><td>{{ e.evidence }}</td></tr>
{% else %}<tr><td colspan="7" class="muted">no events yet</td></tr>{% endfor %}</table>
<h2>Audit trail</h2>
<table><tr><th>Time (UTC)</th><th>Who</th><th>Action</th><th>Detail</th></tr>
{% for a in audit %}<tr><td>{{ when(a.ts) }}</td><td>{{ a.actor }}</td><td>{{ a.action }}</td><td>{{ a.detail }}</td></tr>
{% else %}<tr><td colspan="4" class="muted">empty</td></tr>{% endfor %}</table>
</body></html>"""


def _when(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def make_admin_blueprint(shield):
    bp = Blueprint("shield_admin", __name__, url_prefix="/_shield")

    def authorized() -> bool:
        cfg = shield.config
        if cfg.admin_local_only and request.remote_addr not in ("127.0.0.1", "::1"):
            return False
        token = request.headers.get("X-Shield-Token") or request.values.get("token", "")
        return hmac.compare_digest(token.encode(), cfg.admin_token.encode())

    @bp.get("/")
    def dashboard():
        if not authorized():
            abort(404)                                   # do not reveal that an admin page exists
        now = shield.clock()
        return render_template_string(
            PAGE, stats=shield.stats(), bans=shield.store.active_bans(now),
            events=shield.store.recent_events(40), audit=shield.store.recent_audit(15),
            when=_when, token=shield.config.admin_token)

    @bp.post("/unban")
    def unban():
        if not authorized():
            abort(404)
        ip = request.form.get("ip", "")
        try:
            shield.unban(ip, actor="admin")
        except ValueError:
            abort(400)
        return redirect(url_for("shield_admin.dashboard", token=shield.config.admin_token))

    @bp.get("/api/status")
    def status():
        if not authorized():
            abort(404)
        return jsonify(shield.stats())

    return bp
