"""A small, ordinary web app (safe code) that is protected by HoneyShield.

Run (from the project folder):   python -m demo_app.app --demo-xff
The --demo-xff flag lets the simulator pretend to be different attackers by sending X-Forwarded-For.
NEVER use it on a real deployment: it lets any client choose the IP address the shield sees.
"""
from __future__ import annotations

import argparse
import hmac

from flask import Flask, render_template_string, request

from shield import Shield, ShieldConfig, install
from shield.middleware import client_ip

LAB_USER = "student"
LAB_PASS = "lab-password-123"          # fictional lab credential, not a real account

BASE = """<!doctype html><title>{{ title }}</title>
<body style="font-family:system-ui;max-width:640px;margin:40px auto;padding:0 16px">
<nav><a href="/">Home</a> | <a href="/search">Search</a> | <a href="/login">Login</a> | <a href="/about">About</a></nav>
<h1>{{ title }}</h1>{{ body|safe }}</body>"""


def page(title, body=""):
    return render_template_string(BASE, title=title, body=body)


def create_app(config: ShieldConfig = None) -> Flask:
    app = Flask(__name__)
    shield = Shield(config or ShieldConfig(db_path="demo_shield.db"))
    install(app, shield)

    @app.get("/")
    def home():
        return page("Protected demo site", "<p>This site is protected by HoneyShield. Try the pages above.</p>")

    @app.get("/about")
    def about():
        return page("About", "<p>A tiny demo application for a final-year project.</p>")

    @app.get("/search")
    def search():
        q = request.args.get("q", "")
        return render_template_string(BASE, title="Search",
                                      body=render_template_string("<p>You searched for: <b>{{ q }}</b></p>", q=q))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        form = '<form method="post"><p><input name="username" placeholder="username"></p>' \
               '<p><input name="password" type="password" placeholder="password"></p><button>Sign in</button></form>'
        if request.method == "GET":
            return page("Login", form)
        ip = client_ip(shield.config)
        ok = hmac.compare_digest(request.form.get("username", ""), LAB_USER) and \
            hmac.compare_digest(request.form.get("password", ""), LAB_PASS)
        decision = shield.record_login(ip, ok)
        if decision is not None and decision.blocked:
            return page("Access temporarily blocked", "<p>Too many failed attempts.</p>"), 403
        if ok:
            return page("Welcome", "<p>Signed in.</p>")
        return page("Login", "<p style='color:#b00'>Wrong username or password.</p>" + form), 401

    return app


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--demo-xff", action="store_true", help="demo only: trust X-Forwarded-For")
    args = ap.parse_args()
    cfg = ShieldConfig(db_path="demo_shield.db", trust_proxy=args.demo_xff, ban_minutes=2)
    app = create_app(cfg)
    print(f"\nProtected demo site : http://127.0.0.1:{args.port}/")
    print(f"Admin dashboard     : http://127.0.0.1:{args.port}/_shield/?token={cfg.admin_token}")
    print("(keep the admin link private; it only works from this computer)\n")
    app.run(host="127.0.0.1", port=args.port, debug=False)
