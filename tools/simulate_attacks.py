"""Safe attack simulator for YOUR OWN demo site. It refuses to target anything except this computer.

Start the demo first:   python -m demo_app.app --demo-xff
Then run this:          python tools/simulate_attacks.py
Each scenario pretends to be a different attacker (documentation IPs 203.0.113.x via X-Forwarded-For)
and checks that the shield reacted as expected. Use the printed table as test evidence for your report.
"""
import argparse
import ipaddress
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request

OK, BLOCKED, LIMITED = 200, 403, 429


def check_local(host: str):
    try:
        addr = ipaddress.ip_address(socket.gethostbyname(host))
    except (OSError, ValueError):
        sys.exit(f"Cannot resolve {host}")
    if not addr.is_loopback:
        sys.exit("Refusing to run: this simulator only targets this computer (127.0.0.1).")


def send(base, path, ip, method="GET", data=None, ua="Mozilla/5.0 (simulator)"):
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    req = urllib.request.Request(base + path, data=body, method=method,
                                 headers={"X-Forwarded-For": ip, "User-Agent": ua})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:5000")
    args = ap.parse_args()
    check_local(urllib.parse.urlparse(args.base).hostname)
    b = args.base
    rows = []

    def expect(name, request, got, want):
        rows.append((name, request, want, got, "PASS" if got == want else "FAIL"))

    ip = "203.0.113.5"
    for p in ["/", "/about", "/search?q=hello+world", "/search?q=O%27Brien"]:
        expect("Normal visitor", p, send(b, p, ip), OK)

    ip = "203.0.113.10"
    expect("SQL injection #1", "/search?q=' OR 1=1--", send(b, "/search?q=" + urllib.parse.quote("' OR 1=1--"), ip), BLOCKED)
    expect("SQL injection #2", "/search?q=1 UNION SELECT ...",
           send(b, "/search?q=" + urllib.parse.quote("1 UNION SELECT username,password FROM users"), ip), BLOCKED)
    expect("...now banned (normal page)", "/", send(b, "/", ip), BLOCKED)

    expect("XSS probe", "/search?q=<script>alert(1)</script>",
           send(b, "/search?q=" + urllib.parse.quote("<script>alert(1)</script>"), "203.0.113.11"), BLOCKED)
    expect("Path traversal", "/search?q=../../etc/passwd",
           send(b, "/search?q=" + urllib.parse.quote("../../etc/passwd"), "203.0.113.12"), BLOCKED)
    expect("Command injection", "/search?q=; cat /etc/passwd",
           send(b, "/search?q=" + urllib.parse.quote("; cat /etc/passwd"), "203.0.113.13"), BLOCKED)

    ip = "203.0.113.20"
    for i in range(1, 6):
        got = send(b, "/login", ip, "POST", {"username": "student", "password": f"guess{i}"})
        expect(f"Password guessing, try {i}", "POST /login", got, 401 if i < 5 else BLOCKED)
    expect("...now banned (normal page)", "/", send(b, "/", ip), BLOCKED)

    expect("Scanner tool (sqlmap user-agent)", "/", send(b, "/", "203.0.113.30", ua="sqlmap/1.7"), BLOCKED)
    ip = "203.0.113.31"
    expect("Probing for secret files #1", "/.env", send(b, "/.env", ip), 404)
    expect("Probing for secret files #2", "/wp-login.php", send(b, "/wp-login.php", ip), 404)
    expect("Probing for secret files #3 (ban)", "/phpmyadmin", send(b, "/phpmyadmin", ip), BLOCKED)

    ip = "203.0.113.40"
    codes = [send(b, "/", ip) for _ in range(75)]
    expect("Flood: first 60 requests allowed", "75 rapid requests", codes[:60].count(OK), 60)
    expect("Flood: some requests rate-limited", "429 responses seen", LIMITED in codes, True)
    expect("Flood: attacker finally banned", "last request", codes[-1], BLOCKED)

    width = max(len(r[0]) for r in rows)
    print(f"\n{'Scenario':<{width}}  {'Request':<38} {'Expected':>8} {'Got':>6}  Result")
    for name, req, want, got, res in rows:
        print(f"{name:<{width}}  {req[:38]:<38} {str(want):>8} {str(got):>6}  {res}")
    fails = [r for r in rows if r[4] == "FAIL"]
    print(f"\n{len(rows) - len(fails)}/{len(rows)} checks passed.")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
