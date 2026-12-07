# HoneyShield
## Honeypot-Informed Web Intrusion Detection and Prevention Prototype

HoneyShield is a Python/Flask security middleware prototype that inspects HTTP requests to a protected Flask application, detects selected suspicious patterns, applies explainable risk scoring, rate-limits abusive clients, temporarily bans repeat offenders, and imports attacker indicators from Cowrie honeypot JSON logs.

> **Scope:** HoneyShield is an application-layer protection component for Flask applications. It is not a general-purpose network IPS, endpoint protection product, antivirus, or guarantee against all attacks. It does not independently inspect all packets or protect services that are not integrated with its middleware.

Use it only on systems you own or are explicitly authorized to test.

## Features

| Capability | Implementation |
|---|---|
| SQL injection indicators | Rule-based signatures |
| Cross-site scripting indicators | Rule-based signatures |
| Path traversal indicators | Rule-based signatures |
| Command injection indicators | Rule-based signatures |
| Scanner/recon indicators | User-agent and sensitive-path checks |
| Brute-force protection | Failed-login counter when integrated into a login handler |
| Request flooding protection | In-memory sliding-window rate limiter |
| Explainable decisions | Rule IDs, categories, scores, reasons |
| IP bans | Temporary application-level bans stored in SQLite |
| Admin interface | Local-only dashboard protected by a random token |
| Honeypot intelligence | Cowrie JSON-lines importer |
| OS firewall helper | Windows/Linux command planner; dry-run by default |
| Automated tests | Pytest test suite |

## Architecture

```text
HTTP request
    |
    v
Flask middleware
    |
    +--> Allowlist check
    |
    +--> Existing ban check
    |
    +--> Rate-limit check
    |
    +--> Request inspection
             |
             v
       Detection rules
             |
             v
       Risk scoring
             |
       +-----+------+
       |            |
      Allow       Block / Ban
                     |
                     v
                 SQLite
                     |
           Admin dashboard

Cowrie JSON log
      |
      v
Honeypot importer
      |
      v
Threat scoring + allowlist
      |
      v
Preview proposed bans / optionally store them
      |
      v
Optional OS firewall command execution (explicit opt-in)
```

## Requirements

- Windows 10/11, Linux, or macOS
- Python 3.10 or newer recommended
- Internet access during first dependency installation
- Git (for GitHub publishing)
- PowerShell on Windows

The application uses Flask and SQLite. SQLite is included with standard Python installations.

## Windows installation

Open PowerShell in the project directory.

### 1. Create and activate a virtual environment

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, run this in the current terminal only, then activate again:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

### 2. Install dependencies

```powershell
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### 3. Run automated tests

```powershell
python -m pytest -q
```

### 4. Start the local demonstration application

```powershell
python -m demo_app.app --demo-xff
```

The demo binds to `127.0.0.1` only. The `--demo-xff` option enables the simulator to represent different source IPs using `X-Forwarded-For`. This option is for local demonstration only and must never be enabled on a public deployment.

The terminal prints the local admin dashboard URL. Keep its token private.

### 5. Run the safe local attack simulator

Open a second PowerShell terminal in the same project directory, activate the same virtual environment, and run:

```powershell
.\.venv\Scripts\Activate.ps1
python tools\simulate_attacks.py
```

The simulator checks that its target resolves to a loopback address and refuses non-local targets. It sends test requests only to the local demo application.

## Quick start scripts (Windows)

Optional helper scripts are included:

```powershell
.\setup_windows.bat
.\run_tests.bat
.\run_demo.bat
```

Run `setup_windows.bat` once. Open a separate terminal for the demo and simulator. Review each batch file before running it if you want to understand every command.

## Cowrie honeypot integration

The sample log is synthetic and uses documentation-only IP addresses. It is intended for testing the parser, not as real threat intelligence.

### Preview proposed bans (no database write, no firewall changes)

```powershell
python tools\import_honeypot.py --log sample_data\cowrie_sample.json
```

### Store proposed bans in a local SQLite database

```powershell
python tools\import_honeypot.py --log sample_data\cowrie_sample.json --db demo_shield.db --write
```

### Use a real Cowrie log

Provide the path to your own authorized Cowrie JSON log:

```powershell
python tools\import_honeypot.py --log "C:\path\to\cowrie.json" --db demo_shield.db --allow 192.168.1.0/24 --write
```

Add all of your own test machines, administrator addresses, and trusted network ranges to the allowlist. The allowlist is an important safeguard against accidental self-blocking.

### OS firewall warning

The firewall helper is **dry-run by default**. Do not use `--apply-firewall` casually. Actual OS firewall rules can outlive the application's temporary database bans; the current importer does not automatically schedule removal of an OS firewall rule when a ban expires. You must explicitly manage/remove any rule you apply. Test firewall changes only in a disposable lab or VM, with console access and a recovery plan.

The normal demo and automated tests do not modify Windows Firewall.

## Integrate HoneyShield into your own Flask application

```python
from flask import Flask
from shield import Shield, ShieldConfig, install

app = Flask(__name__)

config = ShieldConfig(
    db_path="honeyshield.db",
    allowlist=("127.0.0.1", "192.168.1.0/24")
)

shield = Shield(config)
install(app, shield)
```

For login protection, call the login-failure hook from your own login route after verifying the credentials:

```python
# Example only: `client_ip` must be obtained using a trusted
# proxy configuration or the actual request.remote_addr.
decision = shield.record_login(client_ip, success=False)
```

Do not trust `X-Forwarded-For` unless the application is behind a reverse proxy that you control and have configured correctly. The default is to ignore that header.

## Admin dashboard

The demo prints a URL similar to:

```text
http://127.0.0.1:5000/_shield/?token=YOUR_RANDOM_TOKEN
```

The admin dashboard is local-only by default. Do not publish the token, paste it into screenshots, commit it to Git, or expose it in public issue reports.

## Project structure

```text
honeyshield/
├── demo_app/
│   └── app.py
├── shield/
│   ├── admin.py
│   ├── config.py
│   ├── detectors.py
│   ├── engine.py
│   ├── firewall.py
│   ├── honeypot_feed.py
│   ├── middleware.py
│   ├── ratelimit.py
│   └── store.py
├── tests/
├── tools/
│   ├── import_honeypot.py
│   └── simulate_attacks.py
├── sample_data/
│   └── cowrie_sample.json
├── requirements.txt
├── setup_windows.bat
├── run_demo.bat
├── run_tests.bat
└── README.md
```

## Current limitations

- Signature-based detection can miss novel or obfuscated attacks and can produce false positives.
- It protects only Flask applications where the middleware is installed.
- It does not decrypt or inspect HTTPS traffic independently.
- Rate counters and accumulated risk are in memory and reset when the process restarts; bans and event records are stored in SQLite.
- IP-based blocking can affect shared networks and can be bypassed by address rotation.
- The optional OS firewall helper is not yet connected to a reliable expiry/removal scheduler.
- Cowrie import is a batch import, not a live log-stream integration.
- The demo's fixed credentials are fictional and must never be reused in a real application.
- The project is a learning/research prototype and has not been independently security-audited.

## Roadmap

1. Complete and document the local demo and regression tests.
2. Add a safe, configurable live Cowrie log follower.
3. Add firewall rule lifecycle management, including expiry, removal, and audit.
4. Add dashboard charts, filtering, and CSV export.
5. Evaluate detection rate, false-positive rate, response latency, and resource usage using documented datasets.
6. Add behavioral correlation between honeypot events and protected application events.

## Research / viva description

"HoneyShield is a honeypot-informed application-layer intrusion prevention prototype. It integrates with Flask middleware to inspect HTTP request inputs, detect selected attack patterns, apply explainable risk scoring, rate-limit repeated requests, and temporarily ban repeat offenders. It also parses Cowrie JSON logs to identify suspicious source IPs and propose defensive actions. Its current scope is Flask web-application protection; it is not a universal network-level IPS."

## License

No license has been added yet. If you intend others to reuse, modify, or distribute this repository, choose and add a license that you are comfortable with before publishing.
