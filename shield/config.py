"""All tunable settings in one place, so every threshold can be explained to a supervisor."""
from __future__ import annotations

import ipaddress
import os
import secrets
from dataclasses import dataclass, field
from typing import Tuple


@dataclass
class ShieldConfig:
    db_path: str = "honeyshield.db"

    # IPs or CIDR ranges that are never blocked or banned (put your own machine/LAN here in real use)
    allowlist: Tuple[str, ...] = ()

    # --- scoring ---
    block_request_score: int = 50      # a single request scoring this or more is blocked (HTTP 403)
    ban_risk_score: int = 120          # an IP whose recent risk adds up to this is banned
    risk_window_seconds: int = 600     # risk "remembers" the last 10 minutes

    # --- bans ---
    ban_minutes: float = 15            # first ban length; doubles for every repeat offence
    max_ban_minutes: float = 1440      # never longer than 24 hours
    honeypot_ban_minutes: float = 1440 # IPs that touched the honeypot

    # --- request flooding ---
    rate_limit_requests: int = 60
    rate_limit_window_seconds: float = 10

    # --- brute-force login ---
    login_fail_limit: int = 5
    login_fail_window_seconds: float = 60

    # Only enable behind a reverse proxy you control. A client can fake X-Forwarded-For otherwise.
    trust_proxy: bool = False

    # The admin dashboard needs this token AND (by default) a local connection.
    admin_token: str = field(default_factory=lambda: os.environ.get("SHIELD_ADMIN_TOKEN") or secrets.token_urlsafe(16))
    admin_local_only: bool = True

    def __post_init__(self):
        self._nets = [ipaddress.ip_network(str(x), strict=False) for x in self.allowlist]

    def is_allowlisted(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(n.version == addr.version and addr in n for n in self._nets)
