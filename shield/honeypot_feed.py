"""Turns Cowrie honeypot logs (JSON lines) into attacker intelligence for the shield.

Why this matters: nobody legitimate ever connects to the honeypot. Anyone who does, and especially anyone who
guesses passwords or runs commands there, is a strong candidate to be blocked on the REAL service.
The parser is deliberately tolerant: blank lines, broken JSON and unknown events are skipped and counted.
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional

SUSPICIOUS_COMMANDS = [re.compile(p, re.I) for p in (
    r"\b(wget|curl)\b.+https?://", r"chmod\s+\+x", r"/etc/(passwd|shadow)", r"\brm\s+-rf\b",
    r"\bnc\b.+\s-e\b|\bncat\b", r"bash\s+-i", r"base64\s+-d", r"\bcrontab\b", r"authorized_keys", r"\bbusybox\b",
)]


@dataclass
class IPIntel:
    ip: str
    sessions: set = field(default_factory=set)
    failed_logins: int = 0
    successful_logins: int = 0
    commands: List[str] = field(default_factory=list)
    suspicious_commands: int = 0
    downloads: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    def risk(self) -> int:
        """Explainable score. Touching the honeypot at all is already suspicious (it has no real users)."""
        score = 40
        score += min(self.failed_logins * 2, 60)
        if self.successful_logins:
            score += 50
        score += min(self.suspicious_commands * 10, 50)
        score += min(self.downloads * 30, 60)
        return score

    def reasons(self) -> List[str]:
        out = [f"connected to the honeypot ({len(self.sessions)} session(s))"]
        if self.failed_logins:
            out.append(f"{self.failed_logins} failed login attempt(s)")
        if self.successful_logins:
            out.append(f"{self.successful_logins} successful login(s) on the fake server")
        if self.suspicious_commands:
            out.append(f"{self.suspicious_commands} suspicious command(s)")
        if self.downloads:
            out.append(f"{self.downloads} file download attempt(s)")
        return out


@dataclass
class Proposal:
    ip: str
    risk: int
    reasons: List[str]


def _epoch(ts: str) -> Optional[float]:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc).timestamp()
    except (ValueError, AttributeError):
        return None


def parse_cowrie(lines: Iterable[str]):
    """Returns (intel_by_ip, stats). Never raises on bad input."""
    intel: Dict[str, IPIntel] = {}
    stats = {"lines": 0, "events_used": 0, "malformed": 0, "ignored": 0}
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        stats["lines"] += 1
        try:
            ev = json.loads(raw)
        except json.JSONDecodeError:
            stats["malformed"] += 1
            continue
        if not isinstance(ev, dict):
            stats["malformed"] += 1
            continue
        ip = ev.get("src_ip")
        try:
            ip = str(ipaddress.ip_address(ip))
        except (ValueError, TypeError):
            stats["ignored"] += 1
            continue
        kind = ev.get("eventid", "")
        rec = intel.setdefault(ip, IPIntel(ip))
        if ev.get("session"):
            rec.sessions.add(ev["session"])
        ts = _epoch(ev.get("timestamp", ""))
        if ts is not None:
            rec.first_seen = ts if rec.first_seen is None else min(rec.first_seen, ts)
            rec.last_seen = ts if rec.last_seen is None else max(rec.last_seen, ts)
        if kind == "cowrie.login.failed":
            rec.failed_logins += 1
        elif kind == "cowrie.login.success":
            rec.successful_logins += 1
        elif kind == "cowrie.command.input":
            cmd = str(ev.get("input", ""))[:300]
            rec.commands.append(cmd)
            if any(rx.search(cmd) for rx in SUSPICIOUS_COMMANDS):
                rec.suspicious_commands += 1
        elif kind in ("cowrie.session.file_download", "cowrie.session.file_upload"):
            rec.downloads += 1
        elif kind != "cowrie.session.connect":
            stats["ignored"] += 1
            continue
        stats["events_used"] += 1
    return intel, stats


def propose_bans(intel: Dict[str, IPIntel], threshold: int = 100, config=None) -> List[Proposal]:
    """IPs whose risk reaches the threshold. Loopback/multicast addresses and allowlisted IPs are skipped."""
    out = []
    for ip, rec in intel.items():
        addr = ipaddress.ip_address(ip)
        if addr.is_loopback or addr.is_multicast or addr.is_unspecified or addr.is_link_local:
            continue
        if config is not None and config.is_allowlisted(ip):
            continue
        if rec.risk() >= threshold:
            out.append(Proposal(ip, rec.risk(), rec.reasons()))
    return sorted(out, key=lambda p: -p.risk)
