"""The decision engine: turns detector findings into an explainable action (allow / watch / block / ban).

How a request is judged
  1. Detectors give each suspicious finding a score and a rule id.
  2. The request score is the sum of its findings (max 100).
  3. Score >= block_request_score  -> that request is blocked (403).
  4. The score is also added to the source IP's *risk*, which fades after risk_window_seconds.
  5. Risk >= ban_risk_score        -> the IP is banned. Repeat offenders get longer bans (x2 each time).
Everything that is blocked or suspicious is written to the database with the reason.
"""
from __future__ import annotations

import ipaddress
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Deque, Dict, List, Optional

from . import detectors
from .config import ShieldConfig
from .ratelimit import SlidingWindow
from .store import Store

RATE_LIMIT_RISK = 20       # risk added for every request over the rate limit
LOGIN_BRUTE_FORCE_RISK = 120


@dataclass
class Decision:
    action: str = "allow"          # allow | watch | block | ban | rate_limit
    score: int = 0
    findings: list = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)
    event_id: Optional[int] = None

    @property
    def blocked(self) -> bool:
        return self.action in ("block", "ban", "rate_limit")


class Shield:
    def __init__(self, config: Optional[ShieldConfig] = None, store: Optional[Store] = None,
                 clock: Callable[[], float] = time.time):
        self.config = config or ShieldConfig()
        self.store = store or Store(self.config.db_path)
        self.clock = clock
        self._rate = SlidingWindow(self.config.rate_limit_window_seconds)
        self._logins = SlidingWindow(self.config.login_fail_window_seconds)
        self._risk: Dict[str, Deque] = {}

    # ------------------------------------------------------------------ bans
    def is_banned(self, ip: str):
        row = self.store.get_ban(ip)
        if row is not None and row["expires_at"] > self.clock():
            return row
        return None

    def ban(self, ip: str, reason: str, source: str = "auto", minutes: Optional[float] = None,
            actor: str = "shield"):
        """Ban an IP. Returns the ban row, or None if the IP is allowlisted."""
        ip = str(ipaddress.ip_address(ip))          # raises ValueError for anything that is not an IP
        if self.config.is_allowlisted(ip):
            return None
        now = self.clock()
        prev = self.store.get_ban(ip)
        base = self.config.ban_minutes if minutes is None else minutes
        if prev is not None and prev["expires_at"] > now:       # already banned: refresh, do not escalate
            expires = max(prev["expires_at"], now + base * 60)
            strikes = prev["strikes"]
        else:
            prev_strikes = prev["strikes"] if prev is not None else 0
            duration = min(base * (2 ** min(prev_strikes, 10)), self.config.max_ban_minutes)
            expires = now + duration * 60
            strikes = prev_strikes + 1
        self.store.upsert_ban(ip, reason, source, now, expires, strikes)
        self.store.add_audit(now, actor, "ban", f"{ip} source={source} until={int(expires)} reason={reason}")
        return self.store.get_ban(ip)

    def unban(self, ip: str, actor: str = "admin") -> bool:
        ip = str(ipaddress.ip_address(ip))
        now = self.clock()
        had = self.is_banned(ip) is not None
        self.store.end_ban(ip, now)
        self._risk.pop(ip, None)
        self._logins.clear(ip)
        self.store.add_audit(now, actor, "unban", ip)
        return had

    # ------------------------------------------------------------------ risk
    def _add_risk(self, ip: str, score: int, now: float) -> int:
        q = self._risk.setdefault(ip, deque())
        q.append((now, score))
        cutoff = now - self.config.risk_window_seconds
        while q and q[0][0] <= cutoff:
            q.popleft()
        return sum(s for _, s in q)

    def current_risk(self, ip: str) -> int:
        now = self.clock()
        cutoff = now - self.config.risk_window_seconds
        return sum(s for t, s in self._risk.get(ip, ()) if t > cutoff)

    def _ban_for_risk(self, ip: str, total: int, summary: str):
        self.ban(ip, f"risk {total} >= {self.config.ban_risk_score}: {summary}", source="auto")
        self._risk.pop(ip, None)

    # ------------------------------------------------------------------ main checks
    def check_rate(self, ip: str, method: str = "", path: str = "") -> Optional[Decision]:
        """Request flooding. Returns a Decision only when the limit is exceeded."""
        if self.config.is_allowlisted(ip):
            return None
        now = self.clock()
        n = self._rate.hit(ip, now)
        limit = self.config.rate_limit_requests
        if n <= limit:
            return None
        total = self._add_risk(ip, RATE_LIMIT_RISK, now)
        action = "rate_limit"
        reason = f"{n} requests in {self.config.rate_limit_window_seconds:g}s (limit {limit})"
        if total >= self.config.ban_risk_score:
            self._ban_for_risk(ip, total, "request flooding")
            action = "ban"
        event_id = None
        if n == limit + 1 or action == "ban":                    # log the first excess, not every request
            event_id = self.store.add_event(now, ip, method, path, "ratelimit", "RATE-LIMIT",
                                            RATE_LIMIT_RISK, action, reason)
        return Decision(action, RATE_LIMIT_RISK, [], [reason], event_id)

    def assess(self, ip: str, method: str, path: str, inputs: Dict[str, List[str]],
               user_agent: str = "") -> Decision:
        """Judge one request."""
        if self.config.is_allowlisted(ip):
            return Decision("allow")
        findings = detectors.inspect(path, inputs, user_agent)
        if not findings:
            return Decision("allow")
        now = self.clock()
        score = min(100, sum(f.score for f in findings))
        reasons = [f"{f.category}/{f.rule_id} in {f.where}" for f in findings]
        total = self._add_risk(ip, score, now)
        categories = ",".join(sorted({f.category for f in findings}))
        if total >= self.config.ban_risk_score:
            action = "ban"
            self._ban_for_risk(ip, total, categories)
        elif score >= self.config.block_request_score:
            action = "block"
        else:
            action = "watch"
        evidence = f"{findings[0].where}: {findings[0].evidence}"
        event_id = self.store.add_event(now, ip, method, path, categories,
                                        ",".join(f.rule_id for f in findings), score, action, evidence)
        return Decision(action, score, findings, reasons, event_id)

    def record_login(self, ip: str, success: bool) -> Optional[Decision]:
        """Call this from your login handler. Too many failures in a short time bans the IP."""
        if self.config.is_allowlisted(ip):
            return None
        now = self.clock()
        if success:
            self._logins.clear(ip)
            return None
        n = self._logins.hit(ip, now)
        if n < self.config.login_fail_limit:
            return None
        reason = f"{n} failed logins in {self.config.login_fail_window_seconds:g}s"
        self.ban(ip, f"brute-force login: {reason}", source="auto")
        self._logins.clear(ip)
        event_id = self.store.add_event(now, ip, "POST", "/login", "bruteforce", "BRUTE-FORCE-LOGIN",
                                        LOGIN_BRUTE_FORCE_RISK, "ban", reason)
        return Decision("ban", LOGIN_BRUTE_FORCE_RISK, [], [reason], event_id)

    # ------------------------------------------------------------------ numbers for the dashboard
    def stats(self) -> dict:
        now = self.clock()
        return {
            "events_by_action": self.store.event_counts(),
            "events_by_category": self.store.category_counts(),
            "active_bans": len(self.store.active_bans(now)),
        }
