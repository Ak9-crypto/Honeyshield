import pytest

from shield import Shield, ShieldConfig
from shield.store import Store

SQLI = {"query:q": ["' OR 1=1--"]}
UNION = {"query:q": ["1 UNION SELECT a FROM b"]}
IP = "203.0.113.10"


def test_normal_traffic_is_never_blocked(shield):
    for i in range(200):
        d = shield.assess(f"198.51.100.{i % 250}", "GET", "/search", {"query:q": ["hello world"]}, "Mozilla/5.0")
        assert d.action == "allow"
    assert shield.store.event_counts() == {}            # clean requests are not even logged


def test_block_then_ban_escalation(shield):
    assert shield.assess(IP, "GET", "/search", SQLI, "x").action == "block"
    assert shield.is_banned(IP) is None
    d = shield.assess(IP, "GET", "/search", UNION, "x")
    assert d.action == "ban" and shield.is_banned(IP)
    assert any("sqli" in r for r in d.reasons)


def test_ban_expires(shield, clock):
    shield.assess(IP, "GET", "/s", SQLI, "x"); shield.assess(IP, "GET", "/s", UNION, "x")
    assert shield.is_banned(IP)
    clock.advance(16 * 60)
    assert shield.is_banned(IP) is None


def test_repeat_offender_gets_longer_ban(shield, clock):
    shield.assess(IP, "GET", "/s", SQLI, "x"); shield.assess(IP, "GET", "/s", UNION, "x")
    first = shield.store.get_ban(IP)
    assert first["expires_at"] - clock() == pytest.approx(15 * 60)
    clock.advance(16 * 60)
    shield.assess(IP, "GET", "/s", SQLI, "x"); shield.assess(IP, "GET", "/s", UNION, "x")
    second = shield.store.get_ban(IP)
    assert second["strikes"] == 2
    assert second["expires_at"] - clock() == pytest.approx(30 * 60)


def test_risk_fades_over_time(shield, clock):
    assert shield.assess(IP, "GET", "/s", SQLI, "x").action == "block"
    clock.advance(11 * 60)                              # older than the 10 minute window
    assert shield.assess(IP, "GET", "/s", SQLI, "x").action == "block"   # not "ban"
    assert shield.is_banned(IP) is None


def test_allowlisted_ip_is_never_touched(clock):
    s = Shield(ShieldConfig(db_path=":memory:", allowlist=("203.0.113.0/24",)), Store(":memory:"), clock)
    for _ in range(5):
        assert s.assess(IP, "GET", "/s", UNION, "sqlmap").action == "allow"
    assert s.ban(IP, "test") is None and s.is_banned(IP) is None


def test_slow_scanner_is_caught_by_accumulating_risk(shield):
    actions = [shield.assess(IP, "GET", p, {}, "Mozilla/5.0").action for p in ("/.env", "/wp-login.php", "/phpmyadmin")]
    assert actions == ["watch", "watch", "ban"]


def test_rate_limit_then_ban(clock):
    s = Shield(ShieldConfig(db_path=":memory:", rate_limit_requests=5), Store(":memory:"), clock)
    results = [s.check_rate(IP, "GET", "/") for _ in range(5)]
    assert all(r is None for r in results)
    actions = [s.check_rate(IP, "GET", "/").action for _ in range(6)]
    assert actions[:5] == ["rate_limit"] * 5 and actions[5] == "ban"
    assert s.is_banned(IP)


def test_rate_limit_window_slides(clock):
    s = Shield(ShieldConfig(db_path=":memory:", rate_limit_requests=5), Store(":memory:"), clock)
    for _ in range(5):
        s.check_rate(IP)
    clock.advance(11)
    assert s.check_rate(IP) is None


def test_bruteforce_login_ban(shield):
    for _ in range(4):
        assert shield.record_login(IP, False) is None
    d = shield.record_login(IP, False)
    assert d.action == "ban" and shield.is_banned(IP)


def test_successful_login_resets_failures(shield):
    for _ in range(4):
        shield.record_login(IP, False)
    shield.record_login(IP, True)
    for _ in range(4):
        assert shield.record_login(IP, False) is None
    assert shield.is_banned(IP) is None


def test_unban_and_audit_trail(shield):
    shield.ban(IP, "manual test", source="manual")
    assert shield.is_banned(IP)
    assert shield.unban(IP) is True
    assert shield.is_banned(IP) is None
    actions = [a["action"] for a in shield.store.recent_audit()]
    assert "ban" in actions and "unban" in actions


def test_ban_rejects_non_ip(shield):
    with pytest.raises(ValueError):
        shield.ban("1.2.3.4; DROP TABLE bans", "x")


def test_sql_in_ip_field_cannot_break_storage(shield):
    shield.store.add_event(1.0, "1.1.1.1'; DROP TABLE events;--", "GET", "/", "x", "x", 1, "watch", "x")
    assert shield.store.recent_events(1)[0]["ip"].startswith("1.1.1.1'")      # stored as plain text; table intact
