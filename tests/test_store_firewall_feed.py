from pathlib import Path

import pytest

from shield import ShieldConfig, firewall
from shield.honeypot_feed import parse_cowrie, propose_bans
from shield.store import Store

SAMPLE = Path(__file__).resolve().parents[1] / "sample_data" / "cowrie_sample.json"


def test_bans_survive_restart(tmp_path):
    db = str(tmp_path / "s.db")
    s1 = Store(db)
    s1.upsert_ban("203.0.113.9", "test", "auto", 100.0, 9999999999.0, 1)
    s1.close()
    s2 = Store(db)
    assert [b["ip"] for b in s2.active_bans(200.0)] == ["203.0.113.9"]


@pytest.mark.parametrize("bad", ["1.2.3.4; rm -rf /", "999.1.1.1", "", "127.0.0.1", "::1", "224.0.0.1", "0.0.0.0", "$(id)"])
def test_firewall_rejects_dangerous_or_unsafe_values(bad):
    with pytest.raises(firewall.FirewallError):
        firewall.ban_commands(bad)


def test_firewall_commands_are_argument_lists():
    win = firewall.ban_commands("203.0.113.7", system="Windows")
    lin = firewall.ban_commands("203.0.113.7", system="Linux")
    assert win == [["netsh", "advfirewall", "firewall", "add", "rule", "name=HoneyShield-203.0.113.7",
                    "dir=in", "action=block", "remoteip=203.0.113.7"]]
    assert lin == [["iptables", "-I", "INPUT", "-s", "203.0.113.7", "-j", "DROP"]]
    assert firewall.ban_commands("2001:db8::1", system="Linux")[0][0] == "ip6tables"
    assert firewall.unban_commands("203.0.113.7", system="Linux")[0][1] == "-D"


def test_firewall_is_dry_run_by_default():
    res = firewall.apply(firewall.ban_commands("203.0.113.7", system="Linux"))
    assert res[0]["ran"] is False


def test_honeypot_feed_parses_and_proposes():
    with open(SAMPLE, encoding="utf-8") as fh:
        intel, stats = parse_cowrie(fh)
    assert stats["malformed"] == 1
    assert intel["203.0.113.50"].successful_logins == 1 and intel["203.0.113.50"].downloads == 1
    assert intel["203.0.113.50"].suspicious_commands >= 3
    ips = [p.ip for p in propose_bans(intel, 100)]
    assert "203.0.113.50" in ips and "198.51.100.20" in ips       # the intruder and the password guesser
    assert "203.0.113.51" not in ips                              # only 3 failed logins: below threshold
    assert "127.0.0.1" not in ips                                 # loopback is never proposed


def test_honeypot_feed_respects_allowlist():
    with open(SAMPLE, encoding="utf-8") as fh:
        intel, _ = parse_cowrie(fh)
    cfg = ShieldConfig(db_path=":memory:", allowlist=("203.0.113.50",))
    assert "203.0.113.50" not in [p.ip for p in propose_bans(intel, 100, cfg)]


def test_honeypot_parser_survives_garbage():
    intel, stats = parse_cowrie(["", "{", "[]", '{"eventid":"x"}', '{"src_ip":"not-an-ip"}', "null"])
    assert intel == {} and stats["malformed"] >= 3
