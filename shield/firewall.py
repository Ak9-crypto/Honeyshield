"""Builds (and optionally runs) operating-system firewall commands to block an attacker IP.

Safety rules built in
  * DRY-RUN by default: commands are only returned/printed. Nothing runs unless apply(..., enabled=True).
  * The IP is strictly validated, and commands are argument lists (never shell strings), so a malicious value
    can not inject extra commands.
  * Loopback, multicast, link-local and unspecified addresses are refused so you cannot lock yourself out.
  * Needs an Administrator (Windows) or root (Linux) shell to actually apply.
"""
from __future__ import annotations

import ipaddress
import platform
import subprocess
from typing import Dict, List, Optional


class FirewallError(ValueError):
    pass


def validate_ip(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError as exc:
        raise FirewallError(f"not a valid IP address: {ip!r}") from exc
    if addr.is_loopback or addr.is_multicast or addr.is_unspecified or addr.is_link_local:
        raise FirewallError(f"refusing to block {addr} (loopback/multicast/link-local/unspecified)")
    return str(addr)


def _system(system: Optional[str]) -> str:
    return (system or platform.system()).lower()


def ban_commands(ip: str, system: Optional[str] = None) -> List[List[str]]:
    ip = validate_ip(ip)
    name = f"HoneyShield-{ip}"
    if _system(system) == "windows":
        return [["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}", "dir=in",
                 "action=block", f"remoteip={ip}"]]
    tool = "ip6tables" if ":" in ip else "iptables"
    return [[tool, "-I", "INPUT", "-s", ip, "-j", "DROP"]]


def unban_commands(ip: str, system: Optional[str] = None) -> List[List[str]]:
    ip = validate_ip(ip)
    name = f"HoneyShield-{ip}"
    if _system(system) == "windows":
        return [["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"]]
    tool = "ip6tables" if ":" in ip else "iptables"
    return [[tool, "-D", "INPUT", "-s", ip, "-j", "DROP"]]


def apply(commands: List[List[str]], enabled: bool = False) -> List[Dict]:
    """Run the commands only if enabled=True. Always returns what was (or would be) done."""
    results = []
    for cmd in commands:
        if not enabled:
            results.append({"command": cmd, "ran": False})
            continue
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
        results.append({"command": cmd, "ran": True, "returncode": proc.returncode,
                        "output": (proc.stdout or proc.stderr).strip()[:200]})
    return results
