"""Rule-based detectors (signatures). Every rule has an id, a category and a score, so decisions are explainable.

Honest limit: signatures catch common, known patterns. A determined attacker can craft input that slips past
them, so this layer complements (never replaces) safe coding, patching and parameterized queries.
"""
from __future__ import annotations

import html
import re
import urllib.parse
from dataclasses import dataclass
from typing import Dict, Iterable, List

MAX_SCAN_CHARS = 10000
SENSITIVE_FIELDS = {"password", "passwd", "pwd", "pass", "secret", "token", "csrf_token"}  # never scanned or stored


@dataclass
class Finding:
    category: str
    rule_id: str
    score: int
    evidence: str
    where: str


def normalize(value: str) -> str:
    """Decode common evasion tricks (double URL-encoding, HTML entities, SQL comments) and lowercase."""
    text = value[:MAX_SCAN_CHARS]
    for _ in range(2):
        text = urllib.parse.unquote_plus(text)
    text = html.unescape(text)
    text = text.replace("\x00", "")
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"\s+", " ", text)
    return text.lower()


def _r(pattern: str) -> "re.Pattern[str]":
    return re.compile(pattern, re.I)


# (category, rule_id, compiled regex, score)
INPUT_RULES = [
    # SQL injection
    ("sqli", "SQLI-UNION", _r(r"\bunion\s+(all\s+)?select\b"), 60),
    ("sqli", "SQLI-TAUTOLOGY", _r(r"['\"]\s*(or|and)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+"), 55),
    ("sqli", "SQLI-TAUTOLOGY-2", _r(r"\b(or|and)\s+(\d+)\s*=\s*\2\b"), 55),
    ("sqli", "SQLI-COMMENT-TAIL", _r(r"['\"]\s*(--|#|/\*)"), 50),
    ("sqli", "SQLI-STACKED", _r(r";\s*(drop|delete|insert|update|alter|truncate|exec)\b"), 60),
    ("sqli", "SQLI-TIME-BASED", _r(r"\b(sleep|benchmark|pg_sleep)\s*\(\s*\d|waitfor\s+delay"), 55),
    ("sqli", "SQLI-SCHEMA", _r(r"\binformation_schema\b|\bsqlite_master\b"), 55),
    # Cross-site scripting
    ("xss", "XSS-SCRIPT-TAG", _r(r"<\s*script\b"), 60),
    ("xss", "XSS-EVENT-HANDLER-TAG", _r(r"<[^>]{0,80}\bon\w{3,15}\s*="), 55),
    ("xss", "XSS-EVENT-HANDLER", _r(r"\bon(error|load|click|mouseover|focus)\s*="), 50),
    ("xss", "XSS-JS-URI", _r(r"javascript\s*:"), 50),
    ("xss", "XSS-EMBED-TAG", _r(r"<\s*(iframe|object|embed|svg)\b"), 50),
    # Path traversal
    ("traversal", "TRAV-DOTDOT", _r(r"\.\./|\.\.\\"), 50),
    ("traversal", "TRAV-SENSITIVE-FILE", _r(r"/etc/(passwd|shadow)|windows[\\/]system32|\bboot\.ini\b|\bwin\.ini\b"), 60),
    # Command injection
    ("cmdi", "CMDI-CHAIN", _r(r"(;|\|\||&&|\|)\s*(cat|ls|id|whoami|wget|curl|nc|ncat|bash|sh|powershell|cmd)\b"), 60),
    ("cmdi", "CMDI-SUBSTITUTION", _r(r"(\$\(|`)[^)`]{1,60}(\)|`)"), 50),
]

PATH_RULES = [
    ("scanner", "SCAN-SENSITIVE-PATH",
     _r(r"^/(\.env|\.git(/|$)|wp-login\.php|wp-admin|phpmyadmin|xmlrpc\.php|server-status|cgi-bin/|\.aws/|id_rsa)"), 40),
]

UA_RULES = [
    ("scanner", "SCAN-TOOL-UA",
     _r(r"sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wpscan|hydra|acunetix|nessus|zgrab"), 60),
]

_TRAVERSAL_ON_PATH = [r for r in INPUT_RULES if r[0] == "traversal"]


def _snippet(match: "re.Match[str]", text: str) -> str:
    start = max(0, match.start() - 10)
    return text[start:match.end() + 10][:80]


def _scan(value: str, rules: Iterable, where: str) -> List[Finding]:
    text = normalize(value)
    found = []
    for category, rule_id, rx, score in rules:
        m = rx.search(text)
        if m:
            found.append(Finding(category, rule_id, score, _snippet(m, text), where))
    return found


def inspect(path: str, inputs: Dict[str, List[str]], user_agent: str = "") -> List[Finding]:
    """Return all findings for one request. `inputs` maps a label (e.g. 'query:q') to its values."""
    findings: List[Finding] = []
    findings += _scan(path or "", PATH_RULES + _TRAVERSAL_ON_PATH, "path")
    findings += _scan(user_agent or "", UA_RULES, "user-agent")
    for label, values in inputs.items():
        field_name = label.split(":", 1)[-1].lower()
        if field_name in SENSITIVE_FIELDS:
            continue
        for value in values:
            if isinstance(value, str) and value:
                findings += _scan(value, INPUT_RULES, label)
    return findings
