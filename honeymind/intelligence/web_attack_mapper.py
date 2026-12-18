"""
HTTP attack classification -- the web counterpart to attack_mapper.

Web attacks look nothing like shell attacks. An SSH attacker types commands
that read as English-ish tokens; a web attacker sends *payloads* buried in
query strings, headers and bodies, usually URL- or base64-encoded to evade
naive matching. So this module does three things the shell mapper does not:

1. **Decodes before matching.** A payload that survives one round of URL
   decoding is invisible to a regex applied to the raw string. `%27%20OR%201`
   and `' OR 1` are the same attack.
2. **Inspects every channel.** Path, query string, body, and headers are all
   attacker-controlled. Log4Shell arrived through `User-Agent`.
3. **Classifies the actor, not just the request.** One request to /wp-admin
   is noise; two hundred paths in ten seconds is a wordlist scan, and that
   distinction is what makes the intelligence useful.

Technique IDs follow MITRE ATT&CK for Enterprise.
"""

from __future__ import annotations

import base64
import re
import urllib.parse
from dataclasses import dataclass, field

from honeymind.intelligence.attack_mapper import (
    TECHNIQUES,
    Technique,
    TechniqueMatch,
)

# --------------------------------------------------------------------------
# Web-specific techniques, added to the shared catalogue
# --------------------------------------------------------------------------

WEB_TECHNIQUES: dict[str, Technique] = {
    t.id: t
    for t in [
        Technique("T1595.002", "Active Scanning: Vulnerability Scanning", "Reconnaissance", 5),
        Technique("T1595.003", "Active Scanning: Wordlist Scanning", "Reconnaissance", 5),
        Technique("T1190", "Exploit Public-Facing Application", "Initial Access", 9),
        Technique("T1592", "Gather Victim Host Information", "Reconnaissance", 3),
        Technique("T1213", "Data from Information Repositories", "Collection", 6),
        Technique("T1078", "Valid Accounts", "Initial Access", 7),
    ]
}

# The web mapper resolves against both catalogues.
ALL_TECHNIQUES: dict[str, Technique] = {**TECHNIQUES, **WEB_TECHNIQUES}


# --------------------------------------------------------------------------
# Payload signatures
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class WebRule:
    """A payload pattern implying a technique and an attack class."""

    pattern: re.Pattern
    technique_id: str
    attack_class: str
    confidence: float = 0.9

    @staticmethod
    def of(pat: str, tid: str, cls: str, conf: float = 0.9) -> WebRule:
        return WebRule(re.compile(pat, re.IGNORECASE), tid, cls, conf)


W = WebRule.of

PAYLOAD_RULES: list[WebRule] = [
    # -- SQL injection -----------------------------------------------------
    W(
        r"(\bunion\b[\s/*]+\bselect\b)|(\bselect\b.{0,60}\bfrom\b.{0,40}"
        r"\bwhere\b)",
        "T1190",
        "SQL Injection",
        0.95,
    ),
    # Tautology injection. The operands are optionally quoted and may be
    # several characters long -- `' OR '1'='1` is the canonical form and a
    # single-character operand class misses it entirely.
    W(
        r"('|%27|\")\s*(or|and)\s+('|%27|\")?[\w%]{1,12}('|%27|\")?"
        r"\s*(=|like|%3d)\s*('|%27|\")?[\w%]{1,12}",
        "T1190",
        "SQL Injection",
        0.95,
    ),
    W(
        r"\b(or|and)\s+(\d+|'[^']*')\s*=\s*(\d+|'[^']*')\s*(--|#|;|$)",
        "T1190",
        "SQL Injection",
        0.93,
    ),
    W(
        r"\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(",
        "T1190",
        "SQL Injection (time-based)",
        0.93,
    ),
    W(r"(--|#|/\*)\s*$|;\s*(drop|delete|update|insert)\s+", "T1190", "SQL Injection", 0.85),
    W(
        r"\b(information_schema|sysobjects|pg_catalog|@@version|"
        r"load_file|into\s+outfile)\b",
        "T1190",
        "SQL Injection",
        0.93,
    ),
    # -- Path traversal / LFI ---------------------------------------------
    W(r"(\.\./|\.\.\\|%2e%2e[/%5c]|%252e%252e){2,}", "T1083", "Path Traversal", 0.95),
    W(
        r"/etc/(passwd|shadow|hosts|group)\b|\bboot\.ini\b|"
        r"/proc/self/environ",
        "T1083",
        "Local File Inclusion",
        0.95,
    ),
    W(r"php://(filter|input|data)|expect://|zip://|phar://", "T1190", "PHP Wrapper LFI", 0.95),
    # -- Remote file inclusion / SSRF --------------------------------------
    W(
        r"[?&](url|path|file|page|src|dest|redirect|next|data|target)="
        r"(https?|ftp|gopher|dict)%3a|"
        r"[?&](url|path|file|page|src|uri)=(https?|ftp|gopher|dict)://",
        "T1190",
        "RFI / SSRF",
        0.88,
    ),
    W(
        r"(169\.254\.169\.254|metadata\.google|/latest/meta-data)",
        "T1592",
        "Cloud Metadata SSRF",
        0.95,
    ),
    # -- Command injection -------------------------------------------------
    W(
        r"[;|`]\s*(id|whoami|uname|cat|ls|pwd|curl|wget|nc|bash|sh)\b",
        "T1059.004",
        "Command Injection",
        0.93,
    ),
    # Command substitution carries arguments in practice --
    # `$(cat /etc/passwd)`, not `$(id)` -- so the inner span must allow more
    # than a bare word.
    W(
        r"\$\([^)]{1,80}\)|`[^`]{1,80}`|\|\|\s*\w+|"
        r"&&\s*(id|whoami|cat|curl|wget|nc|bash|sh)\b",
        "T1059.004",
        "Command Injection",
        0.85,
    ),
    # -- Deserialisation / template / JNDI ---------------------------------
    W(r"\$\{jndi:(ldap|rmi|dns|iiop)", "T1190", "Log4Shell (CVE-2021-44228)", 0.99),
    W(
        r"\{\{.{0,40}(config|self|request|__class__|__globals__).{0,40}\}\}",
        "T1190",
        "Server-Side Template Injection",
        0.93,
    ),
    W(
        r"O:\d+:\"|__PHP_Incomplete_Class|java\.lang\.Runtime|"
        r"\brO0AB",
        "T1190",
        "Insecure Deserialisation",
        0.9,
    ),
    # -- XSS ---------------------------------------------------------------
    W(
        r"<\s*script|javascript\s*:|on(error|load|click|mouseover)\s*=|"
        r"<\s*img[^>]+src\s*=[^>]*onerror",
        "T1190",
        "Cross-Site Scripting",
        0.88,
    ),
    W(r"<\s*(iframe|svg|object|embed)[^>]*>", "T1190", "Cross-Site Scripting", 0.8),
    # -- XXE ---------------------------------------------------------------
    W(r"<!ENTITY|<!DOCTYPE[^>]+SYSTEM", "T1190", "XML External Entity", 0.93),
    # -- Web shell / upload ------------------------------------------------
    W(
        r"(eval|assert|system|exec|passthru|shell_exec|popen)\s*\(\s*\$_"
        r"(GET|POST|REQUEST|COOKIE)",
        "T1505.003",
        "Web Shell",
        0.98,
    ),
    W(r"<\?php\b.{0,200}(system|exec|eval|shell_exec)", "T1505.003", "Web Shell Upload", 0.97),
    W(
        r"filename\s*=\s*[\"'][^\"']+\.(php\d?|phtml|jsp|asp|aspx|cgi)"
        r"[\"']",
        "T1505.003",
        "Web Shell Upload",
        0.95,
    ),
    # -- Credential / secret hunting ---------------------------------------
    W(
        r"/(\.env|\.git/config|\.git/HEAD|config\.php|wp-config\.php|"
        r"\.aws/credentials|\.ssh/id_rsa|\.htpasswd|web\.config|"
        r"application\.ya?ml|settings\.py)\b",
        "T1552.001",
        "Sensitive File Access",
        0.93,
    ),
    W(
        r"/(backup|dump|db|database)\.(sql|zip|tar\.gz|bak)\b|"
        r"/\.svn/|/\.DS_Store\b",
        "T1213",
        "Backup / Repository Exposure",
        0.9,
    ),
    # -- Known admin / CMS entry points ------------------------------------
    W(
        r"/(wp-admin|wp-login\.php|administrator|phpmyadmin|pma|adminer|"
        r"manager/html|solr|jenkins|actuator|console)\b",
        "T1595.003",
        "Admin Panel Probing",
        0.85,
    ),
    W(r"/(cgi-bin/|shell\?|\.well-known/security)", "T1595.003", "Endpoint Probing", 0.75),
]


# Scanners identify themselves far more often than you'd expect.
SCANNER_AGENTS: dict[str, str] = {
    "sqlmap": r"sqlmap",
    "Nikto": r"nikto",
    "Nuclei": r"nuclei",
    "gobuster": r"gobuster",
    "dirbuster": r"dirbuster|dirb\b",
    "ffuf": r"\bffuf\b",
    "WPScan": r"wpscan",
    "Acunetix": r"acunetix",
    "Nessus": r"nessus",
    "OpenVAS": r"openvas",
    "Burp Suite": r"burp(suite)?|,?\s*collaborator",
    "ZAP": r"zaproxy|owasp zap",
    "masscan": r"masscan",
    "zgrab": r"zgrab",
    "Censys": r"censys",
    "Shodan": r"shodan",
    "curl": r"^curl/",
    "wget": r"^wget/",
    "python-requests": r"python-requests|python-urllib",
    "Go-http-client": r"go-http-client",
    "Hydra": r"hydra",
}

_COMPILED_AGENTS = {name: re.compile(pat, re.IGNORECASE) for name, pat in SCANNER_AGENTS.items()}


# --------------------------------------------------------------------------
# Request model
# --------------------------------------------------------------------------


@dataclass
class WebRequest:
    """One HTTP request, normalised for analysis."""

    method: str
    path: str
    query: str = ""
    body: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    src_ip: str = ""
    user_agent: str = ""

    def surfaces(self) -> dict[str, str]:
        """Every attacker-controlled channel, keyed by name.

        Headers are included deliberately: Log4Shell was delivered through
        User-Agent and X-Forwarded-For, and a mapper that only reads the URL
        would have missed it entirely.
        """
        s = {"path": self.path, "query": self.query, "body": self.body}
        for k, v in self.headers.items():
            if k.lower() in (
                "user-agent",
                "referer",
                "x-forwarded-for",
                "cookie",
                "x-api-version",
                "authorization",
                "x-real-ip",
            ):
                s[f"header:{k}"] = v
        return s


@dataclass
class WebVerdict:
    """Analysis of one request."""

    matches: list[TechniqueMatch] = field(default_factory=list)
    attack_classes: list[str] = field(default_factory=list)
    scanner: str = ""
    is_attack: bool = False
    evidence: list[tuple[str, str]] = field(default_factory=list)

    @property
    def technique_ids(self) -> list[str]:
        return sorted({m.technique.id for m in self.matches})


# --------------------------------------------------------------------------
# Decoding
# --------------------------------------------------------------------------


def deep_unquote(text: str, rounds: int = 3) -> str:
    """URL-decode repeatedly until it stops changing.

    Double- and triple-encoding is the standard way to slip a payload past a
    WAF or a naive regex, so matching only the raw string would miss most
    real-world attempts.
    """
    seen = text
    for _ in range(rounds):
        decoded = urllib.parse.unquote_plus(seen)
        if decoded == seen:
            break
        seen = decoded
    return seen


def try_base64(text: str) -> str:
    """Decode a long base64 blob if one is embedded, else return ''.

    Encoded payloads are common in `cmd=` and `data=` parameters.
    """
    hits = []
    for blob in re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", text):
        try:
            decoded = base64.b64decode(blob + "==", validate=False)
            text_out = decoded.decode("utf-8", "ignore")
            # Only useful if it decoded to something printable.
            if sum(c.isprintable() for c in text_out) > 0.8 * len(text_out):
                hits.append(text_out)
        except ValueError:
            hits.append("")
    return " ".join(hits)


# --------------------------------------------------------------------------
# Mapper
# --------------------------------------------------------------------------


class WebAttackMapper:
    """Classifies HTTP requests into ATT&CK techniques and attack classes."""

    def __init__(self) -> None:
        self.rules = PAYLOAD_RULES
        self.techniques = ALL_TECHNIQUES

    def analyse(self, req: WebRequest) -> WebVerdict:
        verdict = WebVerdict()

        # Normalise every surface once, including nested encodings.
        surfaces: dict[str, str] = {}
        for name, raw in req.surfaces().items():
            if not raw:
                continue
            decoded = deep_unquote(raw)
            surfaces[name] = decoded
            b64 = try_base64(decoded)
            if b64:
                surfaces[f"{name}:base64"] = b64

        best: dict[str, TechniqueMatch] = {}
        classes: set[str] = set()

        for surface_name, text in surfaces.items():
            for rule in self.rules:
                m = rule.pattern.search(text)
                if not m:
                    continue
                tech = self.techniques.get(rule.technique_id)
                if tech is None:
                    continue
                prior = best.get(tech.id)
                if prior is None or prior.confidence < rule.confidence:
                    best[tech.id] = TechniqueMatch(
                        technique=tech,
                        command=f"{req.method} {req.path}" + (f"?{req.query}" if req.query else ""),
                        confidence=rule.confidence,
                        matched_by="rule",
                        evidence=m.group(0)[:120],
                    )
                classes.add(rule.attack_class)
                verdict.evidence.append((surface_name, m.group(0)[:100]))

        verdict.matches = sorted(best.values(), key=lambda x: x.confidence, reverse=True)
        verdict.attack_classes = sorted(classes)
        verdict.scanner = self.detect_scanner(req.user_agent)
        verdict.is_attack = bool(verdict.matches) or bool(verdict.scanner)

        # A recognised scanner is itself vulnerability scanning, even if the
        # individual request carries no payload.
        if verdict.scanner and not verdict.matches:
            tech = self.techniques["T1595.002"]
            verdict.matches = [
                TechniqueMatch(
                    technique=tech,
                    command=f"{req.method} {req.path}",
                    confidence=0.9,
                    matched_by="rule",
                    evidence=f"User-Agent: {req.user_agent[:80]}",
                )
            ]
        return verdict

    @staticmethod
    def detect_scanner(user_agent: str) -> str:
        if not user_agent:
            return ""
        for name, pattern in _COMPILED_AGENTS.items():
            if pattern.search(user_agent):
                return name
        return ""

    # ------------------------------------------------------------------

    @staticmethod
    def detect_wordlist_scan(paths: list[str], window_threshold: int = 15) -> bool:
        """True if a burst of distinct paths looks like directory brute force.

        One request to /wp-admin is noise. Fifteen distinct paths from one
        source is a wordlist, and that distinction is the difference between
        a log line and an actionable finding.
        """
        return len(set(paths)) >= window_threshold


__all__ = [
    "ALL_TECHNIQUES",
    "SCANNER_AGENTS",
    "WEB_TECHNIQUES",
    "WebAttackMapper",
    "WebRequest",
    "WebRule",
    "WebVerdict",
    "deep_unquote",
    "try_base64",
]
