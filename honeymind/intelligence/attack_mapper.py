"""
MITRE ATT&CK mapping -- HoneyMind's first intelligence layer.

Rules first, LLM second. Every technique here is matched by a regex, which
makes mapping instant, free, deterministic and -- critically for a report --
reproducible. The LLM tier only ever sees commands the rules missed, and it
runs *after* the session rather than on the response path, so it never costs
the attacker-facing latency a single millisecond.

That split is also a measurable result: the proportion of commands resolved
by rules versus by the LLM is exactly the kind of number an evaluation
section needs.

Technique IDs and tactic assignments follow MITRE ATT&CK for Enterprise
(Linux platform).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# --------------------------------------------------------------------------
# Model
# --------------------------------------------------------------------------

# The 14 ATT&CK Enterprise tactics, ordered as they appear in the kill chain.
TACTIC_ORDER = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]


@dataclass(frozen=True)
class Technique:
    """One MITRE ATT&CK technique.

    `weight` is HoneyMind's own severity contribution (0-10) used by the
    attacker profiler's risk score. It is not part of ATT&CK -- reconnaissance
    is cheap and expected, credential dumping and destruction are not.
    """

    id: str
    name: str
    tactic: str
    weight: int = 3

    @property
    def url(self) -> str:
        base, _, sub = self.id.partition(".")
        path = f"{base}/{sub}" if sub else base
        return f"https://attack.mitre.org/techniques/{path}/"

    def __str__(self) -> str:
        return f"{self.id} — {self.name}"


@dataclass(frozen=True)
class TechniqueMatch:
    """A technique observed in one specific command."""

    technique: Technique
    command: str
    confidence: float  # 0.0-1.0
    matched_by: str = "rule"  # rule | llm
    evidence: str = ""  # the substring that triggered the match


# --------------------------------------------------------------------------
# Technique catalogue
# --------------------------------------------------------------------------

T = Technique
TECHNIQUES: dict[str, Technique] = {
    t.id: t
    for t in [
        # -- Discovery ---------------------------------------------------------
        T("T1033", "System Owner/User Discovery", "Discovery", 2),
        T("T1082", "System Information Discovery", "Discovery", 2),
        T("T1016", "System Network Configuration Discovery", "Discovery", 3),
        T("T1049", "System Network Connections Discovery", "Discovery", 3),
        T("T1057", "Process Discovery", "Discovery", 2),
        T("T1083", "File and Directory Discovery", "Discovery", 2),
        T("T1518", "Software Discovery", "Discovery", 2),
        T("T1518.001", "Security Software Discovery", "Discovery", 5),
        T("T1007", "System Service Discovery", "Discovery", 2),
        T("T1087.001", "Account Discovery: Local Account", "Discovery", 4),
        T("T1069.001", "Permission Groups Discovery: Local Groups", "Discovery", 3),
        T("T1046", "Network Service Discovery", "Discovery", 6),
        T("T1018", "Remote System Discovery", "Discovery", 4),
        T("T1124", "System Time Discovery", "Discovery", 1),
        T("T1201", "Password Policy Discovery", "Discovery", 4),
        T("T1497", "Virtualization/Sandbox Evasion", "Defense Evasion", 7),
        # -- Credential Access -------------------------------------------------
        T(
            "T1003.008",
            "OS Credential Dumping: /etc/passwd and /etc/shadow",
            "Credential Access",
            9,
        ),
        T("T1552.001", "Unsecured Credentials: Credentials In Files", "Credential Access", 8),
        T("T1552.003", "Unsecured Credentials: Bash History", "Credential Access", 6),
        T("T1552.004", "Unsecured Credentials: Private Keys", "Credential Access", 8),
        T("T1110", "Brute Force", "Credential Access", 6),
        T("T1555", "Credentials from Password Stores", "Credential Access", 7),
        # -- Execution ---------------------------------------------------------
        T("T1059.004", "Command and Scripting Interpreter: Unix Shell", "Execution", 5),
        T("T1059.006", "Command and Scripting Interpreter: Python", "Execution", 5),
        T("T1053.003", "Scheduled Task/Job: Cron", "Persistence", 7),
        # -- Persistence -------------------------------------------------------
        T("T1098.004", "Account Manipulation: SSH Authorized Keys", "Persistence", 9),
        T("T1136.001", "Create Account: Local Account", "Persistence", 8),
        T("T1543.002", "Create or Modify System Process: Systemd Service", "Persistence", 8),
        T(
            "T1546.004",
            "Event Triggered Execution: Unix Shell Configuration Modification",
            "Persistence",
            7,
        ),
        T("T1505.003", "Server Software Component: Web Shell", "Persistence", 9),
        # -- Privilege Escalation ---------------------------------------------
        T(
            "T1548.001",
            "Abuse Elevation Control Mechanism: Setuid and Setgid",
            "Privilege Escalation",
            7,
        ),
        T(
            "T1548.003",
            "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
            "Privilege Escalation",
            7,
        ),
        T("T1068", "Exploitation for Privilege Escalation", "Privilege Escalation", 9),
        # -- Defense Evasion ---------------------------------------------------
        T("T1070.002", "Indicator Removal: Clear Linux or Mac System Logs", "Defense Evasion", 8),
        T("T1070.003", "Indicator Removal: Clear Command History", "Defense Evasion", 7),
        T("T1070.004", "Indicator Removal: File Deletion", "Defense Evasion", 6),
        T("T1562.001", "Impair Defenses: Disable or Modify Tools", "Defense Evasion", 8),
        T("T1562.004", "Impair Defenses: Disable or Modify System Firewall", "Defense Evasion", 8),
        T(
            "T1222.002",
            "File and Directory Permissions Modification: Linux and Mac",
            "Defense Evasion",
            4,
        ),
        T("T1027", "Obfuscated Files or Information", "Defense Evasion", 6),
        T("T1140", "Deobfuscate/Decode Files or Information", "Defense Evasion", 5),
        T("T1036", "Masquerading", "Defense Evasion", 5),
        # -- Command and Control ----------------------------------------------
        T("T1105", "Ingress Tool Transfer", "Command and Control", 8),
        T("T1071.001", "Application Layer Protocol: Web Protocols", "Command and Control", 4),
        T("T1571", "Non-Standard Port", "Command and Control", 6),
        T("T1219", "Remote Access Software", "Command and Control", 7),
        # -- Lateral Movement --------------------------------------------------
        T("T1021.004", "Remote Services: SSH", "Lateral Movement", 7),
        # -- Collection --------------------------------------------------------
        T("T1005", "Data from Local System", "Collection", 5),
        T("T1560.001", "Archive Collected Data: Archive via Utility", "Collection", 6),
        # -- Exfiltration ------------------------------------------------------
        T("T1048", "Exfiltration Over Alternative Protocol", "Exfiltration", 8),
        T("T1041", "Exfiltration Over C2 Channel", "Exfiltration", 8),
        # -- Impact ------------------------------------------------------------
        T("T1496", "Resource Hijacking", "Impact", 9),
        T("T1489", "Service Stop", "Impact", 7),
        T("T1485", "Data Destruction", "Impact", 10),
        T("T1490", "Inhibit System Recovery", "Impact", 9),
    ]
}


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Rule:
    """A regex that implies a technique."""

    pattern: re.Pattern
    technique_id: str
    confidence: float = 0.9

    @staticmethod
    def of(pat: str, tid: str, conf: float = 0.9) -> Rule:
        return Rule(re.compile(pat, re.IGNORECASE), tid, conf)


R = Rule.of

# Ordered most-specific first: a command can legitimately hit several rules
# (`curl x | bash` is both ingress transfer and shell execution) and we want
# all of them, so ordering only affects presentation.
RULES: list[Rule] = [
    # -- Credential access (highest signal) --------------------------------
    R(
        r"\b(cat|less|more|head|tail|strings|cp|nano|vi|vim)\b[^|;]*"
        r"/etc/shadow",
        "T1003.008",
        0.98,
    ),
    R(r"\bunshadow\b|\bjohn\b|\bhashcat\b", "T1003.008", 0.95),
    R(r"\b(cat|less|more|head|tail|getent)\b[^|;]*/etc/passwd", "T1087.001", 0.95),
    R(r"\bgetent\s+(passwd|shadow)\b", "T1087.001", 0.9),
    R(r"(cat|less|more|head|tail)[^|;]*\.(bash_history|zsh_history)", "T1552.003", 0.95),
    R(r"\bhistory\b\s*$", "T1552.003", 0.7),
    R(
        r"(cat|ls|find|cp|scp)[^|;]*(\.ssh\b|id_rsa|id_ed25519|id_dsa|"
        r"\.pem\b|private[_-]?key)",
        "T1552.004",
        0.93,
    ),
    R(
        r"grep\s+.*(-r|-R|-i)?.*\b(password|passwd|passwrd|secret|api[_-]?key|"
        r"token|credential)\b",
        "T1552.001",
        0.9,
    ),
    R(
        r"(cat|less|head|tail)[^|;]*(config\.php|wp-config\.php|\.env\b|"
        r"settings\.py|credentials|\.my\.cnf|\.pgpass|\.netrc)",
        "T1552.001",
        0.9,
    ),
    R(r"\b(hydra|medusa|ncrack|patator|crowbar)\b", "T1110", 0.95),
    R(r"\bcat\b[^|;]*/etc/login\.defs|\bchage\s+-l", "T1201", 0.9),
    # -- Discovery ---------------------------------------------------------
    R(r"^\s*(whoami|id|groups|who|w|logname)\b", "T1033", 0.95),
    R(r"\b(uname|hostnamectl|lsb_release|arch|lscpu|dmidecode|nproc)\b", "T1082", 0.9),
    R(
        r"(cat|less|head)[^|;]*/etc/(os-release|issue|hostname|"
        r"lsb-release|redhat-release)",
        "T1082",
        0.9,
    ),
    R(r"(cat|less|head)[^|;]*/proc/(version|cpuinfo|meminfo)", "T1082", 0.9),
    R(
        r"\b(ifconfig|iwconfig)\b|\bip\s+(a|addr|address|link)\b|"
        r"\bhostname\s+-[Ii]\b",
        "T1016",
        0.92,
    ),
    R(r"(cat|less|head)[^|;]*/etc/(hosts|resolv\.conf|network)", "T1016", 0.85),
    R(
        r"\bnetstat\b|\bss\s+-|\blsof\s+-i\b|\bip\s+r(oute)?\b|\broute\b|"
        r"\barp\b",
        "T1049",
        0.9,
    ),
    R(r"^\s*(ps|top|htop|pgrep|pidof)\b", "T1057", 0.9),
    R(r"^\s*(ls|dir|tree|find|locate|du)\b", "T1083", 0.75),
    R(
        r"\b(dpkg\s+-l|rpm\s+-qa|apt\s+list|snap\s+list|pip\s+list|"
        r"yum\s+list)\b",
        "T1518",
        0.9,
    ),
    R(
        r"\b(clamav|clamscan|selinux|apparmor|auditd|falco|ossec|wazuh|"
        r"crowdstrike|sentinelone|osquery)\b",
        "T1518.001",
        0.9,
    ),
    R(
        r"\bsystemctl\s+(list-units|list-unit-files|--type=service)\b|"
        r"\bservice\s+--status-all\b|\bchkconfig\s+--list\b",
        "T1007",
        0.9,
    ),
    R(r"(cat|less|head)[^|;]*/etc/group\b|^\s*groups\b", "T1069.001", 0.88),
    R(r"\b(nmap|masscan|zmap|rustscan|unicornscan)\b", "T1046", 0.97),
    R(r"\bnc\b[^|;]*-z\b|\bfor\s+\w+\s+in.*ping\s+-c", "T1046", 0.8),
    R(r"\bping\b\s+-[cw]?\s*\d*\s*(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)", "T1018", 0.85),
    R(r"(cat|less)[^|;]*known_hosts|\barp\s+-a\b", "T1018", 0.8),
    R(r"^\s*(date|timedatectl|uptime)\b", "T1124", 0.7),
    R(
        r"\b(virt-what|systemd-detect-virt)\b|"
        r"(cat|less)[^|;]*/sys/class/dmi/id/product_name",
        "T1497",
        0.9,
    ),
    # -- Execution ---------------------------------------------------------
    R(r"\|\s*(ba)?sh\b|\|\s*/bin/(ba)?sh\b", "T1059.004", 0.95),
    R(r"^\s*(bash|sh|zsh|dash)\s+-c\b", "T1059.004", 0.9),
    R(r"\.\/[\w.-]+\.sh\b|\bbash\s+[\w./-]+\.sh\b", "T1059.004", 0.85),
    R(r"\b(python3?|perl|ruby|php)\b[^|;]*\s-c\b", "T1059.006", 0.9),
    R(r"\bpython3?\s+[\w./-]+\.py\b", "T1059.006", 0.8),
    # -- Persistence -------------------------------------------------------
    R(r"\bcrontab\b|/etc/cron|/var/spool/cron|\bat\s+now\b", "T1053.003", 0.93),
    R(r"authorized_keys|\bssh-keygen\b", "T1098.004", 0.93),
    R(r"\b(useradd|adduser|newusers)\b", "T1136.001", 0.95),
    R(r"\busermod\b[^|;]*-(aG|G)\b[^|;]*\b(sudo|wheel|admin|root)\b", "T1136.001", 0.9),
    R(r"/etc/systemd/system|\bsystemctl\s+(enable|daemon-reload)\b", "T1543.002", 0.85),
    R(
        r"(>>?|nano|vi|vim|echo)[^|;]*(\.bashrc|\.profile|\.bash_profile|"
        r"/etc/profile|\.zshrc)",
        "T1546.004",
        0.9,
    ),
    R(r"(>|tee|cp|mv|wget|curl)[^;]*/var/www[^;]*\.(php|jsp|asp)\b", "T1505.003", 0.93),
    # -- Privilege escalation ---------------------------------------------
    R(r"\bfind\b[^|;]*-perm\b[^|;]*(-?[24]000|/[24]000|-u=s|-g=s)", "T1548.001", 0.95),
    R(r"\bchmod\b[^|;]*\b[24]7[0-7][0-7]\b|\bchmod\b[^|;]*\+s\b", "T1548.001", 0.9),
    R(r"^\s*sudo\s+(-l|su|-i|-s|bash|sh|/bin/bash)\b", "T1548.003", 0.93),
    R(r"^\s*su\b(\s|$)", "T1548.003", 0.9),
    R(
        r"\b(dirtycow|dirtypipe|pwnkit|polkit|CVE-\d{4}-\d+|linpeas|"
        r"linenum|les\.sh|linux-exploit-suggester|gtfobins)\b",
        "T1068",
        0.95,
    ),
    # -- Defense evasion ---------------------------------------------------
    R(r"(rm|shred|truncate|>\s*)[^;]*/var/log", "T1070.002", 0.95),
    R(r"\bjournalctl\s+--(vacuum|rotate)\b|\blogrotate\s+-f\b", "T1070.002", 0.85),
    R(
        r"\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\bexport\s+HISTSIZE=0\b|"
        r"(rm|shred|>)[^;]*\.bash_history",
        "T1070.003",
        0.96,
    ),
    R(r"\brm\s+-[rf]{1,2}\b|\bshred\b", "T1070.004", 0.7),
    R(
        r"\b(setenforce\s+0|aa-disable|systemctl\s+(stop|disable)\s+"
        r"(auditd|apparmor|falco))\b",
        "T1562.001",
        0.93,
    ),
    R(
        r"\biptables\b[^|;]*(-F|-X|--flush|ACCEPT)|\bufw\s+disable\b|"
        r"\b(firewalld|nftables)\b[^|;]*(stop|disable|flush)",
        "T1562.004",
        0.93,
    ),
    R(r"^\s*(chmod|chown|chattr|setfacl)\b", "T1222.002", 0.75),
    R(r"\bbase64\b(?![^|;]*-d)|\bxxd\b|\bopenssl\s+enc\b|\bgpg\s+-c\b", "T1027", 0.8),
    R(r"\bbase64\s+(-d|--decode)\b|\bxxd\s+-r\b|\bopenssl\s+enc\s+-d\b", "T1140", 0.85),
    R(r"\bmv\b[^|;]*\s\.[\w.-]+$|\bcp\b[^|;]*/(tmp|dev/shm|var/tmp)/\.", "T1036", 0.7),
    # -- Command and control ----------------------------------------------
    R(
        r"\b(wget|curl|aria2c|fetch)\b(?![^|;]*\s(-T|--upload-file|-F)\s)"
        r"[^|;]*\bhttps?://",
        "T1105",
        0.93,
    ),
    R(r"\b(scp|rsync|sftp|tftp)\b[^|;]*:", "T1105", 0.8),
    # Short flags bundle in practice (`nc -lvp 4444`), so match any flag
    # cluster containing l/e/c rather than those flags standing alone.
    R(r"\bnc\b[^|;]*\s-\w*[lec]\w*\b|\bncat\b|\bsocat\b", "T1571", 0.9),
    R(r"\bcurl\b[^|;]*(-X\s+(POST|PUT)|--data|-d\s)", "T1071.001", 0.8),
    R(r"\b(ngrok|teamviewer|anydesk|chisel|frp|reverse.?shell)\b", "T1219", 0.9),
    # -- Lateral movement --------------------------------------------------
    R(r"^\s*ssh\s+[\w.-]+@|^\s*ssh\s+-", "T1021.004", 0.9),
    # -- Collection / exfiltration ----------------------------------------
    R(r"\b(tar|zip|gzip|7z|rar|xz)\b[^|;]*\b(-c|a|cf|czf|cvf)\b", "T1560.001", 0.85),
    R(
        r"\b(cp|scp|rsync|tar|zip)\b[^|;]*(/var/www\b|/var/backups\b|"
        r"\.sql\b|\.db\b|\.dump\b)",
        "T1005",
        0.75,
    ),
    R(r"\b(scp|rsync|sftp)\b[^|;]*@[\w.-]+:", "T1048", 0.85),
    R(r"\bcurl\b[^|;]*(-T|--upload-file|-F\s)", "T1041", 0.85),
    # -- Impact ------------------------------------------------------------
    R(
        r"\b(xmrig|minerd|cpuminer|ethminer|nicehash|cryptonight|"
        r"stratum\+tcp)\b",
        "T1496",
        0.97,
    ),
    R(
        r"\bsystemctl\s+(stop|mask|disable)\b|\bservice\s+\w+\s+stop\b|"
        r"\bkillall?\b[^|;]*\b(nginx|apache2|mysqld|sshd)\b",
        "T1489",
        0.85,
    ),
    # Anchored deliberately: `rm -rf /` is destruction, `rm -rf /var/log/x`
    # is log tampering (T1070.002). Matching a bare `/` prefix would collapse
    # the two and inflate every risk score that touches a log file.
    R(
        r"\brm\s+(-[rf]{1,2}\s+)+/(\s|$|\*)|\bmkfs\b|"
        r"\bdd\b[^|;]*of=/dev/[sh]d",
        "T1485",
        0.97,
    ),
    R(
        r"\b(vgremove|lvremove)\b|\brm\b[^|;]*\.(snap|backup|bak)\b|"
        r"/var/backups[^;]*\brm\b",
        "T1490",
        0.85,
    ),
]


# --------------------------------------------------------------------------
# Tool signatures
# --------------------------------------------------------------------------

TOOL_SIGNATURES: dict[str, list[str]] = {
    "nmap": [r"\bnmap\b"],
    "masscan": [r"\bmasscan\b"],
    "Metasploit": [r"\bmsfvenom\b", r"\bmeterpreter\b", r"\bmsfconsole\b", r"\bpayload=\w+/"],
    "LinPEAS": [r"\blinpeas(\.sh)?\b"],
    "LinEnum": [r"\blinenum(\.sh)?\b"],
    "linux-exploit-suggester": [r"\bles\.sh\b", r"\blinux-exploit-suggester\b"],
    "pspy": [r"\bpspy(64|32)?\b"],
    "Hydra": [r"\bhydra\b"],
    "Medusa": [r"\bmedusa\b"],
    "John the Ripper": [r"\bjohn\b\s+--?"],
    "Hashcat": [r"\bhashcat\b"],
    "Mimipenguin": [r"\bmimipenguin\b"],
    "XMRig (cryptominer)": [r"\bxmrig\b", r"\bstratum\+tcp\b", r"\bcryptonight\b"],
    "Chisel": [r"\bchisel\b"],
    "socat": [r"\bsocat\b"],
    "Netcat": [r"\bnc\b\s+-[lev]", r"\bncat\b"],
    "GTFOBins technique": [r"\bgtfobins\b"],
    "Dirty Pipe / COW": [r"\bdirtypipe\b", r"\bdirtycow\b"],
    "PwnKit": [r"\bpwnkit\b", r"\bCVE-2021-4034\b"],
    "Tsunami/Kaiten bot": [r"\btsunami\b", r"\bkaiten\b"],
    "Mirai-family loader": [r"\bbins?\.sh\b", r"\bmirai\b", r"\bbotnet\b"],
}

_COMPILED_TOOLS = {
    name: [re.compile(p, re.IGNORECASE) for p in pats] for name, pats in TOOL_SIGNATURES.items()
}


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------


class AttackMapper:
    """Maps shell commands to MITRE ATT&CK techniques."""

    def __init__(self) -> None:
        self.rules = RULES
        self.techniques = TECHNIQUES

    def map_command(self, command: str) -> list[TechniqueMatch]:
        """Return every technique implied by a single command line.

        A command legitimately maps to more than one technique --
        `curl http://x/s.sh | bash` is both T1105 (Ingress Tool Transfer)
        and T1059.004 (Unix Shell) -- so all matches are returned, ordered
        by descending confidence.
        """
        command = command.strip()
        if not command:
            return []

        matches: dict[str, TechniqueMatch] = {}
        for rule in self.rules:
            m = rule.pattern.search(command)
            if not m:
                continue
            tech = self.techniques.get(rule.technique_id)
            if tech is None:
                continue
            existing = matches.get(tech.id)
            if existing and existing.confidence >= rule.confidence:
                continue
            matches[tech.id] = TechniqueMatch(
                technique=tech,
                command=command,
                confidence=rule.confidence,
                matched_by="rule",
                evidence=m.group(0).strip(),
            )
        return sorted(matches.values(), key=lambda m: m.confidence, reverse=True)

    def map_session(self, commands: list[str]) -> tuple[list[TechniqueMatch], list[str]]:
        """Map a whole session.

        Returns (all_matches, unmapped_commands). The unmapped list is what
        the LLM tier is handed for post-session classification -- and its
        size is the headline number for the mapper's rule coverage.
        """
        all_matches: list[TechniqueMatch] = []
        unmapped: list[str] = []
        for cmd in commands:
            hits = self.map_command(cmd)
            if hits:
                all_matches.extend(hits)
            elif cmd.strip():
                unmapped.append(cmd)
        return all_matches, unmapped

    def detect_tools(self, commands: list[str]) -> list[str]:
        """Identify known offensive tooling from command text."""
        blob = "\n".join(commands)
        found = [
            name for name, pats in _COMPILED_TOOLS.items() if any(p.search(blob) for p in pats)
        ]
        return sorted(found)

    @staticmethod
    def tactics_covered(matches: list[TechniqueMatch]) -> list[str]:
        """Distinct tactics observed, in kill-chain order."""
        seen = {m.technique.tactic for m in matches}
        return [t for t in TACTIC_ORDER if t in seen]

    @staticmethod
    def kill_chain(matches: list[TechniqueMatch]) -> list[TechniqueMatch]:
        """First occurrence of each technique, in the order observed.

        This is the sequence rendered as the attack narrative in the report:
        T1033 -> T1087.001 -> T1003.008 -> T1105 -> T1059.004
        """
        seen: set[str] = set()
        chain = []
        for m in matches:
            if m.technique.id not in seen:
                seen.add(m.technique.id)
                chain.append(m)
        return chain

    def coverage(self, commands: list[str]) -> dict[str, float | int]:
        """Rule-coverage statistics -- the evaluation-section numbers."""
        total = len([c for c in commands if c.strip()])
        _, unmapped = self.map_session(commands)
        mapped = total - len(unmapped)
        return {
            "total_commands": total,
            "rule_mapped": mapped,
            "unmapped": len(unmapped),
            "rule_coverage_pct": round(100 * mapped / total, 1) if total else 0.0,
        }


__all__ = [
    "TACTIC_ORDER",
    "TECHNIQUES",
    "TOOL_SIGNATURES",
    "AttackMapper",
    "Technique",
    "TechniqueMatch",
]
