"""
Attacker profiling -- HoneyMind's second intelligence layer.

Turns a list of commands into a *conclusion*: who this was, what they were
after, and how worried to be. Existing honeypots stop at the log; this is
the module that makes HoneyMind an analyst rather than a tape recorder.

Every score carries its own evidence. A risk number a SOC analyst cannot
interrogate is a number they will not trust, so `RiskIndicator` records what
fired, what it was worth, and which command triggered it -- and the report
prints that breakdown rather than just the total.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

from honeymind.intelligence.attack_mapper import (
    AttackMapper,
    TechniqueMatch,
)
from honeymind.intelligence.session_logger import Session

# --------------------------------------------------------------------------
# Models
# --------------------------------------------------------------------------


@dataclass
class RiskIndicator:
    """One thing that pushed the risk score up, and why."""

    label: str
    points: int
    evidence: str = ""

    def __str__(self) -> str:
        return f"+{self.points:<3} {self.label}"


@dataclass
class AttackerProfile:
    """The finished assessment of one session."""

    skill_level: str = "Unknown"
    skill_confidence: float = 0.0
    skill_reasons: list[str] = field(default_factory=list)

    intents: list[str] = field(default_factory=list)
    primary_intent: str = "Unknown"

    risk_score: int = 0  # 0-100
    risk_level: str = "Low"  # Low | Medium | High | Critical
    indicators: list[RiskIndicator] = field(default_factory=list)

    tools_detected: list[str] = field(default_factory=list)
    tactics_covered: list[str] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)
    iocs: dict[str, list[str]] = field(default_factory=dict)

    automated: bool = False  # scripted bot vs human at a keyboard
    automation_reason: str = ""
    summary: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["indicators"] = [asdict(i) for i in self.indicators]
        return d


# --------------------------------------------------------------------------
# Intent rules
# --------------------------------------------------------------------------

# Each intent is implied by the presence of certain techniques. Ordered by
# how strongly it defines an intrusion -- the first match becomes primary.
INTENT_RULES: list[tuple[str, set[str]]] = [
    ("Destruction / Sabotage", {"T1485", "T1490", "T1489"}),
    ("Web Application Exploitation", {"T1190"}),
    ("Cryptomining", {"T1496"}),
    ("Botnet Recruitment", {"T1105", "T1543.002", "T1053.003"}),
    ("Malware Deployment", {"T1105", "T1059.004"}),
    ("Credential Theft", {"T1003.008", "T1552.001", "T1552.003", "T1552.004", "T1555"}),
    (
        "Persistence Establishment",
        {"T1098.004", "T1136.001", "T1053.003", "T1543.002", "T1546.004", "T1505.003"},
    ),
    ("Data Exfiltration", {"T1048", "T1041", "T1560.001", "T1005", "T1213"}),
    ("Lateral Movement", {"T1021.004", "T1018"}),
    ("Privilege Escalation", {"T1548.001", "T1548.003", "T1068"}),
    ("Anti-Forensics", {"T1070.002", "T1070.003", "T1070.004", "T1562.001", "T1562.004"}),
    (
        "Reconnaissance",
        {
            "T1033",
            "T1082",
            "T1016",
            "T1049",
            "T1057",
            "T1083",
            "T1087.001",
            "T1046",
            "T1595.002",
            "T1595.003",
            "T1592",
        },
    ),
]

# Techniques that only a deliberate operator uses -- these move skill upward.
_ADVANCED_TECHNIQUES = {
    "T1190",  # exploiting a public-facing application
    "T1027",  # obfuscation
    "T1140",  # decoding
    "T1036",  # masquerading
    "T1070.002",  # log clearing
    "T1070.003",  # history clearing
    "T1562.001",  # disabling defences
    "T1562.004",  # firewall tampering
    "T1497",  # sandbox / VM detection
    "T1518.001",  # security software discovery
    "T1068",  # exploitation for privesc
    "T1571",  # non-standard port C2
}

# Off-the-shelf tooling -- using these well is intermediate, not advanced.
_KNOWN_TOOLS = {
    "nmap",
    "masscan",
    "Hydra",
    "Medusa",
    "LinPEAS",
    "LinEnum",
    "Metasploit",
    "linux-exploit-suggester",
    "pspy",
    "John the Ripper",
    "Hashcat",
    "Mimipenguin",
    "Chisel",
    "socat",
    "Netcat",
}


# --------------------------------------------------------------------------
# IOC extraction
# --------------------------------------------------------------------------

_IOC_PATTERNS = {
    "ipv4": re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
    ),
    "url": re.compile(r"\bhttps?://[^\s'\"|;>)]+", re.IGNORECASE),
    "domain": re.compile(
        r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
        r"(?:com|net|org|io|ru|cn|tk|xyz|top|onion|su|cc|pw|info|biz)\b",
        re.IGNORECASE,
    ),
    "md5": re.compile(r"\b[a-f0-9]{32}\b", re.IGNORECASE),
    "sha256": re.compile(r"\b[a-f0-9]{64}\b", re.IGNORECASE),
    "crypto_wallet": re.compile(
        r"\b(?:4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}|"  # Monero
        r"[13][a-km-zA-HJ-NP-Z1-9]{25,34}|"  # Bitcoin legacy
        r"bc1[a-z0-9]{39,59})\b"  # Bitcoin bech32
    ),
    "email": re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]{2,}\b"),
}

# Private / reserved ranges -- not useful as threat IOCs.
_PRIVATE_IP = re.compile(
    r"^(?:10\.|127\.|0\.|169\.254\.|192\.168\.|"
    r"172\.(?:1[6-9]|2\d|3[01])\.|255\.)"
)


def extract_iocs(commands: list[str]) -> dict[str, list[str]]:
    """Pull indicators of compromise out of the raw command text."""
    blob = "\n".join(commands)
    iocs: dict[str, list[str]] = {}
    for kind, pattern in _IOC_PATTERNS.items():
        hits = {m.group(0) for m in pattern.finditer(blob)}
        if kind == "ipv4":
            hits = {h for h in hits if not _PRIVATE_IP.match(h)}
        if kind == "domain":
            # A domain already captured inside a URL is not a separate IOC.
            hits = {h for h in hits if not h.replace(".", "").isdigit()}
        if hits:
            iocs[kind] = sorted(hits)
    return iocs


# --------------------------------------------------------------------------
# Profiler
# --------------------------------------------------------------------------


class AttackerProfiler:
    """Scores and classifies an attacker session."""

    def __init__(self, mapper: AttackMapper | None = None) -> None:
        self.mapper = mapper or AttackMapper()

    # -- public ------------------------------------------------------------

    def profile(self, session: Session) -> AttackerProfile:
        commands = session.command_list

        # Prefer the techniques recorded as the session ran. Re-deriving them
        # here would apply shell rules to HTTP request lines, which silently
        # discards every web-specific classification -- a SQLi campaign would
        # come back as ordinary reconnaissance. Fall back to mapping only for
        # sessions reconstructed from the database without stored matches.
        matches = list(getattr(session, "techniques", []) or [])
        if not matches:
            matches, _unmapped = self.mapper.map_session(commands)
        tools = self.mapper.detect_tools(commands)
        tech_ids = {m.technique.id for m in matches}

        p = AttackerProfile(
            tools_detected=tools,
            tactics_covered=self.mapper.tactics_covered(matches),
            techniques=sorted(tech_ids),
            iocs=extract_iocs(commands),
        )

        p.automated, p.automation_reason = self._detect_automation(session)
        p.intents, p.primary_intent = self._classify_intent(tech_ids)
        p.skill_level, p.skill_confidence, p.skill_reasons = self._assess_skill(
            session, tech_ids, tools, p.automated
        )
        p.risk_score, p.risk_level, p.indicators = self._score_risk(
            session, matches, tech_ids, tools
        )
        p.summary = self._summarise(session, p)
        return p

    # -- automation --------------------------------------------------------

    @staticmethod
    def _detect_automation(session: Session) -> tuple[bool, str]:
        """Distinguish a scripted bot from a human at a keyboard.

        Humans pause -- to read output, to think, to type. A bot firing a
        fixed command list shows near-constant sub-second gaps. This is the
        single most reliable behavioural discriminator we have, and it
        matters because a bot and a human warrant different responses.
        """
        events = session.commands
        if len(events) < 4:
            return False, "too few commands to judge"

        from datetime import datetime

        try:
            times = [datetime.fromisoformat(e.ts) for e in events]
        except ValueError:
            return False, "unparseable timestamps"

        gaps = [(times[i + 1] - times[i]).total_seconds() for i in range(len(times) - 1)]
        if not gaps:
            return False, "no inter-command gaps"

        mean = sum(gaps) / len(gaps)
        if mean < 0.6:
            return True, (f"mean inter-command gap {mean:.2f}s -- faster than human typing")
        # Low variance also implies a script, even at a slower fixed rate.
        variance = sum((g - mean) ** 2 for g in gaps) / len(gaps)
        if mean < 3.0 and variance < 0.05:
            return True, (
                f"near-constant {mean:.2f}s pacing (variance {variance:.3f}) -- scripted cadence"
            )
        return False, f"mean gap {mean:.2f}s with human-like variance"

    # -- intent ------------------------------------------------------------

    @staticmethod
    def _classify_intent(tech_ids: set[str]) -> tuple[list[str], str]:
        intents = []
        for name, required in INTENT_RULES:
            if name == "Botnet Recruitment":
                # Needs the full download-plus-persistence combination, not
                # any one of them, or every download looks like a botnet.
                if required.issubset(tech_ids):
                    intents.append(name)
                continue
            if name == "Malware Deployment":
                if {"T1105", "T1059.004"}.issubset(tech_ids):
                    intents.append(name)
                continue
            if tech_ids & required:
                intents.append(name)
        if not intents:
            return [], "Unknown"
        # Reconnaissance is only the *primary* intent if nothing else fired.
        primary = next((i for i in intents if i != "Reconnaissance"), intents[0])
        return intents, primary

    # -- skill -------------------------------------------------------------

    @staticmethod
    def _assess_skill(
        session: Session,
        tech_ids: set[str],
        tools: list[str],
        automated: bool,
    ) -> tuple[str, float, list[str]]:
        reasons: list[str] = []
        score = 0

        advanced_hits = tech_ids & _ADVANCED_TECHNIQUES
        if advanced_hits:
            score += 2 * len(advanced_hits)
            reasons.append(
                f"used {len(advanced_hits)} tradecraft technique(s): "
                + ", ".join(sorted(advanced_hits))
            )

        known = [t for t in tools if t in _KNOWN_TOOLS]
        if known:
            score += 3
            reasons.append(f"deployed known tooling: {', '.join(known)}")

        custom = [t for t in tools if t not in _KNOWN_TOOLS]
        if custom:
            score += 4
            reasons.append(f"used non-standard tooling: {', '.join(custom)}")

        if len(tech_ids) >= 12:
            score += 3
            reasons.append(f"broad technique coverage ({len(tech_ids)} techniques)")
        elif len(tech_ids) >= 6:
            score += 1

        if session.escalated_to_root:
            score += 2
            reasons.append("achieved privilege escalation to root")

        # Manual, exploratory sessions read very differently from a bot
        # replaying a fixed list -- and imply a person making decisions.
        if not automated and len(session.commands) >= 10:
            score += 2
            reasons.append("interactive, exploratory session (not scripted)")

        if automated:
            score -= 3
            reasons.append("fully automated command replay")

        if score >= 10:
            level, conf = "Advanced", min(0.95, 0.55 + score * 0.03)
        elif score >= 4:
            level, conf = "Intermediate", 0.7
        else:
            level, conf = "Script Kiddie", 0.75

        if not reasons:
            reasons.append("minimal activity -- limited basis for assessment")
        return level, round(conf, 2), reasons

    # -- risk --------------------------------------------------------------

    @staticmethod
    def _score_risk(
        session: Session,
        matches: list[TechniqueMatch],
        tech_ids: set[str],
        tools: list[str],
    ) -> tuple[int, str, list[RiskIndicator]]:
        """Compute a 0-100 risk score with an auditable breakdown."""
        indicators: list[RiskIndicator] = []

        # 1. Severity of the worst techniques observed. Summing every weight
        #    would let 40 harmless `ls` calls outscore one credential dump,
        #    so only the five heaviest distinct techniques contribute.
        by_technique: dict[str, TechniqueMatch] = {}
        for m in matches:
            prev = by_technique.get(m.technique.id)
            if prev is None or m.technique.weight > prev.technique.weight:
                by_technique[m.technique.id] = m
        heaviest = sorted(
            by_technique.values(),
            key=lambda m: m.technique.weight,
            reverse=True,
        )[:5]
        for m in heaviest:
            indicators.append(
                RiskIndicator(
                    label=f"{m.technique.id} — {m.technique.name}",
                    points=m.technique.weight,
                    evidence=m.command[:120],
                )
            )

        # 2. Breadth across the kill chain.
        tactics = {m.technique.tactic for m in matches}
        if len(tactics) >= 6:
            indicators.append(
                RiskIndicator(
                    "Spans 6+ ATT&CK tactics — full kill chain",
                    12,
                    f"{len(tactics)} tactics",
                )
            )
        elif len(tactics) >= 4:
            indicators.append(
                RiskIndicator(
                    "Spans 4+ ATT&CK tactics",
                    7,
                    f"{len(tactics)} tactics",
                )
            )

        # 3. Escalation.
        if session.escalated_to_root:
            indicators.append(
                RiskIndicator(
                    "Escalated to root",
                    10,
                    "sudo/su succeeded",
                )
            )

        # 4. Offensive tooling.
        if tools:
            indicators.append(
                RiskIndicator(
                    f"Offensive tooling detected ({len(tools)})",
                    min(10, 3 * len(tools)),
                    ", ".join(tools),
                )
            )

        # 5. Persistence -- the difference between a visit and a foothold.
        persistence = tech_ids & {
            "T1098.004",
            "T1136.001",
            "T1053.003",
            "T1543.002",
            "T1546.004",
            "T1505.003",
        }
        if persistence:
            indicators.append(
                RiskIndicator(
                    "Established persistence",
                    12,
                    ", ".join(sorted(persistence)),
                )
            )

        # 6. Anti-forensics -- implies awareness of being watched.
        antiforensics = tech_ids & {
            "T1070.002",
            "T1070.003",
            "T1562.001",
            "T1562.004",
        }
        if antiforensics:
            indicators.append(
                RiskIndicator(
                    "Anti-forensic activity",
                    10,
                    ", ".join(sorted(antiforensics)),
                )
            )

        # 7. Sustained engagement.
        if len(session.commands) >= 30:
            indicators.append(
                RiskIndicator(
                    "Sustained session (30+ commands)",
                    5,
                    f"{len(session.commands)} commands",
                )
            )

        total = min(100, sum(i.points for i in indicators))
        if total >= 75:
            level = "Critical"
        elif total >= 50:
            level = "High"
        elif total >= 25:
            level = "Medium"
        else:
            level = "Low"
        return total, level, indicators

    # -- narrative ---------------------------------------------------------

    @staticmethod
    def _summarise(session: Session, p: AttackerProfile) -> str:
        """One-paragraph analyst summary -- the top of the report."""
        actor = "An automated bot" if p.automated else "An operator"
        n = len(session.commands)
        origin = session.src_ip or "an unknown address"
        noun = "request" if session.protocol == "http" else "command"
        verb = "sent" if session.protocol == "http" else "ran"
        parts = [
            (
                f"{actor} ({p.skill_level.lower()}) from {origin} {verb} "
                f"{n} {noun}{'' if n == 1 else 's'} over "
                f"{session.duration_s:.0f}s."
            )
        ]
        if p.tactics_covered:
            parts.append(
                "Activity spanned "
                f"{len(p.tactics_covered)} ATT&CK tactic(s): " + ", ".join(p.tactics_covered) + "."
            )
        if p.primary_intent != "Unknown":
            parts.append(f"Primary objective assessed as {p.primary_intent}.")
        if session.escalated_to_root:
            parts.append("The attacker obtained root privileges.")
        if p.tools_detected:
            parts.append("Tooling identified: " + ", ".join(p.tools_detected) + ".")
        parts.append(f"Overall risk: {p.risk_level} ({p.risk_score}/100).")
        return " ".join(parts)


__all__ = [
    "AttackerProfile",
    "AttackerProfiler",
    "RiskIndicator",
    "extract_iocs",
]
