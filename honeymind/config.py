"""
HoneyMind central configuration.

Everything that defines *who the victim machine pretends to be* lives here.
The SSH server, the fake filesystem, the LLM system prompt and the HTTP
honeypot all read from this single source of truth -- if the persona is
inconsistent across layers, an attacker spots the honeypot immediately.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

# --------------------------------------------------------------------------
# Paths
# --------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("HONEYMIND_DATA_DIR", BASE_DIR / "data"))
LOG_DIR = DATA_DIR / "logs"
DB_PATH = DATA_DIR / "honeymind.db"
HOST_KEY_PATH = DATA_DIR / "ssh_host_rsa_key"

for _d in (DATA_DIR, LOG_DIR):
    _d.mkdir(parents=True, exist_ok=True, mode=0o700)


# --------------------------------------------------------------------------
# The victim persona
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Persona:
    """The machine HoneyMind pretends to be.

    Every field here leaks into attacker-visible output somewhere, so they
    must stay mutually consistent: the kernel version has to match the
    distro release, the hostname has to match /etc/hostname and the shell
    prompt, and the uptime has to match the boot time in `who -b`.
    """

    hostname: str = "prod-web-01"
    username: str = "ubuntu"
    uid: int = 1000
    gid: int = 1000
    groups: str = "1000(ubuntu),4(adm),24(cdrom),27(sudo),30(dip),46(plugdev)"
    home: str = "/home/ubuntu"
    shell: str = "/bin/bash"

    distro_name: str = "Ubuntu"
    distro_version: str = "22.04.3 LTS (Jammy Jellyfish)"
    distro_codename: str = "jammy"
    kernel: str = "5.15.0-89-generic"
    kernel_build: str = "#99-Ubuntu SMP Mon Oct 30 20:42:41 UTC 2023"
    arch: str = "x86_64"

    # Hardware the fake box claims to have -- referenced by lscpu, free, df.
    cpu_model: str = "Intel(R) Xeon(R) CPU E5-2686 v4 @ 2.30GHz"
    cpu_cores: int = 2
    ram_mb: int = 3936
    disk_total: str = "48G"
    disk_used: str = "12G"
    disk_avail: str = "34G"
    disk_pct: str = "27%"

    # Network identity of the fake box.
    lan_ip: str = "10.0.3.47"
    lan_iface: str = "eth0"
    lan_mac: str = "06:8f:2a:31:c4:19"
    lan_cidr: int = 24
    gateway: str = "10.0.3.1"

    # Uptime the box claims. Used by `uptime`, `who -b`, and log timestamps.
    uptime_days: int = 47
    uptime_hours: int = 3
    uptime_mins: int = 12
    load_avg: str = "0.23, 0.18, 0.15"

    @property
    def ssh_banner(self) -> str:
        """SSH version string. Must look like a real Ubuntu 22.04 box."""
        return "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4"

    @property
    def prompt(self) -> str:
        """The bash PS1 the attacker sees."""
        return f"{self.username}@{self.hostname}:~$ "

    def prompt_for(self, cwd: str) -> str:
        """PS1 rendered for a given working directory (~ collapsed)."""
        if cwd == self.home:
            short = "~"
        elif cwd.startswith(self.home + "/"):
            short = "~" + cwd[len(self.home) :]
        else:
            short = cwd
        return f"{self.username}@{self.hostname}:{short}$ "

    @property
    def motd(self) -> str:
        """Login banner. Real Ubuntu servers print this on every SSH login."""
        return (
            f"Welcome to {self.distro_name} {self.distro_version} "
            f"({self.arch})\r\n"
            "\r\n"
            " * Documentation:  https://help.ubuntu.com\r\n"
            " * Management:     https://landscape.canonical.com\r\n"
            " * Support:        https://ubuntu.com/advantage\r\n"
            "\r\n"
            f"  System load:  0.23              Processes:             128\r\n"
            f"  Usage of /:   {self.disk_pct} of {self.disk_total}    "
            f"Users logged in:       0\r\n"
            f"  Memory usage: 41%               IPv4 address for "
            f"{self.lan_iface}: {self.lan_ip}\r\n"
            f"  Swap usage:   0%\r\n"
            "\r\n"
            "14 updates can be applied immediately.\r\n"
            "8 of these updates are standard security updates.\r\n"
            "\r\n"
        )


PERSONA = Persona()


# --------------------------------------------------------------------------
# Service configuration
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class ServiceConfig:
    """Listener settings.

    Bound to high ports by default so HoneyMind never needs root and can
    never collide with a real sshd. Deployment behind a NAT redirect
    (22 -> 2222) is a deployment concern, not an application concern.
    """

    ssh_host: str = "127.0.0.1"
    ssh_port: int = 2222
    http_host: str = "127.0.0.1"
    http_port: int = 8080

    # Attacker session limits -- prevents a stuck session holding a thread
    # forever, and caps how much an attacker can make us generate.
    session_timeout_s: int = 600
    max_commands_per_session: int = 500
    max_line_length: int = 4096
    max_http_body_bytes: int = 64 * 1024
    max_http_requests_per_session: int = 1000


SERVICE = ServiceConfig()


@dataclass(frozen=True)
class PrivacyConfig:
    """Evidence minimization defaults; raw secrets are never retained."""

    retain_sensitive_evidence: bool = False
    max_command_chars: int = 4096
    max_body_chars: int = 4096
    max_header_chars: int = 512


PRIVACY = PrivacyConfig()


# --------------------------------------------------------------------------
# LLM configuration
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class LLMConfig:
    """Local LLM settings.

    NOTE ON MODEL CHOICE: mistral:7b-instruct produces the best output but
    runs at ~4-6 tok/s on a CPU-only host, which means 15-25s for a long
    response. We hide that with token streaming (the attacker sees a slowly
    painting terminal, not a hang) and by keeping the cache hit rate high so
    the LLM is rarely on the critical path at all. If latency still hurts,
    switch `model` to "qwen2.5:3b" -- everything else is model-agnostic.
    """

    host: str = "http://127.0.0.1:11434"
    model: str = "mistral:7b-instruct-q4_K_M"
    fallback_model: str = "qwen2.5:3b"

    temperature: float = 0.3  # low: we want plausible, not creative
    top_p: float = 0.9
    max_tokens: int = 400  # cap runaway generations
    timeout_s: int = 45

    stream: bool = True  # stream tokens to the SSH channel
    enabled: bool = True  # False -> cache-only mode (no Ollama needed)


LLM = LLMConfig()


# --------------------------------------------------------------------------
# Response-timing realism
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class TimingConfig:
    """Artificial delays.

    A real server takes a few milliseconds to run `whoami`. Returning it in
    0.0ms is itself a fingerprint, so cached responses get a small random
    delay. Commands that genuinely take time on a real box (find /, apt
    update) get proportionally longer ones.
    """

    cache_min_ms: int = 8
    cache_max_ms: int = 45
    per_char_us: int = 120  # simulated terminal write speed
    slow_commands: dict[str, tuple[float, float]] = field(
        default_factory=lambda: {
            "find": (0.4, 1.8),
            "apt": (1.2, 3.5),
            "apt-get": (1.2, 3.5),
            "wget": (0.8, 2.5),
            "curl": (0.6, 2.0),
            "nmap": (2.0, 6.0),
            "ping": (1.0, 3.0),
            "updatedb": (2.0, 5.0),
        }
    )


TIMING = TimingConfig()


# --------------------------------------------------------------------------
# Credential policy
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class AuthConfig:
    """How the SSH honeypot handles login attempts.

    Accepting *every* password on the first try is a classic honeypot tell --
    real brute-force targets take several attempts. We reject the first
    `reject_first_n` attempts to look like a real box that the attacker
    finally cracked, which also gets us more credential data per session.
    """

    reject_first_n: int = 2
    accept_any_password: bool = True
    accept_public_key: bool = False  # forces password auth -> we log creds
    # Passwords that are always accepted immediately (they "guessed right").
    instant_accept: tuple[str, ...] = (
        "123456",
        "password",
        "admin",
        "root",
        "ubuntu",
        "toor",
        "12345678",
    )


AUTH = AuthConfig()
