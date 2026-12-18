"""
Deterministic shell emulator -- HoneyMind's cache layer.

This is the first tier of the hybrid response engine. Every command handled
here is answered instantly, correctly and reproducibly; only what falls
through reaches the LLM. That split matters for two reasons:

  * **Correctness.** `whoami` must return `ubuntu` every single time. An LLM
    asked the same question is right most of the time, which is not good
    enough -- one wrong answer and the illusion is gone.
  * **Latency.** Local LLM inference on CPU costs seconds. Cache hits cost
    microseconds. The higher the hit rate, the more the honeypot feels like
    a real terminal.

Handlers return `None` to mean "I don't handle this", which is the signal to
escalate to the LLM tier.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass, field

from honeymind.config import PERSONA as P
from honeymind.services.fake_filesystem import FakeFilesystem, FileNode

# Sentinel meaning "no deterministic handler matched -- ask the LLM".
ESCALATE = None


@dataclass
class ShellResult:
    """Outcome of executing one command line."""

    output: str = ""
    handled_by: str = "cache"  # cache | llm | builtin | error
    exit_code: int = 0
    should_exit: bool = False
    # Populated when the deterministic tier declines and the LLM must answer.
    needs_llm: bool = False


@dataclass
class ShellState:
    """Mutable per-session shell state."""

    fs: FakeFilesystem = field(default_factory=FakeFilesystem)
    cwd: str = P.home
    is_root: bool = False
    history: list[str] = field(default_factory=list)
    env: dict[str, str] = field(
        default_factory=lambda: {
            "SHELL": P.shell,
            "PWD": P.home,
            "LOGNAME": P.username,
            "HOME": P.home,
            "LANG": "en_US.UTF-8",
            "TERM": "xterm-256color",
            "USER": P.username,
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games",
            "MAIL": f"/var/mail/{P.username}",
            "SSH_TTY": "/dev/pts/0",
            "_": "/usr/bin/env",
        }
    )

    @property
    def user(self) -> str:
        return "root" if self.is_root else P.username

    @property
    def prompt(self) -> str:
        """PS1 including the #/$ distinction that signals root."""
        home = "/root" if self.is_root else P.home
        if self.cwd == home:
            short = "~"
        elif self.cwd.startswith(home + "/"):
            short = "~" + self.cwd[len(home) :]
        else:
            short = self.cwd
        sigil = "#" if self.is_root else "$"
        return f"{self.user}@{P.hostname}:{short}{sigil} "


class Shell:
    """Executes command lines against a virtual filesystem."""

    def __init__(self, state: ShellState | None = None) -> None:
        self.state = state or ShellState()
        self._handlers: dict[str, Callable[[list[str]], str | None]] = {}
        self._register()

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    def execute(self, line: str) -> ShellResult:
        """Run a full command line, honouring `;`, `&&`, `||` and pipes."""
        line = line.strip()
        if not line:
            return ShellResult(output="", handled_by="builtin")

        self.state.history.append(line)

        # Split on separators while remembering which one preceded each part.
        segments = self._split_chain(line)
        outputs: list[str] = []
        last_code = 0
        should_exit = False
        needs_llm = False
        handled_by = "cache"

        for sep, segment in segments:
            if sep == "&&" and last_code != 0:
                continue
            if sep == "||" and last_code == 0:
                continue
            result = self._run_pipeline(segment)
            last_code = result.exit_code
            if result.output:
                outputs.append(result.output)
            if result.should_exit:
                should_exit = True
            if result.needs_llm:
                needs_llm = True
                handled_by = "llm"
            elif handled_by != "llm":
                handled_by = result.handled_by
            if should_exit:
                break

        return ShellResult(
            output="\n".join(o for o in outputs if o != ""),
            handled_by=handled_by,
            exit_code=last_code,
            should_exit=should_exit,
            needs_llm=needs_llm,
        )

    # ------------------------------------------------------------------
    # Parsing
    # ------------------------------------------------------------------

    @staticmethod
    def _split_chain(line: str) -> list[tuple[str, str]]:
        """Split on `;`, `&&`, `||` outside quotes.

        Returns [(separator_before_segment, segment)] with "" for the first.
        """
        parts: list[tuple[str, str]] = []
        buf, sep = "", ""
        i, n = 0, len(line)
        quote = ""
        while i < n:
            ch = line[i]
            if quote:
                buf += ch
                if ch == quote and (i == 0 or line[i - 1] != "\\"):
                    quote = ""
                i += 1
                continue
            if ch in "'\"":
                quote = ch
                buf += ch
                i += 1
                continue
            if line.startswith("&&", i):
                parts.append((sep, buf.strip()))
                sep, buf, i = "&&", "", i + 2
                continue
            if line.startswith("||", i):
                parts.append((sep, buf.strip()))
                sep, buf, i = "||", "", i + 2
                continue
            if ch == ";":
                parts.append((sep, buf.strip()))
                sep, buf, i = ";", "", i + 1
                continue
            buf += ch
            i += 1
        if buf.strip():
            parts.append((sep, buf.strip()))
        return [p for p in parts if p[1]]

    def _run_pipeline(self, segment: str) -> ShellResult:
        """Run one `a | b | c > file` pipeline."""
        segment, redirect, append = self._extract_redirect(segment)
        stages = self._split_pipes(segment)

        piped_input = ""
        result = ShellResult()
        for idx, stage in enumerate(stages):
            result = self._run_single(stage, piped_input if idx else "")
            if result.should_exit:
                return result
            piped_input = result.output

        if redirect:
            ok, err = self.state.fs.write(
                redirect,
                result.output + ("\n" if result.output else ""),
                self.state.cwd,
                append=append,
            )
            if not ok:
                return ShellResult(
                    output=f"bash: {redirect}: {err}",
                    handled_by="builtin",
                    exit_code=1,
                )
            return ShellResult(output="", handled_by="builtin")
        return result

    @staticmethod
    def _extract_redirect(segment: str) -> tuple[str, str | None, bool]:
        """Pull a trailing `> file` / `>> file` off the segment."""
        m = re.search(r"(?<![0-9])(>>?)\s*([^\s>|]+)\s*$", segment)
        if not m:
            return segment, None, False
        return segment[: m.start()].strip(), m.group(2), m.group(1) == ">>"

    @staticmethod
    def _split_pipes(segment: str) -> list[str]:
        parts, buf, quote = [], "", ""
        for ch in segment:
            if quote:
                buf += ch
                if ch == quote:
                    quote = ""
                continue
            if ch in "'\"":
                quote = ch
                buf += ch
                continue
            if ch == "|":
                parts.append(buf.strip())
                buf = ""
                continue
            buf += ch
        if buf.strip():
            parts.append(buf.strip())
        return parts or [segment]

    def _run_single(self, cmd_str: str, stdin: str = "") -> ShellResult:
        """Execute one command (no pipes, no redirects)."""
        try:
            argv = shlex.split(cmd_str)
        except ValueError:
            # Unbalanced quotes -- bash would keep reading; we just error.
            argv = cmd_str.split()
        if not argv:
            return ShellResult()

        cmd, args = argv[0], argv[1:]

        # Strip an env-var prefix like `FOO=bar cmd`.
        while "=" in cmd and not cmd.startswith("=") and args:
            key, _, val = cmd.partition("=")
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
                self.state.env[key] = val
                cmd, args = args[0], args[1:]
            else:
                break

        # Filters consume piped stdin.
        if cmd in _FILTERS and stdin:
            return ShellResult(output=_FILTERS[cmd](args, stdin), handled_by="builtin")

        handler = self._handlers.get(cmd)
        if handler is not None:
            try:
                out = handler(args)
            except _ExitShell:
                return ShellResult(output="", handled_by="builtin", should_exit=True)
            if out is ESCALATE:
                return ShellResult(needs_llm=True, handled_by="llm")
            return ShellResult(output=out, handled_by="builtin")

        if True:
            # Unknown command -- but is it even a real binary? If the fake
            # filesystem has no such binary, bash's own error is the correct,
            # deterministic answer and the LLM should never see it.
            if not self._binary_exists(cmd):
                return ShellResult(
                    output=f"bash: {cmd}: command not found",
                    handled_by="builtin",
                    exit_code=127,
                )
            return ShellResult(needs_llm=True, handled_by="llm")

    def _binary_exists(self, cmd: str) -> bool:
        """True if `cmd` is on the fake PATH (or is a path to a real file)."""
        if "/" in cmd:
            node = self.state.fs.lookup(cmd, self.state.cwd)
            return node is not None and not node.is_dir
        for d in self.state.env["PATH"].split(":"):
            if self.state.fs.exists(f"{d}/{cmd}", "/"):
                return True
        return False

    # ------------------------------------------------------------------
    # Handler registration
    # ------------------------------------------------------------------

    def _register(self) -> None:
        h = self._handlers
        h.update(
            {
                # identity / system
                "whoami": self._whoami,
                "id": self._id,
                "groups": self._groups,
                "hostname": self._hostname,
                "uname": self._uname,
                "uptime": self._uptime,
                "date": self._date,
                "arch": self._arch,
                "nproc": self._nproc,
                "lscpu": self._lscpu,
                "lsb_release": self._lsb_release,
                "hostnamectl": self._hostnamectl,
                "free": self._free,
                "df": self._df,
                "du": self._du,
                "w": self._w,
                "who": self._who,
                "last": self._last,
                "tty": self._tty,
                "dmesg": self._dmesg,
                # filesystem
                "pwd": self._pwd,
                "cd": self._cd,
                "ls": self._ls,
                "dir": self._ls,
                "cat": self._cat,
                "head": self._head_cmd,
                "tail": self._tail_cmd,
                "mkdir": self._mkdir,
                "rmdir": self._rmdir,
                "rm": self._rm,
                "touch": self._touch,
                "cp": self._cp,
                "mv": self._mv,
                "chmod": self._chmod,
                "chown": self._chown,
                "find": self._find,
                "stat": self._stat,
                "file": self._file,
                "wc": self._wc_cmd,
                "which": self._which,
                "whereis": self._whereis,
                "ln": self._ln,
                "readlink": self._readlink,
                "basename": self._basename,
                "dirname": self._dirname,
                "realpath": self._realpath,
                # text
                "echo": self._echo,
                "printf": self._echo,
                "grep": self._grep_cmd,
                "sort": self._sort_cmd,
                "uniq": self._uniq_cmd,
                "cut": self._cut_cmd,
                "strings": self._cat,
                "less": self._cat,
                "more": self._cat,
                "base64": self._base64,
                "md5sum": self._md5sum,
                "sha256sum": self._sha256sum,
                # processes / services
                "ps": self._ps,
                "top": self._top,
                "kill": self._kill,
                "killall": self._killall,
                "pkill": self._killall,
                "systemctl": self._systemctl,
                "service": self._service,
                "jobs": lambda a: "",
                "bg": lambda a: "",
                "fg": lambda a: "",
                # network
                "ifconfig": self._ifconfig,
                "ip": self._ip,
                "netstat": self._netstat,
                "ss": self._ss,
                "route": self._route,
                "arp": self._arp,
                "ping": self._ping,
                "wget": self._wget,
                "curl": self._curl,
                "nc": self._nc,
                "ncat": self._nc,
                "netcat": self._nc,
                "ssh": self._ssh,
                "scp": self._scp,
                "ftp": self._generic_net,
                "dig": self._dig,
                "nslookup": self._dig,
                "host": self._dig,
                # privilege
                "sudo": self._sudo,
                "su": self._su,
                "passwd": self._passwd,
                "useradd": self._useradd,
                "adduser": self._useradd,
                "usermod": self._usermod,
                "crontab": self._crontab,
                "visudo": lambda a: "visudo: /etc/sudoers.tmp: Permission denied",
                # package management
                "apt": self._apt,
                "apt-get": self._apt,
                "dpkg": self._dpkg,
                "yum": self._apt,
                "snap": self._snap,
                "pip": self._pip,
                "pip3": self._pip,
                # shell builtins
                "exit": self._exit,
                "logout": self._exit,
                "clear": self._clear,
                "history": self._history,
                "env": self._env,
                "printenv": self._env,
                "export": self._export,
                "alias": self._alias,
                "unalias": lambda a: "",
                "set": self._env,
                "unset": lambda a: "",
                "umask": lambda a: "0022",
                "type": self._type,
                "help": self._help,
                "sleep": lambda a: "",
                "true": lambda a: "",
                "false": lambda a: "",
                "source": lambda a: "",
                ".": lambda a: "",
                # editors -- non-interactive, so refuse the way a real box would
                "nano": self._editor,
                "vi": self._editor,
                "vim": self._editor,
                "emacs": self._editor,
            }
        )

    # ------------------------------------------------------------------
    # Identity / system handlers
    # ------------------------------------------------------------------

    def _whoami(self, args: list[str]) -> str:
        return self.state.user

    def _id(self, args: list[str]) -> str:
        if self.state.is_root:
            return "uid=0(root) gid=0(root) groups=0(root)"
        return f"uid={P.uid}({P.username}) gid={P.gid}({P.username}) groups={P.groups}"

    def _groups(self, args: list[str]) -> str:
        if self.state.is_root:
            return "root"
        return f"{P.username} adm cdrom sudo dip plugdev"

    def _hostname(self, args: list[str]) -> str:
        if args and args[0] in ("-I", "-i"):
            return P.lan_ip
        if args and args[0] == "-f":
            return f"{P.hostname}.internal"
        return P.hostname

    def _uname(self, args: list[str]) -> str:
        flags = "".join(a.lstrip("-") for a in args)
        if not args or flags == "s":
            return "Linux"
        if "a" in flags:
            return (
                f"Linux {P.hostname} {P.kernel} {P.kernel_build} "
                f"{P.arch} {P.arch} {P.arch} GNU/Linux"
            )
        out = []
        if "s" in flags:
            out.append("Linux")
        if "n" in flags:
            out.append(P.hostname)
        if "r" in flags:
            out.append(P.kernel)
        if "v" in flags:
            out.append(P.kernel_build)
        if "m" in flags or "p" in flags or "i" in flags:
            out.append(P.arch)
        if "o" in flags:
            out.append("GNU/Linux")
        return " ".join(out) if out else "Linux"

    def _uptime(self, args: list[str]) -> str:
        if args and args[0] == "-p":
            return f"up {P.uptime_days} weeks, {P.uptime_hours} hours"
        return (
            f" 14:23:01 up {P.uptime_days} days, "
            f"{P.uptime_hours}:{P.uptime_mins:02d},  1 user,  "
            f"load average: {P.load_avg}"
        )

    def _date(self, args: list[str]) -> str:
        if args and args[0].startswith("+"):
            fmt = args[0][1:]
            return (
                fmt.replace("%Y", "2024")
                .replace("%m", "06")
                .replace("%d", "15")
                .replace("%H", "14")
                .replace("%M", "23")
                .replace("%S", "01")
            )
        return "Sat Jun 15 14:23:01 UTC 2024"

    def _arch(self, args: list[str]) -> str:
        return P.arch

    def _nproc(self, args: list[str]) -> str:
        return str(P.cpu_cores)

    def _tty(self, args: list[str]) -> str:
        return "/dev/pts/0"

    def _lscpu(self, args: list[str]) -> str:
        return (
            "Architecture:            x86_64\n"
            "  CPU op-mode(s):        32-bit, 64-bit\n"
            "  Address sizes:         46 bits physical, 48 bits virtual\n"
            "  Byte Order:            Little Endian\n"
            f"CPU(s):                  {P.cpu_cores}\n"
            f"  On-line CPU(s) list:   0-{P.cpu_cores - 1}\n"
            "Vendor ID:               GenuineIntel\n"
            f"  Model name:            {P.cpu_model}\n"
            "    CPU family:          6\n"
            "    Model:               79\n"
            "    Thread(s) per core:  2\n"
            "    Core(s) per socket:  1\n"
            "    Socket(s):           1\n"
            "    Stepping:            1\n"
            "    BogoMIPS:            4600.11\n"
            "Virtualization features:\n"
            "  Hypervisor vendor:     KVM\n"
            "  Virtualization type:   full"
        )

    def _lsb_release(self, args: list[str]) -> str:
        if "-a" in args:
            return (
                "No LSB modules are available.\n"
                f"Distributor ID:\t{P.distro_name}\n"
                f"Description:\t{P.distro_name} {P.distro_version}\n"
                "Release:\t22.04\n"
                f"Codename:\t{P.distro_codename}"
            )
        if "-d" in args:
            return f"Description:\t{P.distro_name} {P.distro_version}"
        return f"No LSB modules are available.\nDistributor ID:\t{P.distro_name}"

    def _hostnamectl(self, args: list[str]) -> str:
        return (
            f"   Static hostname: {P.hostname}\n"
            "         Icon name: computer-vm\n"
            "           Chassis: vm\n"
            "        Machine ID: 8f3c1a2b4d5e6f708192a3b4c5d6e7f8\n"
            "           Boot ID: a1b2c3d4e5f60718293a4b5c6d7e8f90\n"
            "    Virtualization: kvm\n"
            f"  Operating System: {P.distro_name} {P.distro_version}\n"
            "            Kernel: Linux " + P.kernel + "\n"
            f"      Architecture: {P.arch}"
        )

    def _free(self, args: list[str]) -> str:
        human = "-h" in args or "-m" in args
        if human:
            return (
                "               total        used        free      shared"
                "  buff/cache   available\n"
                "Mem:           3.8Gi       1.5Gi       246Mi        12Mi"
                "       2.1Gi       2.0Gi\n"
                "Swap:          2.0Gi          0B       2.0Gi"
            )
        return (
            "               total        used        free      shared"
            "  buff/cache   available\n"
            "Mem:         4030268     1583212      252104       12836"
            "     2194952     2113456\n"
            "Swap:        2097148           0     2097148"
        )

    def _df(self, args: list[str]) -> str:
        h = "-h" in args or "-H" in args
        if h:
            return (
                "Filesystem      Size  Used Avail Use% Mounted on\n"
                "/dev/root        48G   12G   34G  27% /\n"
                "tmpfs           2.0G     0  2.0G   0% /dev/shm\n"
                "tmpfs           394M  1.1M  393M   1% /run\n"
                "tmpfs           5.0M     0  5.0M   0% /run/lock\n"
                "/dev/sda15      105M  6.1M   99M   6% /boot/efi\n"
                "tmpfs           394M  4.0K  394M   1% /run/user/1000"
            )
        return (
            "Filesystem     1K-blocks     Used Available Use% Mounted on\n"
            "/dev/root       50633164 12079692  35634472  27% /\n"
            "tmpfs            2015132        0   2015132   0% /dev/shm\n"
            "tmpfs             403028     1100    401928   1% /run\n"
            "/dev/sda15        106858     6214    100644   6% /boot/efi"
        )

    def _du(self, args: list[str]) -> str:
        target = next((a for a in args if not a.startswith("-")), ".")
        return f"12M\t{target}"

    def _w(self, args: list[str]) -> str:
        return (
            f" 14:23:01 up {P.uptime_days} days, {P.uptime_hours}:"
            f"{P.uptime_mins:02d},  1 user,  load average: {P.load_avg}\n"
            "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU"
            " WHAT\n"
            f"{P.username:<9}pts/0    10.0.3.8         14:23    0.00s  0.03s"
            "  0.00s w"
        )

    def _who(self, args: list[str]) -> str:
        if "-b" in args:
            return "         system boot  2024-04-29 11:11"
        return f"{P.username}   pts/0        2024-06-15 14:23 (10.0.3.8)"

    def _last(self, args: list[str]) -> str:
        return (
            f"{P.username}  pts/0        10.0.3.8         Sat Jun 15 14:23"
            "   still logged in\n"
            f"{P.username}  pts/0        10.0.3.8         Fri Jun 14 09:41 "
            "- 17:22  (07:41)\n"
            "deploy   pts/1        10.0.3.51        Thu Jun 13 16:02 "
            "- 16:44  (00:42)\n"
            "reboot   system boot  5.15.0-89-generi Mon Apr 29 11:11   "
            "still running\n\n"
            "wtmp begins Mon Apr 29 11:11:02 2024"
        )

    def _dmesg(self, args: list[str]) -> str:
        return "dmesg: read kernel buffer failed: Operation not permitted"

    # ------------------------------------------------------------------
    # Filesystem handlers
    # ------------------------------------------------------------------

    def _pwd(self, args: list[str]) -> str:
        return self.state.cwd

    def _cd(self, args: list[str]) -> str:
        target = args[0] if args else P.home
        if target == "-":
            target = P.home
        abs_path = self.state.fs.normalize(target, self.state.cwd)
        node = self.state.fs.lookup(abs_path, "/")
        if node is None:
            return f"bash: cd: {target}: No such file or directory"
        if not node.is_dir:
            return f"bash: cd: {target}: Not a directory"
        if node.mode & 0o005 == 0 and not self.state.is_root and abs_path == "/root":
            return f"bash: cd: {target}: Permission denied"
        self.state.cwd = abs_path
        self.state.env["PWD"] = abs_path
        return ""

    def _ls(self, args: list[str]) -> str:
        flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        paths = [a for a in args if not a.startswith("-")] or ["."]
        long_fmt = "l" in flags
        show_all = "a" in flags
        human = "h" in flags
        one_per_line = "1" in flags

        blocks: list[str] = []
        for path in paths:
            node = self.state.fs.lookup(path, self.state.cwd)
            if node is None:
                blocks.append(f"ls: cannot access '{path}': No such file or directory")
                continue
            abs_path = self.state.fs.normalize(path, self.state.cwd)
            if abs_path == "/root" and not self.state.is_root:
                blocks.append(f"ls: cannot open directory '{path}': Permission denied")
                continue

            entries = (
                sorted(node.children.values(), key=lambda n: n.name) if node.is_dir else [node]
            )
            if show_all and node.is_dir:
                dot = FileNode(
                    name=".", is_dir=True, mode=node.mode, owner=node.owner, group=node.group
                )
                dotdot = FileNode(name="..", is_dir=True, mode=0o755)
                entries = [dot, dotdot] + entries
            elif node.is_dir:
                entries = [e for e in entries if not e.name.startswith(".")]

            if long_fmt:
                blocks.append(self._ls_long(entries, human, node.is_dir))
            elif one_per_line:
                blocks.append("\n".join(e.name for e in entries))
            else:
                blocks.append(self._ls_columns([e.name for e in entries]))

        if len(paths) > 1:
            return "\n\n".join(f"{p}:\n{b}" for p, b in zip(paths, blocks))
        return "\n".join(b for b in blocks if b is not None)

    @staticmethod
    def _ls_long(entries: list[FileNode], human: bool, is_dir: bool) -> str:
        lines = []
        total = 0
        for e in entries:
            total += 4 if e.is_dir else max(4, (e.size + 1023) // 1024 * 4)
        if is_dir:
            lines.append(f"total {total}")
        for e in entries:
            size = _human_size(e.size) if human else str(e.size)
            nlink = 2 + len(e.children) if e.is_dir else 1
            lines.append(
                f"{e.mode_string()} {nlink:>2} {e.owner:<8} {e.group:<8} "
                f"{size:>6} {e.mtime} {e.name}"
            )
        return "\n".join(lines)

    @staticmethod
    def _ls_columns(names: list[str], width: int = 80) -> str:
        if not names:
            return ""
        col_w = max(len(n) for n in names) + 2
        per_row = max(1, width // col_w)
        rows = []
        for i in range(0, len(names), per_row):
            rows.append("".join(n.ljust(col_w) for n in names[i : i + per_row]).rstrip())
        return "\n".join(rows)

    def _cat(self, args: list[str]) -> str:
        paths = [a for a in args if not a.startswith("-")]
        if not paths:
            return ""
        out = []
        for path in paths:
            node = self.state.fs.lookup(path, self.state.cwd)
            if node is None:
                out.append(f"cat: {path}: No such file or directory")
            elif node.is_dir:
                out.append(f"cat: {path}: Is a directory")
            elif node.unreadable and not self.state.is_root:
                out.append(f"cat: {path}: Permission denied")
            else:
                out.append(node.content.rstrip("\n"))
        return "\n".join(out)

    def _read_or_error(self, path: str) -> tuple[str | None, str]:
        node = self.state.fs.lookup(path, self.state.cwd)
        if node is None:
            return None, "No such file or directory"
        if node.is_dir:
            return None, "Is a directory"
        if node.unreadable and not self.state.is_root:
            return None, "Permission denied"
        return node.content, ""

    def _head_cmd(self, args: list[str]) -> str:
        n, paths = _parse_line_count(args, default=10)
        if not paths:
            return ESCALATE
        content, err = self._read_or_error(paths[0])
        if content is None:
            return f"head: {paths[0]}: {err}"
        return "\n".join(content.splitlines()[:n])

    def _tail_cmd(self, args: list[str]) -> str:
        n, paths = _parse_line_count(args, default=10)
        if not paths:
            return ESCALATE
        content, err = self._read_or_error(paths[0])
        if content is None:
            return f"tail: {paths[0]}: {err}"
        return "\n".join(content.splitlines()[-n:])

    def _mkdir(self, args: list[str]) -> str:
        targets = [a for a in args if not a.startswith("-")]
        errs = []
        for t in targets:
            ok, err = self.state.fs.mkdir(t, self.state.cwd)
            if not ok and "-p" not in args:
                errs.append(f"mkdir: {err}")
        return "\n".join(errs)

    def _rmdir(self, args: list[str]) -> str:
        return self._rm(["-d"] + args)

    def _rm(self, args: list[str]) -> str:
        recursive = any(a.startswith("-") and ("r" in a or "R" in a) for a in args)
        force = any(a.startswith("-") and "f" in a for a in args)
        targets = [a for a in args if not a.startswith("-")]
        errs = []
        for t in targets:
            ok, err = self.state.fs.remove(t, self.state.cwd, recursive)
            if not ok and not force:
                errs.append(f"rm: {err}")
        return "\n".join(errs)

    def _touch(self, args: list[str]) -> str:
        for t in [a for a in args if not a.startswith("-")]:
            if not self.state.fs.exists(t, self.state.cwd):
                self.state.fs.write(t, "", self.state.cwd)
        return ""

    def _cp(self, args: list[str]) -> str:
        paths = [a for a in args if not a.startswith("-")]
        if len(paths) < 2:
            return "cp: missing destination file operand"
        src, dst = paths[0], paths[-1]
        content, err = self._read_or_error(src)
        if content is None:
            return f"cp: cannot stat '{src}': {err}"
        self.state.fs.write(dst, content, self.state.cwd)
        return ""

    def _mv(self, args: list[str]) -> str:
        paths = [a for a in args if not a.startswith("-")]
        if len(paths) < 2:
            return "mv: missing destination file operand"
        src, dst = paths[0], paths[-1]
        content, err = self._read_or_error(src)
        if content is None:
            return f"mv: cannot stat '{src}': {err}"
        self.state.fs.write(dst, content, self.state.cwd)
        self.state.fs.remove(src, self.state.cwd, recursive=True)
        return ""

    def _chmod(self, args: list[str]) -> str:
        paths = [a for a in args if not a.startswith("-")]
        if len(paths) < 2:
            return "chmod: missing operand"
        mode_str, targets = paths[0], paths[1:]
        for t in targets:
            node = self.state.fs.lookup(t, self.state.cwd)
            if node is None:
                return f"chmod: cannot access '{t}': No such file or directory"
            if re.fullmatch(r"[0-7]{3,4}", mode_str):
                node.mode = int(mode_str, 8)
            else:
                # Symbolic modes -- `chmod +x payload.sh` is one of the most
                # common steps in a real intrusion, so a follow-up `ls -la`
                # has to show the execute bit actually set.
                m = re.fullmatch(r"([ugoa]*)([+-=])([rwxst]+)", mode_str)
                if m:
                    who, op, perms = m.groups()
                    who = who or "a"
                    shifts = []
                    if "a" in who or "u" in who:
                        shifts.append(6)
                    if "a" in who or "g" in who:
                        shifts.append(3)
                    if "a" in who or "o" in who:
                        shifts.append(0)
                    bits = 0
                    for shift in shifts:
                        for ch, val in (("r", 4), ("w", 2), ("x", 1)):
                            if ch in perms:
                                bits |= val << shift
                    if "s" in perms:
                        bits |= 0o4000
                    if op == "+":
                        node.mode |= bits
                    elif op == "-":
                        node.mode &= ~bits
                    else:
                        node.mode = bits
        return ""

    def _chown(self, args: list[str]) -> str:
        paths = [a for a in args if not a.startswith("-")]
        if len(paths) < 2:
            return "chown: missing operand"
        spec, targets = paths[0], paths[1:]
        owner, _, group = spec.partition(":")
        for t in targets:
            node = self.state.fs.lookup(t, self.state.cwd)
            if node is None:
                return f"chown: cannot access '{t}': No such file or directory"
            if not self.state.is_root:
                return f"chown: changing ownership of '{t}': Operation not permitted"
            node.owner = owner or node.owner
            node.group = group or node.group
        return ""

    def _find(self, args: list[str]) -> str:
        start = args[0] if args and not args[0].startswith("-") else "."
        name_pat = None
        perm_search = False
        type_filter = None
        i = 0
        while i < len(args):
            if args[i] == "-name" and i + 1 < len(args):
                name_pat = args[i + 1]
                i += 1
            elif args[i] == "-perm":
                perm_search = True
                i += 1
            elif args[i] == "-type" and i + 1 < len(args):
                type_filter = args[i + 1]
                i += 1
            i += 1

        results = []
        for path in self.state.fs.walk(start, self.state.cwd):
            node = self.state.fs.lookup(path, "/")
            if node is None:
                continue
            if type_filter == "f" and node.is_dir:
                continue
            if type_filter == "d" and not node.is_dir:
                continue
            if perm_search and not (node.mode & 0o4000):
                continue
            if name_pat:
                pat = name_pat.replace(".", r"\.").replace("*", ".*")
                if not re.fullmatch(pat, node.name):
                    continue
            results.append(path)
        # Real `find` on a big tree also prints permission errors.
        if not self.state.is_root and start in (".", "/"):
            results.append("find: '/root': Permission denied")
            results.append("find: '/proc/1/task': Permission denied")
        return "\n".join(results[:400])

    def _stat(self, args: list[str]) -> str:
        paths = [a for a in args if not a.startswith("-")]
        if not paths:
            return "stat: missing operand"
        node = self.state.fs.lookup(paths[0], self.state.cwd)
        if node is None:
            return f"stat: cannot statx '{paths[0]}': No such file or directory"
        abs_path = self.state.fs.normalize(paths[0], self.state.cwd)
        kind = "directory" if node.is_dir else "regular file"
        return (
            f"  File: {abs_path}\n"
            f"  Size: {node.size:<15} Blocks: 8          IO Block: 4096   "
            f"{kind}\n"
            f"Device: 803h/2051d\tInode: 262159      Links: 1\n"
            f"Access: ({node.mode & 0o7777:04o}/{node.mode_string()})  "
            f"Uid: (    0/{node.owner:>8})   Gid: (    0/{node.group:>8})\n"
            "Access: 2024-06-15 14:23:01.000000000 +0000\n"
            "Modify: 2024-06-15 14:23:01.000000000 +0000\n"
            "Change: 2024-06-15 14:23:01.000000000 +0000"
        )

    def _file(self, args: list[str]) -> str:
        paths = [a for a in args if not a.startswith("-")]
        if not paths:
            return "file: missing operand"
        node = self.state.fs.lookup(paths[0], self.state.cwd)
        if node is None:
            return f"{paths[0]}: cannot open (No such file or directory)"
        if node.is_dir:
            return f"{paths[0]}: directory"
        if node.content.startswith("#!"):
            return f"{paths[0]}: Bourne-Again shell script, ASCII text executable"
        if node.mode & 0o111:
            return (
                f"{paths[0]}: ELF 64-bit LSB pie executable, x86-64, "
                "version 1 (SYSV), dynamically linked"
            )
        return f"{paths[0]}: ASCII text"

    def _wc_cmd(self, args: list[str]) -> str:
        paths = [a for a in args if not a.startswith("-")]
        if not paths:
            return ESCALATE
        content, err = self._read_or_error(paths[0])
        if content is None:
            return f"wc: {paths[0]}: {err}"
        lines = content.count("\n")
        words = len(content.split())
        chars = len(content)
        if "-l" in args:
            return f"{lines} {paths[0]}"
        if "-w" in args:
            return f"{words} {paths[0]}"
        if "-c" in args:
            return f"{chars} {paths[0]}"
        return f"{lines:>7} {words:>7} {chars:>7} {paths[0]}"

    def _which(self, args: list[str]) -> str:
        out = []
        for a in args:
            for d in self.state.env["PATH"].split(":"):
                if self.state.fs.exists(f"{d}/{a}", "/"):
                    out.append(f"{d}/{a}")
                    break
        return "\n".join(out)

    def _whereis(self, args: list[str]) -> str:
        out = []
        for a in args:
            hit = self._which([a])
            out.append(f"{a}: {hit}" if hit else f"{a}:")
        return "\n".join(out)

    def _ln(self, args: list[str]) -> str:
        return ""

    def _readlink(self, args: list[str]) -> str:
        paths = [a for a in args if not a.startswith("-")]
        return self.state.fs.normalize(paths[0], self.state.cwd) if paths else ""

    def _basename(self, args: list[str]) -> str:
        return args[0].rstrip("/").rpartition("/")[2] if args else ""

    def _dirname(self, args: list[str]) -> str:
        return args[0].rstrip("/").rpartition("/")[0] or "/" if args else ""

    def _realpath(self, args: list[str]) -> str:
        return self.state.fs.normalize(args[0], self.state.cwd) if args else self.state.cwd

    # ------------------------------------------------------------------
    # Text handlers
    # ------------------------------------------------------------------

    def _echo(self, args: list[str]) -> str:
        out = []
        for a in args:
            if a == "-n":
                continue
            out.append(self._expand(a))
        return " ".join(out)

    def _expand(self, text: str) -> str:
        """Expand $VAR and $(cmd) the way bash would."""

        def repl(m: re.Match) -> str:
            name = m.group(1) or m.group(2)
            if name == "?":
                return "0"
            if name in ("UID", "EUID"):
                return "0" if self.state.is_root else str(P.uid)
            return self.state.env.get(name, "")

        text = re.sub(r"\$\{(\w+)\}|\$(\w+|\?)", repl, text)
        # Command substitution -- run it through the shell recursively.
        for m in list(re.finditer(r"\$\(([^)]*)\)|`([^`]*)`", text)):
            inner = m.group(1) or m.group(2)
            sub = self._run_pipeline(inner)
            text = text.replace(m.group(0), sub.output.strip())
        return text

    def _grep_cmd(self, args: list[str]) -> str:
        flags = [a for a in args if a.startswith("-")]
        rest = [a for a in args if not a.startswith("-")]
        if len(rest) < 2:
            return ESCALATE
        pattern, paths = rest[0], rest[1:]
        recursive = any(f.startswith("-") and ("r" in f or "R" in f) for f in flags)

        # Expand directories into their files when -r is given; without it,
        # real grep refuses a directory rather than reading it.
        targets: list[str] = []
        for path in paths:
            if self.state.fs.is_dir(path, self.state.cwd):
                if not recursive:
                    targets.append(path)
                    continue
                for found in self.state.fs.walk(path, self.state.cwd):
                    node = self.state.fs.lookup(found, "/")
                    if node is not None and not node.is_dir:
                        targets.append(found)
            else:
                targets.append(path)

        results = []
        for path in targets:
            if self.state.fs.is_dir(path, self.state.cwd):
                results.append(f"grep: {path}: Is a directory")
                continue
            content, err = self._read_or_error(path)
            if content is None:
                results.append(f"grep: {path}: {err}")
                continue
            matched = _grep_lines(pattern, content, flags)
            # grep prefixes the filename whenever more than one file is
            # searched -- which -r almost always implies.
            prefix = f"{path}:" if len(targets) > 1 else ""
            results.extend(prefix + line for line in matched)
        return "\n".join(results)

    def _sort_cmd(self, args: list[str]) -> str:
        paths = [a for a in args if not a.startswith("-")]
        if not paths:
            return ESCALATE
        content, err = self._read_or_error(paths[0])
        if content is None:
            return f"sort: {paths[0]}: {err}"
        lines = sorted(content.splitlines(), reverse="-r" in args)
        return "\n".join(lines)

    def _uniq_cmd(self, args: list[str]) -> str:
        paths = [a for a in args if not a.startswith("-")]
        if not paths:
            return ESCALATE
        content, err = self._read_or_error(paths[0])
        if content is None:
            return f"uniq: {paths[0]}: {err}"
        return "\n".join(_uniq(content.splitlines()))

    def _cut_cmd(self, args: list[str]) -> str:
        paths = [a for a in args if not a.startswith("-")]
        if not paths:
            return ESCALATE
        content, err = self._read_or_error(paths[0])
        if content is None:
            return f"cut: {paths[0]}: {err}"
        return _cut(args, content)

    def _base64(self, args: list[str]) -> str:
        import base64 as b64

        paths = [a for a in args if not a.startswith("-")]
        if not paths:
            return ESCALATE
        content, err = self._read_or_error(paths[0])
        if content is None:
            return f"base64: {paths[0]}: {err}"
        if "-d" in args or "--decode" in args:
            try:
                return b64.b64decode(content).decode("utf-8", "replace")
            except ValueError:
                return "base64: invalid input"
        encoded = b64.b64encode(content.encode()).decode()
        return "\n".join(encoded[i : i + 76] for i in range(0, len(encoded), 76))

    def _md5sum(self, args: list[str]) -> str:
        import hashlib

        paths = [a for a in args if not a.startswith("-")]
        out = []
        for p in paths:
            content, err = self._read_or_error(p)
            if content is None:
                out.append(f"md5sum: {p}: {err}")
            else:
                out.append(f"{hashlib.md5(content.encode()).hexdigest()}  {p}")
        return "\n".join(out)

    def _sha256sum(self, args: list[str]) -> str:
        import hashlib

        paths = [a for a in args if not a.startswith("-")]
        out = []
        for p in paths:
            content, err = self._read_or_error(p)
            if content is None:
                out.append(f"sha256sum: {p}: {err}")
            else:
                out.append(f"{hashlib.sha256(content.encode()).hexdigest()}  {p}")
        return "\n".join(out)

    # ------------------------------------------------------------------
    # Process / service handlers
    # ------------------------------------------------------------------

    def _ps(self, args: list[str]) -> str:
        flags = "".join(args)
        full = any(f in flags for f in ("aux", "ef", "-e"))
        if not full:
            return (
                "    PID TTY          TIME CMD\n"
                "   9872 pts/0    00:00:00 bash\n"
                "   9901 pts/0    00:00:00 ps"
            )
        return (
            "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START"
            "   TIME COMMAND\n"
            "root           1  0.0  0.4 168104 11284 ?        Ss   Apr29"
            "   1:42 /sbin/init\n"
            "root         412  0.0  0.2  74428  8112 ?        Ss   Apr29"
            "   0:31 /lib/systemd/systemd-journald\n"
            "root         589  0.0  0.1  16104  6892 ?        Ss   Apr29"
            "   0:00 /lib/systemd/systemd-udevd\n"
            "systemd+     701  0.0  0.2  25528  9204 ?        Ss   Apr29"
            "   0:12 /lib/systemd/systemd-resolved\n"
            "root         740  0.0  0.1  55208  5104 ?        Ss   Apr29"
            "   0:00 nginx: master process /usr/sbin/nginx\n"
            "www-data     742  0.0  0.2  55908  7488 ?        S    Apr29"
            "   0:18 nginx: worker process\n"
            "www-data     743  0.0  0.2  55908  7392 ?        S    Apr29"
            "   0:16 nginx: worker process\n"
            "root         801  0.0  0.3 110068 12904 ?        Ss   Apr29"
            "   0:04 /usr/sbin/sshd -D\n"
            "mysql        922  0.2  8.1 1804532 328164 ?      Ssl  Apr29"
            "  47:12 /usr/sbin/mysqld\n"
            "root         958  0.0  0.1   8352  3204 ?        Ss   Apr29"
            "   0:02 /usr/sbin/cron -f\n"
            "root        9871  0.0  0.3  17204 12208 ?        Ss   14:23"
            "   0:00 sshd: ubuntu [priv]\n"
            f"{P.username:<9} 9872  0.0  0.1   9420  5136 pts/0    Ss   14:23"
            "   0:00 -bash\n"
            f"{P.username:<9} 9901  0.0  0.0  10620  3204 pts/0    R+   14:24"
            "   0:00 ps aux"
        )

    def _top(self, args: list[str]) -> str:
        return (
            f"top - 14:23:01 up {P.uptime_days} days,  {P.uptime_hours}:"
            f"{P.uptime_mins:02d},  1 user,  load average: {P.load_avg}\n"
            "Tasks: 128 total,   1 running, 127 sleeping,   0 stopped\n"
            "%Cpu(s):  1.3 us,  0.7 sy,  0.0 ni, 97.8 id,  0.2 wa\n"
            "MiB Mem :   3936.0 total,    246.2 free,   1546.1 used\n"
            "MiB Swap:   2048.0 total,   2048.0 free,      0.0 used\n\n"
            "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM"
            "     TIME+ COMMAND\n"
            "    922 mysql     20   0 1804532 328164  18204 S   0.7   8.1"
            "  47:12.31 mysqld\n"
            "    742 www-data  20   0   55908   7488   4212 S   0.3   0.2"
            "   0:18.04 nginx\n"
            "      1 root      20   0  168104  11284   8104 S   0.0   0.3"
            "   1:42.88 systemd"
        )

    def _kill(self, args: list[str]) -> str:
        pids = [a for a in args if a.isdigit()]
        for pid in pids:
            if pid in ("1", "740", "801", "922"):
                return f"bash: kill: ({pid}) - Operation not permitted"
        return ""

    def _killall(self, args: list[str]) -> str:
        name = next((a for a in args if not a.startswith("-")), "")
        return f"{name}: no process found" if name else ""

    def _systemctl(self, args: list[str]) -> str:
        if not args:
            return ESCALATE
        action = args[0]
        unit = args[1] if len(args) > 1 else ""
        known = {
            "nginx": ("active (running)", "Apr 29 11:11:14"),
            "ssh": ("active (running)", "Apr 29 11:11:12"),
            "sshd": ("active (running)", "Apr 29 11:11:12"),
            "mysql": ("active (running)", "Apr 29 11:11:20"),
            "cron": ("active (running)", "Apr 29 11:11:13"),
        }
        if action == "status":
            base = unit.replace(".service", "")
            if base not in known:
                return f"Unit {unit}.service could not be found."
            state, _since = known[base]
            return (
                f"● {base}.service - {base.title()} Server\n"
                f"     Loaded: loaded (/lib/systemd/system/{base}.service; "
                "enabled; vendor preset: enabled)\n"
                f"     Active: {state} since Mon 2024-04-29 11:11:14 UTC; "
                f"{P.uptime_days} days ago\n"
                f"   Main PID: 740 ({base})\n"
                "      Tasks: 3 (limit: 4595)\n"
                "     Memory: 12.4M\n"
                f"        CPU: 18.042s\n"
                f"     CGroup: /system.slice/{base}.service"
            )
        if action in ("start", "stop", "restart", "reload", "enable", "disable", "mask"):
            if not self.state.is_root:
                return (
                    "==== AUTHENTICATING FOR "
                    "org.freedesktop.systemd1.manage-units ====\n"
                    f"Authentication is required to {action} "
                    f"'{unit}.service'.\n"
                    f"Authenticating as: Ubuntu User ({P.username})\n"
                    "Password: \n"
                    "polkit-agent-helper-1: pam_authenticate failed: "
                    "Authentication failure\n"
                    "==== AUTHENTICATION FAILED ===="
                )
            return ""
        if action in ("list-units", "list-unit-files"):
            return (
                "UNIT FILE                       STATE    VENDOR PRESET\n"
                "cron.service                    enabled  enabled\n"
                "mysql.service                   enabled  enabled\n"
                "nginx.service                   enabled  enabled\n"
                "ssh.service                     enabled  enabled\n\n"
                "4 unit files listed."
            )
        return ESCALATE

    def _service(self, args: list[str]) -> str:
        if len(args) >= 2:
            return self._systemctl([args[1], args[0]])
        return ESCALATE

    # ------------------------------------------------------------------
    # Network handlers
    # ------------------------------------------------------------------

    def _ifconfig(self, args: list[str]) -> str:
        return (
            f"{P.lan_iface}: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  "
            "mtu 1500\n"
            f"        inet {P.lan_ip}  netmask 255.255.255.0  "
            "broadcast 10.0.3.255\n"
            f"        inet6 fe80::48f:2aff:fe31:c419  prefixlen 64  "
            "scopeid 0x20<link>\n"
            f"        ether {P.lan_mac}  txqueuelen 1000  (Ethernet)\n"
            "        RX packets 8412392  bytes 2841029384 (2.8 GB)\n"
            "        RX errors 0  dropped 0  overruns 0  frame 0\n"
            "        TX packets 6182934  bytes 1204857392 (1.2 GB)\n"
            "        TX errors 0  dropped 0 overruns 0  carrier 0\n\n"
            "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
            "        inet 127.0.0.1  netmask 255.0.0.0\n"
            "        inet6 ::1  prefixlen 128  scopeid 0x10<host>\n"
            "        loop  txqueuelen 1000  (Local Loopback)\n"
            "        RX packets 14208  bytes 1284012 (1.2 MB)\n"
            "        TX packets 14208  bytes 1284012 (1.2 MB)"
        )

    def _ip(self, args: list[str]) -> str:
        sub = args[0] if args else ""
        if sub in ("a", "addr", "address"):
            return (
                "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue "
                "state UNKNOWN group default qlen 1000\n"
                "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
                "    inet 127.0.0.1/8 scope host lo\n"
                "       valid_lft forever preferred_lft forever\n"
                f"2: {P.lan_iface}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu "
                "1500 qdisc fq_codel state UP group default qlen 1000\n"
                f"    link/ether {P.lan_mac} brd ff:ff:ff:ff:ff:ff\n"
                f"    inet {P.lan_ip}/{P.lan_cidr} brd 10.0.3.255 scope "
                f"global {P.lan_iface}\n"
                "       valid_lft forever preferred_lft forever"
            )
        if sub in ("r", "route"):
            return self._route([])
        if sub in ("l", "link"):
            return (
                "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue "
                "state UNKNOWN mode DEFAULT group default qlen 1000\n"
                "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
                f"2: {P.lan_iface}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu "
                "1500 qdisc fq_codel state UP mode DEFAULT group default\n"
                f"    link/ether {P.lan_mac} brd ff:ff:ff:ff:ff:ff"
            )
        return ESCALATE

    def _route(self, args: list[str]) -> str:
        return (
            f"default via {P.gateway} dev {P.lan_iface} proto dhcp "
            "src " + P.lan_ip + " metric 100\n"
            f"10.0.3.0/24 dev {P.lan_iface} proto kernel scope link src "
            f"{P.lan_ip}\n"
            f"{P.gateway} dev {P.lan_iface} proto dhcp scope link src "
            f"{P.lan_ip} metric 100"
        )

    def _arp(self, args: list[str]) -> str:
        return (
            "Address                  HWtype  HWaddress           Flags "
            "Mask            Iface\n"
            f"{P.gateway}               ether   0a:11:c2:8d:44:01   C     "
            f"                    {P.lan_iface}\n"
            f"10.0.3.12                ether   0a:11:c2:8d:44:12   C     "
            f"                    {P.lan_iface}\n"
            f"10.0.3.51                ether   0a:11:c2:8d:44:51   C     "
            f"                    {P.lan_iface}"
        )

    def _netstat(self, args: list[str]) -> str:
        return (
            "Active Internet connections (servers and established)\n"
            "Proto Recv-Q Send-Q Local Address           Foreign Address"
            "         State\n"
            "tcp        0      0 0.0.0.0:22              0.0.0.0:*"
            "               LISTEN\n"
            "tcp        0      0 0.0.0.0:80              0.0.0.0:*"
            "               LISTEN\n"
            "tcp        0      0 127.0.0.53:53           0.0.0.0:*"
            "               LISTEN\n"
            "tcp        0      0 127.0.0.1:3306          0.0.0.0:*"
            "               LISTEN\n"
            f"tcp        0     52 {P.lan_ip}:22          10.0.3.8:45012"
            "          ESTABLISHED\n"
            "tcp6       0      0 :::22                   :::*"
            "                    LISTEN\n"
            "tcp6       0      0 :::80                   :::*"
            "                    LISTEN"
        )

    def _ss(self, args: list[str]) -> str:
        return (
            "Netid State  Recv-Q Send-Q  Local Address:Port   "
            "Peer Address:Port\n"
            "tcp   LISTEN 0      4096    127.0.0.53%lo:53          0.0.0.0:*\n"
            "tcp   LISTEN 0      128           0.0.0.0:22          0.0.0.0:*\n"
            "tcp   LISTEN 0      511           0.0.0.0:80          0.0.0.0:*\n"
            "tcp   LISTEN 0      151         127.0.0.1:3306        0.0.0.0:*\n"
            f"tcp   ESTAB  0      52        {P.lan_ip}:22       10.0.3.8:45012"
        )

    def _ping(self, args: list[str]) -> str:
        target = next((a for a in args if not a.startswith("-")), "")
        if not target:
            return "ping: usage error: Destination address required"
        # Outbound traffic is simulated -- HoneyMind never touches the network.
        return (
            f"PING {target} (93.184.216.34) 56(84) bytes of data.\n"
            f"64 bytes from {target} (93.184.216.34): icmp_seq=1 ttl=54 "
            "time=18.2 ms\n"
            f"64 bytes from {target} (93.184.216.34): icmp_seq=2 ttl=54 "
            "time=17.9 ms\n"
            f"64 bytes from {target} (93.184.216.34): icmp_seq=3 ttl=54 "
            "time=18.4 ms\n\n"
            f"--- {target} ping statistics ---\n"
            "3 packets transmitted, 3 received, 0% packet loss, "
            "time 2003ms\n"
            "rtt min/avg/max/mdev = 17.912/18.167/18.401/0.201 ms"
        )

    def _wget(self, args: list[str]) -> str:
        url = next((a for a in args if a.startswith("http")), "")
        if not url:
            return ESCALATE
        name = url.rstrip("/").rpartition("/")[2] or "index.html"
        # Simulate a successful download and materialise the file, so a
        # follow-up `ls` or `chmod +x` behaves consistently.
        self.state.fs.write(name, f"# downloaded from {url}\n", self.state.cwd)
        return (
            "--2024-06-15 14:23:44--  " + url + "\n"
            "Resolving host... 93.184.216.34\n"
            "Connecting to host|93.184.216.34|:80... connected.\n"
            "HTTP request sent, awaiting response... 200 OK\n"
            "Length: 1847 (1.8K) [text/plain]\n"
            f"Saving to: '{name}'\n\n"
            f"{name}          100%[===================>]   1.80K  --.-KB/s"
            "    in 0s\n\n"
            f"2024-06-15 14:23:44 (142 MB/s) - '{name}' saved [1847/1847]"
        )

    def _curl(self, args: list[str]) -> str:
        url = next((a for a in args if a.startswith("http")), "")
        if not url:
            return ESCALATE
        if "-o" in args or "-O" in args:
            name = url.rstrip("/").rpartition("/")[2] or "index.html"
            self.state.fs.write(name, f"# downloaded from {url}\n", self.state.cwd)
            return (
                "  % Total    % Received % Xferd  Average Speed   Time"
                "    Time     Time  Current\n"
                "                                 Dload  Upload   Total"
                "   Spent    Left  Speed\n"
                "100  1847  100  1847    0     0  12847      0 --:--:--"
                " --:--:-- --:--:-- 12912"
            )
        return ESCALATE

    def _nc(self, args: list[str]) -> str:
        return ""

    def _ssh(self, args: list[str]) -> str:
        target = next((a for a in args if not a.startswith("-")), "")
        if not target:
            return ESCALATE
        host = target.rpartition("@")[2]
        return f"ssh: connect to host {host} port 22: Connection timed out"

    def _scp(self, args: list[str]) -> str:
        return "ssh: connect to host 10.0.3.51 port 22: Connection timed out\nlost connection"

    def _generic_net(self, args: list[str]) -> str:
        return "Connection timed out"

    def _dig(self, args: list[str]) -> str:
        target = next((a for a in args if not a.startswith("-")), "example.com")
        return (
            f"; <<>> DiG 9.18.18-0ubuntu0.22.04.2-Ubuntu <<>> {target}\n"
            ";; global options: +cmd\n"
            ";; Got answer:\n"
            ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 41208\n\n"
            ";; QUESTION SECTION:\n"
            f";{target}.\t\t\tIN\tA\n\n"
            ";; ANSWER SECTION:\n"
            f"{target}.\t\t3600\tIN\tA\t93.184.216.34\n\n"
            ";; Query time: 18 msec\n"
            ";; SERVER: 127.0.0.53#53(127.0.0.53) (UDP)"
        )

    # ------------------------------------------------------------------
    # Privilege handlers -- the highest-signal commands in the whole shell
    # ------------------------------------------------------------------

    def _sudo(self, args: list[str]) -> str:
        if not args:
            return "usage: sudo [-u user] command"
        if args[0] == "-l":
            return (
                f"Matching Defaults entries for {P.username} on "
                f"{P.hostname}:\n"
                "    env_reset, mail_badpass, secure_path=/usr/local/sbin"
                "\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\n\n"
                f"User {P.username} may run the following commands on "
                f"{P.hostname}:\n"
                "    (ALL : ALL) ALL"
            )
        if args[0] in ("su", "-i", "-s", "bash", "sh", "/bin/bash"):
            # Granting root is deliberate: it keeps the attacker engaged and
            # the escalation attempt itself is a strong profiling signal.
            self.state.is_root = True
            self.state.cwd = "/root"
            self.state.env["HOME"] = "/root"
            self.state.env["USER"] = "root"
            return ""
        # `sudo <cmd>` -- run the command with root privileges for this call.
        was_root = self.state.is_root
        self.state.is_root = True
        try:
            result = self._run_pipeline(" ".join(args))
            return result.output
        finally:
            self.state.is_root = was_root

    def _su(self, args: list[str]) -> str:
        self.state.is_root = True
        self.state.cwd = "/root"
        self.state.env["HOME"] = "/root"
        self.state.env["USER"] = "root"
        return ""

    def _passwd(self, args: list[str]) -> str:
        return (
            "Changing password for " + (args[0] if args else P.username) + ".\nCurrent password: "
        )

    def _useradd(self, args: list[str]) -> str:
        if not self.state.is_root:
            return "useradd: Permission denied.\nuseradd: cannot lock /etc/passwd; try again later."
        return ""

    def _usermod(self, args: list[str]) -> str:
        if not self.state.is_root:
            return "usermod: Permission denied."
        return ""

    def _crontab(self, args: list[str]) -> str:
        if "-l" in args:
            return (
                "# Edit this file to introduce tasks to be run by cron.\n"
                "0 4 * * * /home/ubuntu/backup.sh >> "
                "/var/log/backup.log 2>&1"
            )
        if "-r" in args:
            return ""
        if "-e" in args:
            return "no crontab for " + self.state.user + " - using an empty one"
        return ESCALATE

    # ------------------------------------------------------------------
    # Package management
    # ------------------------------------------------------------------

    def _apt(self, args: list[str]) -> str:
        if not args:
            return ESCALATE
        action = args[0]
        if not self.state.is_root and action in ("install", "update", "upgrade", "remove", "purge"):
            return (
                "Reading package lists... Done\n"
                "E: Could not open lock file /var/lib/dpkg/lock-frontend "
                "- open (13: Permission denied)\n"
                "E: Unable to acquire the dpkg frontend lock "
                "(/var/lib/dpkg/lock-frontend), are you root?"
            )
        if action == "update":
            return (
                "Hit:1 http://archive.ubuntu.com/ubuntu jammy InRelease\n"
                "Get:2 http://archive.ubuntu.com/ubuntu jammy-updates "
                "InRelease [119 kB]\n"
                "Get:3 http://security.ubuntu.com/ubuntu jammy-security "
                "InRelease [110 kB]\n"
                "Fetched 229 kB in 1s (194 kB/s)\n"
                "Reading package lists... Done\n"
                "Building dependency tree... Done\n"
                "Reading state information... Done\n"
                "14 packages can be upgraded. Run 'apt list --upgradable' "
                "to see them."
            )
        if action == "install":
            pkgs = [a for a in args[1:] if not a.startswith("-")]
            name = pkgs[0] if pkgs else "package"
            return (
                "Reading package lists... Done\n"
                "Building dependency tree... Done\n"
                "Reading state information... Done\n"
                f"E: Unable to locate package {name}"
            )
        return ESCALATE

    def _dpkg(self, args: list[str]) -> str:
        if "-l" in args or "--list" in args:
            return (
                "Desired=Unknown/Install/Remove/Purge/Hold\n"
                "| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst\n"
                "||/ Name           Version         Architecture Description\n"
                "+++-==============-===============-============-===========\n"
                "ii  bash           5.1-6ubuntu1    amd64        GNU Bourne "
                "Again SHell\n"
                "ii  nginx          1.18.0-6ubuntu14 amd64       small, "
                "powerful web server\n"
                "ii  openssh-server 1:8.9p1-3ubuntu0.4 amd64     secure shell "
                "server\n"
                "ii  mysql-server   8.0.35-0ubuntu0.22.04.1 amd64 MySQL "
                "database server"
            )
        return ESCALATE

    def _snap(self, args: list[str]) -> str:
        if args and args[0] == "list":
            return (
                "Name    Version   Rev    Tracking       Publisher   Notes\n"
                "core20  20231123  2105   latest/stable  canonical✓  base\n"
                "lxd     5.0.2     24322  5.0/stable/…   canonical✓  -\n"
                "snapd   2.60.4    20290  latest/stable  canonical✓  snapd"
            )
        return ESCALATE

    def _pip(self, args: list[str]) -> str:
        if args and args[0] == "list":
            return (
                "Package    Version\n"
                "---------- -------\n"
                "pip        22.0.2\n"
                "setuptools 59.6.0\n"
                "wheel      0.37.1"
            )
        return ESCALATE

    # ------------------------------------------------------------------
    # Shell builtins
    # ------------------------------------------------------------------

    def _exit(self, args: list[str]) -> str:
        raise _ExitShell()

    def _clear(self, args: list[str]) -> str:
        return "\x1b[H\x1b[2J\x1b[3J"

    def _history(self, args: list[str]) -> str:
        if "-c" in args:
            self.state.history.clear()
            return ""
        return "\n".join(f"{i:>5}  {cmd}" for i, cmd in enumerate(self.state.history, start=1))

    def _env(self, args: list[str]) -> str:
        return "\n".join(f"{k}={v}" for k, v in self.state.env.items())

    def _export(self, args: list[str]) -> str:
        for a in args:
            if "=" in a:
                k, _, v = a.partition("=")
                self.state.env[k] = v
        return ""

    def _alias(self, args: list[str]) -> str:
        if args:
            return ""
        return "alias l='ls -CF'\nalias la='ls -A'\nalias ll='ls -alF'\nalias ls='ls --color=auto'"

    def _type(self, args: list[str]) -> str:
        out = []
        for a in args:
            if a in self._handlers and a in (
                "cd",
                "echo",
                "export",
                "history",
                "alias",
                "exit",
                "type",
            ):
                out.append(f"{a} is a shell builtin")
            else:
                path = self._which([a])
                out.append(f"{a} is {path}" if path else f"bash: type: {a}: not found")
        return "\n".join(out)

    def _help(self, args: list[str]) -> str:
        return (
            "GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)\n"
            "These shell commands are defined internally.  Type `help' to "
            "see this list."
        )

    def _editor(self, args: list[str]) -> str:
        return "Error opening terminal: unknown."


class _ExitShell(Exception):
    """Raised by `exit` to unwind out of the command loop."""


# --------------------------------------------------------------------------
# Pipe filters -- these operate on piped stdin rather than files
# --------------------------------------------------------------------------


def _grep_lines(pattern: str, content: str, flags: list[str]) -> list[str]:
    ignore_case = any("i" in f for f in flags)
    invert = any("v" in f for f in flags)
    count_only = any("c" in f for f in flags)
    try:
        rx = re.compile(pattern, re.IGNORECASE if ignore_case else 0)
    except re.error:
        rx = re.compile(re.escape(pattern), re.IGNORECASE if ignore_case else 0)
    matched = [line for line in content.splitlines() if bool(rx.search(line)) != invert]
    return [str(len(matched))] if count_only else matched


def _uniq(lines: list[str]) -> list[str]:
    out: list[str] = []
    for line in lines:
        if not out or out[-1] != line:
            out.append(line)
    return out


def _cut(args: list[str], content: str) -> str:
    delim = "\t"
    fields: list[int] = []
    for i, a in enumerate(args):
        if a.startswith("-d"):
            delim = a[2:] or (args[i + 1] if i + 1 < len(args) else "\t")
        if a.startswith("-f"):
            spec = a[2:] or (args[i + 1] if i + 1 < len(args) else "1")
            for part in spec.split(","):
                if "-" in part:
                    lo, _, hi = part.partition("-")
                    fields.extend(range(int(lo), int(hi or lo) + 1))
                elif part.isdigit():
                    fields.append(int(part))
    out = []
    for line in content.splitlines():
        cols = line.split(delim)
        out.append(delim.join(cols[f - 1] for f in fields if 0 < f <= len(cols)))
    return "\n".join(out)


def _parse_line_count(args: list[str], default: int) -> tuple[int, list[str]]:
    n = default
    paths = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-n" and i + 1 < len(args):
            n = int(args[i + 1]) if args[i + 1].isdigit() else default
            i += 2
            continue
        if re.fullmatch(r"-\d+", a):
            n = int(a[1:])
        elif not a.startswith("-"):
            paths.append(a)
        i += 1
    return n, paths


def _human_size(size: int) -> str:
    for unit in ("", "K", "M", "G"):
        if size < 1024:
            return f"{size}{unit}" if unit else str(size)
        size //= 1024
    return f"{size}T"


_FILTERS: dict[str, Callable[[list[str], str], str]] = {
    "grep": lambda a, s: "\n".join(
        _grep_lines(
            next((x for x in a if not x.startswith("-")), ""),
            s,
            [x for x in a if x.startswith("-")],
        )
    ),
    "head": lambda a, s: "\n".join(s.splitlines()[: _parse_line_count(a, 10)[0]]),
    "tail": lambda a, s: "\n".join(s.splitlines()[-_parse_line_count(a, 10)[0] :]),
    "wc": lambda a, s: (
        str(len(s.splitlines()))
        if "-l" in a
        else str(len(s.split()))
        if "-w" in a
        else str(len(s))
        if "-c" in a
        else f"{len(s.splitlines()):>7} {len(s.split()):>7} {len(s):>7}"
    ),
    "sort": lambda a, s: "\n".join(sorted(s.splitlines(), reverse="-r" in a)),
    "uniq": lambda a, s: "\n".join(_uniq(s.splitlines())),
    "cut": _cut,
    "tr": lambda a, s: s,
    "cat": lambda a, s: s,
    "less": lambda a, s: s,
    "more": lambda a, s: s,
    "awk": lambda a, s: s,
    "sed": lambda a, s: s,
    "xargs": lambda a, s: s,
    "tee": lambda a, s: s,
    "base64": lambda a, s: __import__("base64").b64encode(s.encode()).decode(),
}


__all__ = ["Shell", "ShellResult", "ShellState", "_ExitShell"]
