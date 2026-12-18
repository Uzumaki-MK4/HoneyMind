"""
Stateful virtual filesystem for the HoneyMind SSH honeypot.

Two design decisions matter here:

1. **Stateful per session.** If an attacker runs `echo pwned > /tmp/x` and
   then `cat /tmp/x`, they must get `pwned` back. A read-only filesystem
   that silently discards writes is one of the fastest ways to blow a
   honeypot's cover. Each session gets its own tree, built fresh from the
   spec below, so sessions never contaminate each other.

2. **Bait files.** /var/www/html/config.php holds plausible database
   credentials, .bash_history shows a sysadmin doing interesting things,
   backup.sh has a hardcoded password. These exist to reward exploration --
   an attacker who finds them digs deeper, and deeper digging is exactly
   the behavioural data the intelligence engine wants.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field

from honeymind.config import PERSONA as P

# --------------------------------------------------------------------------
# Node model
# --------------------------------------------------------------------------


@dataclass
class FileNode:
    """One file or directory in the virtual tree."""

    name: str
    is_dir: bool = False
    content: str = ""
    mode: int = 0o644
    uid: int = 0
    gid: int = 0
    owner: str = "root"
    group: str = "root"
    mtime: str = "Jun 15 14:23"  # pre-rendered; ls never computes it
    children: dict[str, FileNode] = field(default_factory=dict)
    # If set, reading the file yields a permission error instead of content.
    unreadable: bool = False

    @property
    def size(self) -> int:
        return 4096 if self.is_dir else len(self.content)

    def mode_string(self) -> str:
        """Render mode as the ten-character string `ls -l` shows."""
        kind = "d" if self.is_dir else "-"
        bits = ""
        for shift in (6, 3, 0):  # owner, group, other -- in order
            chunk = (self.mode >> shift) & 0o7
            bits += (
                ("r" if chunk & 4 else "-")
                + ("w" if chunk & 2 else "-")
                + ("x" if chunk & 1 else "-")
            )
        return kind + bits


# --------------------------------------------------------------------------
# Filesystem
# --------------------------------------------------------------------------


class FakeFilesystem:
    """A per-session virtual filesystem rooted at `/`."""

    def __init__(self) -> None:
        self.root = FileNode(name="/", is_dir=True, mode=0o755)
        self._build()

    # -- construction ------------------------------------------------------

    def _mkdir_p(
        self,
        path: str,
        mode: int = 0o755,
        owner: str = "root",
        group: str = "root",
    ) -> FileNode:
        node = self.root
        for part in [p for p in path.strip("/").split("/") if p]:
            if part not in node.children:
                node.children[part] = FileNode(
                    name=part,
                    is_dir=True,
                    mode=mode,
                    owner=owner,
                    group=group,
                )
            node = node.children[part]
        return node

    def add_file(
        self,
        path: str,
        content: str,
        mode: int = 0o644,
        owner: str = "root",
        group: str = "root",
        mtime: str = "Jun 15 14:23",
        unreadable: bool = False,
    ) -> FileNode:
        """Create (or overwrite) a file, creating parent dirs as needed."""
        parent_path, _, name = path.rstrip("/").rpartition("/")
        parent = self._mkdir_p(parent_path or "/")
        node = FileNode(
            name=name,
            is_dir=False,
            content=content,
            mode=mode,
            owner=owner,
            group=group,
            mtime=mtime,
            unreadable=unreadable,
        )
        parent.children[name] = node
        return node

    # -- path resolution ---------------------------------------------------

    def normalize(self, path: str, cwd: str) -> str:
        """Resolve a user-supplied path to a canonical absolute path.

        Handles `~`, `.`, `..`, relative paths and redundant slashes the
        same way a real shell does.
        """
        if not path:
            return cwd
        if path == "~":
            path = P.home
        elif path.startswith("~/"):
            path = P.home + path[1:]
        if not path.startswith("/"):
            path = cwd.rstrip("/") + "/" + path

        parts: list[str] = []
        for part in path.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                if parts:
                    parts.pop()
                continue
            parts.append(part)
        return "/" + "/".join(parts)

    def lookup(self, path: str, cwd: str = "/") -> FileNode | None:
        """Return the node at `path`, or None if it does not exist."""
        abs_path = self.normalize(path, cwd)
        node = self.root
        for part in [p for p in abs_path.strip("/").split("/") if p]:
            if not node.is_dir or part not in node.children:
                return None
            node = node.children[part]
        return node

    def exists(self, path: str, cwd: str = "/") -> bool:
        return self.lookup(path, cwd) is not None

    def is_dir(self, path: str, cwd: str = "/") -> bool:
        node = self.lookup(path, cwd)
        return node is not None and node.is_dir

    # -- mutation ----------------------------------------------------------

    def write(
        self, path: str, content: str, cwd: str = "/", append: bool = False
    ) -> tuple[bool, str]:
        """Write to a file. Returns (ok, error_message)."""
        abs_path = self.normalize(path, cwd)
        parent_path, _, name = abs_path.rpartition("/")
        parent = self.lookup(parent_path or "/", "/")
        if parent is None or not parent.is_dir:
            return False, f"{path}: No such file or directory"
        existing = parent.children.get(name)
        if existing and existing.is_dir:
            return False, f"{path}: Is a directory"
        if existing and append:
            existing.content += content
        else:
            parent.children[name] = FileNode(
                name=name,
                content=content,
                mode=0o644,
                owner=P.username,
                group=P.username,
            )
        return True, ""

    def mkdir(self, path: str, cwd: str = "/") -> tuple[bool, str]:
        abs_path = self.normalize(path, cwd)
        parent_path, _, name = abs_path.rpartition("/")
        parent = self.lookup(parent_path or "/", "/")
        if parent is None or not parent.is_dir:
            return False, (f"cannot create directory '{path}': No such file or directory")
        if name in parent.children:
            return False, f"cannot create directory '{path}': File exists"
        parent.children[name] = FileNode(
            name=name,
            is_dir=True,
            mode=0o755,
            owner=P.username,
            group=P.username,
        )
        return True, ""

    def remove(self, path: str, cwd: str = "/", recursive: bool = False) -> tuple[bool, str]:
        abs_path = self.normalize(path, cwd)
        if abs_path == "/":
            return False, "it is dangerous to operate recursively on '/'"
        parent_path, _, name = abs_path.rpartition("/")
        parent = self.lookup(parent_path or "/", "/")
        if parent is None or name not in parent.children:
            return False, f"cannot remove '{path}': No such file or directory"
        node = parent.children[name]
        if node.is_dir and not recursive:
            return False, f"cannot remove '{path}': Is a directory"
        del parent.children[name]
        return True, ""

    # -- listing -----------------------------------------------------------

    def listdir(self, path: str, cwd: str = "/") -> list[FileNode] | None:
        node = self.lookup(path, cwd)
        if node is None:
            return None
        if not node.is_dir:
            return [node]
        return sorted(node.children.values(), key=lambda n: n.name)

    def walk(self, path: str = "/", cwd: str = "/") -> Iterator[str]:
        """Yield every absolute path under `path` (used by `find`)."""
        start = self.normalize(path, cwd)
        node = self.lookup(start, "/")
        if node is None:
            return

        def _walk(n: FileNode, prefix: str) -> Iterator[str]:
            yield prefix or "/"
            if n.is_dir:
                for child in sorted(n.children.values(), key=lambda c: c.name):
                    child_path = f"{prefix}/{child.name}".replace("//", "/")
                    yield from _walk(child, child_path)

        yield from _walk(node, "" if start == "/" else start)

    # ----------------------------------------------------------------------
    # The seed image
    # ----------------------------------------------------------------------

    def _build(self) -> None:
        """Populate the tree with a believable Ubuntu 22.04 web server."""
        for d in (
            "/bin",
            "/boot",
            "/dev",
            "/etc",
            "/home",
            "/lib",
            "/lib64",
            "/media",
            "/mnt",
            "/opt",
            "/proc",
            "/root",
            "/run",
            "/sbin",
            "/srv",
            "/sys",
            "/tmp",
            "/usr",
            "/var",
            "/usr/bin",
            "/usr/sbin",
            "/usr/lib",
            "/usr/local",
            "/usr/share",
            "/usr/local/bin",
            "/usr/local/lib",
            "/var/log",
            "/var/www",
            "/var/www/html",
            "/var/backups",
            "/var/lib",
            "/var/tmp",
            "/var/spool",
            "/var/log/nginx",
            "/etc/ssh",
            "/etc/nginx",
            "/etc/nginx/sites-enabled",
            "/etc/nginx/sites-available",
            "/etc/cron.d",
            "/etc/systemd",
            "/etc/systemd/system",
            "/etc/apache2",
        ):
            self._mkdir_p(d)

        self.root.children["root"].mode = 0o700
        self.root.children["tmp"].mode = 0o1777
        self._mkdir_p("/home", owner="root")
        home = self._mkdir_p(P.home, owner=P.username, group=P.username)
        home.mode = 0o755
        ssh_dir = self._mkdir_p(f"{P.home}/.ssh", owner=P.username, group=P.username)
        ssh_dir.mode = 0o700

        u, g = P.username, P.username

        # -- /etc identity files -------------------------------------------
        self.add_file("/etc/hostname", f"{P.hostname}\n")
        self.add_file(
            "/etc/hosts",
            "127.0.0.1 localhost\n"
            f"127.0.1.1 {P.hostname}\n"
            f"{P.lan_ip} {P.hostname}.internal {P.hostname}\n"
            "\n"
            "# The following lines are desirable for IPv6 capable hosts\n"
            "::1     ip6-localhost ip6-loopback\n"
            "fe00::0 ip6-localnet\n"
            "ff02::1 ip6-allnodes\n"
            "ff02::2 ip6-allrouters\n",
        )
        self.add_file(
            "/etc/passwd",
            "root:x:0:0:root:/root:/bin/bash\n"
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
            "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
            "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
            "sync:x:4:65534:sync:/bin:/bin/sync\n"
            "man:x:6:12:man:/var/cache/man:/usr/sbin/nologin\n"
            "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
            "backup:x:34:34:backup:/var/backups:/usr/sbin/nologin\n"
            "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
            "systemd-network:x:100:102:systemd Network Management,,,:"
            "/run/systemd:/usr/sbin/nologin\n"
            "sshd:x:108:65534::/run/sshd:/usr/sbin/nologin\n"
            "mysql:x:111:114:MySQL Server,,,:/nonexistent:/bin/false\n"
            f"{P.username}:x:{P.uid}:{P.gid}:Ubuntu User,,,:"
            f"{P.home}:{P.shell}\n"
            "deploy:x:1001:1001:Deploy Account,,,:/home/deploy:/bin/bash\n",
        )
        # Readable only by root -- attacker needs to escalate first, which is
        # itself a strong behavioural signal we want to capture.
        self.add_file(
            "/etc/shadow",
            "root:$6$Xk3mNqR2$vHZ8kL9wQ2mX4nP7cR5tY8uI3oA6sD1fG0hJ2kL5mN8"
            "pQ4rS7tU0vW3xY6zA9bC2dE5fG8hI1jK4lM7nO0p:19700:0:99999:7:::\n"
            "daemon:*:19430:0:99999:7:::\n"
            "www-data:*:19430:0:99999:7:::\n"
            f"{P.username}:$6$mR8nQ2vX$aB3cD6eF9gH2iJ5kL8mN1oP4qR7sT0uV3wX"
            "6yZ9aB2cD5eF8gH1iJ4kL7mN0oP3qR6sT9uV2wX5y:19821:0:99999:7:::\n"
            "deploy:$6$pL5kJ8hG$zY2xW5vU8tS1rQ4pO7nM0lK3jI6hG9fE2dC5bA8zY"
            "1xW4vU7tS0rQ3pO6nM9lK2jI5hG8fE1dC4bA7z:19834:0:99999:7:::\n",
            mode=0o640,
            group="shadow",
            unreadable=True,
        )
        self.add_file(
            "/etc/group",
            "root:x:0:\n"
            "adm:x:4:syslog,ubuntu\n"
            "sudo:x:27:ubuntu,deploy\n"
            "www-data:x:33:\n"
            "shadow:x:42:\n"
            f"{P.username}:x:{P.gid}:\n"
            "deploy:x:1001:\n",
        )
        self.add_file(
            "/etc/os-release",
            f'PRETTY_NAME="{P.distro_name} {P.distro_version}"\n'
            f'NAME="{P.distro_name}"\n'
            f'VERSION_ID="22.04"\n'
            f'VERSION="{P.distro_version}"\n'
            "VERSION_CODENAME=jammy\n"
            "ID=ubuntu\n"
            "ID_LIKE=debian\n"
            'HOME_URL="https://www.ubuntu.com/"\n'
            'SUPPORT_URL="https://help.ubuntu.com/"\n'
            'BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"\n'
            "UBUNTU_CODENAME=jammy\n",
        )
        self.add_file("/etc/issue", f"{P.distro_name} {P.distro_version} \\n \\l\n\n")
        self.add_file(
            "/etc/resolv.conf",
            "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch internal\n",
        )
        self.add_file(
            "/etc/fstab",
            "# /etc/fstab: static file system information.\n"
            "UUID=8f3c1a2b-4d5e-6f70-8192-a3b4c5d6e7f8 / ext4 "
            "defaults,discard 0 1\n"
            "UUID=A1B2-C3D4 /boot/efi vfat umask=0077 0 1\n"
            "/swap.img none swap sw 0 0\n",
        )
        self.add_file(
            "/etc/crontab",
            "SHELL=/bin/sh\n"
            "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:"
            "/usr/bin\n\n"
            "17 *    * * *   root    cd / && run-parts --report "
            "/etc/cron.hourly\n"
            "25 6    * * *   root    test -x /usr/sbin/anacron || "
            "run-parts --report /etc/cron.daily\n"
            "30 2    * * *   root    /opt/scripts/db_backup.sh "
            ">> /var/log/backup.log 2>&1\n",
        )
        self.add_file(
            "/etc/sudoers",
            "Defaults    env_reset\n"
            'Defaults    secure_path="/usr/local/sbin:/usr/local/bin:'
            '/usr/sbin:/usr/bin:/sbin:/bin"\n\n'
            "root    ALL=(ALL:ALL) ALL\n"
            "%admin  ALL=(ALL) ALL\n"
            "%sudo   ALL=(ALL:ALL) ALL\n"
            "deploy  ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart nginx\n",
            mode=0o440,
            unreadable=True,
        )
        self.add_file(
            "/etc/ssh/sshd_config",
            "Port 22\n"
            "PermitRootLogin prohibit-password\n"
            "PubkeyAuthentication yes\n"
            "PasswordAuthentication yes\n"
            "ChallengeResponseAuthentication no\n"
            "UsePAM yes\n"
            "X11Forwarding yes\n"
            "PrintMotd no\n"
            "AcceptEnv LANG LC_*\n"
            "Subsystem sftp /usr/lib/openssh/sftp-server\n",
        )

        # -- nginx ---------------------------------------------------------
        self.add_file(
            "/etc/nginx/nginx.conf",
            "user www-data;\n"
            "worker_processes auto;\n"
            "pid /run/nginx.pid;\n"
            "include /etc/nginx/modules-enabled/*.conf;\n\n"
            "events {\n    worker_connections 768;\n}\n\n"
            "http {\n"
            "    sendfile on;\n"
            "    tcp_nopush on;\n"
            "    types_hash_max_size 2048;\n"
            "    include /etc/nginx/mime.types;\n"
            "    default_type application/octet-stream;\n"
            "    access_log /var/log/nginx/access.log;\n"
            "    error_log /var/log/nginx/error.log;\n"
            "    gzip on;\n"
            "    include /etc/nginx/conf.d/*.conf;\n"
            "    include /etc/nginx/sites-enabled/*;\n"
            "}\n",
        )
        self.add_file(
            "/etc/nginx/sites-enabled/default",
            "server {\n"
            "    listen 80 default_server;\n"
            "    root /var/www/html;\n"
            "    index index.php index.html;\n"
            f"    server_name {P.hostname}.internal;\n\n"
            "    location / {\n"
            "        try_files $uri $uri/ =404;\n"
            "    }\n\n"
            "    location ~ \\.php$ {\n"
            "        include snippets/fastcgi-php.conf;\n"
            "        fastcgi_pass unix:/run/php/php8.1-fpm.sock;\n"
            "    }\n"
            "}\n",
        )

        # -- BAIT: web root with credentials in config -----------------------
        self.add_file(
            "/var/www/html/index.html",
            "<!DOCTYPE html>\n<html>\n<head><title>Internal Portal</title>"
            "</head>\n<body>\n  <h1>Acme Internal Portal</h1>\n"
            "  <p>Authorised personnel only.</p>\n</body>\n</html>\n",
            owner="www-data",
            group="www-data",
        )
        self.add_file(
            "/var/www/html/config.php",
            "<?php\n"
            "// Database configuration -- do not commit\n"
            "// TODO: move these passwords into environment variables\n"
            "define('DB_HOST', '10.0.3.12');\n"
            "define('DB_NAME', 'acme_portal');\n"
            "define('DB_USER', 'portal_admin');\n"
            "define('DB_PASS', 'Str0ng!P@ssw0rd_2023');\n"
            "\n"
            "define('API_KEY', 'ak_live_9f3c1a2b4d5e6f708192a3b4c5d6e7f8');\n"
            "define('SMTP_USER', 'noreply@acme-internal.com');\n"
            "define('SMTP_PASS', 'M@ilS3rv3r!2023');\n"
            "\n"
            "define('DEBUG', false);\n"
            "?>\n",
            mode=0o640,
            owner="www-data",
            group="www-data",
        )
        self.add_file(
            "/var/www/html/.htaccess",
            "<Files config.php>\n    Require all denied\n</Files>\n",
            owner="www-data",
            group="www-data",
        )
        self.add_file(
            "/var/www/html/upload.php",
            "<?php\n"
            "// TODO: add file type validation before go-live\n"
            "$target = '/var/www/html/uploads/' "
            ". basename($_FILES['file']['name']);\n"
            "move_uploaded_file($_FILES['file']['tmp_name'], $target);\n"
            "echo 'Uploaded to ' . $target;\n"
            "?>\n",
            owner="www-data",
            group="www-data",
        )

        # -- BAIT: user home -------------------------------------------------
        self.add_file(
            f"{P.home}/.bash_history",
            "sudo apt update\n"
            "sudo apt upgrade -y\n"
            "cd /var/www/html\n"
            "sudo nano config.php\n"
            "mysql -h 10.0.3.12 -u portal_admin -p acme_portal\n"
            "sudo systemctl restart nginx\n"
            "tail -f /var/log/nginx/error.log\n"
            "df -h\n"
            "sudo chown -R www-data:www-data /var/www/html\n"
            "ssh deploy@10.0.3.51\n"
            "scp backup.tar.gz deploy@10.0.3.51:/backups/\n"
            "crontab -l\n"
            "sudo systemctl status mysql\n"
            "history\n",
            mode=0o600,
            owner=u,
            group=g,
        )
        self.add_file(
            f"{P.home}/.bashrc",
            "# ~/.bashrc: executed by bash(1) for non-login shells.\n"
            "case $- in\n    *i*) ;;\n      *) return;;\nesac\n\n"
            "HISTCONTROL=ignoreboth\n"
            "HISTSIZE=1000\n"
            "HISTFILESIZE=2000\n"
            "shopt -s histappend checkwinsize\n\n"
            "alias ll='ls -alF'\n"
            "alias la='ls -A'\n"
            "alias l='ls -CF'\n",
            owner=u,
            group=g,
        )
        self.add_file(
            f"{P.home}/.profile",
            "# ~/.profile: executed by the command interpreter for login "
            "shells.\n"
            'if [ -n "$BASH_VERSION" ]; then\n'
            '    if [ -f "$HOME/.bashrc" ]; then\n'
            '        . "$HOME/.bashrc"\n'
            "    fi\n"
            "fi\n\n"
            'if [ -d "$HOME/bin" ] ; then\n'
            '    PATH="$HOME/bin:$PATH"\n'
            "fi\n",
            owner=u,
            group=g,
        )
        self.add_file(
            f"{P.home}/.ssh/authorized_keys",
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC7vbqajDhA9tZ4Kx8mN2pQ"
            "rS5tU8vW1xY4zA7bC0dE3fG6hI9jK2lM5nO8pQ1rS4tU7vW0xY3zA6bC9dE2f"
            "G5hI8jK1lM4nO7pQ0rS3tU6vW9xY2zA5bC8dE1fG4hI7jK0lM3nO6p "
            "deploy@build-server\n",
            mode=0o600,
            owner=u,
            group=g,
        )
        self.add_file(
            f"{P.home}/.ssh/known_hosts",
            "10.0.3.51 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH8kL2mN5pQ8rS"
            "1tU4vW7xY0zA3bC6dE9fG2hI5jK8l\n"
            "10.0.3.12 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINp3qR6sT9uV2wX"
            "5yZ8aB1cD4eF7gH0iJ3kL6mN9o\n",
            mode=0o644,
            owner=u,
            group=g,
        )
        self.add_file(
            f"{P.home}/backup.sh",
            "#!/bin/bash\n"
            "# Nightly DB dump -- runs from root crontab\n"
            "DB_HOST=10.0.3.12\n"
            "DB_USER=backup_svc\n"
            "DB_PASS='Backup!Svc#2023'\n"
            "DATE=$(date +%Y%m%d)\n\n"
            "mysqldump -h $DB_HOST -u $DB_USER -p$DB_PASS acme_portal \\\n"
            "  | gzip > /var/backups/acme_portal_$DATE.sql.gz\n\n"
            "find /var/backups -name '*.sql.gz' -mtime +14 -delete\n",
            mode=0o750,
            owner=u,
            group=g,
        )
        self.add_file(
            f"{P.home}/notes.txt",
            "TODO\n"
            "----\n"
            "- rotate portal_admin db password (still the 2023 one)\n"
            "- deploy box 10.0.3.51 still has the old shared key\n"
            "- upload.php has no file type check -- FIX BEFORE LAUNCH\n"
            "- ask infra to close 3306 on 10.0.3.12 from the DMZ\n",
            owner=u,
            group=g,
        )

        # -- /opt scripts ----------------------------------------------------
        self._mkdir_p("/opt/scripts")
        self.add_file(
            "/opt/scripts/db_backup.sh",
            "#!/bin/bash\n"
            "/usr/bin/mysqldump --defaults-file=/root/.my.cnf "
            "acme_portal > /var/backups/nightly.sql\n",
            mode=0o750,
        )

        # -- logs ------------------------------------------------------------
        self.add_file(
            "/var/log/auth.log",
            "Jun 15 03:12:07 prod-web-01 sshd[8812]: Failed password for "
            "invalid user admin from 203.0.113.44 port 51234 ssh2\n"
            "Jun 15 03:12:09 prod-web-01 sshd[8813]: Failed password for "
            "invalid user test from 203.0.113.44 port 51240 ssh2\n"
            "Jun 15 06:25:01 prod-web-01 CRON[9102]: pam_unix(cron:session):"
            " session opened for user root(uid=0)\n"
            "Jun 15 09:41:33 prod-web-01 sshd[9455]: Accepted publickey for "
            "ubuntu from 10.0.3.8 port 44122 ssh2: RSA SHA256:qL8mN2pQ...\n"
            "Jun 15 09:41:33 prod-web-01 sudo:  ubuntu : TTY=pts/0 ; "
            "PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/bin/systemctl "
            "restart nginx\n"
            "Jun 15 14:23:01 prod-web-01 sshd[9871]: Accepted password for "
            "ubuntu from 10.0.3.8 port 45012 ssh2\n",
            mode=0o640,
            group="adm",
        )
        self.add_file(
            "/var/log/syslog",
            "Jun 15 14:20:01 prod-web-01 systemd[1]: Starting Daily apt "
            "download activities...\n"
            "Jun 15 14:20:04 prod-web-01 systemd[1]: apt-daily.service: "
            "Deactivated successfully.\n"
            "Jun 15 14:22:17 prod-web-01 nginx[742]: 10.0.3.8 - - "
            '"GET /health HTTP/1.1" 200 12\n'
            "Jun 15 14:23:01 prod-web-01 CRON[9870]: (root) CMD "
            "(/opt/scripts/db_backup.sh)\n",
            mode=0o640,
            group="adm",
        )
        self.add_file(
            "/var/log/nginx/access.log",
            '10.0.3.8 - - [15/Jun/2024:14:22:17 +0000] "GET /health '
            'HTTP/1.1" 200 12 "-" "curl/7.81.0"\n'
            '203.0.113.44 - - [15/Jun/2024:14:22:51 +0000] "GET '
            '/wp-admin/ HTTP/1.1" 404 162 "-" "Mozilla/5.0"\n'
            '203.0.113.44 - - [15/Jun/2024:14:22:52 +0000] "GET '
            '/phpmyadmin/ HTTP/1.1" 404 162 "-" "Mozilla/5.0"\n',
            owner="www-data",
            group="adm",
        )
        self.add_file(
            "/var/log/nginx/error.log",
            "2024/06/15 14:22:51 [error] 743#743: *1204 open() "
            '"/var/www/html/wp-admin" failed (2: No such file or directory)'
            ", client: 203.0.113.44, server: prod-web-01.internal\n",
            owner="www-data",
            group="adm",
        )
        self.add_file("/var/log/wtmp", "", mode=0o664, group="utmp", unreadable=True)
        self.add_file("/var/log/lastlog", "", mode=0o664, group="utmp")

        # -- /proc ------------------------------------------------------------
        self.add_file(
            "/proc/version",
            f"Linux version {P.kernel} (buildd@lcy02-amd64-021) "
            f"(gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0) {P.kernel_build}\n",
            mode=0o444,
        )

        # -- /root (present but unreadable -- forces privesc attempts) --------
        self.root.children["root"].mode = 0o700
        self.add_file(
            "/root/.my.cnf",
            "[client]\nuser=root\npassword=R00t!DB#2023\n",
            mode=0o600,
            unreadable=True,
        )
        self.add_file(
            "/root/.bash_history",
            "mysql -u root -p\nsystemctl restart mysql\n",
            mode=0o600,
            unreadable=True,
        )

        # -- binaries (names only -- makes `ls /usr/bin` believable) ----------
        for b in (
            "apt",
            "apt-get",
            "awk",
            "base64",
            "bash",
            "cat",
            "chmod",
            "chown",
            "cp",
            "curl",
            "cut",
            "date",
            "dd",
            "df",
            "dpkg",
            "du",
            "echo",
            "env",
            "find",
            "free",
            "grep",
            "gzip",
            "head",
            "hostname",
            "id",
            "kill",
            "less",
            "ln",
            "ls",
            "lsof",
            "man",
            "mkdir",
            "more",
            "mv",
            "nano",
            "netstat",
            "nohup",
            "openssl",
            "passwd",
            "perl",
            "ping",
            "ps",
            "python3",
            "rm",
            "rsync",
            "scp",
            "sed",
            "sort",
            "ss",
            "ssh",
            "ssh-keygen",
            "stat",
            "strings",
            "su",
            "sudo",
            "systemctl",
            "tail",
            "tar",
            "top",
            "touch",
            "tr",
            "uname",
            "uniq",
            "unzip",
            "uptime",
            "vi",
            "vim",
            "w",
            "wc",
            "wget",
            "whereis",
            "which",
            "who",
            "whoami",
            "xargs",
            "zip",
        ):
            self.add_file(f"/usr/bin/{b}", "", mode=0o755)
        for b in ("nginx", "sshd", "cron", "useradd", "usermod", "visudo"):
            self.add_file(f"/usr/sbin/{b}", "", mode=0o755)


__all__ = ["FakeFilesystem", "FileNode"]
