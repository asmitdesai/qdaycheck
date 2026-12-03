"""Read-only access to the machine (or filesystem image) being scanned.

Every collector goes through a ``Host``. It can point at the live machine
(``root="/"``, commands allowed) or at an unpacked filesystem such as a
container image (``root="/path/to/rootfs"``, commands disabled). Tests use
``FakeHost`` to replay captured command output and files.
"""

from __future__ import annotations

import glob
import os
import shutil
import subprocess
from dataclasses import dataclass, field


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str

    @property
    def output(self) -> str:
        """stdout and stderr together (``ssh -V`` prints to stderr)."""
        return (self.stdout or "") + (self.stderr or "")


class Host:
    def __init__(self, root: str = "/", live: bool = True, timeout: float = 10.0):
        self.root = os.path.abspath(root)
        self.live = live and self.root == "/"
        self.timeout = timeout

    # --- files -----------------------------------------------------------
    def path(self, p: str) -> str:
        """Map an absolute in-host path to a real path on this machine."""
        if self.root == "/":
            return p
        return self._resolve_in_root(p)

    def _resolve_in_root(self, p: str, max_links: int = 40) -> str:
        """Resolve symlinks as if ``root`` were ``/``, so an absolute link in an
        image (``/etc/foo -> /usr/share/foo``) never escapes to the scanner's
        own filesystem."""
        parts = [x for x in p.split("/") if x and x != "."]
        resolved: list[str] = []
        links = 0
        while parts:
            name = parts.pop(0)
            if name == "..":
                if resolved:
                    resolved.pop()
                continue
            real = os.path.join(self.root, *resolved, name)
            if os.path.islink(real):
                links += 1
                if links > max_links:
                    break
                target = os.readlink(real)
                if target.startswith("/"):
                    resolved = []
                parts = [x for x in target.split("/") if x and x != "."] + parts
                continue
            resolved.append(name)
        return os.path.join(self.root, *resolved)

    def read_text(self, p: str) -> str | None:
        try:
            with open(self.path(p), encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except (OSError, ValueError):
            return None

    def exists(self, p: str) -> bool:
        return os.path.exists(self.path(p))

    def glob(self, pattern: str) -> list[str]:
        """Glob inside the host; returns in-host absolute paths."""
        if self.root == "/":
            return sorted(glob.glob(pattern))
        head, tail = os.path.split(pattern)
        real = glob.glob(os.path.join(self.path(head), tail))
        return sorted("/" + os.path.relpath(r, self.root) for r in real)

    def home_dirs(self) -> list[str]:
        homes: set[str] = set()
        passwd = self.read_text("/etc/passwd") or ""
        for line in passwd.splitlines():
            parts = line.split(":")
            if len(parts) >= 6 and parts[5] and parts[5] not in ("/", "/nonexistent"):
                homes.add(parts[5])
        for pattern in ("/home/*", "/Users/*", "/root", "/var/root"):
            homes.update(self.glob(pattern))
        if self.live:
            homes.add(os.path.expanduser("~"))
        return sorted(h for h in homes if self.exists(h + "/.ssh"))

    # --- commands --------------------------------------------------------
    def which(self, name: str) -> str | None:
        if not self.live:
            return None
        found = shutil.which(name)
        if found:
            return found
        for d in ("/usr/sbin", "/usr/local/sbin", "/sbin", "/opt/homebrew/sbin"):
            cand = os.path.join(d, name)
            if os.access(cand, os.X_OK):
                return cand
        return None

    def run(self, argv: list[str]) -> CommandResult | None:
        """Run a read-only command. Returns None if commands are disabled
        or the binary is missing."""
        if not self.live:
            return None
        exe = self.which(argv[0])
        if not exe:
            return None
        try:
            proc = subprocess.run(
                [exe, *argv[1:]],
                capture_output=True,
                text=True,
                timeout=self.timeout,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        return CommandResult(proc.returncode, proc.stdout, proc.stderr)

    def is_root(self) -> bool:
        return self.live and hasattr(os, "geteuid") and os.geteuid() == 0


@dataclass
class FakeHost(Host):
    """A host built from captured outputs, for tests and fixtures."""

    files: dict[str, str] = field(default_factory=dict)
    commands: dict[str, CommandResult] = field(default_factory=dict)
    root_user: bool = False

    def __post_init__(self) -> None:
        self.root = "/"
        self.live = True
        self.timeout = 0

    def read_text(self, p: str) -> str | None:
        return self.files.get(p)

    def exists(self, p: str) -> bool:
        return p in self.files or any(f.startswith(p.rstrip("/") + "/") for f in self.files)

    def glob(self, pattern: str) -> list[str]:
        import fnmatch

        return sorted(f for f in self.files if fnmatch.fnmatch(f, pattern))

    def home_dirs(self) -> list[str]:
        homes = set()
        for f in self.files:
            if "/.ssh/" in f:
                homes.add(f.split("/.ssh/")[0])
        return sorted(homes)

    def which(self, name: str) -> str | None:
        return name if any(k.split()[0] == name for k in self.commands) else None

    def run(self, argv: list[str]) -> CommandResult | None:
        return self.commands.get(" ".join(argv))

    def is_root(self) -> bool:
        return self.root_user
