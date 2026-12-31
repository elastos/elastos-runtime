#!/usr/bin/env python3
"""Run journeys against this job's installed Home; save only public proof."""
import argparse
import base64
from contextlib import contextmanager
import hashlib
import itertools
import json
import os
import re
import runpy
import select
import secrets
import signal
import shutil
import socket
import stat
import subprocess
import sys
import threading
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import NamedTuple

TIMING = runpy.run_path(str(Path(__file__).with_name("ci-installed-model-timing.py")))
UPSTREAM = runpy.run_path(str(Path(__file__).with_name("release-upstream-input.py")))
DISK_RESERVE_BYTES = 2 * 1024 ** 3


def bounded_text(path, limit=16384):
    with Path(path).open("rb") as source:
        value = source.read(limit + 1)
    if len(value) > limit:
        raise RuntimeError("finite journey observation exceeds its bound")
    return value.decode("utf-8")


def private_json(path, value=None):
    """Private, bounded one-owner control files; upload only the public receipt."""
    path = Path(path)
    if value is not None:
        encoded = json.dumps(value).encode()
        if len(encoded) > 65536:
            raise RuntimeError("finite journey control exceeds its bound")
        temporary = path.with_name(path.name + ".next")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as output:
            output.write(encoded)
        os.replace(temporary, path)
        return value
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as source:
        metadata = os.fstat(source.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_nlink != 1 or metadata.st_mode & 0o777 != 0o600:
            raise RuntimeError("finite journey control ownership differs")
        encoded = source.read(65537)
    if len(encoded) > 65536:
        raise RuntimeError("finite journey control exceeds its bound")
    return json.loads(encoded)


# Error type names that may leave the runner. Any other type name (a class a
# library or a test made) is saved as "redacted".
PUBLIC_ERROR_TYPES = {
    RuntimeError: "RuntimeError", OSError: "OSError", FileNotFoundError: "FileNotFoundError",
    PermissionError: "PermissionError", ProcessLookupError: "ProcessLookupError",
    ValueError: "ValueError", KeyError: "KeyError", TypeError: "TypeError",
    AttributeError: "AttributeError", UnicodeDecodeError: "UnicodeDecodeError",
    json.JSONDecodeError: "JSONDecodeError", subprocess.SubprocessError: "SubprocessError",
    subprocess.CalledProcessError: "CalledProcessError", subprocess.TimeoutExpired: "TimeoutExpired",
}


# A kept last path part must look like a harness file (request.json,
# memory.events). Any other last part can be a user, device or key name.
KEPT_PATH_SUFFIXES = {"json", "log", "txt", "events", "max", "current", "peak", "stat", "status",
                      "service", "sock", "lock", "pid", "bin", "data", "gguf", "car", "toml", "mjs", "py", "sh"}
SECRET_NAME = r"[A-Za-z0-9_.-]*(?:token|secret|passw(?:or)?d|passphrase|api[_-]?key|private[_-]?key|credential|cookie|session|signature|auth)[A-Za-z0-9_.-]*"
# A path runs until a mark that ends a path in an error message: a quote,
# a bracket, a comma, a semicolon, a pipe, a line end, or a colon followed by
# a space or the end ("open /a b/c: denied"). Spaces inside the path stay in
# it, so a folder name with a space is redacted whole ("/Volumes/Backup Disk").
# A path that is not quoted or followed by such a mark takes the rest of the
# text with it: losing words is better than leaking a folder name.
PATH_STOP = "\\r\\n'\"`,;()\\[\\]{}<>|"
PATH_TAIL = rf"(?:[^{PATH_STOP}\s:]|:(?!\s|$)|[ \t]+(?=[^{PATH_STOP}\s:]|:(?!\s|$)))*"
PATH_START = "|".join((
    r"\bfile:/+",
    r"(?<!\S)~[A-Za-z0-9._-]*/",
    # Windows network and device paths: \\server\share, \\?\C:\..., \\.\pipe\...
    r"(?<![\w\\])\\\\(?=[^\s\\])",
    # A network path written with slashes (//server/share). A URL's "//" follows a colon.
    r"(?<![\w.:/\\-])//(?=[^/\s])",
    # A drive path with either slash (C:\Program Files, C:/Users).
    r"\b[A-Za-z]:[\\/]",
    r"(?<![\w.~<>/\\-])/(?![/\s])",
))
# The user part of a URL (scheme://user:password@host) is a credential.
URL_USERINFO = re.compile(r"\b([A-Za-z][A-Za-z0-9+.-]*://)[^\s/?#'\"`<>]*@")
# The value of a secret-named key. The key may be bare, quoted or
# JSON-escaped (token=x, "token": "x", 'password': 'p', \"token\":\"x\").
# A quoted value ends at the same quote with no backslash before it, so an
# escaped quote inside it stays redacted; with no closing quote the value
# takes the rest of the line. A bare value ends at a space, a quote, a comma,
# a semicolon or a closing bracket.
SECRET_VALUE = re.compile(
    rf"""\b({SECRET_NAME})(\\*["']?\s*[=:]\s*)"""
    r"""(?:(\\*["'])(?:.*?(?<!\\)\3|.*)|(?!(?:Bearer|Basic|Token)\s)[^\s'"`,;}\]]+)""", re.I)
REDACTIONS = (
    # Credentials after an auth scheme or a secret-named key (token=..., password: ...).
    (re.compile(r"\b(Bearer|Basic|Token)\s+(?![=:])[^\s'\",;]+", re.I), r"\1 <redacted>"),
    (SECRET_VALUE, lambda found: found[1] + found[2] + ((found[3] or "") + "<redacted>" + (found[3] or ""))),
    # A DID names a key, so a person or a device: keep only its method.
    (re.compile(r"\bdid:([a-z0-9]+):[^\s'\",;]+"), r"did:\1:<redacted>"),
    # Long hex, base64 or base58 runs: digests, keys, tokens, CIDs, unit and session ids.
    (re.compile(r"(?<![A-Za-z0-9+/=_-])(?=[A-Za-z0-9+/=_-]*[0-9])(?=[A-Za-z0-9+/=_-]*[A-Za-z])[A-Za-z0-9+/=_-]{20,}"),
     "<redacted>"),
)


def redacted_path(path):
    name = re.split(r"[/\\]", path.rstrip("/\\"))[-1]
    found = re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\.([A-Za-z0-9]{1,8})", name)
    return "<path>/" + name if found and found[1].lower() in KEPT_PATH_SUFFIXES else "<path>"


def redact(text, roots=()):
    """Remove local paths, home folders and token-like values from text that
    leaves the runner (receipts and CI log lines)."""
    known = set()
    for root in (*roots, os.environ.get("HOME")):
        if root:
            known.update({str(root), os.path.realpath(root)})
    try:
        known.add(str(Path.home()))
    except (KeyError, RuntimeError):
        pass
    text = URL_USERINFO.sub(r"\1<redacted>@", text)
    # Known roots first and longest first: a home or data folder may hold a space.
    for root in sorted((root.rstrip("/") for root in known if len(root.rstrip("/")) > 1), key=len, reverse=True):
        text = re.sub(re.escape(root) + rf"(?![^/\\{PATH_STOP}\s:]){PATH_TAIL}", lambda found: redacted_path(found[0]), text)
    text = re.sub(rf"(?:{PATH_START}){PATH_TAIL}", lambda found: redacted_path(found[0]), text)
    for pattern, replacement in REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


def observer_failure(phase, error, roots=(), limit=480):
    """Public cause of a repair control failure. The harness writes these
    messages and no observer reads the private Runtime log; the text is still
    redacted, because an OSError names local paths. The finite observer uses
    the stricter fixed-message list below instead."""
    message = redact(" ".join(str(error).split()), roots)
    if len(message) > limit:
        message = message[:limit] + "..."
    return {"phase": phase, "type": PUBLIC_ERROR_TYPES.get(type(error), "redacted"), "message": message}


# Only fixed harness messages can leave the isolated Home. Other exception
# details can contain paths, keys or Runtime text and use one redacted message.
FINITE_OBSERVER_MESSAGES = frozenset({
    'finite journey Runtime left its unit',
    'finite journey actual Runtime identity differs',
    'finite journey cgroup membership is invalid',
    'finite journey child UID differs',
    'finite journey child escaped its finite unit',
    'finite journey child executable is outside installed artifacts',
    'finite journey control exceeds its bound',
    'finite journey control ownership differs',
    'finite journey engine group exit is unconfirmed',
    'finite journey engine stage deadline',
    'finite journey engine stage interrupted',
    'finite journey idle engine closed early',
    'finite journey kernel limits changed',
    'finite journey kernel limits differ',
    'finite journey live child identity is unavailable',
    'finite journey live child left its unit census',
    'finite journey live child observation is unavailable',
    'finite journey memory events are invalid',
    'finite journey memory events are unavailable',
    'finite journey memory exceeded its kernel boundary',
    'finite journey memory metric exceeds its bound',
    'finite journey observation exceeds its bound',
    'finite journey observed a second local engine',
    'finite journey observed an OOM event',
    'finite journey observed process bound exceeded',
    'finite journey observer deadline',
    'finite journey observer, holder or browser entered the unit',
    'finite journey outside process identity is unavailable',
    'finite journey process census differs',
    'finite journey process changed during pidfd binding',
    'finite journey process exit is unavailable',
    'finite journey process identity changed',
    'finite journey process identity is unavailable',
    'finite journey required ancestor memory bound differs',
    'finite journey requires runner UID and a 1 or 4 GiB budget',
    'finite journey requires visible cgroup v2 membership',
    'finite journey selected engine is unavailable',
    'finite journey service binding differs',
    'finite journey service observation exceeds its bound',
    'finite journey stage binding differs',
    'finite journey stage is unsupported',
    'finite journey starts with an OOM event',
})


def finite_observer_failure(phase, error, roots=()):
    message = (error.args[0] if type(error) is RuntimeError and len(error.args) == 1
               and type(error.args[0]) is str else None)
    if message not in FINITE_OBSERVER_MESSAGES:
        message = "observer detail redacted"
    # The fixed text still goes through redact(), so a message or phase added
    # later cannot carry a path or a secret value into the receipt.
    return {"phase": redact(phase, roots), "type": PUBLIC_ERROR_TYPES.get(type(error), "redacted"),
            "message": redact(message, roots)[:480]}


def failure_suffix(failure):
    return f" ({failure['phase']}: {failure['type']}: {failure['message']})" if failure else ""


def linux_process_identity(pid, proc=Path("/proc"), retained=None):
    """Bind a live process by UID, kernel start tick and executable inode."""
    directory = proc / str(pid)
    stat = bounded_text(directory / "stat", 4096)
    fields = stat[stat.rfind(")") + 2:].split()
    status = bounded_text(directory / "status")
    uid = next(line for line in status.splitlines() if line.startswith("Uid:")).split()[1:]
    if len(fields) < 20 or len(uid) != 4 or len(set(uid)) != 1:
        raise RuntimeError("finite journey process identity is unavailable")
    identity = {"pid": int(pid), "uid": int(uid[0]), "start_ticks": int(fields[19]),
                "parent": int(fields[1]), "group": int(fields[2]), "state": fields[0]}
    try:
        executable = (directory / "exe").resolve(strict=True)
        metadata = executable.stat()
        identity.update(executable=str(executable), device=metadata.st_dev, inode=metadata.st_ino)
    except FileNotFoundError:
        # A dead main thread can leave live siblings. The caller retains its
        # flags=0 pidfd and checks whole-process exit; state Z is no exit proof.
        if identity["state"] != "Z" or retained is None or not same_birth(identity, retained):
            raise
        identity.update({key: retained[key] for key in ("executable", "device", "inode")})
    return identity


def confined_decrypt_provider_identity(pid, data, runtime_pids, proc=Path("/proc")):
    """Read identity only for a confined decrypt-provider child when /proc/exe is EACCES."""
    allowed_parents = {runtime_pids} if isinstance(runtime_pids, int) else set(runtime_pids)
    try:
        bin_dir = (Path(data) / "bin").resolve(strict=True)
        expected = (Path(data) / "bin/protected-content-decrypt-provider").resolve(strict=True)
    except OSError:
        return None
    if not expected.is_relative_to(bin_dir):
        return None
    directory = proc / str(pid)
    try:
        stat = bounded_text(directory / "stat", 4096)
        status = bounded_text(directory / "status")
        cmdline = bounded_text(directory / "cmdline", 8192)
    except (OSError, RuntimeError):
        return None
    fields = stat[stat.rfind(")") + 2:].split()
    uid = next((line.split()[1:] for line in status.splitlines() if line.startswith("Uid:")), [])
    if len(fields) < 20 or len(uid) != 4 or len(set(uid)) != 1 or int(uid[0]) != os.getuid():
        return None
    if int(fields[1]) not in allowed_parents:
        return None
    status_fields = {}
    for line in status.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            status_fields[key.strip()] = value.strip()
    if status_fields.get("NoNewPrivs") != "1" or status_fields.get("Seccomp") != "2":
        return None
    argv0 = cmdline.split("\0", 1)[0]
    if not argv0:
        return None
    try:
        if Path(argv0).resolve(strict=True) != expected:
            return None
        metadata = expected.stat()
    except OSError:
        return None
    return {"pid": int(pid), "uid": int(uid[0]), "start_ticks": int(fields[19]),
            "parent": int(fields[1]), "group": int(fields[2]), "state": fields[0],
            "executable": str(expected), "device": metadata.st_dev, "inode": metadata.st_ino}


def same_birth(left, right):
    return all(left.get(key) == right.get(key) for key in ("pid", "uid", "start_ticks"))


def same_process(left, right):
    return all(left.get(key) == right.get(key) for key in
               ("pid", "uid", "start_ticks", "executable", "device", "inode"))


def pidfd_exited(fd):
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    events = poll.poll(0)
    # Reaped processes can also report HUP. Readability still proves the
    # flags=0 pidfd's whole thread group exited; HUP alone proves no exit.
    if events not in ([], [(fd, select.POLLIN)], [(fd, select.POLLIN | select.POLLHUP)]):
        raise RuntimeError("finite journey process exit is unavailable")
    return bool(events)


def cgroup_membership(pid, proc=Path("/proc")):
    rows = bounded_text(proc / str(pid) / "cgroup", 4096).splitlines()
    if len(rows) != 1 or not rows[0].startswith("0::/"):
        raise RuntimeError("finite journey requires visible cgroup v2 membership")
    path = rows[0][3:]
    parts = path[1:].split("/") if path != "/" else []
    if len(path) > 1024 or len(parts) > 32 or any(not part or part in (".", "..") or len(part) > 255 or any(ord(c) < 32 for c in part) for part in parts):
        raise RuntimeError("finite journey cgroup membership is invalid")
    return path


def finite_memory_preflight(platform, proc=Path("/proc"), root=Path("/sys/fs/cgroup")):
    if platform != "linux" or not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise RuntimeError("finite installed journey requires Linux pidfds")
    mount_text = bounded_text(proc / "self/mountinfo", 65536)
    mounts, ancestors, groups = mount_text.splitlines(), {}, 0
    if len(mounts) > 1024:
        raise RuntimeError("finite journey mount census exceeds its bound")
    def path_field(value):
        escapes = {"040": " ", "011": "\t", "012": "\n", "134": "\\"}
        if re.search(r"\\(?!040|011|012|134)", value):
            raise RuntimeError("finite journey mount path is invalid")
        return Path(re.sub(r"\\(040|011|012|134)", lambda found: escapes[found[1]], value))
    for line in mounts:
        fields = line.split()
        split = fields.index("-")
        if len(fields) > 64 or split < 6 or len(fields) != split + 4 or not fields[0].isdecimal() or not fields[1].isdecimal():
            raise RuntimeError("finite journey mount record is invalid")
        mountpoint = path_field(fields[4])
        if fields[split + 1] == "cgroup2":
            groups += 1
            if path_field(fields[3]) != Path("/") or mountpoint != root:
                raise RuntimeError("finite journey requires the global cgroup v2 mount")
        elif mountpoint == root or mountpoint.is_relative_to(root):
            raise RuntimeError("finite journey cgroup mount is covered")
        if root == mountpoint or root.is_relative_to(mountpoint):
            identity = (int(fields[0]), int(fields[1]))
            if mountpoint in ancestors or any(item[0] == identity[0] for item in ancestors.values()):
                raise RuntimeError("finite journey mount ancestry is ambiguous")
            ancestors[mountpoint] = identity
    path, visited = root, set()
    while path != Path("/"):
        if path in visited or path not in ancestors:
            raise RuntimeError("finite journey mount ancestry is hidden")
        visited.add(path)
        parent = ancestors[path][1]
        candidate = [point for point, identity in ancestors.items() if identity[0] == parent]
        if len(candidate) != 1 or candidate[0] == path or not path.is_relative_to(candidate[0]):
            raise RuntimeError("finite journey mount ancestry is hidden")
        path = candidate[0]
    if groups != 1 or path not in ancestors or len(visited) + 1 != len(ancestors):
        raise RuntimeError("finite journey requires visible global mount ancestry")
    if "memory" not in bounded_text(root / "cgroup.controllers", 4096).split():
        raise RuntimeError("finite journey requires the memory controller")
    for name in ("cgroup.type", "memory.max", "memory.current"):
        try:
            bounded_text(root / name, 128)
        except FileNotFoundError:
            continue
        raise RuntimeError("finite journey requires the visible global cgroup root")
    membership = cgroup_membership("self", proc)
    if mount_text != bounded_text(proc / "self/mountinfo", 65536) or membership != cgroup_membership("self", proc):
        raise RuntimeError("finite journey host visibility changed")
    return membership


def runtime_unit_helper(control):
    """The unit's helper is the sole Popen/reap owner of its Runtime child."""
    payload = private_json(control / "launch.json")
    parent = linux_process_identity(payload["owner"]["pid"])
    if not same_process(parent, payload["owner"]):
        raise RuntimeError("finite journey owner changed before launch")
    owner_fd = os.pidfd_open(parent["pid"], 0)
    try:
        if not same_process(parent, linux_process_identity(parent["pid"])) or pidfd_exited(owner_fd):
            raise RuntimeError("finite journey owner is unavailable")
        installed = Path(payload["runtime"])
        if digest(installed) != payload["runtime_sha256"]:
            raise RuntimeError("finite journey Runtime bytes changed")
        stopping = threading.Event()
        releasing = threading.Event()
        def terminate(*_):
            stopping.set()
            releasing.set()
        signal.signal(signal.SIGTERM, terminate)
        signal.signal(signal.SIGINT, terminate)
        log_fd = os.open(payload["log"], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(log_fd, "wb") as log:
            child = subprocess.Popen([str(installed), "gateway", "--addr", payload["address"]],
                                     env=payload["environment"], stdout=log, stderr=log, start_new_session=True)
            try:
                identity = linux_process_identity(child.pid)
                private_json(control / "runtime.json", identity)
                deadline = time.monotonic() + 1800
                while not stopping.is_set() and time.monotonic() < deadline:
                    if (control / "stop.json").exists() or pidfd_exited(owner_fd) or child.poll() is not None:
                        break
                    stopping.wait(.1)
            finally:
                # This direct parent reserves its Popen PID until wait returns.
                if child.poll() is None:
                    child.terminate()
                try:
                    child.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)
                private_json(control / "runtime-stopped.json", {"reaped": True})
                # Hold the unit's kernel counters until its outside owner reads
                # them. systemd prunes an empty RemainAfterExit service cgroup.
                deadline = time.monotonic() + 60
                while not releasing.is_set() and time.monotonic() < deadline and not pidfd_exited(owner_fd):
                    if (control / "release.json").exists():
                        if private_json(control / "release.json") != {"release": True}:
                            raise RuntimeError("finite journey helper release differs")
                        break
                    releasing.wait(.1)
    finally:
        os.close(owner_fd)


class FiniteRuntime:
    """Outside observer for one identity-bound transient CI service."""
    def __init__(self, home, data, address, environment, gib, platform=sys.platform):
        self.outside_group = finite_memory_preflight(platform)
        if gib not in (1, 4) or os.getuid() == 0:
            raise RuntimeError("finite journey requires runner UID and a 1 or 4 GiB budget")
        self.home, self.data, self.gib = home, data, gib
        self.budget = gib * 1024 ** 3
        self.unit = f"elastos-ci-model-{os.getpid()}-{secrets.token_hex(8)}.service"
        self.control = home / "finite-control"
        self.control.mkdir(mode=0o700)
        self.known, self.fds, self.actions = {}, {}, []
        self.metric_fds = {}
        self.stop = threading.Event()
        self.error = None
        self.failure = None
        self.census_gap = None
        self.thread = None
        self.outside = [os.getpid()]
        self.engine = None
        self.engine_members = set()
        self.last_action = 0
        self.started = time.monotonic()
        self.binding = None
        self.launch_requested = False
        self.pid = None
        self.baseline_events = None
        allowed = ("HOME", "XDG_DATA_HOME", "PATH", "TMPDIR", "LANG", "LC_ALL", "ELASTOS_MODEL_TIMING_DIAGNOSTICS")
        private_json(self.control / "launch.json", {
            "owner": linux_process_identity(os.getpid()), "runtime": str(data / "bin/elastos"),
            "runtime_sha256": digest(data / "bin/elastos"), "address": address,
            "environment": {key: environment[key] for key in allowed if key in environment},
            "log": str(home / "journey-runtime.private.log"),
        })

    def command(self, *args):
        result = subprocess.run(["sudo", "-n", *args], check=True, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=40, start_new_session=True)
        if len(result.stdout) > 65536:
            raise RuntimeError("finite journey service observation exceeds its bound")
        return result.stdout

    def show(self):
        text = self.command("systemctl", "show", self.unit, "--property=InvocationID,ControlGroup,MainPID,ActiveState")
        return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)

    def start(self):
        self.launch_requested = True
        self.command("systemd-run", "--quiet", "--unit=" + self.unit, "--uid=" + str(os.getuid()),
                     "--gid=" + str(os.getgid()), "--property=Type=exec", "--property=MemoryAccounting=yes",
                     "--property=MemoryMax=" + str(self.budget), "--property=MemorySwapMax=0",
                     "--property=TasksMax=512", "--property=KillMode=control-group", "--property=TimeoutStopSec=30",
                     "--property=RemainAfterExit=yes",
                     "--property=WorkingDirectory=" + str(Path.cwd()),
                     str(Path(sys.executable).resolve()), str(Path(__file__).resolve()),
                     "--runtime-unit-helper", str(self.control))
        self.binding = self.show()
        if (not re.fullmatch("[0-9a-f]{32}", self.binding.get("InvocationID", "")) or self.binding.get("ActiveState") != "active"
                or self.binding.get("ControlGroup") != "/system.slice/" + self.unit):
            raise RuntimeError("finite journey service binding differs")
        self.group = Path("/sys/fs/cgroup") / self.binding["ControlGroup"].lstrip("/")
        deadline = time.monotonic() + 30
        while not (self.control / "runtime.json").exists() and time.monotonic() < deadline:
            time.sleep(.1)
        self.runtime = private_json(self.control / "runtime.json")
        identity = linux_process_identity(self.runtime["pid"])
        if not same_process(identity, self.runtime) or identity["parent"] != int(self.binding["MainPID"]):
            raise RuntimeError("finite journey actual Runtime identity differs")
        self.pid = identity["pid"]
        for name in ("memory.max", "memory.swap.max", "pids.max", "memory.current", "memory.peak", "memory.events", "cgroup.events"):
            self.metric_fds[name] = os.open(self.group / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        if (self.metric("memory.max") != str(self.budget) or self.metric("memory.swap.max") != "0"
                or self.metric("pids.max") != "512"):
            raise RuntimeError("finite journey kernel limits differ")
        ancestor = self.group
        while ancestor != Path("/sys/fs/cgroup"):
            maximum = bounded_text(ancestor / "memory.max", 128).strip()
            current = bounded_text(ancestor / "memory.current", 128).strip()
            if not current.isdecimal() or maximum != "max" and (not maximum.isdecimal() or int(maximum) < self.budget):
                raise RuntimeError("finite journey required ancestor memory bound differs")
            ancestor = ancestor.parent
        self.baseline_events = self.events()
        if self.baseline_events.get("oom", 0) or self.baseline_events.get("oom_kill", 0):
            raise RuntimeError("finite journey starts with an OOM event")
        self.observe_once()
        self.thread = threading.Thread(target=self.observe, daemon=True)
        self.thread.start()
        return self

    def metric(self, name):
        fd = self.metric_fds[name]
        os.lseek(fd, 0, os.SEEK_SET)
        value = os.read(fd, 4097)
        if len(value) > 4096:
            raise RuntimeError("finite journey memory metric exceeds its bound")
        return value.decode().strip()

    def events(self):
        rows = [row.split() for row in self.metric("memory.events").splitlines()]
        if any(len(row) != 2 or not row[1].isdecimal() for row in rows):
            raise RuntimeError("finite journey memory events are invalid")
        result = {key: int(value) for key, value in rows}
        if len(result) != len(rows) or not {"oom", "oom_kill"}.issubset(result):
            raise RuntimeError("finite journey memory events are unavailable")
        return result

    def poll(self):
        return 1 if self.error or self.pid in self.fds and pidfd_exited(self.fds[self.pid]) else None

    def _runtime_pids(self):
        pids = {self.pid}
        try:
            runtime_exe = str((self.data / "bin/elastos").resolve(strict=True))
        except OSError:
            return pids
        uid = os.getuid()
        for known_pid, row in self.known.items():
            if row.get("executable") == runtime_exe and row.get("uid") == uid:
                pids.add(known_pid)
        return pids

    def _read_process_identity(self, pid, retained=None):
        try:
            return linux_process_identity(pid, retained=retained)
        except PermissionError:
            if pid in (self.pid, int(self.binding["MainPID"])):
                raise
            runtime_pids = self._runtime_pids()
            ppid = None
            try:
                stat = bounded_text(Path("/proc") / str(pid) / "stat", 4096)
                fields = stat[stat.rfind(")") + 2:].split()
                if len(fields) >= 20:
                    ppid = int(fields[1])
            except (OSError, RuntimeError, ValueError, IndexError):
                ppid = None
            if ppid is not None and ppid not in runtime_pids:
                try:
                    runtime_exe = str((self.data / "bin/elastos").resolve(strict=True))
                    parent_id = linux_process_identity(ppid)
                    if parent_id.get("uid") == os.getuid() and parent_id.get("executable") == runtime_exe:
                        runtime_pids.add(ppid)
                except (OSError, RuntimeError, ValueError, IndexError):
                    pass
            confined = confined_decrypt_provider_identity(pid, self.data, runtime_pids)
            if confined is not None:
                return confined
            if ppid in runtime_pids:
                time.sleep(0.05)
                try:
                    return linux_process_identity(pid, retained=retained)
                except PermissionError:
                    confined = confined_decrypt_provider_identity(pid, self.data, runtime_pids)
                    if confined is not None:
                        return confined
                    raise
            raise

    def record_census_gap(self, pid, fd):
        """Capture the failed sample before cleanup, without changing its verdict."""
        if self.census_gap is not None:
            return
        observed = {"pid": pid, "sampled_at": time.monotonic()}
        directory = Path("/proc") / str(pid)
        for name, limit in (("stat", 4096), ("cmdline", 8192), ("cgroup", 4096)):
            try:
                if name == "stat":
                    text = bounded_text(directory / name, limit)
                    fields = text[text.rfind(")") + 2:].split()
                    observed.update(ppid=int(fields[1]), start_ticks=int(fields[19]), state=fields[0])
                elif name == "cmdline":
                    text = bounded_text(directory / name, limit).rstrip("\0")
                    observed[name] = text.split("\0") if text else []
                else:
                    observed[name] = cgroup_membership(pid)
            except (OSError, RuntimeError, ValueError, IndexError) as error:
                observed[name + "_error"] = PUBLIC_ERROR_TYPES.get(type(error), "redacted")
        retained = self.known.get(pid, {})
        detail = {"retained": retained.get("census_sample", {}), "observed": observed,
                  "role": retained.get("role"), "exe_sha256": retained.get("exe_sha256"),
                  "expected_cgroup": self.binding["ControlGroup"]}
        try:
            pids = [int(value) for value in bounded_text(self.group / "cgroup.procs", 8192).split()]
            if len(pids) > 512:
                raise RuntimeError("finite journey process census exceeds its bound")
            detail["expected_cgroup_procs"] = pids
        except (OSError, RuntimeError, ValueError) as error:
            detail["expected_cgroup_procs_error"] = PUBLIC_ERROR_TYPES.get(type(error), "redacted")
        parent_pid = observed.get("ppid", detail["retained"].get("ppid", retained.get("parent")))
        parent = {"pid": parent_pid}
        if parent_pid is not None and parent_pid > 0:
            try:
                if parent_pid in self.fds:
                    parent["pidfd_exited"] = pidfd_exited(self.fds[parent_pid])
                else:
                    parent_fd = os.pidfd_open(parent_pid, 0)
                    try:
                        parent["pidfd_exited"] = pidfd_exited(parent_fd)
                    finally:
                        os.close(parent_fd)
            except (OSError, RuntimeError) as error:
                parent["pidfd_error"] = PUBLIC_ERROR_TYPES.get(type(error), "redacted")
            try:
                parent["cgroup"] = cgroup_membership(parent_pid)
            except (OSError, RuntimeError, ValueError) as error:
                parent["cgroup_error"] = PUBLIC_ERROR_TYPES.get(type(error), "redacted")
        detail["parent"] = parent
        try:
            detail["pidfd_exited"] = pidfd_exited(fd)
        except (OSError, RuntimeError) as error:
            detail["pidfd_error"] = PUBLIC_ERROR_TYPES.get(type(error), "redacted")
        detail["same_start_ticks"] = (observed["start_ticks"] == retained["start_ticks"]
                                      if "start_ticks" in observed and "start_ticks" in retained else None)
        # Raw argv and non-unit cgroup names stay with the private Runtime log.
        # CI uploads JSON and PNG only; this file deliberately uses .private.log.
        try:
            private_json(self.control / "census-gap.private.log", detail)
            detail["private_capture"] = "saved"
        except (OSError, RuntimeError) as error:
            detail["private_capture"] = PUBLIC_ERROR_TYPES.get(type(error), "redacted")
        for key in ("retained", "observed", "parent"):
            sample = dict(detail[key])
            if "cmdline" in sample:
                # Only the bound executable's name and fixed harness verbs leave
                # the runner. Arbitrary positional values can contain credentials.
                executable = Path(retained.get("executable", "")).name
                sample["cmdline"] = [executable if index == 0 and Path(arg).name == executable else
                                     arg if arg in ("gateway", "init", "daemon", "--internal-local-llama-guard")
                                     else "<redacted>" for index, arg in enumerate(sample["cmdline"])]
            if "cgroup" in sample and sample["cgroup"] != self.binding["ControlGroup"]:
                sample["cgroup_sha256"] = hashlib.sha256(sample["cgroup"].encode()).hexdigest()
                sample["cgroup"] = "/" + "/".join(
                    part if re.fullmatch(r"[A-Za-z0-9_.@-]{1,64}\.(slice|scope|service|mount|socket)", part)
                    else "<name>" for part in sample["cgroup"].split("/")[1:])
            if key == "retained":
                sample.update(role=retained.get("role"), exe_sha256=retained.get("exe_sha256"))
            detail[key] = sample
        self.census_gap = detail

    def observe_once(self, require_runtime=True):
        if (self.metric("memory.max") != str(self.budget) or self.metric("memory.swap.max") != "0"
                or self.metric("pids.max") != "512"):
            raise RuntimeError("finite journey kernel limits changed")
        pids = [int(value) for value in bounded_text(self.group / "cgroup.procs", 8192).split()]
        if not pids or len(pids) > 512 or len(set(pids)) != len(pids):
            raise RuntimeError("finite journey process census differs")
        for pid in list(self.outside):
            try:
                membership = cgroup_membership(pid)
            except FileNotFoundError:
                # The direct owner can reap its browser between census ticks.
                # A missing leader alone is insufficient while siblings live.
                try:
                    fd = os.pidfd_open(pid, 0)
                except ProcessLookupError:
                    continue
                try:
                    if not pidfd_exited(fd):
                        raise RuntimeError("finite journey outside process identity is unavailable")
                finally:
                    os.close(fd)
                continue
            if membership == self.binding["ControlGroup"] or membership.startswith(self.binding["ControlGroup"] + "/"):
                raise RuntimeError("finite journey observer, holder or browser entered the unit")
        current = {}
        for pid in sorted(pids):
            retained = self.known.get(pid)
            try:
                identity = self._read_process_identity(pid, retained=retained)
            except FileNotFoundError:
                if pid in self.fds and pidfd_exited(self.fds[pid]):
                    continue
                try:
                    fd = os.pidfd_open(pid, 0)
                except ProcessLookupError:
                    continue
                try:
                    if pidfd_exited(fd):
                        continue
                finally:
                    os.close(fd)
                raise RuntimeError("finite journey live child identity is unavailable")
            if identity["uid"] != os.getuid():
                raise RuntimeError("finite journey child UID differs")
            if retained and not same_birth(retained, identity):
                raise RuntimeError("finite journey process identity changed")
            if pid not in self.fds:
                if len(self.fds) >= 512:
                    raise RuntimeError("finite journey observed process bound exceeded")
                try:
                    fd = os.pidfd_open(pid, 0)
                except ProcessLookupError:
                    continue
                try:
                    if pidfd_exited(fd):
                        os.close(fd)
                        continue
                    try:
                        rebound = self._read_process_identity(pid, retained=identity)
                    except FileNotFoundError:
                        if pidfd_exited(fd):
                            os.close(fd)
                            continue
                        raise
                    if not same_process(identity, rebound):
                        raise RuntimeError("finite journey process changed during pidfd binding")
                except BaseException:
                    os.close(fd)
                    raise
                self.fds[pid] = fd
            elif pidfd_exited(self.fds[pid]):
                # A reused PID cannot become another owned process under this FD.
                continue
            try:
                membership = cgroup_membership(pid)
                command = bounded_text(Path("/proc") / str(pid) / "cmdline", 8192).split("\0")
            except FileNotFoundError:
                if pidfd_exited(self.fds[pid]):
                    continue
                raise RuntimeError("finite journey live child observation is unavailable")
            if membership != self.binding["ControlGroup"]:
                raise RuntimeError("finite journey child escaped its finite unit")
            executable = Path(identity["executable"])
            native = any(executable.is_relative_to(self.data / name) for name in ("bin", "libexec"))
            if not native and (pid != int(self.binding["MainPID"]) or executable != Path(sys.executable).resolve()):
                raise RuntimeError("finite journey child executable is outside installed artifacts")
            if retained is None or not same_process(retained, identity):
                identity["exe_sha256"] = digest(Path(identity["executable"]))
                identity["role"] = ("runtime" if pid == self.pid else
                                    "helper" if pid == int(self.binding["MainPID"]) else
                                    "guard" if "--internal-local-llama-guard" in command else
                                    "model_provider" if executable == (self.data / "bin/model-provider").resolve() else
                                    "llama_server" if executable.name == "llama-server" else "other")
                self.known[pid] = identity
            self.known[pid]["census_sample"] = {
                "pid": pid, "ppid": identity["parent"], "start_ticks": identity["start_ticks"],
                "state": identity["state"], "cmdline": command, "cgroup": membership,
                "sampled_at": time.monotonic(),
            }
            current[pid] = self.known[pid]
        for pid, fd in self.fds.items():
            if pid not in current and not pidfd_exited(fd):
                try:
                    stat = bounded_text(Path("/proc") / str(pid) / "stat", 4096)
                    fields = stat[stat.rfind(")") + 2:].split()
                    # Exited children leave cgroup.procs before their parent
                    # reaps them. Bind state and birth to this one stat sample;
                    # keep the pidfd for the whole-unit exit check in finish().
                    if fields[0] == "Z" and int(fields[19]) == self.known.get(pid, {}).get("start_ticks"):
                        continue
                except (OSError, RuntimeError, ValueError, IndexError):
                    pass
                self.record_census_gap(pid, fd)
                raise RuntimeError("finite journey live child left its unit census")
        if require_runtime and self.pid not in current:
            raise RuntimeError("finite journey Runtime left its unit")
        memory = [self.metric(name) for name in ("memory.current", "memory.peak")]
        if any(not value.isdecimal() or int(value) > self.budget for value in memory):
            raise RuntimeError("finite journey memory exceeded its kernel boundary")
        if any(self.events().get(key, 0) != self.baseline_events.get(key, 0) for key in ("oom", "oom_kill")):
            raise RuntimeError("finite journey observed an OOM event")
        return current

    def engines(self, current):
        _, _, info, bundle = engine_paths(self.data)
        executable = str((bundle / info["binary_path"]).resolve())
        provider = str((self.data / "bin/model-provider").resolve())
        found = []
        for pid, row in current.items():
            guard = current.get(row["parent"])
            adapter = current.get(guard["parent"]) if guard else None
            if row["executable"] == executable and guard and adapter and guard.get("role") == "guard" and guard["executable"] == provider and adapter["executable"] == provider and adapter["parent"] == self.pid:
                found.append(pid)
        if len(found) > 1:
            raise RuntimeError("finite journey observed a second local engine")
        return found

    def action(self, request):
        if len(self.actions) >= 16 or set(request) != {"id", "action"} or type(request["id"]) is not int or request["id"] != self.last_action + 1:
            raise RuntimeError("finite journey stage binding differs")
        action = request["action"]
        if action not in ("engine_running", "engine_stopped", "idle_stopped", "crash_engine"):
            raise RuntimeError("finite journey stage is unsupported")
        deadline = time.monotonic() + (95 if action == "idle_stopped" else 20)
        began = time.monotonic()
        group_exit_pending = False
        while time.monotonic() < deadline:
            if self.stop.is_set():
                raise RuntimeError("finite journey engine stage interrupted")
            current = self.observe_once()
            engines = self.engines(current)
            group_exit_pending = False
            if action == "engine_running" and engines:
                pid = engines[0]
                self.engine = pid
                group = current[pid]["group"]
                self.engine_members = {member for member, row in current.items() if row["group"] == group}
                break
            if action == "crash_engine":
                if engines != [self.engine] or pidfd_exited(self.fds[self.engine]):
                    raise RuntimeError("finite journey selected engine is unavailable")
                signal.pidfd_send_signal(self.fds[self.engine], signal.SIGKILL)
                break
            if action in ("engine_stopped", "idle_stopped") and not engines:
                if (self.engine is None or self.engine not in self.engine_members
                        or any(pid not in self.fds for pid in self.engine_members)):
                    raise RuntimeError("finite journey engine group exit is unconfirmed")
                # Engine exit before the idle minimum remains a failure even
                # when its guard takes longer to exit. Parent-chain absence
                # alone does not prove the retained engine process has exited.
                if (action == "idle_stopped" and pidfd_exited(self.fds[self.engine])
                        and time.monotonic() - began < 50):
                    raise RuntimeError("finite journey idle engine closed early")
                group_exit_pending = any(not pidfd_exited(self.fds[pid]) for pid in self.engine_members)
                # An absent engine can precede whole-group exit. Keep observing
                # its retained handles within this action's existing deadline.
                if not group_exit_pending:
                    if action == "idle_stopped" and time.monotonic() - began < 50:
                        raise RuntimeError("finite journey idle engine closed early")
                    break
            self.stop.wait(.1)
        else:
            if group_exit_pending:
                raise RuntimeError("finite journey engine group exit is unconfirmed")
            raise RuntimeError("finite journey engine stage deadline")
        self.last_action = request["id"]
        self.actions.append({"action": action, "elapsed_seconds": round(time.monotonic() - began, 3),
                             "engine_pid": self.engine, "engine_start_ticks": self.known[self.engine]["start_ticks"]})
        private_json(self.control / "response.json", {"id": self.last_action, "status": "passed", "engine_start_ticks": self.known[self.engine]["start_ticks"], "engine_pid": self.engine})

    def runtime_exited(self):
        try:
            return self.pid in self.fds and pidfd_exited(self.fds[self.pid])
        except OSError:
            return None

    def observe(self):
        phase = "census"
        try:
            while not self.stop.is_set() and time.monotonic() - self.started < 1800:
                phase = "census"
                self.observe_once()
                path = self.control / "request.json"
                if path.exists():
                    phase = "stage_request"
                    request = private_json(path)
                    if request.get("id") != self.last_action:
                        if request.get("action") in ("engine_running", "engine_stopped", "idle_stopped", "crash_engine"):
                            phase = "stage_" + request["action"]
                        self.action(request)
                self.stop.wait(.1)
            if not self.stop.is_set():
                phase = "deadline"
                raise RuntimeError("finite journey observer deadline")
        except BaseException as error:
            # "census" with "Runtime left its unit" and runtime_exited true means
            # Runtime itself ended; other census messages name the failed check.
            self.failure = {**finite_observer_failure(phase, error, (self.home, self.data)),
                            "runtime_exited": self.runtime_exited()}
            self.error = "finite_resource_observation_failed"
            private_json(self.control / "response.json", {"id": self.last_action + 1, "status": "failed"})
            private_json(self.control / "stop.json", {"stop": True})

    def finish(self):
        runtime_exited = self.runtime_exited() if self.pid is not None else None
        self.stop.set()
        if self.thread:
            self.thread.join(timeout=3)
        record = {"limit_bytes": self.budget, "swap_limit_bytes": 0, "tasks_limit": 512,
                  "status": "failed", "cgroup_empty": False,
                  "observer_complete": self.thread is None or not self.thread.is_alive(),
                  "actions": self.actions, "outside_runtime_unit": True}
        if self.failure:
            record["observer_failure"] = self.failure
        if self.census_gap:
            record["census_gap"] = self.census_gap
        if runtime_exited:
            record["runtime_exited_before_cleanup"] = True
        phase = "unit_binding"
        try:
            if not self.launch_requested:
                return record
            current = self.show()
            if self.binding is None:
                # systemd-run may create its unit before an exec/startup fault.
                if not re.fullmatch("[0-9a-f]{32}", current.get("InvocationID", "")) or current.get("ControlGroup") != "/system.slice/" + self.unit:
                    return record
                self.binding = current
            if current.get("InvocationID") != self.binding["InvocationID"] or current.get("ControlGroup") != self.binding["ControlGroup"]:
                raise RuntimeError("finite journey unit identity changed before cleanup")
            try:
                phase = "observer_stop"
                if not record["observer_complete"]:
                    raise RuntimeError("finite journey observer did not stop before cleanup")
                phase = "runtime_reap"
                private_json(self.control / "stop.json", {"stop": True})
                deadline = time.monotonic() + 25
                while not (self.control / "runtime-stopped.json").exists() and time.monotonic() < deadline:
                    time.sleep(.1)
                reaped = private_json(self.control / "runtime-stopped.json") == {"reaped": True}
                if len(self.metric_fds) != 7 or self.baseline_events is None:
                    return record
                if not reaped:
                    raise RuntimeError("finite journey Runtime reap is unconfirmed")
                helper = int(self.binding["MainPID"])
                if self.known.get(helper, {}).get("role") != "helper" or helper not in self.fds:
                    raise RuntimeError("finite journey helper identity is unavailable")
                phase = "native_cleanup"
                # The helper remains alive while native children exit. Bind any
                # remaining child through the same census before signalling it.
                for action in (signal.SIGTERM, signal.SIGKILL):
                    current = self.observe_once(require_runtime=False)
                    native = {pid for pid in current if pid != helper}
                    if not native:
                        break
                    binding = self.show()
                    if any(binding.get(key) != self.binding[key] for key in ("InvocationID", "ControlGroup")):
                        raise RuntimeError("finite journey unit cleanup binding differs")
                    for pid in native:
                        if not pidfd_exited(self.fds[pid]):
                            try:
                                signal.pidfd_send_signal(self.fds[pid], action)
                            except ProcessLookupError:
                                if not pidfd_exited(self.fds[pid]):
                                    raise
                    deadline = time.monotonic() + (15 if action == signal.SIGTERM else 5)
                    while time.monotonic() < deadline:
                        if set(self.observe_once(require_runtime=False)) == {helper}:
                            break
                        time.sleep(.1)
                if (set(self.observe_once(require_runtime=False)) != {helper}
                        or any(not pidfd_exited(fd) for pid, fd in self.fds.items() if pid != helper)
                        or pidfd_exited(self.fds[helper])):
                    raise RuntimeError("finite journey native process exit is unconfirmed")
                phase = "kernel_snapshot"
                events = self.events()
                no_oom = all(events.get(key, 0) == self.baseline_events.get(key, 0) for key in ("oom", "oom_kill"))
                peak = int(self.metric("memory.peak"))
                if (self.metric("memory.max") != str(self.budget) or self.metric("memory.swap.max") != "0"
                        or self.metric("pids.max") != "512"):
                    raise RuntimeError("finite journey final kernel limits differ")
                record.update(memory_peak_bytes=peak, memory_events_before=self.baseline_events, memory_events_after=events,
                              runtime_reaped=reaped,
                              control_group=self.binding["ControlGroup"], native_membership_verified=True,
                              processes=[{key: row[key] for key in ("pid", "uid", "start_ticks", "exe_sha256", "role")} for row in self.known.values()],
                              actual_runtime_pid=self.pid, helper_main_pid=int(self.binding["MainPID"]))
                phase = "helper_release"
                private_json(self.control / "release.json", {"release": True})
                deadline = time.monotonic() + 5
                while not pidfd_exited(self.fds[helper]) and time.monotonic() < deadline:
                    time.sleep(.1)
                cleanup = all(pidfd_exited(fd) for fd in self.fds.values())
                binding = self.show()
                if (binding.get("InvocationID") != self.binding["InvocationID"]
                        or binding.get("ControlGroup") not in (self.binding["ControlGroup"], "")):
                    raise RuntimeError("finite journey unit identity changed after release")
                # An empty exited service can already have lost its cgroup and
                # metric files. Every observed whole process must also be gone.
                empty = not self.group.exists()
                if not empty and binding.get("ControlGroup") == self.binding["ControlGroup"]:
                    try:
                        empty = dict(row.split() for row in self.metric("cgroup.events").splitlines()).get("populated") == "0"
                    except OSError:
                        if self.group.exists():
                            raise
                        empty = True
                record.update(cgroup_empty=empty, whole_process_exit=cleanup)
            finally:
                # Stop only this bound unit. This also closes native descendants
                # if Runtime startup, UI, or the observer failed part way through.
                observed_phase, phase = phase, "unit_stop"
                binding = self.show()
                removed = (binding.get("ControlGroup") == "" and hasattr(self, "group") and not self.group.exists()
                           and all(pidfd_exited(fd) for fd in self.fds.values()))
                if (binding.get("InvocationID") != self.binding["InvocationID"]
                        or binding.get("ControlGroup") != self.binding["ControlGroup"] and not removed):
                    raise RuntimeError("finite journey unit was replaced before stop")
                self.command("systemctl", "stop", self.unit)
                phase = observed_phase
            if cleanup and empty and reaped and no_oom and peak <= self.budget and record["observer_complete"] and not self.error:
                record["status"] = "passed"
        except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError):
            record["status"] = "failed"
            record["failure_phase"] = phase
        finally:
            for fd in (*self.fds.values(), *self.metric_fds.values()):
                os.close(fd)
        return record


def finite_receipt_valid(row, gib):
    """One acceptance predicate for the uploaded finite-memory receipts."""
    if not isinstance(row, dict) or type(gib) is not int or gib not in (1, 4):
        return False
    finite = row.get("finite_memory", {})
    if not isinstance(finite, dict) or not isinstance(row.get("results"), dict):
        return False
    runtime, helper = finite.get("actual_runtime_pid"), finite.get("helper_main_pid")
    peak = finite.get("memory_peak_bytes")
    processes, actions = finite.get("processes"), finite.get("actions")
    group = finite.get("control_group")
    if (not isinstance(group, str) or not re.fullmatch(r"/system.slice/elastos-ci-model-[a-z0-9-]+\.service", group)
            or finite.get("native_membership_verified") is not True
            or any(type(value) is not int or value <= 0 for value in (runtime, helper, peak))
            or runtime == helper or not isinstance(processes, list) or not 2 <= len(processes) <= 512
            or not isinstance(actions, list) or len(actions) > 16):
        return False
    seen = {}
    for process in processes:
        if not isinstance(process, dict) or set(process) != {"pid", "uid", "start_ticks", "exe_sha256", "role"}:
            return False
        if (type(process["pid"]) is not int or process["pid"] <= 0 or process["pid"] in seen
                or type(process["uid"]) is not int or process["uid"] != os.getuid()
                or type(process["start_ticks"]) is not int or process["start_ticks"] <= 0
                or not isinstance(process["exe_sha256"], str) or not re.fullmatch("[0-9a-f]{64}", process["exe_sha256"])
                or process["role"] not in ("runtime", "helper", "guard", "model_provider", "llama_server", "other")):
            return False
        seen[process["pid"]] = process
    if (seen.get(runtime, {}).get("role") != "runtime" or seen.get(helper, {}).get("role") != "helper"
            or seen[runtime]["exe_sha256"] != row.get("installed_runtime_sha256")):
        return False
    installed_engine = row.get("installed_engine")
    if not isinstance(installed_engine, dict):
        return False
    for process in processes:
        role = process["role"]
        expected = (row.get("installed_model_provider_sha256") if role in ("guard", "model_provider") else
                    installed_engine.get("executable_sha256") if role == "llama_server" else process["exe_sha256"])
        if process["exe_sha256"] != expected:
            return False
    if (finite.get("status") != "passed" or type(finite.get("limit_bytes")) is not int or finite.get("limit_bytes") != gib * 1024 ** 3
            or type(finite.get("swap_limit_bytes")) is not int or finite.get("swap_limit_bytes") != 0 or finite.get("tasks_limit") != 512
            or not all(finite.get(key) is True for key in
                       ("cgroup_empty", "whole_process_exit", "runtime_reaped", "observer_complete", "outside_runtime_unit", "browser_closed"))
            or peak > gib * 1024 ** 3):
        return False
    before, after = finite.get("memory_events_before", {}), finite.get("memory_events_after", {})
    if not isinstance(before, dict) or not isinstance(after, dict) or any(type(value.get(key)) is not int or value[key] != 0 for value in (before, after) for key in ("oom", "oom_kill")):
        return False
    for action in actions:
        if not isinstance(action, dict) or set(action) != {"action", "elapsed_seconds", "engine_pid", "engine_start_ticks"}:
            return False
        if type(action["engine_pid"]) is not int or type(action["engine_start_ticks"]) is not int:
            return False
        engine = seen.get(action["engine_pid"], {})
        if (engine.get("role") != "llama_server" or engine.get("start_ticks") != action["engine_start_ticks"]
                or type(action["elapsed_seconds"]) not in (int, float) or not 0 <= action["elapsed_seconds"] <= 100):
            return False
    if gib == 1:
        return (row.get("results", {}).get("memory_refusal") == "passed"
                and row.get("results", {}).get("finite_home_recovery") == "passed"
                and actions == []
                and not any(value.get("role") in ("guard", "llama_server") for value in finite.get("processes", [])))
    return (all(row.get("results", {}).get(name) == "passed" for name in
                ("model_busy", "model_stop", "model_stop_recovery", "model_idle_release", "model_idle_recovery",
                 "model_engine_crash", "model_crash_recovery", "finite_home_recovery"))
            and [value.get("action") for value in finite.get("actions", [])] ==
                ["engine_running", "engine_stopped", "engine_running", "idle_stopped", "engine_running",
                 "engine_running", "crash_engine", "engine_stopped", "engine_running"])


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def disk_observation(data):
    usage = os.statvfs(data)
    return {"capacity_bytes": usage.f_blocks * usage.f_frsize,
            "available_bytes": usage.f_bavail * usage.f_frsize}


def require_disk_space(data, needed=0):
    usage = disk_observation(data)
    if usage["available_bytes"] - needed < DISK_RESERVE_BYTES:
        raise RuntimeError("installed journey requires a 2 GiB free disk reserve")
    return usage


def engine_paths(data):
    installation = json.loads((data / "receipts/source-home-installation.json").read_text())
    manifest = json.loads((data / "components.json").read_text())
    platform = installation["platform"]
    component = manifest["external"]["llama-server"]
    info = component["platforms"][platform]
    bundle = data / UPSTREAM["relative"](info["install_path"])
    return platform, component, info, bundle


def engine_receipt(data):
    platform, component, info, bundle = engine_paths(data)
    path = bundle / ".elastos-engine.json"
    if not path.is_file():
        raise RuntimeError("source Home requires SETUP_SOURCE_HOME_INSTALL_LLAMA_SERVER=1 before the model journey")
    receipt = json.loads(UPSTREAM["regular"](path).read_bytes())
    assert receipt["schema"] == "elastos.local-model-engine/v2"
    assert receipt["platform"] == platform and receipt["version"] == component["version"]
    assert receipt["archive_sha256"] == info["checksum"]
    entries = receipt["entries"]
    assert isinstance(entries, list) and 0 < len(entries) <= 1024
    names = set()
    for entry in entries:
        name = entry["path"] if entry["path"] == "_elastos_object.json" else UPSTREAM["relative"](entry["path"])
        assert entry["type"] == "file" and name not in names
        names.add(name)
        assert "sha256:" + digest(UPSTREAM["regular"](bundle / name)) == entry["sha256"]
    binary = UPSTREAM["relative"](info["binary_path"])
    assert binary in names and os.access(bundle / binary, os.X_OK)
    recipes = json.loads(Path("scripts/release-upstream-recipes.json").read_bytes())["recipes"]
    recipe, = [row for row in recipes if row["component"] == "llama-server" and row["platform"] == platform]
    assert recipe["install_path"] == info["install_path"] and recipe["binary_path"] == binary
    assert recipe["root"] == "llama-" + component["version"]
    provenance = json.loads(UPSTREAM["regular"](bundle / "PROVENANCE.json").read_bytes())
    recipe_sha = hashlib.sha256(UPSTREAM["canonical"](UPSTREAM["public_recipe"](recipe))).hexdigest()
    assert provenance["recipe_sha256"] == recipe_sha
    assert provenance["upstream"] == UPSTREAM["source_record"](recipe["source"])
    return {"scope": "preinstalled source prerequisite; Runtime Use verifies this engine",
            "signed_release_on_demand_acquisition": "separate acceptance proof",
            "platform": platform, "version": component["version"],
            "archive_sha256": receipt["archive_sha256"], "recipe_sha256": recipe_sha,
            "receipt_sha256": digest(path), "executable_sha256": digest(bundle / binary)}


def process_rows():
    # The owner defers group TERM during cleanup. Its bounded census and
    # service commands also need to survive that signal to verify ownership.
    output = subprocess.check_output(["ps", "-axo", "pid=,ppid=,lstart=,args="], text=True,
                                     timeout=5, start_new_session=True)
    rows = {}
    for line in output.splitlines():
        fields = line.strip().split(None, 7)
        if len(fields) == 8:
            rows[int(fields[0])] = {"ppid": int(fields[1]), "start": " ".join(fields[2:7]),
                                   "command": fields[7]}
    return rows


def owned_processes(rows, runtime_pid, data):
    owned = {}
    root_owned = rows.get(runtime_pid, {}).get("command", "").startswith(str(data / "bin/elastos"))
    for pid, row in rows.items():
        command = row["command"]
        path_owned = command.startswith(str(data / "bin") + "/") or command.startswith(str(data / "libexec") + "/")
        parent, visited = pid, set()
        while parent in rows and parent not in visited and parent != runtime_pid:
            visited.add(parent)
            parent = rows[parent]["ppid"]
        if not path_owned and (not root_owned or parent != runtime_pid):
            continue
        role = ("runtime" if pid == runtime_pid else
                "guard" if " --internal-local-llama-guard" in command else
                "model_provider" if command.startswith(str(data / "bin/model-provider")) else
                "llama_server" if "/llama-server" in command else "other")
        owned[pid] = dict(row, role=role)
    return owned


def process_counts(rows):
    return {role: sum(row["role"] == role for row in rows.values())
            for role in ("runtime", "model_provider", "guard", "llama_server", "other")}


def cleanup_runtime(child, data, allow_group=True):
    try:
        known = owned_processes(process_rows(), child.pid, data)
    except (OSError, ValueError, subprocess.SubprocessError):
        known = None
    before = process_counts(known or {})
    def signal_runtime_group(action):
        # poll() can reap an exited Runtime. Its former group id then needs the
        # same birth/command proof as every individual descendant before a signal.
        original = (known or {}).get(child.pid)
        if original is None or original["role"] != "runtime" or child.poll() is not None:
            return
        latest = process_rows().get(child.pid)
        if latest and latest["start"] == original["start"] and latest["command"] == original["command"]:
            try:
                if allow_group:
                    os.killpg(child.pid, action)
                else:
                    os.kill(child.pid, action)
            except ProcessLookupError:
                pass
    signal_runtime_group(signal.SIGTERM)
    try:
        child.wait(timeout=15)
    except subprocess.TimeoutExpired:
        signal_runtime_group(signal.SIGKILL)
        child.wait(timeout=5)
    if known is None:
        return {"status": "failed", "reason": "process census unavailable", "before": before}

    def survivors():
        rows = process_rows()
        current = owned_processes(rows, child.pid, data)
        # Keep observed children in scope after reparenting, with PID reuse checked.
        for pid, row in known.items():
            if pid in rows and rows[pid]["start"] == row["start"] and rows[pid]["command"] == row["command"]:
                current[pid] = dict(rows[pid], role=row["role"])
        known.update(current)
        return current

    remaining = survivors()
    for action in (signal.SIGTERM, signal.SIGKILL):
        if not remaining:
            break
        for pid, row in remaining.items():
            latest = process_rows().get(pid)
            if latest and latest["start"] == row["start"] and latest["command"] == row["command"]:
                try:
                    os.kill(pid, action)
                except ProcessLookupError:
                    pass
        deadline = time.monotonic() + 5
        while remaining and time.monotonic() < deadline:
            time.sleep(.1)
            remaining = survivors()
    return {"status": "passed" if not remaining else "failed",
            "before": before, "after": process_counts(remaining)}


def free_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def wait_healthy(child, address, label, stop=None, probe=None):
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline and not (stop and stop.is_set()):
        assert child.poll() is None, f"installed {label} exited before health" + failure_suffix(getattr(child, "failure", None))
        try:
            if probe:
                if probe() == 200:
                    return
                continue
            with urllib.request.urlopen(f"http://{address}/healthz", timeout=1) as response:
                if response.status == 200:
                    return
        except (OSError, subprocess.SubprocessError):
            time.sleep(0.25)
    raise RuntimeError(f"installed {label} health deadline")


def post_json(url, body, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, json.dumps(body).encode(), headers)
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.loads(response.read(1024 * 1024))


def serve_as_seed(data):
    """Make this data dir a seed: a node that serves publisher content (Runtime's Publisher artifacts root)."""
    path = data
    for part in ("ElastOS", "SystemServices", "Publisher", "artifacts"):
        path = path / part
        path.mkdir(mode=0o700, exist_ok=True)


def start_holder(home, data, consumer_data, consumer_environment):
    """Start the separate holder Home and name it as the consumer's one Carrier peer.

    The holder gateway starts its own Kubo with the pinned package before health.
    Production serves model packages from a seed, so the holder is one: an
    ordinary Home serves peers only files its people publish to their contacts.
    """
    environment = dict(os.environ, HOME=str(home), XDG_DATA_HOME=str(data.parent))
    serve_as_seed(data)
    installed, number = str(data / "bin/elastos"), free_port()
    with (home / "holder-runtime.private.log").open("wb") as log:
        child = subprocess.Popen([installed, "gateway", "--addr", f"127.0.0.1:{number}"], env=environment,
                                 stdout=log, stderr=log, start_new_session=True)
    try:
        wait_healthy(child, f"localhost:{number}", "holder Runtime")
        deadline = time.monotonic() + 30
        while not (data / "gateway-runtime-coords.json").is_file() and time.monotonic() < deadline:
            time.sleep(0.25)
        coords = json.loads((data / "gateway-runtime-coords.json").read_text())
        api = coords["api_url"].rstrip("/")
        token = post_json(api + "/api/auth/attach", {"secret": coords["attach_secret"], "scope": "shell"})["token"]
        ticket = post_json(api + "/api/provider/peer/get_ticket", {}, token)["data"]["ticket"]
        did = json.loads(subprocess.check_output([installed, "node", "info", "--json"], env=environment,
                                                 text=True, timeout=60))["did"]
        subprocess.run([str(consumer_data / "bin/elastos"), "node", "peer", "add", "--did", did, "--ticket", ticket, "--json"],
                       env=consumer_environment, stdout=subprocess.DEVNULL, check=True, timeout=60)
    except BaseException:
        cleanup_runtime(child, data)
        raise
    return child, {"holder_did": did, "consumer_holder_route": "operator peer store ticket"}


def consumer_root_block(data, cid):
    """Observe the package root in the consumer's Kubo blockstore after Get.

    Every piece read resolves its path through this root, and local reads are
    offline-only, so an absent root means every admitted byte came over Carrier.
    """
    blocks = data / "ipfs-repo/blocks"
    sharding = blocks / "SHARDING"
    # Runtime admits only Kubo's default flatfs layout: blocks/<next-to-last 2>/<base32 multihash>.data.
    if not sharding.is_file() or sharding.read_text().strip() != "/repo/flatfs/shard/v1/next-to-last/2":
        return "unobserved"
    encoded = cid[1:].upper()
    raw = base64.b32decode(encoded + "=" * (-len(encoded) % 8))
    if cid[0] != "b" or raw[:2] != b"\x01\x70":
        return "unobserved"
    key = base64.b32encode(raw[2:]).decode().rstrip("=")
    return "present" if (blocks / key[-3:-1] / f"{key}.data").exists() else "absent"


class RepairRuntime:
    """Own the installed Home and its one deliberate interrupted-Get restart."""
    def __init__(self, home, data, address, environment):
        self.home, self.data, self.address, self.environment = home, data, address, environment
        self.control = home / "repair-control"
        self.control.mkdir(mode=0o700)
        self.log = (home / "journey-runtime.private.log").open("wb")
        self.engine_fds = {}
        self.stop = threading.Event()
        self.launch_lock = threading.Lock()
        self.error = None
        self.failure = None
        try:
            self.launch()
            self.record = {"runtime_episodes": [self.identity()], "actions": []}
        except BaseException:
            if hasattr(self, "child"):
                cleanup_runtime(self.child, self.data)
            self.log.close()
            raise
        self.thread = threading.Thread(target=self.observe, daemon=True)
        self.thread.start()

    @property
    def pid(self):
        return self.child.pid

    def poll(self):
        return self.child.poll()

    def wait(self, timeout=None):
        return self.child.wait(timeout=timeout)

    def launch(self):
        with self.launch_lock:
            if self.stop.is_set():
                raise RuntimeError("repair journey owner is stopping")
            self.child = subprocess.Popen([str(self.data / "bin/elastos"), "gateway", "--addr", self.address],
                                          env=self.environment, stdout=self.log, stderr=self.log, start_new_session=True)
            return self.child

    def identity(self):
        row = linux_process_identity(self.child.pid)
        return {"pid": row["pid"], "start_ticks": row["start_ticks"], "exe_sha256": digest(Path(row["executable"]))}

    def engine_running(self):
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not self.stop.is_set():
            rows = owned_processes(process_rows(), self.pid, self.data)
            engines = [(pid, row) for pid, row in rows.items() if row["role"] == "llama_server"]
            if len(engines) == 1:
                pid, engine = engines[0]
                guard = rows.get(engine["ppid"])
                provider = rows.get(guard["ppid"]) if guard else None
                if not guard or guard["role"] != "guard" or not provider or provider["role"] != "model_provider" or provider["ppid"] != self.pid:
                    raise RuntimeError("repair journey requires the production guard chain")
                native, fds = [], {}
                try:
                    for member, role in ((pid, "llama_server"), (engine["ppid"], "guard"), (guard["ppid"], "model_provider")):
                        row = linux_process_identity(member)
                        if member != guard["ppid"]:
                            fds[member] = os.pidfd_open(member, 0)
                            if pidfd_exited(fds[member]) or not same_process(row, linux_process_identity(member)):
                                raise RuntimeError("repair journey native process changed during pidfd binding")
                        expected = digest(self.data / "bin/model-provider") if member != pid else engine_receipt(self.data)["executable_sha256"]
                        if digest(Path(row["executable"])) != expected or not same_process(row, linux_process_identity(member)):
                            raise RuntimeError("repair journey native artifact binding differs")
                        native.append({"role": role, "pid": member, "start_ticks": row["start_ticks"], "exe_sha256": expected})
                except BaseException:
                    for fd in fds.values():
                        os.close(fd)
                    raise
                self.engine_fds = fds
                self.record["native_processes"] = native
                return {"engine_pid": pid, "engine_start_ticks": native[0]["start_ticks"], "production_guard": True}
            time.sleep(.05)
        raise RuntimeError("repair journey engine deadline")

    def engine_stopped(self):
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not self.stop.is_set():
            if self.engine_fds and all(pidfd_exited(fd) for fd in self.engine_fds.values()):
                for fd in self.engine_fds.values():
                    os.close(fd)
                self.engine_fds.clear()
                return {"whole_engine_exit": True, "runtime_unchanged": self.child.poll() is None and self.identity() == self.record["runtime_episodes"][0]}
            time.sleep(.05)
        raise RuntimeError("repair journey Stop closure deadline")

    def restart_get(self):
        weights = self.data / "model-preparation/stage/weights.gguf"
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline and not self.stop.is_set():
            try:
                size = weights.lstat().st_size
                if size >= 8 * 1024 ** 2:
                    break
            except FileNotFoundError:
                pass
            time.sleep(.02)
        else:
            raise RuntimeError("repair journey partial Get deadline")
        # Popen is the direct reap owner. Only this installed Runtime is killed.
        self.child.kill()
        self.child.wait(timeout=5)
        cleanup = cleanup_runtime(self.child, self.data)
        if cleanup["status"] != "passed":
            raise RuntimeError("repair journey interrupted Home cleanup failed")
        fd = os.open(weights, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as source:
            metadata = os.fstat(source.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_nlink != 1:
                raise RuntimeError("repair journey kept weights ownership differs")
            whole = metadata.st_size - metadata.st_size % 65536
            if not 0 < whole < 1117320736:
                raise RuntimeError("repair journey requires partial pinned Qwen weights")
            value = hashlib.sha256()
            remaining = whole
            while remaining:
                if self.stop.is_set():
                    raise RuntimeError("repair journey owner stopped during prefix binding")
                part = source.read(min(1024 ** 2, remaining))
                if not part:
                    raise RuntimeError("repair journey kept prefix changed")
                value.update(part)
                remaining -= len(part)
        self.kept = {"weights_bytes": whole, "weights_prefix_sha256": value.hexdigest(), "interrupted_process_cleanup": cleanup}
        self.launch()
        wait_healthy(self.child, self.address, "restarted Runtime", self.stop)
        self.record["runtime_episodes"].append(self.identity())
        if weights.lstat().st_size < whole:
            raise RuntimeError("repair journey restart lost its kept prefix")
        return {**self.kept, "home_restarted": True}

    def observe(self):
        previous, phase = 0, "control_request"
        try:
            while not self.stop.wait(.05):
                try:
                    request = private_json(self.control / "request.json")
                except FileNotFoundError:
                    continue
                if request.get("id") == previous:
                    continue
                if set(request) != {"id", "action"} or request["id"] != previous + 1 or len(self.record["actions"]) >= 4:
                    raise RuntimeError("repair journey control binding differs")
                action = request["action"]
                if action not in ("engine_running", "engine_stopped", "restart_get") or action in self.record["actions"]:
                    raise RuntimeError("repair journey control action differs")
                phase = "stage_" + action
                response = getattr(self, action)()
                phase = "control_request"
                previous = request["id"]
                self.record["actions"].append(action)
                private_json(self.control / "response.json", {"id": previous, "status": "passed", **response})
        except BaseException as error:
            self.failure = observer_failure(phase, error, (self.home, self.data))
            self.record["control_failure"] = self.failure
            self.error = "installed_model_repair_control_failed"
            private_json(self.control / "response.json", {"id": previous + 1, "status": "failed"})

    def finish(self):
        self.stop.set()
        self.thread.join(timeout=125)
        for fd in self.engine_fds.values():
            os.close(fd)
        self.engine_fds.clear()
        with self.launch_lock:
            result = cleanup_runtime(self.child, self.data)
            self.log.close()
        if self.thread.is_alive() or self.error:
            result["status"] = "failed"
        self.record["process_cleanup"] = result
        return result

    def retry_receipt(self, ui, expected_sha):
        operation = ui["model_repair"]["retry_operation_id"]
        if not re.fullmatch("[0-9a-f]{64}", operation):
            raise RuntimeError("repair journey Retry binding differs")
        text = bounded_text(self.home / "journey-runtime.private.log", 16 * 1024 ** 2)
        text = re.sub(r"\x1b\[[0-9;]*m", "", text)
        rows = {}
        for message, fields in (("resumed", ("completed_bytes",)), ("remaining weights read", ("completed_bytes", "weights_offset"))):
            lines = [line for line in text.splitlines() if "private model preparation " + message in line and "operation_id=" + operation in line]
            if len(lines) != 1:
                raise RuntimeError("repair journey remaining fetch evidence is incomplete")
            rows[message] = {}
            for field in fields:
                value = re.search(r"\b" + field + r"=([0-9]+)\b", lines[0])
                if value is None:
                    raise RuntimeError("repair journey remaining fetch field is incomplete")
                rows[message][field] = int(value[1])
        if (rows["remaining weights read"]["weights_offset"] != self.kept["weights_bytes"]
                or rows["resumed"]["completed_bytes"] < self.kept["weights_bytes"]
                or rows["remaining weights read"]["completed_bytes"] != rows["resumed"]["completed_bytes"]):
            raise RuntimeError("repair journey Retry restarted its retained weights")
        state = json.loads(bounded_text(self.data / "model-preparation/state.json", 8 * 1024 ** 2))
        record = next(row for row in state["records"] if row["operation_id"] == operation)
        if record["state"] != "admitted" or not re.fullmatch("[0-9a-f]{64}", record["admission_id"]):
            raise RuntimeError("repair journey final admission binding differs")
        admitted = self.data / ("model-preparation/admitted-" + record["admission_id"]) / "weights.gguf"
        value = hashlib.sha256()
        with admitted.open("rb") as source:
            remaining = self.kept["weights_bytes"]
            while remaining:
                part = source.read(min(1024 ** 2, remaining))
                if not part:
                    raise RuntimeError("repair journey admitted prefix is incomplete")
                value.update(part)
                remaining -= len(part)
        if value.hexdigest() != self.kept["weights_prefix_sha256"] or digest(admitted) != expected_sha:
            raise RuntimeError("repair journey retained or final pinned weights differ")
        return {**self.kept, "operation_id": operation, "resumed_completed_bytes": rows["resumed"]["completed_bytes"],
                "first_remaining_weights_offset": rows["remaining weights read"]["weights_offset"],
                "remaining_weights_bytes": admitted.stat().st_size - self.kept["weights_bytes"],
                "admitted_weights_sha256": expected_sha, "retained_prefix_matches_admitted": True}


def run_home_browser(command, env, finite=None):
    # Only this owner stops the browser driver. An outer group cancellation
    # must leave the driver's asynchronous browser.close() time to finish.
    owner = None
    try:
        with message_termination(defer=True):
            owner = subprocess.Popen(command, env=env, start_new_session=True)
            if finite:
                finite.outside.append(owner.pid)
        if finite:
            deadline = time.monotonic() + 1500
            while owner.poll() is None and time.monotonic() < deadline and not finite.error:
                time.sleep(.1)
            if owner.poll() != 0 or finite.error:
                raise RuntimeError("finite installed UI journey failed" + failure_suffix(finite.failure))
        elif owner.wait():
            raise subprocess.CalledProcessError(owner.returncode, command)
    finally:
        with message_termination(defer=True):
            if owner is not None:
                if owner.poll() is None:
                    stop_journey_groups([owner], 5)
                if finite:
                    finite.outside.remove(owner.pid)


def run(home, data, evidence, model=True, carrier=False, memory_gib=0, repair=False):
    if (evidence / "home-journey.json").exists() or (evidence / "home-journey.json").is_symlink():
        raise RuntimeError("installed journey requires fresh UI evidence")
    preparation_started = time.monotonic()
    evidence.mkdir(parents=True, exist_ok=True)
    installed = data / "bin/elastos"
    receipt = json.loads((data / "receipts/source-home-installation.json").read_text())
    runtime_sha = digest(installed)
    candidate = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    # Inspect the installation receipt and the installed bytes before launch.
    source_tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], text=True).strip()
    assert candidate == receipt["source"]["commit"] and source_tree == receipt["source"]["tree"]
    assert receipt["source"]["clean"] is True and receipt["runtime"]["parity"] is True
    assert runtime_sha == receipt["runtime"]["installed_sha256"].removeprefix("sha256:")
    assert receipt["runtime"]["built_sha256"] == receipt["runtime"]["installed_sha256"]
    assert "sha256:" + digest(data / "components.json") == receipt["components_sha256"]
    manifest = json.loads((data / "components.json").read_text())
    provider_sha = digest(data / "bin/model-provider")
    assert "sha256:" + provider_sha == manifest["external"]["model-provider"]["platforms"][receipt["platform"]]["checksum"]
    record = {"candidate": candidate, "source_tree": source_tree,
              "installed_runtime_sha256": runtime_sha, "installation_receipt_sha256": digest(data / "receipts/source-home-installation.json"),
              "installed_model_provider_sha256": provider_sha,
              "source_components_sha256": digest(data / "components.json"), "results": {}}
    if model:
        record["installed_engine"] = engine_receipt(data)
    else:
        _, _, _, bundle = engine_paths(data)
        absent_paths = (data / "bin/llama-server", bundle, data / "capsules/llama-server")
        assert all(not path.exists() and not path.is_symlink() for path in absent_paths)
        record["engine_absent"] = True
        record["engine_absent_after_ui"] = False
    record["disk_before"] = disk_observation(data)
    (evidence / "installed-journeys.json").write_text(json.dumps(record, indent=2) + "\n")
    require_disk_space(data)
    environment = dict(os.environ, HOME=str(home), XDG_DATA_HOME=str(data.parent),
                       ELASTOS_MODEL_TIMING_DIAGNOSTICS="1")
    inputs = Path(os.environ.get("CI_MODEL_INPUTS", str(home / "model-inputs/inputs")))
    # Package, its Kubo blocks and the admitted model cache can each own a copy.
    needed = 3 * sum(path.stat().st_size for path in inputs.iterdir() if path.is_file())
    if repair:
        needed += 3 * sum(path.stat().st_size for path in (inputs.parent / "qwen-inputs").iterdir() if path.is_file())
    require_disk_space(data, needed)
    holder = holder_data = None
    package_data = data
    if carrier:
        # Only a separate holder Home's Kubo holds the package. The consumer knows the
        # holder as one Carrier peer, so its Get reads every piece over Carrier.
        holder_home = home.parent / f"{home.name}-holder"
        holder_data = package_data = fresh_fixture(home, data, holder_home, include_engine=False)
        for owner in (holder_data, data):
            with (owner / "config.toml").open("a") as config:
                config.write(f'carrier_bind_addr = "127.0.0.1:{free_port(socket.SOCK_DGRAM)}"\n')
    subprocess.run(["node", "scripts/ci-model-package.mjs", str(package_data), str(data), str(inputs), str(evidence), *(["--model-repair"] if repair else [])],
                   env=environment, check=True)
    record["fixture_package_receipt_sha256"] = digest(evidence / "package.json")
    record["fixture_components_sha256"] = digest(data / "components.json")
    cid = json.loads((evidence / "package.json").read_text())["cid"]
    require_disk_space(data)
    prior = owned_processes(process_rows(), -1, data)
    record["processes_before_launch"] = process_counts(prior)
    if prior:
        raise RuntimeError("installed journey fixture already owns running processes")
    if carrier:
        assert not (data / "ipfs-repo").exists() and not (data / "ipfs-repo").is_symlink(), "consumer Home starts without the package"
        holder, record["package_holder"] = start_holder(holder_home, holder_data, data, environment)
    number = free_port()
    address = f"localhost:{number}"
    started = time.monotonic()
    record["fixture_preparation_seconds"] = round(started - preparation_started, 2)
    # Runtime logs stay private in the isolated Home; upload receipts/screenshots only.
    finite = None
    repair_runtime = None
    log = None
    try:
        if repair:
            repair_runtime = RepairRuntime(home, data, f"127.0.0.1:{number}", environment)
            child = repair_runtime
        elif memory_gib:
            finite = FiniteRuntime(home, data, f"127.0.0.1:{number}", environment, memory_gib)
            if holder:
                finite.outside.append(holder.pid)
            child = finite.start()
        else:
            log = (home / "journey-runtime.private.log").open("wb")
            child = subprocess.Popen([str(installed), "gateway", "--addr", f"127.0.0.1:{number}"], env=environment, stdout=log, stderr=log, start_new_session=True)
    except BaseException:
        if finite:
            record["finite_memory"] = finite.finish()
            record["process_cleanup"] = {"status": record["finite_memory"]["status"]}
            record["results"]["finite_memory_boundary"] = record["finite_memory"]["status"]
            (evidence / "installed-journeys.json").write_text(json.dumps(record, indent=2) + "\n")
        if holder:
            cleanup_runtime(holder, holder_data)
        raise
    try:
        wait_healthy(child, address, "Runtime")
        command = ["node", "scripts/ci-installed-home-journey.mjs", f"http://{address}", str(evidence), str(data)]
        if finite:
            command += ["--memory-refusal" if memory_gib == 1 else "--resource-lifecycle", str(finite.control)]
        elif repair:
            command += ["--model-repair", str(repair_runtime.control)]
        if model:
            observer = TIMING["ModelTimingObserver"](child, data, started)
            try:
                with observer:
                    run_home_browser(command, env=environment, finite=finite)
            finally:
                record["model_timing"] = observer.receipt()
        else:
            run_home_browser([*command, "--home-only"], env=environment)
        ui = json.loads((evidence / "home-journey.json").read_text())
        record["results"].update(ui["results"])
        if repair:
            fixture = json.loads((evidence / "package.json").read_text())
            record["model_repair"] = {**ui["model_repair"], **repair_runtime.record,
                                      "retry": repair_runtime.retry_receipt(ui, fixture["models"][1]["model_sha256"])}
            record["results"]["model_remaining_fetch"] = "passed"
        if not model:
            assert ui.get("dispatch_unavailable_reason") == "source_engine_required"
            record["dispatch_unavailable_reason"] = "source_engine_required"
            assert record["results"].get("engine_absent_refusal") == "passed"
            record["engine_absent_after_ui"] = all(not path.exists() and not path.is_symlink() for path in absent_paths)
            assert record["engine_absent_after_ui"]
            assert record["results"]["home_screenshots"] == "passed"
            record["results"]["engine_absent_home"] = "passed"
    finally:
        # A sibling can fail while this Home is already stopping. Finish the
        # receipt and both cleanups, then propagate cancellation to the runner.
        with message_termination(defer=True):
            try:
                observer_complete = not model or record.get("model_timing", {}).get("observer_complete") is True
                if repair_runtime:
                    record["process_cleanup"] = repair_runtime.finish()
                    record.setdefault("model_repair", {}).update(repair_runtime.record)
                elif finite:
                    record["finite_memory"] = finite.finish()
                    try:
                        record["finite_memory"]["browser_closed"] = private_json(finite.control / "browser-stopped.json") == {"closed": True}
                    except (OSError, ValueError, RuntimeError):
                        record["finite_memory"]["browser_closed"] = False
                    if not record["finite_memory"]["browser_closed"]:
                        record["finite_memory"]["status"] = "failed"
                    record["process_cleanup"] = {"status": record["finite_memory"]["status"],
                                                 "before": {role: sum(row["role"] == role for row in finite.known.values())
                                                            for role in ("runtime", "model_provider", "guard", "llama_server", "other")}}
                    if record["finite_memory"].get("cgroup_empty") and record["finite_memory"].get("whole_process_exit"):
                        record["process_cleanup"]["after"] = {role: 0 for role in ("runtime", "model_provider", "guard", "llama_server", "other")}
                    record["results"]["finite_memory_boundary"] = record["finite_memory"]["status"]
                else:
                    record["process_cleanup"] = cleanup_runtime(child, data, allow_group=observer_complete)
            except (OSError, ValueError, subprocess.SubprocessError):
                record["process_cleanup"] = {"status": "failed", "reason": "process census unavailable"}
            finally:
                if holder:
                    try:
                        holder_cleanup = cleanup_runtime(holder, holder_data)
                    except (OSError, ValueError, subprocess.SubprocessError):
                        holder_cleanup = {"status": "failed", "reason": "process census unavailable"}
                if log:
                    log.close()
                if model:
                    timing = record.setdefault("model_timing", {})
                    timing["provider_stages"] = TIMING["stage_timings"](home / "journey-runtime.private.log")
                    timing["acknowledgements"] = TIMING["acknowledgement_timings"](home / "journey-runtime.private.log")
                    timing["durations"] = (TIMING["run_metrics"](timing["provider_stages"], timing["acknowledgements"])
                                           if sys.platform == "darwin" else
                                           {"status": "unavailable_with_confined_provider_stderr"})
                    record["results"]["model_timing_observer"] = "passed" if timing.get("observer_complete") is True else "failed"
            if holder:
                record["process_cleanup"]["holder"] = holder_cleanup
                if holder_cleanup["status"] != "passed":
                    record["process_cleanup"]["status"] = "failed"
            record["results"]["process_cleanup"] = record["process_cleanup"]["status"]
            record["disk_after"] = disk_observation(data)
            record["results"]["disk_reserve"] = ("passed" if record["disk_after"]["available_bytes"] >= DISK_RESERVE_BYTES else "failed")
            record["elapsed_seconds"] = round(time.monotonic() - started, 2)
            if (evidence / "home-journey.json").exists():
                ui = json.loads((evidence / "home-journey.json").read_text())
                record["results"].update(ui["results"])
            if carrier:
                admitted = record["results"].get("model_package_admission" if model else "engine_absent_refusal") == "passed"
                record["consumer_package_root_block"] = consumer_root_block(data, cid)
                record["results"]["carrier_get"] = ("passed" if admitted and record["consumer_package_root_block"] == "absent"
                                                    else "failed")
            if not model:
                record["results"]["engine_absent_refusal"] = (
                    "passed" if record.get("dispatch_unavailable_reason") == "source_engine_required"
                    and record["engine_absent_after_ui"] and record["results"].get("engine_absent_refusal") == "passed"
                    and record["process_cleanup"].get("before", {}).get("llama_server") == 0
                    else "failed")
                record["results"]["engine_absent_home"] = "passed" if record["engine_absent_after_ui"] else "failed"
            (evidence / "installed-journeys.json").write_text(json.dumps(record, indent=2) + "\n")

    if record["process_cleanup"]["status"] != "passed":
        raise RuntimeError("installed journey left owned processes running")
    if not model and record["results"]["engine_absent_refusal"] != "passed":
        raise RuntimeError("installed engine-absence refusal proof is incomplete")
    if carrier and record["results"]["carrier_get"] != "passed":
        raise RuntimeError("installed Get did not prove Carrier-only package delivery")
    if model and record["results"]["model_timing_observer"] != "passed":
        raise RuntimeError("installed timing observer did not stop")
    if memory_gib and not finite_receipt_valid(record, memory_gib):
        raise RuntimeError("installed finite-memory journey proof is incomplete")
    if repair and any(record["results"].get(name) != "passed" for name in ("model_stop_get_different", "model_interrupted_get_retry", "model_remaining_fetch")):
        raise RuntimeError("installed model repair journey proof is incomplete")
    require_disk_space(data)
    if model and sys.platform == "darwin" and record["model_timing"]["durations"]["status"] != "complete":
        raise RuntimeError("installed reply timing evidence is incomplete")


def fresh_fixture(home, data, destination, include_engine=True):
    """Copy installed code and receipts; each run owns all mutable Home state."""
    _, _, _, engine_bundle = engine_paths(data)
    excluded = set() if include_engine else {data / "bin/llama-server", engine_bundle, data / "capsules/llama-server"}
    def ignore(directory, names):
        return [name for name in names if Path(directory) / name in excluded]
    immutable = ("bin", "capsules", "libexec", "receipts", "scripts")
    needed = sum(path.stat().st_size for name in immutable for path in (data / name).rglob("*")
                 if path.is_file() and not path.is_symlink() and not any(parent in excluded for parent in (path, *path.parents)))
    require_disk_space(data, needed)
    destination.mkdir(mode=0o700, parents=True, exist_ok=False)
    target = destination / data.relative_to(home)
    target.mkdir(mode=0o700, parents=True)
    for name in immutable:
        if (data / name).exists():
            shutil.copytree(data / name, target / name, symlinks=True, ignore=ignore)
    link = target / "bin/llama-server"
    if include_engine and link.is_symlink():
        _, _, info, _ = engine_paths(data)
        assert (data / "bin/llama-server").resolve() == engine_bundle / info["binary_path"]
        link.unlink()
        link.symlink_to(target / info["install_path"] / info["binary_path"])
    shutil.copy2(data / "components.json", target / "components.json")
    (target / "config.toml").write_text("dev_mode = true\ntrusted_keys = []\n")
    return target


def installed_message_identity(data, repo=None):
    """Use the same source/installed byte boundary as the other installed journeys."""
    receipt = json.loads((data / "receipts/source-home-installation.json").read_text())
    candidate = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True, cwd=repo).strip()
    tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], text=True, cwd=repo).strip()
    runtime = digest(data / "bin/elastos")
    assert receipt["source"]["commit"] == candidate and receipt["source"]["tree"] == tree
    assert receipt["source"]["clean"] is True and receipt["runtime"]["parity"] is True
    assert receipt["runtime"]["built_sha256"] == receipt["runtime"]["installed_sha256"] == "sha256:" + runtime
    assert receipt["components_sha256"] == "sha256:" + digest(data / "components.json")
    capsules = data / "receipts/source-home-capsules.json"
    assert receipt["source_home_capsule_metadata_receipt_sha256"] == "sha256:" + digest(capsules)
    manifest = json.loads((data / "components.json").read_text())
    for name in ("home", "home-gui", "people", "inbox", "chat-room"):
        entry = manifest["capsules"][name]
        installed = data / "capsules" / name
        assert "sha256:" + digest(installed / entry["entrypoint"]) == entry["entrypoint_sha256"]
        for asset in entry["browser_assets"]:
            assert "sha256:" + digest(installed / asset["path"]) == asset["sha256"]
    return {"candidate": candidate, "source_tree": tree, "installed_runtime_sha256": runtime,
            "source_components_sha256": digest(data / "components.json"),
            "installation_receipt_sha256": digest(data / "receipts/source-home-installation.json")}


class InstalledBuild(NamedTuple):
    """One installed source Home that fixtures are copied from."""
    name: str
    home: Path
    data: Path
    repo: Path
    identity: dict


def installed_build(name, home, data, repo="."):
    """Bind an installed Home to the checkout its installation receipt names."""
    home, data, repo = (Path(path).resolve() for path in (home, data, repo))
    return InstalledBuild(name, home, data, repo, installed_message_identity(data, repo))


class Owner(NamedTuple):
    """One running Home in an arrangement: a private copy of its build."""
    home: Path
    data: Path
    api: str
    carrier: str
    build: InstalledBuild


def remove_message_fixture(root):
    """Remove only this fresh, process-free fixture; never follow a root/parent link."""
    root = Path(os.path.abspath(root))
    for path in (root, *root.parents):
        assert stat.S_ISDIR(path.lstat().st_mode) and not path.is_symlink()
    assert not any(row["command"].startswith(str(root) + "/") for row in process_rows().values())
    shutil.rmtree(root)


# The 10-minute CI step reserves 360 s for work, 195 s for process cleanup of
# four Homes, and 30 s for disk/removal/receipt operations: 585 s, with 15 s
# runner margin.
class MessageDeadline(BaseException):
    """A phase deadline survives recoverable OS/network error handlers."""


@contextmanager
def message_timeout(seconds):
    def expired(_signum, _frame):
        raise MessageDeadline("two-Home phase deadline")
    started = time.monotonic()
    previous = signal.signal(signal.SIGALRM, expired)
    timer = signal.setitimer(signal.ITIMER_REAL, 0)
    signal.setitimer(signal.ITIMER_REAL, min(seconds, timer[0]) if timer[0] else seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
        if timer[0]:
            signal.setitimer(signal.ITIMER_REAL, max(.001, timer[0] - (time.monotonic() - started)), timer[1])


class MessageTermination(BaseException):
    """SIGTERM enters the same clean-up as Ctrl-C."""


@contextmanager
def message_termination(*, defer=False):
    pending = False
    def terminated(_signum, _frame):
        nonlocal pending
        if not defer:
            raise MessageTermination("installed journey received SIGTERM")
        pending = True
    previous = signal.signal(signal.SIGTERM, terminated)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)
    if pending:
        raise MessageTermination("installed journey received SIGTERM")


def remember_message_processes(child, known, marker=None):
    rows = {pid: row for pid, row in process_rows().items()
            if not row["command"].endswith(" <defunct>")}
    roots = {pid for pid, old in known.items() if pid in rows
             and all(rows[pid][key] == old[key] for key in ("start", "command"))}
    if not known and child.pid in rows and child.poll() is None:
        roots.add(child.pid)
    # Chromium has its own process group. Its unique fixture argument also
    # identifies it if Node exits before the next descendant census.
    if marker:
        roots.update(pid for pid, row in rows.items() if re.search(r"(?<!\S)" + re.escape(marker) + r"(?!\S)", row["command"]))
    for pid, row in rows.items():
        parent, visited = pid, set()
        while parent in rows and parent not in roots and parent not in visited:
            visited.add(parent)
            parent = rows[parent]["ppid"]
        if parent in roots:
            known[pid] = row
    return {pid: row for pid, row in known.items() if pid in rows
            and all(rows[pid][key] == row[key] for key in ("start", "command"))}


def stop_message_processes(child, known, marker=None, grace=5, killed=3):
    """Bounded TERM/KILL census, retaining detached children across reparenting."""
    remaining = remember_message_processes(child, known, marker)
    for action, seconds in ((signal.SIGTERM, grace), (signal.SIGKILL, killed)):
        current = process_rows()
        for pid, row in remaining.items():
            latest = current.get(pid)
            if latest and all(latest[key] == row[key] for key in ("start", "command")):
                try:
                    os.kill(pid, action)
                except ProcessLookupError:
                    pass
        end = time.monotonic() + seconds
        while remaining and time.monotonic() < end:
            child.poll()  # Reap our child before checking the census.
            time.sleep(min(1, max(0, end - time.monotonic())))
            remaining = remember_message_processes(child, known, marker)
        if not remaining:
            break
    assert not remaining, "two-Home observer process survived cleanup"


def finish_message_fixture(root, data, evidence, record, children, fixtures, stop, browser, known, started):
    """Attempt every cleanup and save the failure receipt before raising."""
    failures = []
    def attempt(label, action, seconds):
        try:
            with message_timeout(seconds):
                action()
            return True
        except BaseException as error:
            failures.append(observer_failure(label, error, [str(root)]))
            return False
    if browser:
        attempt("browser_cleanup", lambda: stop_message_processes(
            browser, known, "--two-home-fixture=" + str(root / "control")), 15)
    for name in list(children):
        child = children[name]
        if not attempt("stop_" + name, lambda: stop(name), 35):
            # A failed Runtime census/stop still gets an independent PID-bound
            # attempt, then the next Home is stopped regardless of its result.
            attempt("fallback_" + name, lambda: stop_message_processes(
                child, owned_processes(process_rows(), child.pid, fixtures[name].data)), 10)
    def remove_and_measure():
        attempt("disk_reserve", lambda: record.update(disk_after=require_disk_space(data)), 5)
        if attempt("fixture_removal", lambda: remove_message_fixture(root), 20):
            record["fixture_removed"] = True
    with message_timeout(30):
        remove_and_measure()
        if failures:
            record["cleanup_failures"] = failures
            record["status"] = "failed"
        record["elapsed_seconds"] = round(time.monotonic() - started, 2)
        (evidence / "installed-journeys.json").write_text(json.dumps(record, indent=2) + "\n")
    if failures:
        raise RuntimeError("two-Home cleanup failed; see installed journey receipt")


NODE = "community"  # the bootstrap role; every other role is a member Home
TICKET_MAX_LENGTH = 16384
MESSAGE_NETWORKS = {
    "same-host": {
        "environment": {"ELASTOS_CARRIER_NETWORK": "direct", "ELASTOS_CARRIER_MDNS": "0"},
        "bind_host": "127.0.0.1", "browser_host": "localhost", "ticket_transport": "Ip",
        "launches": {"community": 3, "a": 1, "b": 2, "c": 1},
    },
    "two-nat": {
        "environment": {"ELASTOS_CARRIER_NETWORK": "relay", "ELASTOS_CARRIER_MDNS": "0"},
        "bind_host": None, "browser_host": "localhost", "ticket_transport": "Relay",
        "launches": {"community": 3, "a": 1, "b": 2, "c": 1},
    },
    "forced-relay": {
        "environment": {"ELASTOS_CARRIER_NETWORK": "relay", "ELASTOS_CARRIER_MDNS": "0"},
        "bind_host": None, "browser_host": "localhost", "ticket_transport": "Relay",
        "launches": {"community": 3, "a": 1, "b": 2, "c": 1},
    },
    "relay-to-direct": {
        "environment": {"ELASTOS_CARRIER_NETWORK": "relay", "ELASTOS_CARRIER_MDNS": "0"},
        "bind_host": None, "browser_host": "localhost", "ticket_transport": "Relay",
        "launches": {"community": 3, "a": 1, "b": 2, "c": 1},
    },
}


class Transition(NamedTuple):
    """A control action and the Homes that must prove themselves after it."""
    name: str
    action: "str | None"  # None: the journey's own first launch
    homes: tuple


MESSAGE_TRANSITIONS = (
    Transition("start", None, (NODE, "a", "b")),
    Transition("node_restart", "restart_community", (NODE, "a", "b")),
    Transition("fresh_home", "start_c", (NODE, "a", "b", "c")),
    Transition("restart_b", "start_b", (NODE, "a", "b", "c")),
)


def message_endpoints_valid(homes, observations, arrangement, relay=None):
    settings = MESSAGE_NETWORKS.get(arrangement)
    if settings is None:
        return False
    addresses = {home.get("home"): home.get("carrier_bind_address", "") for home in homes}
    if set(addresses) != set(settings["launches"]):
        return False
    for address in addresses.values():
        host, _, port = address.rpartition(":")
        expected = settings["bind_host"] or {"community": "203.0.113.1", "a": "10.0.1.2", "b": "10.0.2.2", "c": "10.0.2.2"}[
            next(name for name, value in addresses.items() if value == address)]
        if host != expected or not port.isdecimal() or not 0 < int(port) < 65536:
            return False
    counts = dict.fromkeys(settings["launches"], 0)
    for observation in observations:
        name = observation.get("home")
        if name not in addresses:
            return False
        observed = observation.get("ticket_addresses", [])
        if arrangement == "same-host":
            if observed != [{settings["ticket_transport"]: addresses[name]}]:
                return False
        elif not relay or not observed or not any(addr.get("Relay") == relay for addr in observed):
            return False
        counts[name] += 1
    return counts == settings["launches"]


def carrier_ticket(owner, topology=None, name=None):
    """The Home's own Carrier Provider ticket, read through that Home's own
    attach secret. The secret and the token stay inside this call."""
    coordinates = json.loads(bounded_text(owner.data / "gateway-runtime-coords.json"))
    api = coordinates["api_url"].rstrip("/")
    post = (lambda url, body, token=None: topology.http_json(name, url, body, token)) if topology else post_json
    token = post(api + "/api/auth/attach", {"secret": coordinates["attach_secret"], "scope": "shell"})["token"]
    ticket = post(api + "/api/provider/peer/get_ticket", {}, token)["data"]["ticket"]
    assert 0 < len(ticket) <= TICKET_MAX_LENGTH
    return ticket


def transition_homes(transition, children, observe):
    """Liveness comes from each owned process itself. The Carrier observation
    comes from the Home's own Provider, which answers once the Home is healthy,
    so only a live Home is asked and no poll is needed."""
    alive = {name: name in children and children[name].poll() is None for name in transition.homes}
    return {name: {"alive": alive[name], "carrier_ticket_length": observe(name) if alive[name] else None}
            for name in transition.homes}


def transition_evidence_valid(row):
    """After every transition each Home runs and its own Carrier Provider
    answers, every member read every other member's fresh post, and one direct
    message arrived, each with its exact text."""
    fresh = []
    for transition in MESSAGE_TRANSITIONS:
        evidence = row.get("transitions", {}).get(transition.name, {})
        homes = evidence.get("homes", {})
        if set(homes) != set(transition.homes) or not all(
                home.get("alive") is True and type(home.get("carrier_ticket_length")) is int
                and 0 < home["carrier_ticket_length"] <= TICKET_MAX_LENGTH
                for home in homes.values()):
            return False
        posts, direct = evidence.get("community", []), evidence.get("direct", {})
        pairs = {(post.get("from"), post.get("to")) for post in posts}
        members = [name for name in transition.homes if name != NODE]
        if pairs != set(itertools.permutations(members, 2)) or (direct.get("from"), direct.get("to")) not in pairs:
            return False
        if not all(isinstance(item.get("sent"), str) and item["sent"] and item.get("received") == item["sent"]
                   for item in (*posts, direct)):
            return False
        texts = {post["from"]: post["sent"] for post in posts}
        if any(post["sent"] != texts[post["from"]] for post in posts):
            return False
        reverse = evidence.get("reverse", {})
        if not isinstance(reverse.get("sent"), str) or not reverse["sent"] or reverse.get("received") != reverse["sent"]:
            return False
        fresh += [*texts.values(), direct["sent"], reverse["sent"]]
    return len(set(fresh)) == len(fresh)


def two_home_receipt_valid(row, identity, network_arrangement="same-host", node_identity=None):
    """``identity`` is the Home build; the node build is the same one unless named."""
    node_identity = node_identity or identity
    if row.get("network_arrangement") != network_arrangement or network_arrangement not in MESSAGE_NETWORKS:
        return False
    if any(row.get(key) != value for key, value in identity.items()) or row.get("node_identity") != node_identity:
        return False
    launches = MESSAGE_NETWORKS[network_arrangement]["launches"]
    homes = row.get("homes", [])
    cleanup = row.get("process_cleanup", [])
    return (row.get("status") == "passed" and "failure" not in row and "browser_failure" not in row
            and row.get("fixture_removed") is True and len(homes) == len(launches)
            and {home.get("home") for home in homes} == set(launches)
            and all(home.get("installed_runtime_sha256") == (node_identity if home.get("home") == NODE else identity)[
                "installed_runtime_sha256"] for home in homes)
            and len(cleanup) == sum(launches.values())
            and all(item.get("status") == "passed" and item.get("after")
                    and sum(item["after"].values()) == 0 for item in cleanup)
            and row.get("browser_cross_home_http_requests") == 0
            and message_endpoints_valid(homes, row.get("direct_endpoint_observations", []), network_arrangement, row.get("meeting_point", {}).get("origin"))
            and all(row.get("results", {}).get(name) == "passed" for name in (
                "community_post", "direct_received", "sender_delivered", "offline_pending", "restart_delivery"))
            and all(row.get("negative_controls", {}).get(name, {}).get("assertion_rejected") is True
                    for name in ("sender_delivered",))
            and row["negative_controls"]["sender_delivered"].get("api_state") == "pending"
            and row["negative_controls"]["sender_delivered"].get("ui_detail") == "Sending"
            and (network_arrangement != "relay-to-direct" or set(row.get("promotion_candidates", {})) == {"a", "b"})
            and (network_arrangement != "relay-to-direct" or all(
                observation.get("endpoint_id") == row.get("promotion_candidates", {}).get(observation.get("home"))
                for observation in row.get("direct_endpoint_observations", []) if observation.get("home") in ("a", "b")))
            and (network_arrangement == "same-host" or
                 bool(row.get("route_observations")) and
                 all(route in {"direct", "relay"} for route in row["route_observations"]) and
                 (network_arrangement != "forced-relay" or set(row["route_observations"]) == {"relay"}) and
                 (network_arrangement != "relay-to-direct" or row["route_observations"][0] == "relay" and "direct" in row["route_observations"][1:]))
            and (network_arrangement != "two-nat" or row.get("discovery_packets", 0) > 0)
            and (network_arrangement != "two-nat" or row.get("automatic_direct") is True)
            and (network_arrangement == "same-host" or (
                row.get("all_carrier_paths_blocked") is True and
                row.get("results", {}).get("visible_failure") == "passed" and
                row.get("delivery_warning_count") in (1, 2) and
                row.get("visible_failure", {}).get("reason") == "peer_unreachable" and
                row.get("visible_failure", {}).get("ui_detail") == "Unconfirmed" and
                row.get("visible_failure", {}).get("retry_same_message") is True and
                row.get("visible_failure", {}).get("b_alive") is True and
                row.get("visible_failure", {}).get("b_health") == 200 and
                row.get("visible_failure", {}).get("dropped_packets", 0) > 0 and
                row.get("results", {}).get("network_recovery") == "passed" and
                0 < row.get("visible_failure", {}).get("elapsed_ms", 0) < 110000))
            and transition_evidence_valid(row))


def observe_delivery_warnings(path, interval, blocking):
    """Measure warnings only while this journey blocks the Carrier paths."""
    log = bounded_text(path, 4 * 1024 * 1024)
    if blocking:
        interval["start"] = len(log)
    else:
        interval["delivery_warning_count"] = len(re.findall(
            r'direct delivery is unconfirmed; Home will retry', log[interval["start"]:]))


@message_termination()
def two_home_messages(home_build, evidence, network="same-host", fixture_root=None, node_build=None):
    """Installed Community and Direct journey. Topology belongs to setup, not assertions.

    The Community node runs ``node_build`` and every other Home runs
    ``home_build``; one build serves both unless a mixed-version run names two.
    """
    if network not in MESSAGE_NETWORKS:
        raise RuntimeError("unsupported two-Home network arrangement")
    settings = MESSAGE_NETWORKS[network]
    node_build = node_build or home_build
    data = home_build.data
    evidence.mkdir(parents=True, exist_ok=False)
    root = fixture_root or home_build.home.parent / "two-home-message-fixture"
    # Fresh immutable copies; source fixtures never copy identity or user data.
    require_disk_space(data)
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    control = root / "control"
    control.mkdir(mode=0o700)
    record = dict(home_build.identity, node_identity=node_build.identity, network_arrangement=network, results={},
                  homes=[], negative_controls={}, direct_endpoint_observations=[], transitions={})
    children, fixtures, browser = {}, {}, None
    browser_processes = {}
    topology, relay_url, relay_identity = None, None, None
    cleanup = []
    started = time.monotonic()
    # Explicit environment excludes ambient relay, public-network and provider overrides.
    def environment(owner):
        selection = dict(settings["environment"])
        compiled = topology and os.environ.get("ELASTOS_RELAY_FIXTURE_RELEASE") == "1"
        if compiled:
            selection.pop("ELASTOS_CARRIER_NETWORK")
        return {"PATH": os.environ["PATH"], "HOME": str(owner.home), "XDG_DATA_HOME": str(owner.data.parent),
                **selection, "ELASTOS_QUIET_RUNTIME_NOTICES": "1",
                "RUST_LOG": "warn,elastos_carrier_path=debug",
                **({"ELASTOS_RELAY_URL": relay_url, "ELASTOS_RELAY_SPKI_SHA256": relay_identity} if relay_url and not compiled else {})}
    def launch(name):
        assert name not in children, "Home already has an owned Runtime"
        owner = fixtures[name]
        with (owner.home / "runtime.private.log").open("ab") as log:
            child = subprocess.Popen([*(topology.prefix(name) if topology else []), str(owner.data / "bin/elastos"), "gateway", "--addr", owner.api],
                                     env=environment(owner), stdout=log, stderr=log, start_new_session=True)
        children[name] = child
        probe = (lambda: topology.http_json(name, f"http://{owner.api}/healthz", health=True)) if topology else None
        wait_healthy(child, owner.api, "two-Home " + name, probe=probe)
        ticket = carrier_ticket(owner, topology, name)
        decoded = json.loads(base64.b32decode(ticket.upper() + "=" * (-len(ticket) % 8)))
        endpoints = decoded["endpoints"]
        assert len(endpoints) == 1, "fixture ticket must describe one installed Home"
        if name in record.get("promotion_candidates", {}):
            assert endpoints[0]["id"] == record["promotion_candidates"][name], "operator hint identity differs from the actual Home"
        observed = endpoints[0]["addrs"]
        if topology:
            assert any(addr.get("Relay") == relay_url for addr in observed), "ticket lacks the real fixture relay"
        else:
            assert observed == [{settings["ticket_transport"]: owner.carrier}], "ticket differs from configured Carrier address"
        record["direct_endpoint_observations"].append({"home": name, "ticket_addresses": observed, "endpoint_id": endpoints[0]["id"]})
    def seed_promotion_routes():
        # A mapping-availability fixture, not a second discovery system. Seed
        # operator-owned direct candidates while UDP is still blocked; the live
        # connection must first use relay and later select the opened path.
        identities = {}
        for name in ("a", "b"):
            owner = fixtures[name]
            result = subprocess.run([str(owner.data / "bin/elastos"), "identity", "show"],
                env=environment(owner), check=True, capture_output=True, text=True, timeout=30)
            did = next(line.split(":", 1)[1].strip() for line in result.stdout.splitlines() if line.startswith("DID:"))
            assert did.startswith("did:key:z") and len(did) < 128
            alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
            number = 0
            for character in did[9:]:
                number = number * 58 + alphabet.index(character)
            decoded = number.to_bytes((number.bit_length() + 7) // 8, "big")
            assert decoded[:2] == bytes([0xed, 1]) and len(decoded) == 34
            identities[name] = (did, decoded[2:].hex())
        for name, peer in (("a", "b"), ("b", "a")):
            did, endpoint = identities[peer]
            port = fixtures[peer].carrier.rsplit(":", 1)[1]
            encoded = {"topic":None, "endpoints":[{"id":endpoint, "addrs":[
                {"Ip":topology.router_ips[peer] + ":" + port}, {"Relay":relay_url}]}]}
            ticket = base64.b32encode(json.dumps(encoded).encode()).decode().rstrip("=").lower()
            owner = fixtures[name]
            subprocess.run([str(owner.data / "bin/elastos"), "node", "peer", "add", "--did", did,
                "--ticket", ticket, "--json"], env=environment(owner), check=True,
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=30)
        record["promotion_candidates"] = {name: endpoint for name, (_, endpoint) in identities.items()}

    def promote():
        topology.promote({name: (owner.home, owner.data, owner.api, owner.carrier) for name, owner in fixtures.items()})
        record["promotion_setup"] = "opened UDP NAT mappings for existing local operator route hints"

    def stop(name):
        child = children[name]
        with message_timeout(35):
            row = cleanup_runtime(child, fixtures[name].data, allow_group=False)
        cleanup.append(dict(row, home=name))
        assert row["status"] == "passed", "two-Home process cleanup failed"
        del children[name]
    def configure(*arguments):
        owner = fixtures[NODE]
        with (root / "configuration.private.log").open("ab") as log:
            subprocess.run([str(owner.data / "bin/elastos"), "collaboration-config", *map(str, arguments)],
                           env=environment(owner), stdout=log, stderr=log, check=True, timeout=60)
    def stage(name):
        build = node_build if name == NODE else home_build
        destination = root / name
        copied = fresh_fixture(build.home, build.data, destination, include_engine=False)
        assert installed_message_identity(copied, build.repo) == build.identity
        bind_host = topology.home_ips[name] if topology else settings["bind_host"]
        carrier_port = topology.free_port(name, socket.SOCK_DGRAM) if topology else free_port(socket.SOCK_DGRAM)
        carrier = f"{bind_host}:{carrier_port}"
        with (copied / "config.toml").open("a") as config:
            config.write(f'carrier_bind_addr = "{carrier}"\n')
            if topology and name == NODE:
                config.write('gateway_public_publisher_bootstrap = true\n')
                config.write(f'carrier_relay_bind_addr = "203.0.113.1:{urllib.parse.urlsplit(relay_url).port}"\n')
                config.write(f'carrier_relay_tls_cert = "{root / "relay.crt"}"\n')
                config.write(f'carrier_relay_tls_key = "{root / "relay.key"}"\n')
                config.write('carrier_relay_discovery_bind_addr = "203.0.113.1:7842"\n')
        api_port = topology.free_port(name, socket.SOCK_STREAM) if topology else free_port()
        fixtures[name] = Owner(destination, copied, f"127.0.0.1:{api_port}", carrier, build)
        record["homes"].append({"home": name, "installed_runtime_sha256": digest(copied / "bin/elastos"),
                                "carrier_bind_address": carrier})
    def admit(name):
        target = fixtures[name].data / "collaboration-network-v1.json"
        shutil.copy2(root / "network.json", target)
        target.chmod(0o600)
    def base(name):
        return f"http://{settings['browser_host']}:" + fixtures[name].api.rsplit(":", 1)[1]
    def prove(transition):
        homes = transition_homes(transition, children, lambda name: len(carrier_ticket(fixtures[name], topology, name)))
        record["transitions"].setdefault(transition.name, {})["homes"] = homes
        for name, home in homes.items():
            assert home["alive"], f"two-Home {name} is not running after {transition.name}"
            assert home["carrier_ticket_length"], \
                f"two-Home {name} Carrier Provider answered no ticket after {transition.name}"
    def require_running():
        for name, child in children.items():
            assert child.poll() is None, f"two-Home {name} exited during the journey"
    def restart_node():
        stop(NODE)
        launch(NODE)
    def start_fresh_home():
        stage("c")
        admit("c")
        launch("c")
        return {"base": base("c")}
    actions = {"stop_b": lambda: stop("b"), "start_b": lambda: launch("b"),
               "restart_community": restart_node, "start_c": start_fresh_home}
    def observe_blocked():
        assert topology and children["b"].poll() is None
        observation = {"b_alive": True, "b_health": topology.http_json("b", f"http://{fixtures['b'].api}/healthz", health=True), "dropped_packets": topology.blocked_packets()}
        assert observation["b_health"] == 200 and observation["dropped_packets"] > 0
        record["all_carrier_paths_blocked"] = True
        return {"observation": observation}
    warning_interval = {}
    def block_paths(blocking):
        observe_delivery_warnings(fixtures["a"].home / "runtime.private.log", warning_interval, blocking)
        topology.block_paths(blocking)
    actions.update(promote=promote, block_paths=lambda: block_paths(True),
                   unblock_paths=lambda: block_paths(False), observe_blocked=observe_blocked)
    start, *later = MESSAGE_TRANSITIONS
    entered = {transition.action: transition for transition in later}
    try:
        with message_timeout(900):
            if network != "same-host":
                topology = runpy.run_path(str(Path(__file__).with_name("ci-two-nat-network.py")))["MessageNetwork"](network)
                topology.home_ips["c"] = topology.home_ips["b"]
                topology.names["c"] = topology.names["b"]
                relay_url = os.environ.get("ELASTOS_RELAY_FIXTURE_URL", f"https://203.0.113.1:{free_port()}/")
                certificate, key = root / "relay.crt", root / "relay.key"
                if os.environ.get("ELASTOS_RELAY_FIXTURE_RELEASE") == "1":
                    shutil.copyfile(os.environ["ELASTOS_RELAY_FIXTURE_CERT"], certificate)
                    shutil.copyfile(os.environ["ELASTOS_RELAY_FIXTURE_KEY"], key)
                    record["relay_selection"] = "compiled_release_default"
                else:
                    subprocess.run(["openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-keyout", str(key),
                        "-out", str(certificate), "-days", "1", "-subj", "/CN=carrier-fixture", "-addext", "subjectAltName=IP:203.0.113.1"],
                        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=20)
                    record["relay_selection"] = "explicit_source"
                key.chmod(0o600)
                relay_identity = certificate_spki_sha256(certificate)
                record["meeting_point"] = {"origin": relay_url, "spki_sha256": [relay_identity]}
            for name in (NODE, "a", "b"):
                stage(name)
            if network == "relay-to-direct":
                seed_promotion_routes()
            launch(NODE)
            configure("create-authority-key", "--key", root / "authority.key")
            configure("export-local-bootstrap-receipt", "--data-root", fixtures[NODE].data,
                      "--runtime-kind", "gateway", "--output", root / "bootstrap.json")
            configure("generate-initial", "--authority-key", root / "authority.key", "--network-id", "ci.two-home",
                      "--conversation-id", "community", "--bootstrap-peer", root / "bootstrap.json", "--output", root / "network.json")
            configure("verify", "--input", root / "network.json")
            stop(NODE)
            for name in fixtures:
                admit(name)
            for name in fixtures:
                launch(name)
            prove(start)
            browser_environment = dict(os.environ)
            if topology:
                browser_environment["ELASTOS_TWO_HOME_NAMESPACES"] = json.dumps([topology.names[name] for name in ("a", "b", "c")])
                browser_environment["ELASTOS_TWO_HOME_FAILURE_CHECK"] = "1"
                if network == "relay-to-direct":
                    browser_environment["ELASTOS_TWO_HOME_PROMOTION"] = "1"
            with (root / "browser.private.log").open("wb") as log:
                browser = subprocess.Popen(["node", str(Path(__file__).with_name("ci-installed-two-home-journey.mjs")),
                                            base("a"), base("b"), str(evidence), str(control), settings["browser_host"]],
                                           env=browser_environment, stdout=log, stderr=log, start_new_session=True)
            last, next_census = 0, 0
            while browser.poll() is None:
                # A Home that exits between transitions fails the journey at once,
                # even when the other Homes could finish their exchange without it.
                require_running()
                if time.monotonic() >= next_census:
                    remember_message_processes(browser, browser_processes, "--two-home-fixture=" + str(control))
                    next_census = time.monotonic() + 1
                request = control / "request.json"
                if request.exists():
                    value = private_json(request)
                    if value["id"] > last:
                        assert value["id"] == last + 1 and value["action"] in actions
                        reply = actions[value["action"]]() or {}
                        # The browser half exchanges messages only after the Homes have their peers back.
                        if value["action"] in entered:
                            prove(entered[value["action"]])
                        last = value["id"]
                        private_json(control / "response.json", {"id": last, "status": "passed", **reply})
                time.sleep(.1)
            observed = json.loads((evidence / "two-home-ui.json").read_text())
            for name, exchange in observed.pop("exchanges", {}).items():
                record["transitions"].setdefault(name, {}).update(exchange)
            record.update(observed)
            if browser.returncode and (control / "error.private.txt").exists():
                record["browser_failure"] = redact((control / "error.private.txt").read_text(), [str(root)])[:1200]
            assert browser.returncode == 0, "installed two-Home browser journey failed"
            require_running()
            assert all(record["results"].get(name) == "passed" for name in (
                "community_post", "direct_received", "sender_delivered", "offline_pending", "restart_delivery"))
            assert all(record["negative_controls"].get(name, {}).get("assertion_rejected") is True
                       for name in ("sender_delivered",))
            if topology:
                # Only observations made by the actual signed-DM provider path
                # enter this receipt. Relay configuration supplies no route proof.
                log = bounded_text(fixtures["a"].home / "runtime.private.log", 4 * 1024 * 1024)
                log = re.sub(r"\x1b\[[0-9;]*m", "", log)
                record["route_observations"] = re.findall(
                    r'route="?(direct|relay)"?[^\n]*provider=collaboration-direct', log)
                assert record["route_observations"], "signed-DM selected-path observation is missing"
                if network == "forced-relay":
                    assert set(record["route_observations"]) == {"relay"}, "forced relay used a direct path"
                if network == "relay-to-direct":
                    assert record["route_observations"][0] == "relay" and "direct" in record["route_observations"][1:], "Carrier did not promote the actual DM route"
                assert record["results"].get("visible_failure") == "passed"
                record["delivery_warning_count"] = warning_interval["delivery_warning_count"]
                assert 1 <= record["delivery_warning_count"] <= 2, \
                    f"blocked interval warn log must be present and rate limited: {record['delivery_warning_count']}"
                record["discovery_packets"] = topology.discovery_packets()
                if network == "forced-relay":
                    assert record["discovery_packets"] == 0, "forced relay allowed Home discovery UDP"
                if network == "two-nat":
                    assert record["discovery_packets"] > 0, "HTTPS fixture did not exercise Home address discovery"
                    assert "direct" in record["route_observations"], "automatic direct path was not observed"
                    record["automatic_direct"] = True
            assert transition_evidence_valid(record), "two-Home transition evidence is incomplete"
    except BaseException as error:
        record["failure"] = observer_failure("two_home_messages", error, [str(root), str(home_build.home), str(node_build.home)])
        raise
    finally:
        with message_termination(defer=True):
            record["process_cleanup"] = cleanup
            try:
                finish_message_fixture(root, data, evidence, record, children, fixtures, stop, browser, browser_processes, started)
            finally:
                if topology:
                    topology.close()


def repeat(home, data, evidence, count):
    if count != 3:
        raise RuntimeError("Mac timing series requires three fresh journeys")
    failures = 0
    fixture_root = home.parent / "reply-repeat-homes"
    fixture_root.mkdir(exist_ok=False)
    for index in range(1, count + 1):
        run_home = fixture_root / f"run-{index}"
        run_evidence = evidence / f"run-{index}"
        run_evidence.mkdir(exist_ok=False)
        # Copy only installed immutable artifacts, never identity/trust, model
        # provider journal, engine processes, passkeys or IPFS mutable state.
        run_data = fresh_fixture(home, data, run_home)
        try:
            run(run_home, run_data, run_evidence)
        except (RuntimeError, AssertionError, subprocess.CalledProcessError):
            failures += 1
    if failures:
        raise RuntimeError(f"{failures} installed Mac timing journeys failed")


def certificate_spki_sha256(certificate):
    public = subprocess.run(["openssl", "x509", "-in", str(certificate), "-pubkey", "-noout"],
                            check=True, capture_output=True, timeout=10).stdout
    der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=public,
                         check=True, capture_output=True, timeout=10).stdout
    return hashlib.sha256(der).hexdigest()


MESSAGE_CAPSULES = ("home", "home-gui", "people", "inbox", "chat-room", "system")


def stage_runtime_input(source, destination):
    # Cargo's uplifted Linux executable has a deps/ hardlink. Match the source
    # installer's private-copy procedure while keeping its single-link gate.
    shutil.copyfile(source, destination)
    destination.chmod(0o700)
    digest = runpy.run_path(str(Path(__file__).with_name("ci-installed-journeys.py")))["digest"]
    assert digest(source) == digest(destination), "Runtime input copy changed its bytes"
    return destination


def prepare_assets(root, data, binary):
    journey = runpy.run_path(str(root / "scripts/ci-installed-journeys.py"))
    names = MESSAGE_CAPSULES
    manifest = json.loads((root / "components.json").read_text())
    shutil.copy2(binary, data / "bin/localhost-provider")
    native = manifest["external"]["localhost-provider"]["platforms"]["linux-amd64"]
    native["checksum"] = "sha256:" + journey["digest"](binary)
    native["size"] = binary.stat().st_size
    manifest["capsules"] = {name: entry for name, entry in manifest["capsules"].items() if name in names}
    manifest["profiles"]["source-home"] = {"components": ["localhost-provider", *names]}
    (data / "components.json").write_text(json.dumps(manifest))
    for name in names:
        shutil.copytree(root / "capsules" / name, data / "capsules" / name,
                        ignore=shutil.ignore_patterns("target", "node_modules", ".git", ".DS_Store"))
    capsule_args = [arg for name in names for arg in ("--capsule", name)]
    subprocess.run(["python3", "scripts/stamp-source-home-capsule-metadata.py", "--components", str(data / "components.json"),
                    "--data-dir", str(data), "--root", str(root), "--platform", "linux-amd64",
                    "--managed-state", str(data / "receipts/source-home-capsules.json"), *capsule_args], check=True, timeout=60)


def require_message_receipt(path):
    if not path.is_file():
        raise RuntimeError("installed message journey has no receipt")
    with path.open("rb") as stream:
        encoded = stream.read(1024 * 1024 + 1)
    if len(encoded) > 1024 * 1024:
        raise RuntimeError("installed message receipt exceeds its bound")
    return json.loads(encoded)


# finish_message_fixture reserves 195s for processes and 30s for its receipt.
# The matrix also needs time to remove the shared fixture after its child exits.
ARRANGEMENT_CLEANUP = 240
JOURNEY_CLEANUP = ARRANGEMENT_CLEANUP + 30


def stop_journey_groups(processes, grace):
    """Signal each owned group once, then reap them against one deadline."""
    deadline = time.monotonic() + grace
    for process in processes:
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
    for process in processes:
        try:
            process.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()


def run_message_arrangement(command, environment):
    # A subprocess.run interrupted by SIGTERM kills the arrangement before
    # it can stop the detached Homes it owns. Give it a separate signal group.
    child = subprocess.Popen(command, env=environment, start_new_session=True)
    try:
        return child.wait(timeout=1020)
    finally:
        if child.returncode is None:
            stop_journey_groups([child], ARRANGEMENT_CLEANUP)


def two_home_message_matrix(arguments, platform=sys.platform):
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence-dir", type=Path)
    args = parser.parse_args(arguments)
    if platform != "linux":
        raise RuntimeError("the two-network arrangements require Linux namespaces")
    root = Path.cwd().resolve()
    journey = runpy.run_path(str(root / "scripts/ci-installed-journeys.py"))
    journey["require_disk_space"](root, 10 * 1024 ** 3)
    # Fresh stable storage outside the checkout; no existing Home is consulted.
    work = Path(tempfile.mkdtemp(prefix="carrier-journey-", dir=Path.home()))
    home = work / "source"
    data = home / ".local/share/elastos"
    data.mkdir(parents=True, mode=0o700)
    (data / "bin").mkdir(mode=0o700)
    (data / "receipts").mkdir(mode=0o700)
    try:
        # One disposable signed-build input pair serves the complete matrix.
        # Runtime receives neither a client URL nor a client pin in its environment.
        certificate, key = work / "relay.crt", work / "relay.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-keyout", str(key),
            "-out", str(certificate), "-days", "1", "-subj", "/CN=carrier-release-fixture", "-addext", "subjectAltName=IP:203.0.113.1"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=20)
        key.chmod(0o600)
        pin = certificate_spki_sha256(certificate)
        origin = "https://203.0.113.1:4433/"
        build_environment = dict(os.environ, ELASTOS_RELEASE_RELAY_URL=origin)
        # The isolated fixture supplies a disposable repository pin for the build,
        # then restores the reviewed source before installation and identity checks.
        pin_path = root / "carrier-relay-spki-sha256.txt"
        original_pins = pin_path.read_bytes()
        try:
            pin_path.write_text(pin + "\n")
            subprocess.run(["cargo", "build", "--locked", "--release", "-p", "elastos-server", "-p", "localhost-provider"],
                           cwd=root / "elastos", env=build_environment, check=True, timeout=1800)
        finally:
            pin_path.write_bytes(original_pins)
        target = Path(os.environ.get("CARGO_TARGET_DIR", str(root / "elastos/target")))
        if not target.is_absolute():
            target = root / "elastos" / target
        prepare_assets(root, data, target / "release/localhost-provider")
        runtime_input = stage_runtime_input(target / "release/elastos", work / "runtime-input")
        subprocess.run(["python3", "scripts/install-source-home-runtime.py", "--source-root", str(root), "--data-dir", str(data),
                        "--built-runtime", str(runtime_input), "--platform", "linux-amd64"], check=True, timeout=60)
        fixture_environment = dict(os.environ, ELASTOS_RELAY_FIXTURE_RELEASE="1", ELASTOS_RELAY_FIXTURE_URL=origin,
                                   ELASTOS_RELAY_FIXTURE_CERT=str(certificate), ELASTOS_RELAY_FIXTURE_KEY=str(key))
        setup = 'set -eu; mount --make-rprivate /; mount -t tmpfs tmpfs /run; mkdir /run/netns; ip link set lo up; exec "$@"'
        arrangements = ("two-nat", "forced-relay", "relay-to-direct", "same-host")
        identity = journey["installed_message_identity"](data)
        records = {}
        for arrangement in arrangements:
            evidence = work / ("evidence-" + arrangement)
            command = ["unshare", "--user", "--map-root-user", "--mount", "--net", "sh", "-c", setup, "journey",
                       "python3", "scripts/ci-installed-journeys.py", str(home), str(data), str(evidence),
                       "--two-home-messages", "--network-arrangement", arrangement]
            status = run_message_arrangement(command, fixture_environment)
            receipt_path = evidence / "installed-journeys.json"
            record = {}
            if status == 0 or receipt_path.exists():
                record = require_message_receipt(receipt_path)
                print(json.dumps({key: record.get(key) for key in (
                    "candidate", "source_tree", "installed_runtime_sha256", "network_arrangement", "relay_selection", "results",
                    "route_observations", "meeting_point", "discovery_packets", "automatic_direct", "transitions", "visible_failure",
                    "delivery_warning_count", "all_carrier_paths_blocked", "promotion_setup", "status", "failure", "browser_failure",
                    "registration_refusals", "process_cleanup", "fixture_removed")}), flush=True)
                if status == 0:
                    assert journey["two_home_receipt_valid"](record, journey["installed_message_identity"](data), arrangement), "installed relay receipt failed its complete acceptance guard"
                    if arrangement != "same-host":
                        assert record["relay_selection"] == "compiled_release_default"
            records[arrangement] = record
            if status:
                raise RuntimeError("installed message journey failed: " + arrangement)
            if args.evidence_dir:
                destination = args.evidence_dir.resolve() / arrangement
                destination.mkdir(mode=0o700, parents=True, exist_ok=True)
                for name in ("installed-journeys.json", "two-home-ui.json", "direct-unconfirmed-desktop.png", "direct-unconfirmed-phone.png"):
                    if (evidence / name).is_file():
                        shutil.copy2(evidence / name, destination / name)
            print("installed message journey: PASS " + arrangement, flush=True)
        if args.evidence_dir:
            summary = {"identity": identity, "arrangements": records, "fixture_spki_sha256": pin}
            (args.evidence_dir / "matrix.json").write_text(json.dumps(summary, indent=2) + "\n")
    finally:
        # The shared removal guard checks parent links and live fixture processes.
        with message_termination(defer=True):
            journey["remove_message_fixture"](work)


@message_termination()
def linux_x64_journeys():
    """Only the relay matrix builds. The model checks use independent installed copies."""
    for flag in ("CI_TWO_HOME_NETWORK_MATRIX", "CI_CARRIER_GET", "CI_FINITE_MEMORY", "CI_MODEL_REPAIR_JOURNEY"):
        if os.environ.get(flag) != "true":
            raise RuntimeError("x64 installed checks require " + flag)
    script = "scripts/ci-installed-journeys.sh"
    matrix_env = dict(os.environ, PLAYWRIGHT_BROWSERS_PATH=str(Path(os.environ["RUNNER_TEMP"]) / "matrix-browser"))
    matrix_start = time.monotonic()
    active = {}

    def launch(name, start, seconds, *command, env=None):
        process = subprocess.Popen([script, *(command or (name,))], env=env, start_new_session=True)
        active[name] = (process, start, seconds)

    try:
        # Finish system package installation before launching any browsers.
        # The 40 minute matrix deadline includes its preparation.
        launch("inputs", matrix_start, 2400, "two-home-messages", "--prepare-only", env=matrix_env)
        while active:
            for name, (process, start, seconds) in list(active.items()):
                elapsed = time.monotonic() - start
                if elapsed >= seconds:
                    raise TimeoutError(f"{name} exceeded {seconds}s")
                status = process.poll()
                if status is None:
                    continue
                del active[name]
                if status:
                    raise SystemExit(f"{name} exited {status}")
                print(f"{name} passed after {elapsed:.1f}s", flush=True)
                if name == "inputs":
                    launch("two-home-messages", matrix_start, 2400, "two-home-messages", "--prepared", env=matrix_env)
                    launch("home", time.monotonic(), 1800)
                elif name == "home":
                    launch("model-repair", time.monotonic(), 1800)
            if active:
                time.sleep(.2)
    finally:
        stop_journey_groups([worker for worker, _, _ in active.values()], JOURNEY_CLEANUP)


if __name__ == "__main__":
    if sys.argv[1:] == ["--linux-x64"]:
        linux_x64_journeys()
        raise SystemExit(0)
    if sys.argv[1:2] == ["--two-home-matrix"]:
        with message_termination():
            two_home_message_matrix(sys.argv[2:])
        raise SystemExit(0)
    if len(sys.argv) == 3 and sys.argv[1] == "--runtime-unit-helper":
        runtime_unit_helper(Path(sys.argv[2]).resolve())
        raise SystemExit(0)
    parser = argparse.ArgumentParser()
    parser.add_argument("home", type=Path)
    parser.add_argument("data", type=Path)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--repeat", type=int, choices=[3])
    parser.add_argument("--home-only", action="store_true")
    # One reply Get from a separate holder Home over Carrier; other runs use a same-Home package.
    parser.add_argument("--carrier-get", action="store_true")
    parser.add_argument("--finite-memory", type=int, choices=[1, 4])
    parser.add_argument("--model-repair", action="store_true", help="real Stop, Get different model and interrupted Get/Home restart/Retry")
    parser.add_argument("--two-home-messages", action="store_true")
    parser.add_argument("--network-arrangement", choices=MESSAGE_NETWORKS.keys(), default="same-host")
    parser.add_argument("--two-home-root", type=Path, help="fresh disposable fixture path")
    # A mixed-version run names a second installed Home for the Community node.
    parser.add_argument("--node-home", type=Path)
    parser.add_argument("--node-data", type=Path)
    parser.add_argument("--node-repo", type=Path, help="checkout the node Home was installed from")
    args = parser.parse_args()
    if args.two_home_messages:
        if args.repeat or args.home_only or args.carrier_get or args.finite_memory or args.model_repair:
            parser.error("two-Home messages is a separate installed journey")
        node = (args.node_home, args.node_data, args.node_repo)
        if any(node) and not all(node):
            parser.error("a node build needs --node-home, --node-data and --node-repo")
        two_home_messages(installed_build("home", args.home, args.data), args.evidence.resolve(),
                          args.network_arrangement, args.two_home_root,
                          installed_build("node", *node) if all(node) else None)
        raise SystemExit(0)
    if args.model_repair and (sys.platform != "linux" or args.home_only or args.repeat or args.finite_memory):
        parser.error("--model-repair proves one production Linux Home with two signed models")
    if args.home_only and args.repeat:
        parser.error("--home-only has one engine-absent Home")
    if args.carrier_get and (args.home_only or args.repeat):
        parser.error("--carrier-get proves one reply Get")
    if args.finite_memory and (sys.platform != "linux" or args.home_only or args.repeat
                              or args.finite_memory == 1 and args.carrier_get):
        parser.error("--finite-memory proves Linux 1 GiB refusal or 4 GiB lifecycle")
    operation = repeat if args.repeat else run
    arguments = [args.home.resolve(), args.data.resolve(), args.evidence.resolve()]
    if args.repeat:
        arguments.append(args.repeat)
    elif args.home_only:
        home, data, evidence = arguments
        destination = home.parent / "engine-absent-home"
        arguments = [destination, fresh_fixture(home, data, destination, include_engine=False), evidence, False]
    else:
        home, data, evidence = arguments
        destination = home.parent / ("model-repair-home" if args.model_repair else "memory-refusal-home" if args.finite_memory == 1 else "reply-home")
        arguments = [destination, fresh_fixture(home, data, destination), evidence, True, args.carrier_get or args.model_repair, args.finite_memory or 0, args.model_repair]
    with message_termination():
        operation(*arguments)
