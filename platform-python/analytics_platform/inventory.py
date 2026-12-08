"""Software inventory module (protocol in sdk/protocols/inventory.md): the
packages installed in the app's environment (importlib.metadata) and its
Python version, sent to POST /events/inventory a minute after start and then
once a day (the collector's `every`), so the Security check can match them
against known security holes. Runs in a background thread, never in a
request; names and versions only. The dashboard's Check now asks for a list
at once: the switches carry the request and the next report answers it.

Which of them the app asks for by name (`direct`) comes from its own
manifests in `root` (default: the working directory): requirements.txt (and
the files it includes with -r), pyproject.toml's [project] dependencies or
Poetry's main dependencies, and the Pipfile's [packages]; development groups
are left out, as composer.json's require-dev is. The lock file there names
the tool (`manager`): uv, Poetry or Pipenv, else pip with a requirements.txt.
"""
import glob
import os
import platform
import re
import socket
import tempfile
import threading
import time
from datetime import datetime, timezone

from .core import Periodic

FIRST = 60
RETRY_EVERY = 60 * 60
EVERY = 24 * 60 * 60
MAX_PACKAGES = 5000


def _key(name):
    """A project name the way PyPI compares them (PEP 503)."""
    return re.sub(r"[-_.]+", "-", name).lower()


_NAME = re.compile(r"\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)")
_INCLUDE = re.compile(r"(?:-r|--requirement)(?:\s+|=)?(\S+)")


def requirement_name(text):
    """The project a PEP 508 requirement ("Django[argon2]>=5.0; ...") names."""
    match = _NAME.match(text or "")
    return _key(match.group(1)) if match else None


def requirements_names(path, _seen=None):
    """The projects a requirements file names, following -r includes."""
    seen = _seen if _seen is not None else set()
    path = os.path.abspath(path)
    if path in seen or len(seen) > 20 or not os.path.isfile(path):
        return set()
    seen.add(path)
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return set()
    names = set()
    for raw in lines:
        line = re.split(r"(?:^|\s)#", raw, maxsplit=1)[0].strip()
        if not line:
            continue
        include = _INCLUDE.match(line)
        if include:
            names |= requirements_names(os.path.join(os.path.dirname(path), include.group(1)), seen)
            continue
        if line.startswith("-"):
            # An editable install names itself in its #egg=; other options
            # (-c constraints, --index-url) choose nothing.
            egg = re.search(r"#egg=([A-Za-z0-9._-]+)", raw)
            if egg and line.startswith(("-e", "--editable")):
                names.add(_key(egg.group(1)))
            continue
        name = requirement_name(line)
        # A bare URL or path names no project.
        if name and not re.match(r"[A-Za-z][A-Za-z0-9+.-]*://|[./]", line):
            names.add(name)
    return names


def _toml(path):
    """A TOML file read with Python 3.11's tomllib (or tomli, if installed);
    None without either, or when it can't be read."""
    try:
        import tomllib as toml
    except ImportError:
        try:
            import tomli as toml
        except ImportError:
            return None
    try:
        with open(path, "rb") as handle:
            return toml.load(handle)
    except Exception:
        return None


def manifest_names(root):
    """The projects the app in root asks for by name, normalized. Empty when
    it has no manifest we can read: then nothing is marked."""
    names = requirements_names(os.path.join(root, "requirements.txt"))
    pyproject = _toml(os.path.join(root, "pyproject.toml")) if os.path.isfile(os.path.join(root, "pyproject.toml")) else None
    if isinstance(pyproject, dict):
        project = pyproject.get("project") if isinstance(pyproject.get("project"), dict) else {}
        listed = list(project.get("dependencies") or [])
        optional = project.get("optional-dependencies")
        for extra in (optional.values() if isinstance(optional, dict) else []):
            listed.extend(extra if isinstance(extra, list) else [])
        names |= {n for n in (requirement_name(d) for d in listed if isinstance(d, str)) if n}
        poetry = (pyproject.get("tool") or {}).get("poetry") if isinstance(pyproject.get("tool"), dict) else None
        main = poetry.get("dependencies") if isinstance(poetry, dict) else None
        if isinstance(main, dict):
            names |= {_key(n) for n in main if isinstance(n, str) and n.lower() != "python"}
    pipfile = _toml(os.path.join(root, "Pipfile")) if os.path.isfile(os.path.join(root, "Pipfile")) else None
    if isinstance(pipfile, dict) and isinstance(pipfile.get("packages"), dict):
        names |= {_key(n) for n in pipfile["packages"] if isinstance(n, str)}
    return names


# The lock file each tool writes, in the order they're looked for.
LOCK_FILES = (("uv.lock", "uv"), ("poetry.lock", "poetry"), ("Pipfile.lock", "pipenv"))


def manager_of(root):
    """The tool that installs the app's packages: the one whose lock file is
    in root, else pip when there's a requirements.txt, else None."""
    for name, tool in LOCK_FILES:
        if os.path.isfile(os.path.join(root, name)):
            return tool
    return "pip" if os.path.isfile(os.path.join(root, "requirements.txt")) else None


def installed_packages():
    """[{"ecosystem": "PyPI", "name", "version"}], one per distribution (by
    its normalized name), as published."""
    try:
        from importlib import metadata
    except ImportError:  # Python 3.7
        return []
    found = {}
    for dist in metadata.distributions():
        try:
            name = dist.metadata["Name"]
            version = dist.version
        except Exception:
            continue
        if not name or not version:
            continue
        key = _key(name)
        found.setdefault(key, {"ecosystem": "PyPI", "name": name, "version": str(version)})
    return sorted(found.values(), key=lambda p: p["name"].lower())


class Inventory:
    """Options: host (the server's name; default the host name), root (the
    folder with the app's requirements.txt or pyproject.toml; default the
    working directory)."""

    def __init__(self, core, host=None, root=None, **_):
        self.core = core
        self.root = root
        self.host = re.sub(r"[^A-Za-z0-9._-]", "-", str(host if host is not None else socket.gethostname()))[:100] or "server"
        # The Check now being answered, and the last one answered.
        self._wanted = None
        self._answered = None
        self._refresh_lock = threading.Lock()
        self.job = Periodic(self._report, FIRST) if core.valid else None
        self._unsubscribe = core.on_config(self._on_config) if self.job and hasattr(core, "on_config") else None

    def _on_config(self):
        """A request under two minutes old (a minute's grace for a clock
        behind ours) and not answered yet wakes the report; a failed send is
        tried again on the next switches fetch."""
        request = self.core.inventory_refresh()
        if not request:
            return
        try:
            at = datetime.fromisoformat(request["at"].replace("Z", "+00:00")).timestamp()
        except ValueError:
            return
        if not -60 < time.time() - at < 120:
            return
        with self._refresh_lock:
            if request["id"] in (self._answered, self._wanted):
                return
            # Another process of this app (a gunicorn worker) has it.
            if not self._claim(request["id"]):
                self._answered = request["id"]
                return
            self._wanted = request["id"]
        self.job.run_now()

    def _claim_path(self, refresh_id):
        return os.path.join(tempfile.gettempdir(), "sitegoose-refresh-%s-%s-%s" % (self.core.site_id, self.host, refresh_id))

    def _claim(self, refresh_id):
        """One process per machine and host answers a Check now: the first
        to create its file. Can't tell (no temp folder): answer anyway."""
        path = self._claim_path(refresh_id)
        try:
            os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        except FileExistsError:
            return False
        except OSError:
            return True
        # Earlier requests' files: their two minutes are over.
        for old in glob.glob(self._claim_path("*")):
            if old != path:
                try:
                    os.remove(old)
                except OSError:
                    pass
        return True

    def _release(self, refresh_id):
        """A failed send gives the request back, for whichever process asks next."""
        try:
            os.remove(self._claim_path(refresh_id))
        except OSError:
            pass

    def _report(self):
        with self._refresh_lock:
            refresh_id, self._wanted = self._wanted, None
        if not self.core.is_on("inventory"):
            if refresh_id:
                self._release(refresh_id)
            return RETRY_EVERY
        root = str(self.root) if self.root else os.getcwd()
        packages = installed_packages()
        chosen = manifest_names(root)
        for p in packages:
            if _key(p["name"]) in chosen:
                p["direct"] = True
        manager = manager_of(root)
        res = self.core.send("inventory", "/events/inventory", auth="bearer", body={
            "site_id": self.core.site_id,
            **({"refresh_id": refresh_id} if refresh_id else {}),
            **({"manager": manager} if manager else {}),
            "host": self.host,
            "at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "runtime": {"python": platform.python_version()},
            "packages": packages[:MAX_PACKAGES],
            "truncated": len(packages) > MAX_PACKAGES,
        })
        answer = (res.json() or {}) if res is not None and res.ok else None
        if refresh_id:
            if answer is not None and answer.get("enabled") is not False:
                with self._refresh_lock:
                    self._answered = refresh_id
            else:
                self._release(refresh_id)
        if answer is None:
            return RETRY_EVERY
        every = answer.get("every")
        return max(RETRY_EVERY, int(every)) if isinstance(every, int) and every > 0 else EVERY

    def flush(self):
        pass

    def close(self):
        if self._unsubscribe:
            self._unsubscribe()
        if self.job:
            self.job.stop()
