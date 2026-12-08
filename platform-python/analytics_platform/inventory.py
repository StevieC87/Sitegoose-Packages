"""Software inventory module (protocol in sdk/protocols/inventory.md): the
packages installed in the app's environment (importlib.metadata) and its
Python version, sent to POST /events/inventory a minute after start and then
once a day (the collector's `every`), so the Security check can match them
against known security holes. Runs in a background thread, never in a
request; names and versions only. The dashboard's Check now asks for a list
at once: the switches carry the request and the next report answers it.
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
        key = re.sub(r"[-_.]+", "-", name).lower()
        found.setdefault(key, {"ecosystem": "PyPI", "name": name, "version": str(version)})
    return sorted(found.values(), key=lambda p: p["name"].lower())


class Inventory:
    """Options: host (the server's name; default the host name)."""

    def __init__(self, core, host=None, **_):
        self.core = core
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
        packages = installed_packages()
        res = self.core.send("inventory", "/events/inventory", auth="bearer", body={
            "site_id": self.core.site_id,
            **({"refresh_id": refresh_id} if refresh_id else {}),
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
