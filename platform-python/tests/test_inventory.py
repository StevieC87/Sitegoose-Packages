"""The dashboard's Check now: the switches carry {id, at}, the next report
answers it with refresh_id, once, and only while it is under two minutes old."""
import json
import os
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone

from analytics_platform.core import Core, Response
from analytics_platform import inventory as inventory_module
from analytics_platform.inventory import Inventory, manager_of, manifest_names, requirements_names

ID = "c" * 24


def iso(seconds_ago=0):
    return datetime.fromtimestamp(time.time() - seconds_ago, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Woken:
    def __init__(self):
        self.count = 0

    def run_now(self):
        self.count += 1

    def stop(self, wait=0):
        pass


class CheckNowTest(unittest.TestCase):
    def setUp(self):
        # Claim files go to a folder of this test's own.
        self.folder = tempfile.TemporaryDirectory()
        self.saved_tempdir, tempfile.tempdir = tempfile.tempdir, self.folder.name
        self.core = Core("b" * 24, "secret", "https://example.invalid")
        self.config = {"v": 1, "modules": {}, "sync": 60, "inventory_refresh": None}
        self.sent = []
        self.answer = {"ok": True, "every": 86400}

        def send(module, path, method="POST", body=None, auth="body", headers=None):
            if path.startswith("/events/platform/config"):
                return Response(200, {}, json.dumps(self.config).encode())
            self.sent.append(body)
            return Response(200, {}, json.dumps(self.answer).encode())

        self.core.send = send
        self.inventory = self.worker(self.core)

    def worker(self, core):
        inventory = Inventory(core, host="web-1")
        inventory.job.stop()
        inventory.job = Woken()
        return inventory

    def tearDown(self):
        self.inventory.close()
        tempfile.tempdir = self.saved_tempdir
        self.folder.cleanup()

    def sync(self, refresh):
        self.config["inventory_refresh"] = refresh
        self.core._sync_switches()

    def test_a_new_request_wakes_the_report_and_is_answered_once(self):
        self.sync({"id": ID, "at": iso()})
        self.assertEqual(self.inventory.job.count, 1)
        self.inventory._report()
        self.assertEqual(self.sent[-1]["refresh_id"], ID)
        self.sync({"id": ID, "at": iso()})
        self.assertEqual(self.inventory.job.count, 1)

    def test_a_failed_send_is_tried_on_the_next_fetch(self):
        self.answer = {"enabled": False}
        self.sync({"id": ID, "at": iso()})
        self.inventory._report()
        self.sync({"id": ID, "at": iso()})
        self.assertEqual(self.inventory.job.count, 2)

    def test_old_missing_or_switched_off_requests_are_ignored(self):
        self.sync({"id": ID, "at": iso(130)})
        self.sync(None)
        self.sync({"id": "not-an-id", "at": iso()})
        self.config["modules"] = {"inventory": False}
        self.sync({"id": ID, "at": iso()})
        self.assertEqual(self.inventory.job.count, 0)

    def test_a_clock_a_little_behind_ours_still_answers(self):
        self.sync({"id": ID, "at": iso(-30)})
        self.assertEqual(self.inventory.job.count, 1)
        self.sync({"id": "d" * 24, "at": iso(-90)})
        self.assertEqual(self.inventory.job.count, 1)

    def test_one_process_on_the_machine_answers(self):
        other_core = Core("b" * 24, "secret", "https://example.invalid")
        other_core.send = self.core.send
        other = self.worker(other_core)
        try:
            self.sync({"id": ID, "at": iso()})
            other_core._sync_switches()
            self.assertEqual((self.inventory.job.count, other.job.count), (1, 0))
        finally:
            other.close()

    def test_a_failed_send_gives_the_request_back(self):
        other_core = Core("b" * 24, "secret", "https://example.invalid")
        other_core.send = self.core.send
        other = self.worker(other_core)
        try:
            self.answer = {"enabled": False}
            self.sync({"id": ID, "at": iso()})
            self.inventory._report()
            self.answer = {"ok": True}
            other_core._sync_switches()
            self.assertEqual(other.job.count, 1)
        finally:
            other.close()

    def test_the_daily_report_carries_no_refresh_id(self):
        self.inventory._report()
        self.assertNotIn("refresh_id", self.sent[-1])


class ManifestTest(unittest.TestCase):
    """`direct` from the app's own manifests, `manager` from its lock file."""

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.root = self.folder.name

    def tearDown(self):
        self.folder.cleanup()

    def write(self, name, text):
        with open(os.path.join(self.root, name), "w", encoding="utf-8") as handle:
            handle.write(text)

    def test_requirements_txt_with_includes_extras_markers_and_options(self):
        self.write("requirements.txt", "\n".join([
            "# the app", "Django[argon2]>=5.0  # web", "flask_login==0.6.3", "requests ; python_version >= '3.8'",
            "-r more.txt", "-c constraints.txt", "--index-url https://example.invalid/simple",
            "-e git+https://example.invalid/x.git#egg=Our_Lib", "https://example.invalid/pkg.whl", "./local-dir",
            "gunicorn @ https://example.invalid/gunicorn.whl", "-r requirements.txt",
        ]))
        self.write("more.txt", "celery>=5\n")
        self.write("constraints.txt", "urllib3<3\n")
        self.assertEqual(requirements_names(os.path.join(self.root, "requirements.txt")),
                         {"django", "flask-login", "requests", "celery", "our-lib", "gunicorn"})

    @unittest.skipIf(sys.version_info < (3, 11), "tomllib is 3.11+")
    def test_pyproject_and_pipfile_leave_development_groups_out(self):
        self.write("pyproject.toml", "\n".join([
            "[project]", 'dependencies = ["fastapi>=0.110", "uvicorn[standard]"]',
            "[project.optional-dependencies]", 'redis = ["redis>=5"]',
            "[tool.poetry.dependencies]", 'python = "^3.11"', 'SQLAlchemy = "^2.0"',
            "[tool.poetry.group.dev.dependencies]", 'pytest = "^8"',
            "[dependency-groups]", 'dev = ["ruff"]',
        ]))
        self.write("Pipfile", "[packages]\nhttpx = \"*\"\n[dev-packages]\nblack = \"*\"\n")
        self.assertEqual(manifest_names(self.root), {"fastapi", "uvicorn", "redis", "sqlalchemy", "httpx"})

    def test_no_manifest_marks_nothing(self):
        self.assertEqual(manifest_names(self.root), set())

    def test_the_lock_file_names_the_tool(self):
        self.assertIsNone(manager_of(self.root))
        self.write("requirements.txt", "flask\n")
        self.assertEqual(manager_of(self.root), "pip")
        self.write("poetry.lock", "")
        self.assertEqual(manager_of(self.root), "poetry")
        self.write("uv.lock", "")
        self.assertEqual(manager_of(self.root), "uv")

    def test_the_report_marks_the_apps_own_and_names_the_tool(self):
        self.write("requirements.txt", "Flask\n")
        self.write("uv.lock", "")
        saved = inventory_module.installed_packages
        inventory_module.installed_packages = lambda: [
            {"ecosystem": "PyPI", "name": "flask", "version": "3.0.0"},
            {"ecosystem": "PyPI", "name": "Werkzeug", "version": "3.0.1"}]
        sent = []
        core = Core("b" * 24, "secret", "https://example.invalid")
        core.send = lambda module, path, **kw: sent.append(kw["body"]) or Response(200, {}, b"{}")
        report = Inventory(core, host="web-1", root=self.root)
        report.job.stop()
        try:
            report._report()
        finally:
            inventory_module.installed_packages = saved
            report.close()
        body = sent[-1]
        self.assertEqual(body["manager"], "uv")
        self.assertEqual([p.get("direct") for p in body["packages"]], [True, None])


if __name__ == "__main__":
    unittest.main()
