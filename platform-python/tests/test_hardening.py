"""What the package does with a collector answer it shouldn't trust: a redirect
isn't followed (the secret would go with it, as Core.php also refuses), and
an interval far too long neither stops a job's thread nor the reports.

    python3 -m unittest discover -s tests
"""
import os
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from analytics_platform import core  # noqa: E402
from analytics_platform import resources as res  # noqa: E402

hits = []


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        hits.append((self.path, self.headers.get("Authorization")))
        if self.path == "/start":
            self.send_response(302)
            self.send_header("Location", "/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


class Hardening(unittest.TestCase):
    def test_redirect_not_followed(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            hits.clear()
            url = "http://127.0.0.1:%d/start" % server.server_address[1]
            request = urllib.request.Request(url, headers={"Authorization": "Bearer secret"})
            with self.assertRaises(urllib.error.HTTPError) as caught:
                core._opener.open(request, timeout=5)
            self.assertEqual(caught.exception.code, 302)
            self.assertEqual([path for path, _ in hits], ["/start"])
        finally:
            server.shutdown()

    def test_periodic_survives_a_huge_wait(self):
        runs = []

        def job():
            runs.append(1)
            return 1e12  # past Event.wait's limit, which raises OverflowError

        job_thread = core.Periodic(job)
        try:
            for _ in range(50):
                if runs:
                    break
                time.sleep(0.02)
            time.sleep(0.05)
            self.assertTrue(job_thread.thread.is_alive())
            job_thread.run_now()
            for _ in range(50):
                if len(runs) >= 2:
                    break
                time.sleep(0.02)
            self.assertGreaterEqual(len(runs), 2)
        finally:
            job_thread.stop()

    def test_report_interval_capped(self):
        class Answer:
            ok = True
            status = 202

            def json(self):
                return {"enabled": True, "every": 10 ** 12}

        class FakeCore:
            site_id = "a1b2c3d4e5f6a1b2c3d4e5f6"
            valid = False  # no background threads

            def send(self, *args, **kwargs):
                return Answer()

            def log(self, *args):
                pass

            def is_on(self, name):
                return True

        resources = res.Resources(FakeCore(), server_name="web-1")
        resources.rows[1] = {"minute": 1}
        self.assertTrue(resources.flush())
        self.assertEqual(resources.every, 3600)


if __name__ == "__main__":
    unittest.main()
