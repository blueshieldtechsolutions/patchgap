# SPDX-License-Identifier: Apache-2.0
"""Tests for the API client against a local mock server. Standard library only."""
import io
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
import urllib.parse
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from patchgap import api  # noqa: E402
from patchgap.cli import main  # noqa: E402
from patchgap.index import find, load, summarize  # noqa: E402

INDEX = load(Path(__file__).resolve().parents[1] / "patchgap" / "data" / "index.json")
PRICING = "https://example.test/pricing"


class MockApi(BaseHTTPRequestHandler):
    keys: dict = {}  # key -> plan
    seen: list = []  # (method, path, body, Authorization header)

    def log_message(self, *args):
        pass

    def reply(self, status, obj, headers=()):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def handle_any(self, method):
        url = urllib.parse.urlsplit(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n)) if n else None
        MockApi.seen.append((method, url.path, body, self.headers.get("Authorization")))
        if (method, url.path) == ("POST", "/v1/keys/starter"):
            key = "pg_starter_" + body["fingerprint"][:12]
            MockApi.keys[key] = "starter"
            return self.reply(201, {"key": key, "plan": "starter", "daily_quota": 10})
        if url.path == "/v1/redirect-me":
            self.send_response(302)
            self.send_header("Location", "/v1/leak")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return None
        plan = MockApi.keys.get((self.headers.get("Authorization") or "")[len("Bearer "):])
        if not plan:
            return self.reply(401, {"error": {"code": "bad_key", "message": "Unknown API key."}})
        if (method, url.path) == ("GET", "/v1/lookup"):
            query = urllib.parse.parse_qs(url.query).get("q", [""])[0]
            if query == "busy":
                return self.reply(429, {"error": {"code": "quota_exceeded", "message": "Daily lookup quota used up."}},
                                  [("Retry-After", "3600")])
            devs = find(INDEX, query)[:5]
            return self.reply(200, {"query": query, "plan": plan, "total": len(devs), "upgrade_url": PRICING,
                                    "quota": {"limit": 10, "remaining": 9},
                                    "results": [summarize(d, detail=plan != "starter") for d in devs]})
        if (method, url.path) == ("GET", "/v1/me"):
            return self.reply(200, {"plan": plan, "email": None, "quota": {"limit": 10, "remaining": 9}, "watches": 0})
        if (method, url.path) == ("POST", "/v1/watch"):
            if plan == "starter":
                return self.reply(402, {"error": {"code": "plan_required", "message": "Watching devices needs Pro.",
                                                  "upgrade_url": PRICING}})
            return self.reply(201, {"watch": {"vendor": "ASUS", "model": "RT-AX88U"}, "watches": 1, "limit": 25})
        return self.reply(404, {"error": {"code": "not_found", "message": "No such endpoint."}})

    def do_GET(self):
        self.handle_any("GET")

    def do_POST(self):
        self.handle_any("POST")


class ApiClientTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), MockApi)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = Path(self.tmp.name) / "patchgap" / "config.json"
        self.env = mock.patch.dict(os.environ, {"PATCHGAP_CONFIG": str(self.cfg), "PATCHGAP_API_URL": self.url,
                                                "NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost"})
        self.env.start()
        for var in ("PATCHGAP_API_KEY", "PATCHGAP_INDEX"):
            os.environ.pop(var, None)
        MockApi.seen.clear()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_first_lookup_creates_a_private_starter_key(self):
        code, out, err = self.run_cli("lookup", "asus", "rt-ax88u")
        self.assertEqual(code, 0, err)
        self.assertIn("Created a free starter key", err)
        key = json.loads(self.cfg.read_text())["key"]
        self.assertTrue(key.startswith("pg_starter_"))
        self.assertEqual(stat.S_IMODE(self.cfg.stat().st_mode), 0o600)
        self.assertIn("ASUS RT-AX88U (router)", out)
        self.assertIn("Actively exploited bugs (CISA KEV) in code this firmware ships: 4", out)
        self.assertIn("PatchGap: 2,654 days (7.3 years). When it came out, it lacked a fix for an actively exploited "
                      "bug that had been out since 2019-07-17.", out)
        self.assertNotIn("Oldest: CVE-", out)  # which bug is Pro detail
        self.assertIn("9 of 10 lookups left today", out)
        self.assertIn(PRICING, out)
        self.assertNotIn("age at release", out)  # the component table is Pro only
        self.run_cli("lookup", "asus", "rt-ax88u")
        self.assertEqual(sum(s[1] == "/v1/keys/starter" for s in MockApi.seen), 1)
        self.assertEqual(MockApi.seen[-1][3], "Bearer " + key)

    def test_starter_request_sends_only_a_hash(self):
        self.run_cli("lookup", "asus", "rt-ax88u")
        body = next(s[2] for s in MockApi.seen if s[1] == "/v1/keys/starter")
        self.assertEqual(set(body), {"fingerprint", "client"})
        self.assertRegex(body["fingerprint"], r"^[0-9a-f]{64}$")

    def test_pro_key_gets_full_detail(self):
        MockApi.keys["pg_pro_key_123456"] = "pro"
        with mock.patch.dict(os.environ, {"PATCHGAP_API_KEY": "pg_pro_key_123456"}):
            code, out, err = self.run_cli("lookup", "asus", "rt-ax88u")
        self.assertEqual(code, 0, err)
        self.assertIn("age at release", out)
        self.assertIn("Oldest: CVE-2019-13272 in linux_kernel 4.1.51, fixed upstream in 4.4.185 (2019-07-10)", out)
        self.assertIn("Older releases: 3.0.0.4.388_", out)  # firmware history, shown on paid plans
        self.assertNotIn("Free starter key", out)

    def test_watch_needs_pro(self):
        code, out, err = self.run_cli("watch", "asus", "rt-ax88u")
        self.assertEqual(code, 1)
        self.assertIn("needs Pro", err)
        self.assertIn(PRICING, err)

    def test_quota_exceeded_says_when_to_retry(self):
        code, out, err = self.run_cli("lookup", "busy")
        self.assertEqual(code, 1)
        self.assertIn("quota used up", err)
        self.assertIn("3600 seconds", err)

    def test_unreachable_api_falls_back_to_the_sample_index(self):
        with mock.patch.dict(os.environ, {"PATCHGAP_API_URL": "http://127.0.0.1:9"}):
            code, out, err = self.run_cli("lookup", "asus", "rt-ax88u")
        self.assertEqual(code, 0, err)
        self.assertIn("cannot reach", err)
        self.assertIn("age at release", out)

    def test_offline_never_calls_the_api(self):
        code, out, err = self.run_cli("lookup", "--offline", "asus", "rt-ax88u")
        self.assertEqual(code, 0, err)
        self.assertEqual(MockApi.seen, [])
        self.assertFalse(self.cfg.exists())

    def test_plain_http_to_a_remote_host_is_refused(self):
        with mock.patch.dict(os.environ, {"PATCHGAP_API_URL": "http://example.com"}):
            code, out, err = self.run_cli("key")
        self.assertEqual(code, 1)
        self.assertIn("must be https", err)

    def test_redirects_are_not_followed(self):
        with self.assertRaises(api.ApiError) as cm:
            api.request("GET", "/v1/redirect-me", base=self.url, key="pg_secret_value_1")
        self.assertEqual(cm.exception.status, 302)
        self.assertNotIn("/v1/leak", [s[1] for s in MockApi.seen])

    def test_key_set_show_and_clear(self):
        MockApi.keys["pg_pro_key_abcdef"] = "pro"
        self.assertEqual(self.run_cli("key", "--set", "pg_pro_key_abcdef")[0], 0)
        code, out, err = self.run_cli("key")
        self.assertEqual(code, 0, err)
        self.assertIn("pro plan", out)
        self.assertNotIn("pg_pro_key_abcdef", out)
        self.run_cli("key", "--clear")
        self.assertNotIn("key", json.loads(self.cfg.read_text()))

    def test_without_an_api_lookup_uses_the_sample_index(self):
        os.environ.pop("PATCHGAP_API_URL")
        code, out, err = self.run_cli("lookup", "asus", "rt-ax88u")
        self.assertEqual(code, 0, err)
        self.assertEqual(MockApi.seen, [])
        self.assertIn("age at release", out)
        self.assertEqual(self.run_cli("key")[0], 1)


if __name__ == "__main__":
    unittest.main()
