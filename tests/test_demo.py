"""Local demo page: render, escape, and the tamper buttons."""
import re
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

from opengxp import core, open_system
from opengxp.demo import DEMO_PASSWORD, Demo, page, seed

core.PBKDF2_ROUNDS = 1_000


class PageTests(unittest.TestCase):
    def test_seeded_page_is_intact_and_escapes(self):
        system = seed()
        self.addCleanup(system.close)
        body = page(system, "token")
        self.assertIn("Chain intact", body)
        self.assertIn("SOP-7", body)
        self.assertIn("Clarified the rinse.", body)
        self.assertNotIn("<script>", body)

    def test_markup_in_a_title_is_escaped(self):
        system = open_system()
        self.addCleanup(system.close)
        system.create_user("ada", "Ada Author", ["author"], DEMO_PASSWORD)
        ada = system.user("ada")
        system.create(ada, "dms.document", {
            "title": "<script>alert(1)</script>",
            "doc_code": "SOP-1",
            "content": "safe",
        })
        body = page(system, "token")
        self.assertNotIn("<script>alert", body)
        self.assertIn("&lt;script&gt;", body)


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.demo = Demo()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), cls.demo.handler())
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.demo.system.close()

    def _get(self, path="/"):
        with urllib.request.urlopen(self.base + path) as response:
            return response.status, response.read().decode()

    def _post(self, action, token):
        data = urllib.parse.urlencode({"token": token, "action": action}).encode()
        request = urllib.request.Request(self.base + "/act", data=data, method="POST")
        with urllib.request.urlopen(request) as response:
            return response.status, response.read().decode()

    def test_tamper_flow(self):
        status, body = self._get()
        self.assertEqual(status, 200)
        self.assertIn("Chain intact", body)
        token = re.search(r'name="token" value="([^"]+)"', body).group(1)
        _status, body = self._post("edit", token)
        self.assertIn("append-only", body)
        self.assertIn("Chain intact", body)
        _status, body = self._post("bypass", token)
        self.assertIn("Chain broken", body)
        _status, body = self._post("reset", token)
        self.assertIn("Chain intact", body)
        request = urllib.request.Request(
            self.base + "/act",
            data=urllib.parse.urlencode({"token": "nope", "action": "edit"}).encode(),
            method="POST")
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(request)
        self.assertEqual(caught.exception.code, 403)


if __name__ == "__main__":
    unittest.main()
