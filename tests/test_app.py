"""검사 작업·격리함·사전 필터·로컬 서버 보안 테스트:  python3 -m unittest discover -s tests -v"""
from __future__ import annotations

import copy
import http.client
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["WVD_HOME"] = tempfile.mkdtemp(prefix="wvd-home-")  # 실제 ~/.wvd 를 건드리지 않음

from fixtures import make_benign, make_malicious  # noqa: E402

from wvd import config, quarantine  # noqa: E402
from wvd.engine.rules import compile_rules, run_rules  # noqa: E402
from wvd.engine.util import decode_text  # noqa: E402
from wvd.hashdb import HashDB  # noqa: E402
from wvd.scanner import ScanJob  # noqa: E402


class AppTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="wvd-app-")
        cls.exp = make_malicious(os.path.join(cls.tmp, "mal"))
        make_benign(os.path.join(cls.tmp, "ok"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)
        shutil.rmtree(os.environ["WVD_HOME"], ignore_errors=True)

    def test_parallel_scan_job(self):
        s = config.load_settings()
        s["workers"] = 3
        job = ScanJob([self.tmp], s, HashDB())
        job.run()
        self.assertEqual(job.phase, "완료")
        by = {r["path"]: r for r in job.results}
        for p in self.exp:
            self.assertGreaterEqual(by[p]["aggLevel"], 3, p)
        for r in job.results:
            if "/ok/" in r["path"]:
                self.assertLessEqual(r["aggLevel"], 1, r["path"])
        eicar = next(r for r in job.results if r["path"].endswith("eicar.com"))
        self.assertIn("HASH-MATCH", [f["id"] for f in eicar["findings"]])
        self.assertTrue(os.path.exists(os.path.join(config.REPORT_DIR, f"scan-{job.id}.json")))

    def test_quarantine_roundtrip(self):
        p = os.path.join(self.tmp, "q.bin")
        with open(p, "wb") as f:
            f.write(b"MZ" + os.urandom(1000))
        with open(p, "rb") as f:
            orig = f.read()
        m = quarantine.quarantine(p, "test")
        self.assertFalse(os.path.exists(p))
        with open(os.path.join(config.QUARANTINE_DIR, m["id"] + ".qtn"), "rb") as f:
            self.assertNotEqual(f.read()[:2], b"MZ")  # 실행 불가능한 형태로 보관
        self.assertEqual(quarantine.restore(m["id"]), p)
        with open(p, "rb") as f:
            self.assertEqual(f.read(), orig)
        self.assertFalse(any(x["id"] == m["id"] for x in quarantine.list_items()))

    def test_prefilter_equivalence(self):
        with open(os.path.join(ROOT, "data", "rules.json"), encoding="utf-8") as f:
            rules, _ = compile_rules(json.load(f))
        plain = []
        for r in rules:
            c = copy.copy(r)
            c.keys, c.pkeys = None, [None] * len(r.patterns)
            plain.append(c)
        for p in self.exp:
            with open(p, "rb") as f:
                text = decode_text(f.read())
            for scope in ("text", "strings", "vba", "doc"):
                a = sorted(x["id"] for x in run_rules(rules, text, scope, os.path.splitext(p)[1], p))
                b = sorted(x["id"] for x in run_rules(plain, text, scope, os.path.splitext(p)[1], p))
                self.assertEqual(a, b, (p, scope))

    def test_server_security(self):
        from http.server import ThreadingHTTPServer

        from wvd.server import App, make_handler
        app = App()
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), None)
        port = httpd.server_address[1]
        httpd.RequestHandlerClass = make_handler(app, port)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            def req(path, headers=None, method="GET", body=None):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                c.request(method, path, body=body, headers=headers or {})
                r = c.getresponse()
                r.read()
                return r.status
            self.assertEqual(req("/", {"Host": f"127.0.0.1:{port}"}), 200)
            self.assertEqual(req("/", {"Host": "evil.example:80"}), 403)            # DNS 리바인딩
            self.assertEqual(req("/api/status", {"Host": f"127.0.0.1:{port}"}), 403)  # 토큰 없음
            self.assertEqual(req("/api/status", {"Host": f"127.0.0.1:{port}", "X-WVD-Token": app.token}), 200)
            self.assertEqual(req("/api/trash", {"Host": f"127.0.0.1:{port}"}, "POST", b'{"path":"/tmp/x"}'), 403)
            self.assertEqual(req("/../wvd/config.py", {"Host": f"127.0.0.1:{port}"}), 404)
        finally:
            httpd.shutdown()


if __name__ == "__main__":
    unittest.main()
