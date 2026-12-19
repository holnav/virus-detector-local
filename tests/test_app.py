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
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["WVD_HOME"] = tempfile.mkdtemp(prefix="wvd-home-")  # 실제 ~/.wvd 를 건드리지 않음

from fixtures import make_benign, make_malicious  # noqa: E402

from wvd import config, quarantine  # noqa: E402
from wvd.engine import archives  # noqa: E402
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

    def test_quarantine_keeps_mac_download_flag(self):
        flags = {}
        old = (quarantine._read_mac_flag, quarantine._write_mac_flag)
        quarantine._read_mac_flag = flags.get
        quarantine._write_mac_flag = flags.__setitem__
        try:
            p = os.path.join(self.tmp, "dl.bin")

            def put():
                with open(p, "wb") as f:
                    f.write(b"x")
            put()
            flags[p] = "0083;65000000;Safari;ABC"
            m = quarantine.quarantine(p)
            flags.clear()
            quarantine.restore(m["id"])
            self.assertEqual(flags[p], "0083;65000000;Safari;ABC")
            # 원래 표시가 없던 파일에는 붙이지 않음
            flags.clear()
            quarantine.restore(quarantine.quarantine(p)["id"])
            self.assertEqual(flags, {})
            # 기록이 없는 예전 항목에는 표시를 붙임
            m = quarantine.quarantine(p)
            meta = os.path.join(config.QUARANTINE_DIR, m["id"] + ".json")
            del m["mac_quarantine"]
            with open(meta, "w", encoding="utf-8") as f:
                json.dump(m, f)
            quarantine.restore(m["id"])
            self.assertTrue(flags[p].startswith("0081;"))
            # 표시를 못 붙이면 복원하지 않고 격리함에 남김

            def fail(*_):
                raise OSError("x")
            flags[p] = "0083;65000000;Safari;ABC"
            m = quarantine.quarantine(p)
            quarantine._write_mac_flag = fail
            with self.assertRaises(OSError):
                quarantine.restore(m["id"])
            self.assertFalse(os.path.exists(p))
            self.assertTrue(any(x["id"] == m["id"] for x in quarantine.list_items()))
            quarantine.delete(m["id"])
        finally:
            quarantine._read_mac_flag, quarantine._write_mac_flag = old

    @unittest.skipUnless(os.name == "posix", "sh 필요")
    def test_extract_limit(self):
        """소유자 이름의 공백이나 거짓 목록으로 크기 제한을 피할 수 없어야 한다."""
        d = tempfile.mkdtemp(dir=self.tmp)
        fake = os.path.join(d, "bsdtar")
        with open(fake, "w", encoding="utf-8") as f:
            f.write('#!/bin/sh\nif [ "$1" = "-tvf" ]; then cat "$2.list"; exit 0; fi\n'
                    'i=0; while [ $i -lt 60 ]; do head -c 100000 /dev/zero > "$4/f$i"; i=$((i+1)); sleep 0.02; done\n')
        os.chmod(fake, 0o755)
        old = (archives.BSDTAR, archives._BSDTAR_OK)
        archives.BSDTAR, archives._BSDTAR_OK = fake, True
        try:
            def run(line, limit, entries=1000):
                src = os.path.join(d, "a")
                with open(src + ".list", "w", encoding="utf-8") as f:
                    f.write(line + "\n")
                out = tempfile.mkdtemp(dir=d)
                archives.extract_with_bsdtar(src, out, limit, entries)
            for who in ("user staff", "a b staff", "x 1 Jan  1  2020 y staff"):
                line = f"-rw-r--r--  0 {who} 6000000 Dec 18 12:00 big.bin"
                self.assertEqual(archives._list_sizes_from(line), (1, 6000000))
                with self.assertRaisesRegex(archives.ExtractError, "압축을 풀면"):
                    run(line, 1_000_000)
            small = "-rw-r--r--  0 user staff 10 Dec 18  2025 small.txt"
            with self.assertRaisesRegex(archives.ExtractError, "크기 제한.*중단"):
                run(small, 1_000_000)
            with self.assertRaisesRegex(archives.ExtractError, "개수 제한.*중단"):
                run(small, 100_000_000, 10)
            run(small, 100_000_000)
        finally:
            archives.BSDTAR, archives._BSDTAR_OK = old

    def test_rules_https_only(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer

        from wvd import cli
        for u in ("http://example.com/", "file:///etc/", "ftp://example.com/", "example.com"):
            with self.assertRaisesRegex(RuntimeError, "https://"):
                cli.update_rules(u)
        hits = []

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/evil")
                self.end_headers()

            def log_message(self, *a):
                pass
        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), cli._HttpsOnly)
            with self.assertRaisesRegex(RuntimeError, "암호화되지 않은"):
                opener.open(f"http://127.0.0.1:{srv.server_port}/a", timeout=5)
            self.assertEqual(hits, ["/a"])
        finally:
            srv.shutdown()
            srv.server_close()

    @unittest.skipUnless(os.name == "posix", "sh 필요")
    def test_keychain_key_not_in_args(self):
        """키체인에 저장할 때 API 키가 실행 인자에 나타나지 않아야 한다."""
        d = tempfile.mkdtemp(dir=self.tmp)
        fake, log, store = (os.path.join(d, x) for x in ("security", "args", "store"))
        with open(fake, "w", encoding="utf-8") as f:
            f.write(f'''#!/bin/sh
echo "$@" >> "{log}"
case "$1" in
  -i) sed -n 's/.* -w "\\(.*\\)"$/\\1/p' > "{store}" ;;
  find-generic-password) [ -s "{store}" ] && cat "{store}" ;;
  delete-generic-password) rm -f "{store}" ;;
esac
''')
        os.chmod(fake, 0o755)
        old, config._SECURITY = config._SECURITY, fake
        env = os.environ.pop("WVD_VIRUSTOTAL_KEY", None)
        try:
            key = "0123abcDEF-_.~!#%$`&*()+/=?@[]{}|;:<>,^"
            config.set_secret("virustotal", key)
            self.assertEqual(config.get_secret("virustotal"), key)
            with open(log, encoding="utf-8") as f:
                self.assertNotIn("0123abc", f.read())
            for bad in ('a"b', "a b", "a\\b", "a\nb", "a'b", "가나다"):
                with self.assertRaises(ValueError) as cm:
                    config.set_secret("virustotal", bad)
                self.assertNotIn(bad, str(cm.exception))
            self.assertEqual(config.get_secret("virustotal"), key)
            config.set_secret("virustotal", None)
            self.assertIsNone(config.get_secret("virustotal"))
        finally:
            config._SECURITY = old
            if env is not None:
                os.environ["WVD_VIRUSTOTAL_KEY"] = env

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
                bodies.append(r.read())
                return r.status
            bodies = []
            self.assertEqual(req("/", {"Host": f"127.0.0.1:{port}"}), 200)
            self.assertFalse(any(app.token.encode() in b for b in bodies))  # 화면 파일에 토큰이 없어야 함
            self.assertEqual(req("/api/status", {"Host": f"127.0.0.1:{port}", "X-WVD-Token": "\xe9"}), 403)
            self.assertEqual(req("/", {"Host": "evil.example:80"}), 403)            # DNS 리바인딩
            self.assertEqual(req("/api/status", {"Host": f"127.0.0.1:{port}"}), 403)  # 토큰 없음
            self.assertEqual(req("/api/status", {"Host": f"127.0.0.1:{port}", "X-WVD-Token": app.token}), 200)
            self.assertEqual(req("/api/trash", {"Host": f"127.0.0.1:{port}"}, "POST", b'{"path":"/tmp/x"}'), 403)
            self.assertEqual(req("/../wvd/config.py", {"Host": f"127.0.0.1:{port}"}), 404)
        finally:
            httpd.shutdown()


if __name__ == "__main__":
    unittest.main()
