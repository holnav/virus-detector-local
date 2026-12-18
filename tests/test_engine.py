"""분석 엔진 테스트:  python3 -m unittest discover -s tests -v"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fixtures import make_benign, make_malicious  # noqa: E402

from wvd.engine.analyze import Analyzer  # noqa: E402
from wvd.engine.ole import decompress_vba  # noqa: E402
from wvd.engine.rules import compile_rules  # noqa: E402
from wvd.engine.score import finalize, walk  # noqa: E402


def ids(node):
    out = set()
    walk(node, lambda n, d: out.update(f["id"] for f in n["findings"]))
    return out


class EngineTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, "data", "rules.json"), encoding="utf-8") as f:
            rules, errors = compile_rules(json.load(f))
        assert not errors, errors
        cls.an = Analyzer(rules)
        cls.tmp = tempfile.mkdtemp(prefix="wvd-test-")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_vba_spec_vector(self):
        # MS-OVBA 3.2 예제
        comp = bytes.fromhex("012FB0002361616162636465826600706167686" "96A0138086" "16B6C00306D6E6F70067102700410727374757610" "7778797A003C")
        self.assertEqual(decompress_vba(comp, 0), b"#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa")

    def test_malicious_detected(self):
        exp = make_malicious(os.path.join(self.tmp, "mal"))
        self.assertGreaterEqual(len(exp), 10)
        for path, want in exp.items():
            with self.subTest(path=os.path.relpath(path, self.tmp)):
                node = finalize(self.an.analyze_path(path))
                got = ids(node)
                for rid in want:
                    self.assertIn(rid, got, f"{rid} 미탐 — 탐지: {sorted(got)} / 참고: {node.get('notes')}")
                self.assertGreaterEqual(node["aggLevel"], 3)

    def test_benign_clean(self):
        for path in make_benign(os.path.join(self.tmp, "ok")):
            with self.subTest(path=os.path.basename(path)):
                node = finalize(self.an.analyze_path(path))
                self.assertLessEqual(node["aggLevel"], 1, [f["id"] for f in node["findings"]])


if __name__ == "__main__":
    unittest.main()
