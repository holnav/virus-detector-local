"""실시간 감시: 지정한 폴더(기본: 다운로드·데스크톱)를 주기적으로 살펴 새로 생기거나 바뀐 파일을 바로 검사한다.

외부 라이브러리 없이 동작하도록 폴링 방식을 쓴다 (기본 5초 간격).
"""
from __future__ import annotations

import collections
import os
import subprocess
import threading
import time

from . import config, quarantine
from .engine.score import VERDICTS, finalize, walk
from .engine.util import finding

PARTIAL = (".crdownload", ".download", ".part", ".partial", ".tmp", ".opdownload")


def notify(title: str, message: str) -> None:
    try:
        if config.IS_MAC:
            esc = lambda s: s.replace("\\", "\\\\").replace('"', '\\"')  # noqa: E731
            subprocess.run(["osascript", "-e", f'display notification "{esc(message)}" with title "{esc(title)}" sound name "Basso"'],
                           capture_output=True, timeout=10)
        elif config.IS_LINUX:
            subprocess.run(["notify-send", title, message], capture_output=True, timeout=10)
    except Exception:  # noqa: BLE001
        pass


class Watcher:
    def __init__(self, analyzer_factory, hashdb, settings: dict):
        self.analyzer_factory = analyzer_factory
        self.hashdb = hashdb
        self.settings = settings
        self.paths = [os.path.abspath(os.path.expanduser(p)) for p in settings.get("watch_paths", [])]
        self.events = collections.deque(maxlen=300)
        self._seen: dict[str, tuple[float, int]] = {}
        self._pending: dict[str, tuple[float, int]] = {}
        self._stop = threading.Event()
        self.thread: threading.Thread | None = None
        self.started = 0.0
        self.scanned = 0

    @property
    def running(self) -> bool:
        return bool(self.thread and self.thread.is_alive())

    def _snapshot(self) -> dict[str, tuple[float, int]]:
        snap = {}
        for root in self.paths:
            if not os.path.isdir(root):
                continue
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                dirnames[:] = [d for d in dirnames if not d.startswith(".") and d != "node_modules"]
                if dirpath.count(os.sep) - root.count(os.sep) > 4:
                    dirnames[:] = []
                for fn in filenames:
                    if fn.startswith(".") or fn.lower().endswith(PARTIAL):
                        continue
                    p = os.path.join(dirpath, fn)
                    try:
                        st = os.lstat(p)
                    except OSError:
                        continue
                    if st.st_mode & 0o170000 == 0o100000:
                        snap[p] = (st.st_mtime, st.st_size)
        return snap

    def start(self):
        if self.running:
            return
        self._stop.clear()
        self._seen = self._snapshot()  # 기존 파일은 기준선으로 (새 파일만 검사)
        self.started = time.time()
        self.thread = threading.Thread(target=self._loop, name="wvd-watch", daemon=True)
        self.thread.start()
        self._event("info", None, f"실시간 감시 시작: {', '.join(self.paths)} (기존 파일 {len(self._seen)}개는 기준선으로 등록)")

    def stop(self):
        self._stop.set()
        if self.thread:
            self.thread.join(timeout=10)
        self._event("info", None, "실시간 감시를 멈췄습니다")

    def _event(self, kind, node, msg):
        self.events.appendleft({"time": time.strftime("%H:%M:%S"), "kind": kind, "message": msg, "node": node})

    def _loop(self):
        analyzer = self.analyzer_factory()
        interval = max(2, int(self.settings.get("watch_interval", 5)))
        while not self._stop.wait(interval):
            try:
                snap = self._snapshot()
            except Exception as e:  # noqa: BLE001
                self._event("error", None, f"폴더를 읽지 못했습니다: {e}")
                continue
            for p, sig in snap.items():
                if self._seen.get(p) == sig:
                    continue
                # 다운로드 중일 수 있으므로 크기·시각이 한 주기 동안 그대로일 때 검사
                if self._pending.get(p) != sig:
                    self._pending[p] = sig
                    continue
                self._pending.pop(p, None)
                self._seen[p] = sig
                self._scan(analyzer, p)
            for p in list(self._seen):
                if p not in snap:
                    self._seen.pop(p, None)

    def _scan(self, analyzer, p):
        try:
            node = analyzer.analyze_path(p, p)
        except Exception as e:  # noqa: BLE001
            self._event("error", None, f"{os.path.basename(p)} 검사 실패: {e}")
            return
        def hash_check(x, _d):
            src = x.get("sha256") and self.hashdb.lookup(x["sha256"])
            if src:
                x["findings"].insert(0, finding("HASH-MATCH", "critical", "알려진 악성코드", "알려진 악성코드와 지문(SHA-256)이 일치", f"({src})"))
        walk(node, hash_check)
        finalize(node)
        self.scanned += 1
        lv = node["aggLevel"]
        verdict = VERDICTS[lv]["label"]
        if lv >= 3:
            top = sorted((f for f in node["findings"]), key=lambda f: f["severity"] != "critical")
            reason = top[0]["title"] if top else "내부 파일에서 위협 발견"
            msg = f"[{verdict}] {os.path.basename(p)} — {reason}"
            if lv >= 4 and self.settings.get("auto_quarantine"):
                try:
                    quarantine.quarantine(p, reason)
                    msg += " → 자동 격리함"
                    node["quarantined"] = True
                except Exception as e:  # noqa: BLE001
                    msg += f" (자동 격리 실패: {e})"
            self._event("threat", node, msg)
            if self.settings.get("notify"):
                notify("웹 바이러스 검사기 — 위협 발견", msg)
        else:
            self._event("scan", node, f"[{verdict}] {os.path.basename(p)}")

    def status(self) -> dict:
        return {"running": self.running, "paths": self.paths, "started": self.started, "scanned": self.scanned, "events": list(self.events)[:100]}
