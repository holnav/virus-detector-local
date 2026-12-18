"""검사 작업: 파일 수집 → 여러 프로세스로 병렬 분석 → 해시 DB / ClamAV / YARA / 서명 / 평판 조회 → 결과."""
from __future__ import annotations

import concurrent.futures as cf
import json
import os
import re
import threading
import time

from . import config, external, intel
from .engine.analyze import Analyzer
from .engine.rules import compile_rules
from .engine.score import finalize, walk
from .engine.util import finding
from .jsonio import dump_file

DEP_RE = re.compile(r"(^|/)(node_modules|\.git/objects|venv|\.venv|__pycache__|\.tox|\.mypy_cache|\.gradle|Pods)(/|$)")
SYSTEM_SKIP = ["/dev", "/proc", "/sys", "/System/Volumes", "/private/var/vm", "/Volumes/com.apple.TimeMachine.localsnapshots"]


def load_rules():
    with open(os.path.join(config.DATA_DIR, "rules.json"), encoding="utf-8") as f:
        base = json.load(f)
    # `wvd update --rules` 로 받은 최신 규칙이 더 새 버전이면 그것을 쓴다
    upd = os.path.join(config.APP_DIR, "rules.json")
    if os.path.exists(upd):
        try:
            with open(upd, encoding="utf-8") as f:
                newer = json.load(f)
            if str(newer.get("version", "")) >= str(base.get("version", "")) and newer.get("rules"):
                base = newer
        except (OSError, ValueError):
            pass
    custom = []
    p = os.path.join(config.APP_DIR, "custom_rules.json")
    if os.path.exists(p):
        try:
            with open(p, encoding="utf-8") as f:
                c = json.load(f)
            custom = c.get("rules", c) if isinstance(c, dict) else c
        except (OSError, ValueError):
            pass
    return base, custom


def analyzer_options(settings: dict) -> dict:
    return {
        "max_bytes": max(1, int(settings["max_file_mb"])) * 1024 * 1024,
        "max_depth": int(settings["max_depth"]),
        "scan_archives": int(settings["max_depth"]) > 0,
        "external_unpack": bool(settings["external_unpack"]),
    }


def make_analyzer(settings: dict, with_yara: bool = True) -> tuple[Analyzer, dict]:
    base, custom = load_rules()
    rules, errors = compile_rules(list(base.get("rules", [])) + list(custom))
    hooks = []
    yara_errors = []
    if with_yara and settings.get("use_yara"):
        compiled, yara_errors = external.compile_yara()
        if compiled is not None:
            hooks.append(external.make_yara_hook(compiled))
    meta = {"rules": len(rules), "rule_errors": errors, "rules_version": base.get("version"), "yara_errors": yara_errors, "yara_hook": bool(hooks)}
    return Analyzer(rules, analyzer_options(settings), hooks), meta


# ───────── 워커 프로세스 ─────────
_W: dict = {}


def _worker_init(settings: dict):
    _W["an"], _ = make_analyzer(settings)
    _W["verify"] = bool(settings.get("verify_signatures")) and config.IS_MAC


def _worker_scan(path: str) -> dict:
    t0 = time.time()
    try:
        node = _W["an"].analyze_path(path, path)
    except Exception as e:  # noqa: BLE001
        node = {"name": os.path.basename(path), "path": path, "size": _size(path), "kind": "error", "label": "검사 실패",
                "findings": [], "notes": [f"검사하지 못했습니다: {type(e).__name__}: {e}"]}
    if _W.get("verify") and node.get("kind") in ("macho", "macho-fat") and node.get("info", {}).get("type") in ("실행 파일", "동적 라이브러리", "번들"):
        f, info = external.codesign_check(path)
        node["findings"].extend(f)
        node.setdefault("info", {}).update(info)
        if info.get("signature", "").startswith(("유효", "임시")):
            node["findings"] = [x for x in node["findings"] if x["id"] != "MACHO-UNSIGNED"]
    node["ms"] = int((time.time() - t0) * 1000)
    return node


def _size(p):
    try:
        return os.path.getsize(p)
    except OSError:
        return 0


# ───────── 검사 작업 ─────────

class ScanJob:
    def __init__(self, targets: list[str], settings: dict, hashdb, label: str = "검사"):
        self.targets = [os.path.abspath(os.path.expanduser(t)) for t in targets]
        self.settings = settings
        self.hashdb = hashdb
        self.label = label
        self.id = time.strftime("%Y%m%d-%H%M%S")
        self.phase = "대기"
        self.total = self.done = 0
        self.bytes_total = self.bytes_done = 0
        self.current = ""
        self.results: list[dict] = []
        self.errors: list[str] = []
        self.started = self.ended = 0.0
        self.cancelled = False
        self.running = False
        self.apps: list[str] = []
        self.engines: dict = {}
        self._lock = threading.Lock()

    # ── 수집 ──
    def _skips(self) -> list[str]:
        if not hasattr(self, "_skip_cache"):
            raw = SYSTEM_SKIP + [config.APP_DIR, config.PROJECT_DIR] + [os.path.expanduser(x) for x in self.settings.get("exclude", [])]
            raw = [x.rstrip("/") for x in raw if x]
            # 사용자가 직접 그 폴더(또는 그 안)를 검사하겠다고 지정한 경우에는 제외하지 않는다
            self._skip_cache = [x for x in raw if not any(t == x or t.startswith(x + "/") for t in self.targets)]
        return self._skip_cache

    def _excluded(self, path: str) -> bool:
        p = path.replace("\\", "/")
        if any(p == x or p.startswith(x + "/") for x in self._skips()):
            return True
        return bool(self.settings.get("skip_deps") and DEP_RE.search(p))

    def collect(self) -> list[tuple[str, int]]:
        files = []
        for t in self.targets:
            if os.path.isfile(t) and not os.path.islink(t):
                files.append((t, _size(t)))
                continue
            if not os.path.isdir(t):
                self.errors.append(f"경로를 찾을 수 없습니다: {t}")
                continue
            for dirpath, dirnames, filenames in os.walk(t, followlinks=False, onerror=lambda e: self.errors.append(f"접근 불가: {e.filename}")):
                if self.cancelled:
                    return files
                keep = []
                for d in dirnames:
                    full = os.path.join(dirpath, d)
                    if os.path.islink(full) or self._excluded(full):
                        continue
                    if d.endswith(".app"):
                        self.apps.append(full)
                    keep.append(d)
                dirnames[:] = sorted(keep)
                for fn in filenames:
                    p = os.path.join(dirpath, fn)
                    if os.path.islink(p) or self._excluded(p):
                        continue
                    try:
                        st = os.lstat(p)
                    except OSError:
                        continue
                    if not (st.st_mode & 0o170000 == 0o100000):  # 일반 파일만
                        continue
                    files.append((p, st.st_size))
                self.current = dirpath
                self.total = len(files)
        return files

    # ── 실행 ──
    def run(self) -> list[dict]:
        self.running = True
        self.started = time.time()
        try:
            self._run()
        except Exception as e:  # noqa: BLE001
            self.errors.append(f"검사 중 오류: {type(e).__name__}: {e}")
        finally:
            self.ended = time.time()
            self.running = False
            self.phase = "중지됨" if self.cancelled else "완료"
            self.current = ""
            self._save()
        return self.results

    def _run(self):
        s = self.settings
        self.phase = "파일 목록 수집"
        files = self.collect()
        self.total = len(files)
        self.bytes_total = sum(sz for _, sz in files)
        if self.cancelled:
            return
        self.phase = "분석"
        n = s.get("workers") or max(1, (os.cpu_count() or 2) - 1)
        n = max(1, min(n, 16, len(files) or 1))
        _, meta = make_analyzer(s, with_yara=False)
        self.engines = {"rules": meta["rules"], "rules_version": meta["rules_version"], "hashes": self.hashdb.count(),
                        "clamav": s.get("use_clamav") and external.clamav_info()["available"],
                        "yara": s.get("use_yara") and external.yara_info()["available"],
                        "codesign": bool(s.get("verify_signatures") and external.CODESIGN)}
        sizes = dict(files)
        queue = [p for p, _ in files]
        if len(queue) <= 3 or n == 1:
            _worker_init(s)
            for p in queue:
                if self.cancelled:
                    break
                self.current = p
                self._accept(_worker_scan(p), sizes)
        else:
            self._parallel(queue, sizes, n)
        if self.cancelled:
            return
        paths = [p for p, _ in files]
        if self.engines["clamav"]:
            self.phase = "ClamAV 검사"
            try:
                hits = external.clamav_scan(paths)
                by_path = {r["path"]: r for r in self.results}
                for p, sig in hits.items():
                    if p in by_path:
                        by_path[p]["findings"].insert(0, external.clamav_finding(sig))
            except Exception as e:  # noqa: BLE001
                self.errors.append(f"ClamAV 오류: {e}")
        if s.get("use_yara") and not external.yara and external.yara_info()["available"]:
            self.phase = "YARA 검사"
            try:
                hits = external.yara_cli_scan(paths)
                by_path = {r["path"]: r for r in self.results}
                for p, names in hits.items():
                    if p in by_path:
                        for nm in names[:20]:
                            by_path[p]["findings"].append(finding(f"YARA-{nm}"[:80], "high", "YARA", f"YARA: {nm}", "YARA 규칙과 일치했습니다."))
            except Exception as e:  # noqa: BLE001
                self.errors.append(f"YARA 오류: {e}")
        if self.apps and s.get("verify_signatures") and external.SPCTL:
            self.phase = "앱 공증(Gatekeeper) 확인"
            for app in self.apps[:300]:
                if self.cancelled:
                    return
                self.current = app
                f, info = external.gatekeeper_check(app)
                if f:
                    self.results.append({"name": os.path.basename(app), "path": app, "size": 0, "kind": "app", "label": "macOS 앱 번들",
                                         "findings": f, "info": info})
        for r in self.results:
            finalize(r)
        if s.get("intel_lookup"):
            self._intel()

    def _accept(self, node, sizes):
        def hash_check(x, _d):
            src = x.get("sha256") and self.hashdb.lookup(x["sha256"])
            if src:
                x["findings"].insert(0, finding("HASH-MATCH", "critical", "알려진 악성코드", "알려진 악성코드와 지문(SHA-256)이 일치",
                                                f"악성코드 데이터베이스에 등록된 파일과 정확히 같은 파일입니다. ({src})"))
        walk(node, hash_check)
        finalize(node)
        with self._lock:
            self.results.append(node)
            self.done += 1
            self.bytes_done += sizes.get(node["path"], node.get("size", 0))

    def _parallel(self, queue, sizes, n):
        idx = 0
        window = n * 3
        while idx < len(queue) and not self.cancelled:
            pool = cf.ProcessPoolExecutor(max_workers=n, initializer=_worker_init, initargs=(self.settings,))
            inflight: dict[cf.Future, str] = {}
            broken = False
            try:
                while (idx < len(queue) or inflight) and not self.cancelled:
                    while idx < len(queue) and len(inflight) < window:
                        p = queue[idx]
                        idx += 1
                        inflight[pool.submit(_worker_scan, p)] = p
                    done, _ = cf.wait(inflight, timeout=0.5, return_when=cf.FIRST_COMPLETED)
                    for fut in done:
                        p = inflight.pop(fut)
                        self.current = p
                        try:
                            self._accept(fut.result(), sizes)
                        except cf.process.BrokenProcessPool:
                            broken = True
                            self._accept({"name": os.path.basename(p), "path": p, "size": sizes.get(p, 0), "kind": "error", "label": "검사 실패",
                                          "findings": [], "notes": ["검사 프로세스가 비정상 종료되었습니다 (메모리 부족 등). 파일 크기 제한을 낮춰 보세요."]}, sizes)
                    if broken:
                        queue.extend(inflight.values())  # 아직 끝나지 않은 파일은 새 프로세스에서 다시 검사
                        inflight.clear()
                        break
            finally:
                pool.shutdown(wait=not self.cancelled, cancel_futures=True)
            if not broken:
                break

    def _intel(self):
        cands = []
        for r in self.results:
            walk(r, lambda x, d: cands.append(x) if x.get("sha256") and (x.get("level", 0) >= 2 or (x.get("kind") in ("pe", "elf", "macho", "macho-fat") and x.get("level", 0) >= 1)) else None)
        cands.sort(key=lambda x: (-x.get("level", 0), -x.get("score", 0)))
        cands = cands[: int(self.settings.get("intel_max", 20))]
        if not cands:
            return
        self.phase = "평판 조회 (해시만 전송)"
        for x in cands:
            if self.cancelled:
                return
            self.current = x["path"]
            res = intel.lookup(x["sha256"])
            x["intel"] = res
            x["findings"].extend(intel.findings_from(res))
        for r in self.results:
            finalize(r)

    def cancel(self):
        self.cancelled = True

    # ── 결과 ──
    def counts(self) -> dict:
        lv = [0, 0, 0, 0, 0]
        inner = 0
        size = 0
        with self._lock:
            results = list(self.results)
        for r in results:
            lv[r.get("aggLevel", 0)] += 1
            size += r.get("size", 0) or 0
            stack = list(r.get("children", []) or [])
            while stack:
                c = stack.pop()
                inner += 1
                stack.extend(c.get("children", []) or [])
        return {"files": len(results), "inner": inner, "bytes": size, "lv": lv}

    def status(self, since: int = 0) -> dict:
        with self._lock:
            new = self.results[since:]
        return {"id": self.id, "label": self.label, "phase": self.phase, "running": self.running, "cancelled": self.cancelled,
                "total": self.total, "done": self.done, "bytes_total": self.bytes_total, "bytes_done": self.bytes_done,
                "current": self.current, "started": self.started, "ended": self.ended, "errors": self.errors[-50:],
                "engines": self.engines, "counts": self.counts(), "results": new, "next": since + len(new), "targets": self.targets}

    def to_report(self) -> dict:
        c = self.counts()
        return {"tool": "Web Virus Detector (로컬)", "id": self.id, "label": self.label, "targets": self.targets,
                "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.started)) if self.started else None,
                "seconds": round((self.ended or time.time()) - self.started, 1) if self.started else 0,
                "engines": self.engines, "errors": self.errors,
                "summary": {"files": c["files"], "innerFiles": c["inner"], "bytes": c["bytes"], "malicious": c["lv"][4], "dangerous": c["lv"][3],
                            "suspicious": c["lv"][2], "notice": c["lv"][1], "clean": c["lv"][0], "cancelled": self.cancelled},
                "results": self.results}

    def _save(self):
        try:
            config.ensure_dirs()
            path = os.path.join(config.REPORT_DIR, f"scan-{self.id}.json")
            dump_file(self.to_report(), path)
            reports = sorted(x for x in os.listdir(config.REPORT_DIR) if x.startswith("scan-") and x.endswith(".json"))
            for old in reports[:-30]:
                os.remove(os.path.join(config.REPORT_DIR, old))
        except OSError as e:
            self.errors.append(f"보고서 저장 실패: {e}")


class SystemJob(ScanJob):
    """시스템 점검을 검사 작업과 같은 인터페이스로 실행한다."""

    def __init__(self, settings: dict, hashdb):
        super().__init__([], settings, hashdb, label="시스템 점검")

    def _run(self):
        from . import system
        an, meta = make_analyzer(self.settings)
        self.engines = {"rules": meta["rules"], "rules_version": meta["rules_version"], "hashes": self.hashdb.count(),
                        "codesign": bool(external.CODESIGN)}

        def progress(name):
            self.phase = name
            self.current = name

        nodes = system.run_system_check(an.rules, an, progress)
        for n in nodes:
            self._accept(n, {})
        self.total = self.done = len(nodes)
