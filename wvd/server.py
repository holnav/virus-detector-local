"""로컬 웹 화면 서버 (127.0.0.1 전용).

보안:
- 127.0.0.1 에만 바인딩하고, Host 헤더가 localhost/127.0.0.1 이 아니면 거부 (DNS 리바인딩 방어)
- 실행할 때마다 새로 만드는 토큰을 모든 API 요청 헤더(X-WVD-Token)로 확인 (다른 웹사이트의 위조 요청 차단)
- 토큰은 화면 주소의 # 뒤에만 넣고 화면 파일에는 넣지 않음 (같은 컴퓨터의 다른 사용자가 화면을 열어 토큰을 읽는 것 차단)
"""
from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import threading
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import config, external, intel, quarantine, schedule
from .engine import archives
from .hashdb import HashDB
from .jsonio import dumps_bytes, text_bytes
from .report import to_html
from .scanner import ScanJob, SystemJob, make_analyzer
from .watch import Watcher

WEB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
MIME = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml"}


class App:
    def __init__(self):
        self.token = secrets.token_urlsafe(24)
        self.hashdb = HashDB()
        self.job: ScanJob | None = None
        self.watcher: Watcher | None = None
        self.update_log: list[str] = []
        self.updating = False
        self.lock = threading.Lock()

    def settings(self):
        return config.load_settings()

    def start_job(self, job: ScanJob):
        with self.lock:
            if self.job and self.job.running:
                raise RuntimeError("이미 검사가 진행 중입니다")
            self.job = job
        threading.Thread(target=job.run, daemon=True, name="wvd-scan").start()
        return job.id

    def status(self) -> dict:
        s = self.settings()
        ci = external.clamav_info()
        yi = external.yara_info()
        return {
            "platform": "macOS" if config.IS_MAC else "Windows" if config.IS_WIN else "Linux",
            "hashes": self.hashdb.info(),
            "rules": make_analyzer(s, with_yara=False)[1]["rules"],
            "clamav": ci, "yara": yi, "codesign": bool(external.CODESIGN),
            "bsdtar": archives._BSDTAR_OK, "hdiutil": bool(archives.HDIUTIL),
            "keys": {k: config.has_secret(k) for k in config.SECRET_NAMES},
            "schedule": schedule.status(), "settings": s, "home": os.path.expanduser("~"),
            "watch": self.watcher.status() if self.watcher else {"running": False, "events": [], "paths": s["watch_paths"]},
            "updating": self.updating, "update_log": self.update_log[-20:],
        }

    def run_update(self, what: list[str]):
        def work():
            self.updating = True
            try:
                for w in what:
                    try:
                        if w == "hashes":
                            r = self.hashdb.update(full=False)
                            self.update_log.append(f"악성 해시: {r['added']:,}개 추가 (총 {r['total']:,}개)")
                        elif w == "hashes-full":
                            r = self.hashdb.update(full=True)
                            self.update_log.append(f"악성 해시(전체): {r['added']:,}개 추가 (총 {r['total']:,}개)")
                        elif w == "yara":
                            r = external.yara_update("core")
                            self.update_log.append(f"YARA Forge 규칙 {r['files']}개 파일 저장")
                        elif w == "clamav":
                            self.update_log.append("ClamAV: " + external.clamav_update()[-300:])
                        elif w == "rules":
                            from .cli import update_rules
                            self.update_log.append(update_rules(self.settings().get("rules_url", "")))
                    except Exception as e:  # noqa: BLE001
                        self.update_log.append(f"{w} 업데이트 실패: {e}")
            finally:
                self.updating = False
        threading.Thread(target=work, daemon=True).start()


def pick_native(kind: str) -> str | None:
    """macOS 기본 파일/폴더 선택 창."""
    if not config.IS_MAC:
        return None
    script = 'POSIX path of (choose folder with prompt "검사할 폴더를 선택하세요")' if kind == "folder" else \
             'POSIX path of (choose file with prompt "검사할 파일을 선택하세요")'
    r = subprocess.run(["osascript", "-e", script], capture_output=True, text=True, timeout=600)
    return (r.stdout.strip() or None) if r.returncode == 0 else None


def _same(a: str, b: str) -> bool:
    return secrets.compare_digest(a.encode("utf-8", "surrogateescape"), b.encode())


def make_handler(app: App, port: int):
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class H(BaseHTTPRequestHandler):
        server_version = "wvd"

        def log_message(self, *a):  # 조용히
            pass

        def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
            data = body if isinstance(body, bytes) else text_bytes(body) if isinstance(body, str) else dumps_bytes(body)
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _guard(self, api: bool) -> bool:
            if self.headers.get("Host") not in allowed_hosts:
                self._send(403, {"error": "허용되지 않은 호스트"})
                return False
            if api and not _same(self.headers.get("X-WVD-Token", ""), app.token):
                self._send(403, {"error": "인증 토큰이 맞지 않습니다. 터미널에 나온 주소로 다시 여세요."})
                return False
            return True

        def _body(self) -> dict:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 2 * 1024 * 1024:
                raise ValueError("요청이 너무 큽니다")
            return json.loads(self.rfile.read(n) or b"{}") if n else {}

        # ── GET ──
        def do_GET(self):
            u = urllib.parse.urlparse(self.path)
            q = urllib.parse.parse_qs(u.query)
            if not u.path.startswith("/api/"):
                if not self._guard(False):
                    return
                return self._static(u.path)
            if u.path.startswith("/api/report/"):
                # 보고서 다운로드 링크는 새 창에서 열리므로 쿼리의 토큰으로 확인
                if self.headers.get("Host") not in allowed_hosts or not _same((q.get("t") or [""])[0], app.token):
                    return self._send(403, {"error": "forbidden"})
                return self._report(u.path)
            if not self._guard(True):
                return
            try:
                if u.path == "/api/status":
                    return self._send(200, app.status())
                if u.path == "/api/job":
                    if not app.job:
                        return self._send(200, {"none": True})
                    since = int((q.get("since") or ["0"])[0])
                    return self._send(200, app.job.status(since))
                if u.path == "/api/quarantine":
                    return self._send(200, {"items": quarantine.list_items()})
                if u.path == "/api/reports":
                    items = []
                    for fn in sorted(os.listdir(config.REPORT_DIR), reverse=True)[:30]:
                        if fn.startswith("scan-") and fn.endswith(".json"):
                            p = os.path.join(config.REPORT_DIR, fn)
                            try:
                                with open(p, encoding="utf-8") as f:
                                    r = json.load(f)
                                items.append({"id": r.get("id"), "label": r.get("label"), "started": r.get("started"), "targets": r.get("targets"), "summary": r.get("summary")})
                            except (OSError, ValueError):
                                continue
                    return self._send(200, {"items": items})
                if u.path == "/api/watch":
                    return self._send(200, app.watcher.status() if app.watcher else {"running": False, "events": []})
                return self._send(404, {"error": "없는 API"})
            except Exception as e:  # noqa: BLE001
                return self._send(500, {"error": str(e)})

        def _static(self, path):
            if path in ("/", ""):
                path = "/index.html"
            rel = path.lstrip("/")
            if rel not in {"index.html", "app.js", "style.css", "icon.svg"}:  # 화면 파일만 보낸다 (Windows 의 C:/... 경로 차단)
                return self._send(404, "not found", "text/plain; charset=utf-8")
            full = os.path.join(WEB_DIR, rel)
            if rel.startswith("..") or not os.path.isfile(full):
                return self._send(404, "not found", "text/plain; charset=utf-8")
            with open(full, "rb") as f:
                data = f.read()
            csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
            self._send(200, data, MIME.get(os.path.splitext(rel)[1], "application/octet-stream"), {"Content-Security-Policy": csp})

        def _report(self, path):
            m = re.match(r"^/api/report/([\w-]+)\.(json|html)$", path)
            if not m:
                return self._send(404, {"error": "없는 보고서"})
            rid, fmt = m.groups()
            if app.job and app.job.id == rid:
                rep = app.job.to_report()
            else:
                p = os.path.join(config.REPORT_DIR, f"scan-{rid}.json")
                if not os.path.isfile(p):
                    return self._send(404, {"error": "없는 보고서"})
                with open(p, encoding="utf-8") as f:
                    rep = json.load(f)
            name = f"scan-report-{rid}.{fmt}"
            if fmt == "json":
                return self._send(200, dumps_bytes(rep, indent=1), "application/json; charset=utf-8", {"Content-Disposition": f'attachment; filename="{name}"'})
            return self._send(200, to_html(rep), "text/html; charset=utf-8", {"Content-Disposition": f'attachment; filename="{name}"'})

        # ── POST ──
        def do_POST(self):
            u = urllib.parse.urlparse(self.path)
            if not self._guard(True):
                return
            try:
                b = self._body()
                r = self._post(u.path, b)
                return self._send(200, r if r is not None else {"ok": True})
            except (ValueError, FileNotFoundError, FileExistsError, PermissionError, RuntimeError, OSError) as e:
                return self._send(400, {"error": str(e)})
            except Exception as e:  # noqa: BLE001
                return self._send(500, {"error": f"{type(e).__name__}: {e}"})

        def _post(self, path, b):
            s = app.settings()
            if path == "/api/scan":
                targets = [t for t in (b.get("paths") or []) if isinstance(t, str) and t.strip()]
                if not targets:
                    raise ValueError("검사할 경로를 입력하세요")
                over = b.get("options") or {}
                run_settings = {**s, **{k: v for k, v in over.items() if k in config.DEFAULTS}}
                return {"id": app.start_job(ScanJob(targets, run_settings, app.hashdb))}
            if path == "/api/system-check":
                return {"id": app.start_job(SystemJob(s, app.hashdb))}
            if path == "/api/cancel":
                if app.job:
                    app.job.cancel()
                return None
            if path == "/api/pick":
                return {"path": pick_native(b.get("kind", "folder"))}
            if path == "/api/quarantine/add":
                return quarantine.quarantine(_real_path(b.get("path")), b.get("reason", ""))
            if path == "/api/quarantine/restore":
                return {"path": quarantine.restore(str(b.get("id", "")))}
            if path == "/api/quarantine/delete":
                quarantine.delete(str(b.get("id", "")))
                return None
            if path == "/api/trash":
                return {"path": quarantine.move_to_trash(_real_path(b.get("path")))}
            if path == "/api/reveal":
                quarantine.reveal(_real_path(b.get("path")))
                return None
            if path == "/api/lookup":
                sha = str(b.get("sha256", "")).lower()
                if not re.fullmatch(r"[0-9a-f]{64}", sha):
                    raise ValueError("SHA-256 형식이 아닙니다")
                res = intel.lookup(sha)
                return {"results": res, "findings": intel.findings_from(res)}
            if path == "/api/settings":
                return config.save_settings(b)
            if path == "/api/key":
                name = str(b.get("name"))
                config.set_secret(name, (b.get("value") or "").strip() or None)
                return {"set": config.has_secret(name)}
            if path == "/api/update":
                what = [w for w in (b.get("what") or []) if w in ("hashes", "hashes-full", "yara", "clamav", "rules")]
                if app.updating:
                    raise RuntimeError("이미 업데이트 중입니다")
                app.run_update(what)
                return None
            if path == "/api/watch/start":
                if app.watcher and app.watcher.running:
                    return app.watcher.status()
                app.watcher = Watcher(lambda: make_analyzer(app.settings())[0], app.hashdb, s)
                app.watcher.start()
                return app.watcher.status()
            if path == "/api/watch/stop":
                if app.watcher:
                    app.watcher.stop()
                return None
            if path == "/api/schedule":
                if b.get("action") == "uninstall":
                    return {"message": schedule.uninstall()}
                hh, mm = (int(x) for x in str(b.get("time", "09:00")).split(":"))
                paths = [p for p in (b.get("paths") or []) if isinstance(p, str) and p.strip()] or ["~/Downloads"]
                return {"message": schedule.install(paths, hh, mm)}
            raise ValueError("없는 API")

    return H


def _real_path(p) -> str:
    if not isinstance(p, str) or not p or " ▸ " in p:
        raise ValueError("압축 파일 안의 항목은 바깥 파일(압축 파일 자체)에 대해 작업하세요")
    return p


def serve(port: int = 8765, open_browser: bool = True):
    app = App()
    httpd = None
    for p in range(port, port + 20):
        try:
            httpd = ThreadingHTTPServer(("127.0.0.1", p), make_handler(app, p))
            port = p
            break
        except OSError:
            continue
    if httpd is None:
        raise SystemExit("사용할 수 있는 포트를 찾지 못했습니다")
    url = f"http://127.0.0.1:{port}/#{app.token}"
    print(f"웹 바이러스 검사기(로컬) 화면: {url}")
    print("주소의 # 뒤는 이번 실행에만 쓰는 비밀 토큰입니다. 다른 사람에게 보여주지 마세요.")
    print("끝내려면 이 창에서 Ctrl+C 를 누르세요.")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n종료합니다.")
    finally:
        if app.watcher:
            app.watcher.stop()
        if app.job:
            app.job.cancel()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    serve()
