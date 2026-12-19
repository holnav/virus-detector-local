"""명령줄 인터페이스.

  python3 wvd.py                       화면(UI) 열기
  python3 wvd.py scan ~/Downloads      폴더 검사
  python3 wvd.py system                시스템 점검
  python3 wvd.py update                악성 해시 목록 업데이트
  python3 wvd.py --help                전체 명령 보기
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import threading
import time
import urllib.request

from . import config, external, intel, quarantine, schedule
from .hashdb import HashDB
from .jsonio import dump_file, text_bytes
from .report import print_summary, to_html
from .scanner import ScanJob, SystemJob, make_analyzer


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    """https 가 아닌 주소로 넘기는 응답(리디렉션)을 따라가지 않는다."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise RuntimeError("암호화되지 않은 주소로 연결되어 규칙을 받지 않았습니다")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open_https(url: str, timeout: int):
    if not url.lower().startswith("https://"):
        raise RuntimeError("규칙 주소는 https:// 로 시작해야 합니다 (중간에서 규칙이 바뀌는 것을 막기 위함)")
    return urllib.request.build_opener(_HttpsOnly).open(urllib.request.Request(url, headers={"User-Agent": "wvd"}), timeout=timeout)


def update_rules(url: str) -> str:
    """웹 버전(GitHub Pages)의 data/rules.json, data/hashes.txt 를 받아 온다."""
    if not url:
        raise RuntimeError("설정에서 웹 버전 주소(rules_url)를 입력하세요. 예: https://<사용자>.github.io/<저장소>/")
    base = url.rstrip("/") + "/"
    with _open_https(base + "data/rules.json", 60) as r:
        doc = json.load(r)
    from .engine.rules import compile_rules
    rules, errors = compile_rules(doc)
    if not rules:
        raise RuntimeError("받은 규칙 파일이 올바르지 않습니다")
    config.ensure_dirs()
    with open(os.path.join(config.APP_DIR, "rules.json"), "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False)
    msg = f"규칙 {len(rules)}개 (버전 {doc.get('version')}) 저장" + (f", 오류 {len(errors)}개 제외" if errors else "")
    try:
        with _open_https(base + "data/hashes.txt", 120) as r:
            added = HashDB().add_lines(r.read().decode("utf-8", errors="replace").splitlines(), "웹 버전 해시 목록")
        msg += f" · 해시 {added:,}개 추가"
    except Exception as e:  # noqa: BLE001
        msg += f" · 해시 목록 받기 실패: {e}"
    return msg


def _progress(job: ScanJob, quiet: bool):
    if quiet or not sys.stderr.isatty():
        return
    spin = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    i = 0
    while job.running or not job.started:
        i += 1
        cur = job.current[-60:]
        pct = f"{job.done}/{job.total}" if job.total else ""
        sys.stderr.write(f"\r\033[K{spin[i % len(spin)]} {job.phase} {pct}  {cur}")
        sys.stderr.flush()
        time.sleep(0.15)
    sys.stderr.write("\r\033[K")


def _run_job(job: ScanJob, args) -> dict:
    t = threading.Thread(target=_progress, args=(job, args.quiet), daemon=True)
    t.start()
    try:
        job.run()
    except KeyboardInterrupt:
        job.cancel()
        print("\n중지했습니다.")
    t.join(timeout=1)
    rep = job.to_report()
    if args.json:
        dump_file(rep, args.json, indent=1)
    if args.html:
        with open(args.html, "wb") as f:
            f.write(text_bytes(to_html(rep)))
    if not args.quiet:
        print_summary(rep, color=sys.stdout.isatty())
        print(f"\n보고서: {os.path.join(config.REPORT_DIR, f'scan-{job.id}.json')}")
    return rep


def _exit_code(rep) -> int:
    s = rep["summary"]
    return 2 if s["malicious"] or s["dangerous"] else 1 if s["suspicious"] else 0


def cmd_scan(args):
    s = config.load_settings()
    if args.no_archives:
        s["max_depth"] = 0
    if args.workers:
        s["workers"] = args.workers
    if args.intel:
        s["intel_lookup"] = True
    if args.skip_deps:
        s["skip_deps"] = True
    job = ScanJob(args.paths, s, HashDB())
    rep = _run_job(job, args)
    if args.quarantine:
        n = 0
        for r in rep["results"]:
            if r.get("aggLevel", 0) >= 4 and os.path.isfile(r["path"]):
                try:
                    quarantine.quarantine(r["path"], "명령줄 자동 격리 (악성 판정)")
                    print(f"격리함: {r['path']}")
                    n += 1
                except Exception as e:  # noqa: BLE001
                    print(f"격리 실패: {r['path']} — {e}")
        print(f"{n}개 파일을 격리했습니다. 되돌리려면: python3 wvd.py quarantine list")
    if args.notify:
        sm = rep["summary"]
        bad = sm["malicious"] + sm["dangerous"]
        if bad:
            from .watch import notify
            notify("웹 바이러스 검사기 — 예약 검사", f"위험 파일 {bad}개를 발견했습니다. 화면에서 보고서를 확인하세요.")
    return _exit_code(rep)


def cmd_system(args):
    job = SystemJob(config.load_settings(), HashDB())
    return _exit_code(_run_job(job, args))


def cmd_update(args):
    db = HashDB()
    did = False
    if args.rules:
        print(update_rules(args.rules if args.rules != "auto" else config.load_settings().get("rules_url", "")))
        did = True
    if args.yara:
        r = external.yara_update(args.yara)
        print(f"YARA Forge ({args.yara}) 규칙 파일 {r['files']}개 → {r['path']}")
        if not external.yara and not external.yara_info()["cli"]:
            print("  참고: YARA 를 쓰려면 `python3 -m pip install yara-python` 또는 YARA 프로그램 설치가 필요합니다.")
        did = True
    if args.clamav:
        print(external.clamav_update())
        did = True
    if args.full or not did:
        print("악성 해시 목록을 받는 중…")
        r = db.update(full=args.full)
        print(f"{r['added']:,}개 추가, 총 {r['total']:,}개")
    return 0


def cmd_quarantine(args):
    if args.action == "list":
        items = quarantine.list_items()
        if not items:
            print("격리함이 비어 있습니다.")
        for m in items:
            print(f"{m['id']}  {m['quarantined_at']}  {m['original_path']}  ({m.get('reason', '')})")
    elif args.action == "add":
        for p in args.target:
            m = quarantine.quarantine(p, "명령줄에서 격리")
            print(f"격리함: {p} → ID {m['id']}")
    elif args.action == "restore":
        for q in args.target:
            print(f"복원함: {quarantine.restore(q)}")
    elif args.action == "delete":
        for q in args.target:
            if not args.yes:
                ans = input(f"{q} 를 격리함에서 영구 삭제합니다. 되돌릴 수 없습니다. 계속할까요? [y/N] ")
                if ans.strip().lower() != "y":
                    continue
            quarantine.delete(q)
            print(f"영구 삭제함: {q}")
    return 0


def cmd_watch(args):
    s = config.load_settings()
    if args.paths:
        s["watch_paths"] = args.paths
    if args.auto_quarantine:
        s["auto_quarantine"] = True
    from .watch import Watcher
    w = Watcher(lambda: make_analyzer(s)[0], HashDB(), s)
    w.start()
    print(w.status()["events"][0]["message"])
    print("Ctrl+C 로 종료합니다.")
    shown = 0
    try:
        while True:
            time.sleep(1)
            ev = list(reversed(w.status()["events"]))
            for e in ev[shown:]:
                print(f"{e['time']}  {e['message']}")
            shown = len(ev)
    except KeyboardInterrupt:
        w.stop()
    return 0


def cmd_schedule(args):
    if args.action == "install":
        hh, mm = (int(x) for x in args.time.split(":"))
        print(schedule.install(args.paths or ["~/Downloads"], hh, mm))
    elif args.action == "uninstall":
        print(schedule.uninstall())
    else:
        print(json.dumps(schedule.status(), ensure_ascii=False, indent=1))
    return 0


def cmd_lookup(args):
    import hashlib
    t = args.target
    if os.path.isfile(t):
        h = hashlib.sha256()
        with open(t, "rb") as f:
            for c in iter(lambda: f.read(1 << 22), b""):
                h.update(c)
        t = h.hexdigest()
    print(f"SHA-256: {t}")
    local = HashDB().lookup(t.lower())
    print(f"로컬 해시 DB: {'일치 — ' + local if local else '없음'}")
    for r in intel.lookup(t.lower()):
        print(json.dumps(r, ensure_ascii=False))
    return 0


def cmd_key(args):
    if args.action == "set":
        v = getpass.getpass(f"{config.SECRET_NAMES[args.name]} 입력 (화면에 보이지 않음): ").strip()
        config.set_secret(args.name, v or None)
        print("저장했습니다." + (" (macOS 키체인)" if config.IS_MAC else f" ({config.SECRETS_FILE}, 권한 600)"))
    else:
        config.set_secret(args.name, None)
        print("삭제했습니다.")
    return 0


def cmd_info(_args):
    s = config.load_settings()
    _, meta = make_analyzer(s, with_yara=False)
    db = HashDB()
    ci, yi = external.clamav_info(), external.yara_info()
    from .engine.archives import _BSDTAR_OK, HDIUTIL
    print(f"규칙: {meta['rules']}개 (버전 {meta['rules_version']})")
    print(f"악성 해시 DB: {db.count():,}개 (업데이트: {db.get_meta('updated') or '안 함'})")
    print(f"ClamAV: {ci.get('version') if ci['available'] else '설치 안 됨'}")
    print(f"YARA: {'사용 가능' if yi['available'] else '설치 안 됨' if not yi['installed'] else '규칙 없음 (wvd update --yara core)'} · 규칙 파일 {yi['rule_files']}개")
    print(f"압축 해제(bsdtar): {'사용 가능' if _BSDTAR_OK else '없음'} · DMG(hdiutil): {'사용 가능' if HDIUTIL else '없음'} · 코드 서명 검증: {'사용 가능' if external.CODESIGN else '없음'}")
    print(f"평판 조회 키: VirusTotal {'있음' if config.has_secret('virustotal') else '없음'} · abuse.ch {'있음' if config.has_secret('abusech') else '없음'}")
    print(f"데이터 폴더: {config.APP_DIR}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="wvd", description="웹 바이러스 검사기 (로컬 버전)")
    sub = p.add_subparsers(dest="cmd")

    ui = sub.add_parser("ui", help="화면 열기 (기본)")
    ui.add_argument("--port", type=int, default=8765)
    ui.add_argument("--no-browser", action="store_true")

    def outputs(sp):
        sp.add_argument("--json", metavar="FILE", help="결과를 JSON 으로 저장")
        sp.add_argument("--html", metavar="FILE", help="보고서를 HTML 로 저장")
        sp.add_argument("-q", "--quiet", action="store_true", help="요약을 출력하지 않음")

    sc = sub.add_parser("scan", help="파일·폴더 검사")
    sc.add_argument("paths", nargs="+")
    outputs(sc)
    sc.add_argument("--no-archives", action="store_true", help="압축 파일 내부를 검사하지 않음")
    sc.add_argument("--skip-deps", action="store_true", help="node_modules 등 의존성 폴더 건너뛰기")
    sc.add_argument("--workers", type=int, default=0)
    sc.add_argument("--intel", action="store_true", help="의심 파일 해시를 VirusTotal/MalwareBazaar 에 조회")
    sc.add_argument("--quarantine", action="store_true", help="'악성' 판정 파일을 격리함으로 옮김")
    sc.add_argument("--notify", action="store_true", help="위험 파일 발견 시 알림 (예약 검사용)")

    sy = sub.add_parser("system", help="시스템 점검 (자동 실행 항목·프로세스·브라우저 확장 등)")
    outputs(sy)

    up = sub.add_parser("update", help="데이터베이스 업데이트")
    up.add_argument("--full", action="store_true", help="MalwareBazaar 전체 해시 목록 (수십만 건)")
    up.add_argument("--yara", choices=["core", "extended", "full"], help="YARA Forge 규칙 내려받기")
    up.add_argument("--clamav", action="store_true", help="ClamAV 시그니처 업데이트 (freshclam)")
    up.add_argument("--rules", metavar="URL", help="웹 버전 주소에서 규칙 받기 ('auto' = 설정의 주소)")

    q = sub.add_parser("quarantine", help="격리함 관리")
    q.add_argument("action", choices=["list", "add", "restore", "delete"])
    q.add_argument("target", nargs="*", help="add: 파일 경로 / restore·delete: 격리 ID")
    q.add_argument("-y", "--yes", action="store_true", help="삭제 확인을 묻지 않음")

    w = sub.add_parser("watch", help="실시간 감시 (기본: 다운로드·데스크톱)")
    w.add_argument("paths", nargs="*")
    w.add_argument("--auto-quarantine", action="store_true")

    sch = sub.add_parser("schedule", help="매일 예약 검사")
    sch.add_argument("action", choices=["install", "uninstall", "status"])
    sch.add_argument("paths", nargs="*")
    sch.add_argument("--time", default="09:00", help="HH:MM (기본 09:00)")

    lk = sub.add_parser("lookup", help="파일/해시 평판 조회 (해시만 전송)")
    lk.add_argument("target")

    k = sub.add_parser("key", help="API 키 저장/삭제")
    k.add_argument("action", choices=["set", "remove"])
    k.add_argument("name", choices=list(config.SECRET_NAMES))

    sub.add_parser("info", help="엔진·데이터베이스 상태")

    args = p.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # 이상한 파일 이름이 있어도 출력이 멈추지 않도록
        except (AttributeError, ValueError):
            pass
    if args.cmd in (None, "ui"):
        from .server import serve
        return serve(getattr(args, "port", 8765), not getattr(args, "no_browser", False))
    handlers = {"scan": cmd_scan, "system": cmd_system, "update": cmd_update, "quarantine": cmd_quarantine, "watch": cmd_watch,
                "schedule": cmd_schedule, "lookup": cmd_lookup, "key": cmd_key, "info": cmd_info}
    try:
        return handlers[args.cmd](args)
    except KeyboardInterrupt:
        return 130
    except Exception as e:  # noqa: BLE001
        print(f"오류: {e}", file=sys.stderr)
        return 3
