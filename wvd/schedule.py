"""예약 검사: 매일 정해진 시각에 자동으로 검사하도록 운영체제 스케줄러에 등록한다.

- macOS: ~/Library/LaunchAgents/local.wvd.scheduled-scan.plist (launchctl)
- Linux: crontab 한 줄 (출력만 해 주고 사용자가 직접 등록)
- Windows: schtasks 명령 (출력만)
"""
from __future__ import annotations

import os
import plistlib
import shlex
import subprocess
import sys

from . import config

LABEL = "local.wvd.scheduled-scan"
PLIST = os.path.expanduser(f"~/Library/LaunchAgents/{LABEL}.plist")


def command(paths: list[str]) -> list[str]:
    return [sys.executable, os.path.join(config.PROJECT_DIR, "wvd.py"), "scan", "--quiet", "--notify", *[os.path.expanduser(p) for p in paths]]


def plist_bytes(paths: list[str], hour: int, minute: int) -> bytes:
    return plistlib.dumps({
        "Label": LABEL,
        "ProgramArguments": command(paths),
        "StartCalendarInterval": {"Hour": hour, "Minute": minute},
        "StandardOutPath": os.path.join(config.APP_DIR, "scheduled.log"),
        "StandardErrorPath": os.path.join(config.APP_DIR, "scheduled.log"),
        "ProcessType": "Background",
        "LowPriorityIO": True,
        "Nice": 10,
    })


def install(paths: list[str], hour: int, minute: int) -> str:
    if not config.IS_MAC:
        cmd = " ".join(shlex.quote(c) for c in command(paths))
        if config.IS_WIN:
            return f'schtasks /Create /SC DAILY /ST {hour:02d}:{minute:02d} /TN "WVD Scheduled Scan" /TR "{cmd}"\n위 명령을 직접 실행해 등록하세요.'
        return f"{minute} {hour} * * * {cmd}\n위 줄을 `crontab -e` 로 직접 추가하세요."
    config.ensure_dirs()
    os.makedirs(os.path.dirname(PLIST), exist_ok=True)
    uninstall(quiet=True)
    with open(PLIST, "wb") as f:
        f.write(plist_bytes(paths, hour, minute))
    uid = os.getuid()
    r = subprocess.run(["launchctl", "bootstrap", f"gui/{uid}", PLIST], capture_output=True, text=True)
    if r.returncode != 0:
        subprocess.run(["launchctl", "load", PLIST], capture_output=True)
    return f"매일 {hour:02d}:{minute:02d} 에 검사하도록 등록했습니다: {', '.join(paths)}\n설정 파일: {PLIST}"


def uninstall(quiet: bool = False) -> str:
    if not config.IS_MAC:
        return "macOS 외에서는 등록한 crontab/작업 스케줄러 항목을 직접 지우세요."
    if os.path.exists(PLIST):
        subprocess.run(["launchctl", "bootout", f"gui/{os.getuid()}", PLIST], capture_output=True)
        os.remove(PLIST)
        return "예약 검사를 해제했습니다."
    return "" if quiet else "등록된 예약 검사가 없습니다."


def status() -> dict:
    if not config.IS_MAC or not os.path.exists(PLIST):
        return {"installed": False}
    try:
        with open(PLIST, "rb") as f:
            pl = plistlib.load(f)
        t = pl.get("StartCalendarInterval", {})
        args = pl.get("ProgramArguments", [])
        paths = [a for a in args[args.index("--notify") + 1:]] if "--notify" in args else []
        return {"installed": True, "time": f"{t.get('Hour', 0):02d}:{t.get('Minute', 0):02d}", "paths": paths}
    except Exception:  # noqa: BLE001
        return {"installed": True}
