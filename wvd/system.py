"""시스템 점검: 자동 실행 항목, 실행 중인 프로세스, 브라우저 확장, 셸 시작 파일, hosts, SSH 키.

각 항목은 파일 검사 결과와 같은 node 구조로 돌려주므로 같은 화면에서 보여 줄 수 있다.
관리자 권한 없이 읽을 수 있는 범위만 점검한다.
"""
from __future__ import annotations

import glob
import json
import os
import plistlib
import re
import subprocess

from . import config, external
from .engine.rules import run_rules
from .engine.score import finalize
from .engine.util import finding

HOME = os.path.expanduser("~")
TMP_DIR = re.compile(r"^(/tmp/|/private/tmp/|/var/tmp/|/private/var/tmp/|/Users/Shared/|/dev/shm/)")
VAR_FOLDERS = re.compile(r"^/(private/)?var/folders/")
# 개발 도구가 흔히 쓰는 숨김 폴더는 제외 (~/.nvm, ~/.cargo 등)
HIDDEN_DIR = re.compile(r"/\.(?!(nvm|cargo|rustup|pyenv|local|vscode|vscode-server|cursor|npm|bun|deno|sdkman|gradle|m2|docker|orbstack|rbenv|volta|asdf|conda|"
                        r"claude|codeium|config|gem|pnpm|yarn|nix|cache|lmstudio|ollama|windsurf|zed|jenv|goenv|nodenv|swiftpm|git|Trash|dotnet|bin|kube|terraform\.d|tfenv|fly|wasmtime|foundry|lima|colima)(/|$))[^/]+/")


def path_risk(p: str):
    """(심각도, 설명) 또는 None — 실행 파일 위치가 수상한지 판단."""
    if TMP_DIR.search(p):
        return "high", "임시/공용 폴더"
    if VAR_FOLDERS.search(p) and "/AppTranslocation/" not in p and "code_sign_clone" not in p:
        return "low", "사용자 임시 폴더(/var/folders)"
    if HIDDEN_DIR.search(p):
        return "low", "숨김 폴더"
    return None
SYSTEM_PREFIX = ("/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/bin/", "/sbin/", "/usr/lib/", "/Library/Apple/")
MINER_NAMES = re.compile(r"\b(xmrig|xmr-stak|minerd|cpuminer|ccminer|kdevtmpfsi|kinsing|nbminer|lolminer|t-rex|phoenixminer|cgminer|bfgminer)\b", re.I)
INTERP = re.compile(r"(^|/)(bash|sh|zsh|dash|python[\d.]*|perl|ruby|osascript|node|curl|wget|nc|ncat)$")


def _short(p: str) -> str:
    return p.replace(HOME, "~", 1) if p.startswith(HOME) else p


def _node(path, label, findings, info=None, kind="system", size=0):
    n = {"name": os.path.basename(path.rstrip("/")) or path, "path": path, "size": size, "kind": kind, "label": label,
         "findings": findings, "info": {k: v for k, v in (info or {}).items() if v not in (None, "", [])}}
    return finalize(n)


def _rules_text(rules, text, rel="cmd.sh"):
    return run_rules(rules, text, "text", os.path.splitext(rel)[1] or ".sh", rel)


# ───────── macOS 자동 실행 항목 ─────────

def check_launch_items(rules, analyzer) -> list[dict]:
    out = []
    dirs = [(f"{HOME}/Library/LaunchAgents", "사용자 LaunchAgent"), ("/Library/LaunchAgents", "LaunchAgent (모든 사용자)"),
            ("/Library/LaunchDaemons", "LaunchDaemon (시스템, 관리자 권한)")]
    seen_prog = {}
    for d, label in dirs:
        for plist in sorted(glob.glob(os.path.join(d, "*.plist"))):
            findings, info = [], {}
            try:
                with open(plist, "rb") as f:
                    pl = plistlib.load(f)
            except Exception as e:  # noqa: BLE001
                out.append(_node(plist, label, [finding("LAUNCH-UNREADABLE", "low", "지속성", "읽을 수 없는 자동 실행 설정", str(e)[:200])]))
                continue
            lab = str(pl.get("Label", ""))
            args = pl.get("ProgramArguments") or []
            prog = pl.get("Program") or (args[0] if args else "")
            cmd = " ".join(str(a) for a in ([prog] if pl.get("Program") and not args else args))
            info.update({"label_name": lab, "command": cmd[:600], "run_at_load": pl.get("RunAtLoad"), "keep_alive": bool(pl.get("KeepAlive"))})
            if lab.startswith("com.apple.") and not plist.startswith("/System/"):
                findings.append(finding("LAUNCH-APPLE-IMPERSONATION", "high", "위장", "Apple 을 사칭한 자동 실행 항목",
                                        "com.apple. 로 시작하는 이름이지만 시스템 폴더가 아닌 곳에 있습니다. 악성코드가 정상 항목처럼 보이려고 자주 쓰는 수법입니다.", [lab]))
            risk = path_risk(prog) if prog else None
            if risk:
                findings.append(finding("LAUNCH-TMP-PROGRAM", "high" if risk[0] == "high" else "medium", "지속성", f"{risk[1]}의 프로그램을 자동 실행",
                                        "임시 폴더나 숨김 폴더에 있는 프로그램이 로그인·부팅 때마다 실행됩니다. 정상 앱은 보통 이렇게 설치되지 않습니다.", [prog]))
            if prog and not os.path.exists(prog) and prog.startswith("/"):
                findings.append(finding("LAUNCH-MISSING", "low", "정리 필요", "존재하지 않는 프로그램을 가리키는 항목",
                                        "삭제된 앱이 남긴 항목일 가능성이 큽니다. 필요 없다면 지워도 됩니다.", [prog]))
            if prog and INTERP.search(prog):
                findings.append(finding("LAUNCH-INTERPRETER", "medium", "지속성", "스크립트 해석기를 직접 실행하는 자동 실행 항목",
                                        "셸·파이썬 등으로 명령을 바로 실행합니다. 정상 앱은 보통 자기 실행 파일을 등록합니다.", [cmd[:300]]))
            findings += _rules_text(rules, cmd)
            if prog and os.path.isfile(prog) and prog not in seen_prog:
                seen_prog[prog] = True
                try:
                    pn = analyzer.analyze_path(prog, prog)
                    findings += [f for f in pn["findings"] if f["severity"] != "info"]
                    info["program_type"] = pn.get("label")
                except Exception:  # noqa: BLE001
                    pass
                if external.CODESIGN and not prog.startswith(SYSTEM_PREFIX):
                    f, si = external.codesign_check(prog)
                    findings += f
                    info.update(si)
                    if si.get("signature") == "서명 없음":
                        findings.append(finding("LAUNCH-UNSIGNED", "medium", "지속성", "서명 없는 프로그램이 자동 실행됨",
                                                "자동 실행되는 프로그램에 코드 서명이 없습니다. 개인이 만든 스크립트가 아니라면 확인이 필요합니다.", [prog]))
            out.append(_node(plist, label, findings, info))
    return out


# ───────── 프로세스 ─────────

def check_processes(rules) -> list[dict]:
    out = []
    try:
        r = subprocess.run(["ps", "-axww", "-o", "pid=,%cpu=,user=,comm="], capture_output=True, text=True, timeout=30)
        ra = subprocess.run(["ps", "-axww", "-o", "pid=,args="], capture_output=True, text=True, timeout=30)
    except Exception as e:  # noqa: BLE001
        return [_node("프로세스 목록", "프로세스", [finding("PROC-ERROR", "info", "정보", "프로세스 목록을 읽지 못했습니다", str(e))])]
    args = {}
    for line in ra.stdout.splitlines():
        p = line.strip().split(None, 1)
        if len(p) == 2:
            args[p[0]] = p[1]
    checked = {}
    for line in r.stdout.splitlines():
        p = line.strip().split(None, 3)
        if len(p) < 4:
            continue
        pid, cpu, user, exe = p[0], float(p[1] or 0), p[2], p[3]
        cmd = args.get(pid, exe)
        findings = []
        risk = path_risk(exe)
        if risk:
            findings.append(finding("PROC-TMP", risk[0], "실행 중", f"{risk[1]}에서 실행 중인 프로세스",
                                    "정상 프로그램은 보통 임시 폴더나 숨김 폴더에서 계속 실행되지 않습니다.", [cmd[:300]]))
        if MINER_NAMES.search(cmd):
            findings.append(finding("PROC-MINER", "critical", "채굴", "암호화폐 채굴 프로그램 실행 중", "", [cmd[:300]]))
        findings += _rules_text(rules, cmd)
        info = {"pid": pid, "user": user, "cpu": f"{cpu:.0f}%", "command": cmd[:500]}
        if exe.startswith("/") and not exe.startswith(SYSTEM_PREFIX) and external.CODESIGN and os.path.isfile(exe):
            if exe not in checked and len(checked) < 400:
                checked[exe] = external.codesign_check(exe)
            if exe in checked:
                f, si = checked[exe]
                findings += f
                info.update(si)
                if si.get("signature") == "서명 없음":
                    findings.append(finding("PROC-UNSIGNED", "low", "실행 중", "서명 없는 프로그램 실행 중",
                                            "직접 빌드한 개발 도구라면 정상입니다. 모르는 프로그램이라면 확인하세요.", [exe]))
                    if cpu >= 80:
                        findings.append(finding("PROC-HIGH-CPU", "medium", "채굴", "서명 없는 프로그램이 CPU 를 과다 사용",
                                                f"CPU 사용률 {cpu:.0f}% — 숨은 채굴기의 특징일 수 있습니다.", [exe]))
        if findings:
            out.append(_node(f"[PID {pid}] {exe}", "실행 중인 프로세스", findings, info))
    return out


# ───────── 셸 시작 파일, cron, hosts, SSH ─────────

def check_shell_and_cron(rules) -> list[dict]:
    out = []
    for f in ["~/.zshrc", "~/.zprofile", "~/.zshenv", "~/.zlogin", "~/.bashrc", "~/.bash_profile", "~/.profile", "~/.bash_login"]:
        p = os.path.expanduser(f)
        if not os.path.isfile(p):
            continue
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                text = fh.read(2 * 1024 * 1024)
        except OSError:
            continue
        fs = _rules_text(rules, text, ".sh")
        if fs:
            out.append(_node(p, "셸 시작 파일", fs, {"note": "터미널을 열 때마다 실행되는 파일"}))
    try:
        r = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=15)
        jobs = [ln for ln in r.stdout.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        if jobs:
            text = "\n".join(jobs)
            fs = _rules_text(rules, text, ".sh")
            fs.insert(0, finding("CRON-JOBS", "low", "지속성", f"예약 작업(cron) {len(jobs)}개 등록됨",
                                 "직접 등록한 작업이 아니라면 확인하세요. 악성코드가 재감염용으로 자주 사용합니다.", jobs[:10]))
            out.append(_node("crontab (현재 사용자)", "예약 작업", fs))
    except Exception:  # noqa: BLE001
        pass
    try:
        with open("/etc/hosts", encoding="utf-8", errors="replace") as fh:
            lines = [ln.split("#")[0].split() for ln in fh]
        bad = []
        for parts in lines:
            if len(parts) < 2:
                continue
            ip, names = parts[0], parts[1:]
            for nm in names:
                if nm in ("localhost", "broadcasthost") or nm.endswith(".local"):
                    continue
                if re.search(r"(apple|icloud|microsoft|windowsupdate|google|naver|kakao|virustotal|malwarebytes|avast|kaspersky|norton|ahnlab|eset|bitdefender|clamav|bank|kbstar|shinhan|wooribank|hanabank|nhbank|toss)", nm, re.I):
                    bad.append(f"{ip} {nm}")
        if bad:
            out.append(_node("/etc/hosts", "hosts 파일",
                             [finding("HOSTS-HIJACK", "medium", "피싱", "주요 사이트 주소가 hosts 파일에서 변경됨",
                                      "은행·백신·업데이트 사이트 주소를 다른 곳으로 돌리거나 차단하는 설정입니다. 직접 설정한 것이 아니라면 파밍(가짜 사이트 유도)일 수 있습니다.", bad[:10])]))
    except OSError:
        pass
    ak = os.path.expanduser("~/.ssh/authorized_keys")
    if os.path.isfile(ak):
        try:
            with open(ak, encoding="utf-8", errors="replace") as fh:
                keys = [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
            if keys:
                out.append(_node(ak, "SSH 접속 허용 키",
                                 [finding("SSH-AUTHORIZED-KEYS", "low", "원격제어", f"이 계정에 원격 접속을 허용하는 키 {len(keys)}개",
                                          "본인이 등록한 키인지 확인하세요. 공격자가 몰래 키를 추가해 백도어로 쓰는 경우가 있습니다.",
                                          [k.split()[-1] if len(k.split()) >= 3 else k[:60] + "…" for k in keys[:10]])]))
        except OSError:
            pass
    return out


# ───────── 브라우저 확장 (Chromium 계열) ─────────

BROWSERS = {
    "Chrome": "~/Library/Application Support/Google/Chrome",
    "Edge": "~/Library/Application Support/Microsoft Edge",
    "Brave": "~/Library/Application Support/BraveSoftware/Brave-Browser",
    "Arc": "~/Library/Application Support/Arc/User Data",
    "Whale": "~/Library/Application Support/Naver/Whale",
    "Chromium": "~/Library/Application Support/Chromium",
} if config.IS_MAC else {
    "Chrome": "~/.config/google-chrome", "Chromium": "~/.config/chromium", "Brave": "~/.config/BraveSoftware/Brave-Browser",
    "Edge": "~/.config/microsoft-edge",
} if config.IS_LINUX else {
    "Chrome": "~/AppData/Local/Google/Chrome/User Data", "Edge": "~/AppData/Local/Microsoft/Edge/User Data",
    "Whale": "~/AppData/Local/Naver/Naver Whale/User Data",
}
POWER_PERMS = {"webRequest", "webRequestBlocking", "declarativeNetRequest", "cookies", "debugger", "nativeMessaging", "proxy", "scripting",
               "clipboardRead", "history", "tabs", "management", "privacy", "desktopCapture"}


def _ext_name(manifest: dict, ext_dir: str) -> str:
    name = str(manifest.get("name", ""))
    m = re.match(r"__MSG_(\w+)__", name)
    if m:
        key = m.group(1).lower()
        for loc in (manifest.get("default_locale", "en"), "ko", "en"):
            try:
                with open(os.path.join(ext_dir, "_locales", loc, "messages.json"), encoding="utf-8-sig") as f:
                    msgs = {k.lower(): v for k, v in json.load(f).items()}
                if key in msgs:
                    return msgs[key].get("message", name)
            except (OSError, ValueError):
                continue
    return name


def check_browser_extensions(rules, analyzer) -> list[dict]:
    out = []
    for browser, base in BROWSERS.items():
        base = os.path.expanduser(base)
        for man_path in sorted(glob.glob(os.path.join(base, "*", "Extensions", "*", "*", "manifest.json"))):
            ext_dir = os.path.dirname(man_path)
            ext_id = os.path.basename(os.path.dirname(ext_dir))
            try:
                with open(man_path, encoding="utf-8-sig") as f:
                    man = json.load(f)
            except (OSError, ValueError):
                continue
            name = _ext_name(man, ext_dir)
            perms = [p for p in (man.get("permissions") or []) if isinstance(p, str)]
            hosts = [p for p in (man.get("host_permissions") or []) + [p for p in perms if "://" in p or p == "<all_urls>"] if isinstance(p, str)]
            for cs in man.get("content_scripts") or []:
                hosts += [m for m in cs.get("matches", []) if isinstance(m, str)]
            all_sites = any(h in ("<all_urls>", "*://*/*", "http://*/*", "https://*/*") for h in hosts)
            power = sorted(POWER_PERMS & set(perms))
            findings = []
            if all_sites and power:
                findings.append(finding("EXT-BROAD", "low", "브라우저 확장", "모든 사이트 접근 + 강력한 권한",
                                        "모든 웹사이트의 내용을 읽고 바꿀 수 있고, 다음 권한도 가집니다. 광고 차단기·비밀번호 관리자도 이런 권한을 쓰지만, 모르는 확장이라면 삭제를 고려하세요.", [", ".join(power)]))
            if "update_url" not in man:
                findings.append(finding("EXT-SIDELOADED", "medium", "브라우저 확장", "웹 스토어 밖에서 설치된 확장",
                                        "공식 웹 스토어를 거치지 않고 설치된 확장입니다. 직접 개발 중인 확장이 아니라면 악성 확장일 가능성이 있습니다."))
            elif not man.get("update_url", "").startswith(("https://clients2.google.com/", "https://edge.microsoft.com/", "https://extensions.naver.com", "https://store.whale.naver.com")):
                findings.append(finding("EXT-FOREIGN-UPDATE", "medium", "브라우저 확장", "비공식 서버에서 업데이트되는 확장",
                                        "확장 업데이트를 공식 스토어가 아닌 서버에서 받습니다.", [man.get("update_url", "")]))
            js_files = glob.glob(os.path.join(ext_dir, "**", "*.js"), recursive=True)[:300]
            for js in js_files:
                try:
                    n = analyzer.analyze_path(js, js)
                except Exception:  # noqa: BLE001
                    continue
                for f in n["findings"]:
                    if f["severity"] in ("critical", "high", "medium"):
                        f = dict(f)
                        f["evidence"] = [{"text": os.path.relpath(js, ext_dir)}] + (f.get("evidence") or [])[:2]
                        findings.append(f)
            info = {"browser": browser, "extension_id": ext_id, "version": man.get("version"), "permissions": perms[:40], "hosts": hosts[:20]}
            node = _node(ext_dir, f"{browser} 확장: {name}", findings, info)
            node["name"] = f"{name} ({browser})"
            out.append(node)
    return out


# ───────── Linux / Windows 기본 점검 ─────────

def check_linux(rules) -> list[dict]:
    out = []
    if os.path.exists("/etc/ld.so.preload"):
        out.append(_node("/etc/ld.so.preload", "라이브러리 강제 로드", [finding("LINUX-LDPRELOAD", "high", "지속성", "/etc/ld.so.preload 존재",
                                                                       "모든 프로그램에 라이브러리를 강제로 끼워 넣는 설정으로, 루트킷이 자주 사용합니다.")]))
    for pattern, label in (("~/.config/autostart/*.desktop", "자동 시작 항목"), ("~/.config/systemd/user/*.service", "사용자 systemd 서비스"),
                           ("/etc/systemd/system/*.service", "systemd 서비스"), ("/etc/cron.d/*", "cron 작업")):
        for p in glob.glob(os.path.expanduser(pattern)):
            try:
                with open(p, encoding="utf-8", errors="replace") as f:
                    text = f.read(256 * 1024)
            except OSError:
                continue
            fs = _rules_text(rules, text, ".sh")
            exe = re.findall(r"^(?:Exec|ExecStart)\s*=\s*(\S+)", text, re.M)
            for e in exe:
                if path_risk(e):
                    fs.append(finding("LINUX-TMP-AUTOSTART", "high", "지속성", "임시/숨김 폴더의 프로그램을 자동 실행", "", [e]))
            if fs:
                out.append(_node(p, label, fs))
    return out


def check_windows(rules) -> list[dict]:
    out = []
    try:
        import winreg  # type: ignore
    except ImportError:
        return out
    keys = [(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"), (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"), (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce")]
    for hive, sub in keys:
        try:
            k = winreg.OpenKey(hive, sub)
        except OSError:
            continue
        i = 0
        while True:
            try:
                name, val, _ = winreg.EnumValue(k, i)
            except OSError:
                break
            i += 1
            cmd = str(val)
            fs = _rules_text(rules, cmd, ".cmd")
            if re.search(r"\\(Temp|AppData\\Local\\Temp|Users\\Public)\\", cmd, re.I):
                fs.append(finding("WIN-RUN-TMP", "high", "지속성", "임시 폴더의 프로그램이 시작 프로그램으로 등록됨", "", [cmd[:300]]))
            if re.search(r"(powershell|mshta|wscript|cscript|rundll32|regsvr32)", cmd, re.I):
                fs.append(finding("WIN-RUN-LOLBIN", "medium", "지속성", "스크립트 실행 도구가 시작 프로그램으로 등록됨", "", [cmd[:300]]))
            out.append(_node(f"{sub}\\{name}", "Windows 시작 프로그램", fs, {"command": cmd[:500]}))
    for d in (os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"), os.path.expandvars(r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp")):
        for p in glob.glob(os.path.join(d, "*")):
            out.append(_node(p, "시작프로그램 폴더", [finding("WIN-STARTUP-FILE", "low", "지속성", "시작프로그램 폴더의 항목", "로그인할 때마다 실행됩니다.", [p])]))
    return out


def run_system_check(rules, analyzer, progress=None) -> list[dict]:
    steps = []
    if config.IS_MAC:
        steps += [("자동 실행 항목", lambda: check_launch_items(rules, analyzer))]
    if config.IS_LINUX:
        steps += [("자동 실행 항목", lambda: check_linux(rules))]
    if config.IS_WIN:
        steps += [("시작 프로그램", lambda: check_windows(rules))]
    steps += [("셸·cron·hosts·SSH", lambda: check_shell_and_cron(rules)) if not config.IS_WIN else ("", lambda: []),
              ("브라우저 확장", lambda: check_browser_extensions(rules, analyzer)),
              ("실행 중인 프로세스", lambda: check_processes(rules) if not config.IS_WIN else [])]
    out = []
    for name, fn in steps:
        if progress and name:
            progress(name)
        try:
            out += fn()
        except Exception as e:  # noqa: BLE001
            out.append(_node(f"[{name}]", "점검 오류", [finding("SYSCHECK-ERROR", "info", "정보", f"{name} 점검 중 오류", f"{type(e).__name__}: {e}")]))
    return out
