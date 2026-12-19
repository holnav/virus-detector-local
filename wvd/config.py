"""설정, 데이터 폴더, 비밀값(API 키) 관리."""
from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import threading

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(PROJECT_DIR, "data")
APP_DIR = os.path.expanduser(os.environ.get("WVD_HOME", "~/.wvd"))
QUARANTINE_DIR = os.path.join(APP_DIR, "quarantine")
REPORT_DIR = os.path.join(APP_DIR, "reports")
YARA_DIR = os.path.join(APP_DIR, "yara")
HASH_DB = os.path.join(APP_DIR, "hashes.db")
SETTINGS_FILE = os.path.join(APP_DIR, "settings.json")
SECRETS_FILE = os.path.join(APP_DIR, "secrets.json")
IS_MAC = platform.system() == "Darwin"
IS_WIN = platform.system() == "Windows"
IS_LINUX = platform.system() == "Linux"

DEFAULTS = {
    "max_file_mb": 256,          # 파일 1개에서 내용 분석에 읽을 최대 크기 (해시는 항상 전체)
    "max_depth": 5,              # 압축 파일 재귀 깊이
    "skip_deps": False,          # node_modules 등 의존성 폴더 건너뛰기
    "external_unpack": True,     # bsdtar/hdiutil 로 RAR·7z·ISO·DMG·PKG 열기
    "use_clamav": True,          # 설치되어 있으면 사용
    "use_yara": True,            # 설치되어 있으면 사용
    "verify_signatures": True,   # macOS codesign 으로 서명 검증
    "intel_lookup": False,       # 의심 파일 해시를 VirusTotal/MalwareBazaar 에 조회 (해시만 전송)
    "intel_max": 20,             # 검사 1회당 최대 조회 수
    "workers": 0,                # 0 = CPU 코어 수 - 1
    "watch_paths": ["~/Downloads", "~/Desktop"],
    "watch_interval": 5,
    "auto_quarantine": False,    # 실시간 감시에서 '악성' 판정 파일 자동 격리
    "notify": True,
    "exclude": [],               # 검사에서 제외할 경로(접두사)
    "rules_url": "",             # 웹 버전(GitHub Pages) 주소 — 규칙/해시 동기화용
}

_lock = threading.Lock()


def ensure_dirs():
    for d in (APP_DIR, QUARANTINE_DIR, REPORT_DIR, YARA_DIR):
        os.makedirs(d, exist_ok=True)
    try:
        os.chmod(APP_DIR, 0o700)
        os.chmod(QUARANTINE_DIR, 0o700)
    except OSError:
        pass


def load_settings() -> dict:
    ensure_dirs()
    s = dict(DEFAULTS)
    try:
        with open(SETTINGS_FILE, encoding="utf-8") as f:
            s.update({k: v for k, v in json.load(f).items() if k in DEFAULTS})
    except (OSError, ValueError):
        pass
    return s


def save_settings(new: dict) -> dict:
    with _lock:
        s = load_settings()
        for k, v in new.items():
            if k not in DEFAULTS:
                continue
            d = DEFAULTS[k]
            try:
                if isinstance(d, bool):
                    s[k] = bool(v)
                elif isinstance(d, int):
                    s[k] = max(0, int(v))
                elif isinstance(d, list):
                    s[k] = [str(x) for x in v if str(x).strip()]
                else:
                    s[k] = str(v)
            except (TypeError, ValueError):
                continue
        tmp = SETTINGS_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(s, f, ensure_ascii=False, indent=2)
        os.replace(tmp, SETTINGS_FILE)
        return s


# ───────── 비밀값: macOS 는 키체인, 그 외는 권한 600 파일 ─────────
SECRET_NAMES = {"virustotal": "VirusTotal API 키", "abusech": "abuse.ch Auth-Key"}
_SECURITY = shutil.which("security") if IS_MAC else None


def _keychain_get(name: str) -> str | None:
    r = subprocess.run([_SECURITY, "find-generic-password", "-a", "wvd", "-s", f"wvd.{name}", "-w"], capture_output=True, text=True)
    return (r.stdout.strip() or None) if r.returncode == 0 else None


def _keychain_set(name: str, value: str) -> None:
    """키체인에 저장. 실행 인자는 같은 컴퓨터의 다른 프로그램이 볼 수 있으므로 키는 표준 입력으로 넘긴다."""
    if not re.fullmatch(r"[!#-&(-\[\]-~]+", value):  # 공백·따옴표·역슬래시·한글 등은 API 키에 쓰이지 않음
        raise ValueError("API 키에 쓸 수 없는 문자가 있습니다. 키를 다시 복사해 주세요.")
    subprocess.run([_SECURITY, "-i"], input=f'add-generic-password -a wvd -s wvd.{name} -U -w "{value}"\n', capture_output=True, text=True)
    if _keychain_get(name) != value:
        raise RuntimeError("키체인에 저장하지 못했습니다")


def get_secret(name: str) -> str | None:
    env = os.environ.get(f"WVD_{name.upper()}_KEY")
    if env:
        return env
    if _SECURITY:
        return _keychain_get(name)
    try:
        with open(SECRETS_FILE, encoding="utf-8") as f:
            return json.load(f).get(name) or None
    except (OSError, ValueError):
        return None


def set_secret(name: str, value: str | None) -> None:
    if name not in SECRET_NAMES:
        raise ValueError("알 수 없는 키 이름")
    ensure_dirs()
    if _SECURITY:
        if value:
            _keychain_set(name, value)
        else:
            subprocess.run([_SECURITY, "delete-generic-password", "-a", "wvd", "-s", f"wvd.{name}"], capture_output=True)
        return
    data = {}
    try:
        with open(SECRETS_FILE, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        pass
    if value:
        data[name] = value
    else:
        data.pop(name, None)
    fd = os.open(SECRETS_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f)


def has_secret(name: str) -> bool:
    return bool(get_secret(name))
