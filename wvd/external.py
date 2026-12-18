"""외부 엔진 연동: ClamAV, YARA, macOS 코드 서명(codesign) / Gatekeeper(spctl).

모두 '설치되어 있으면 사용'하는 선택 기능입니다. 없으면 조용히 건너뜁니다.
"""
from __future__ import annotations

import glob
import io
import os
import re
import shutil
import subprocess
import tempfile
import urllib.request
import zipfile

from . import config
from .engine.util import finding

# ───────────────────────── ClamAV ─────────────────────────

CLAM_PATHS = ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/opt/local/bin", r"C:\Program Files\ClamAV"]


def _which(name: str) -> str | None:
    p = shutil.which(name)
    if p:
        return p
    for d in CLAM_PATHS:
        for cand in (os.path.join(d, name), os.path.join(d, name + ".exe")):
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
    return None


def clamav_info() -> dict:
    exe = _which("clamdscan") or _which("clamscan")
    if not exe:
        return {"available": False}
    try:
        ver = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=20).stdout.strip()
    except Exception:  # noqa: BLE001
        ver = ""
    return {"available": True, "path": exe, "version": ver, "freshclam": _which("freshclam")}


CLAM_LINE = re.compile(r"^(?P<path>.+?): (?P<sig>.+?) FOUND$")


def clamav_scan(paths: list[str], timeout: int = 3600) -> dict[str, str]:
    """{파일 경로: 시그니처 이름}. clamdscan(데몬)이 있으면 그것을, 없으면 clamscan 을 쓴다."""
    info = clamav_info()
    if not info["available"] or not paths:
        return {}
    exe = info["path"]
    with tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt", encoding="utf-8", errors="surrogateescape") as lf:
        lf.write("\n".join(paths))
        listfile = lf.name
    try:
        args = [exe, "--no-summary", "--infected", f"--file-list={listfile}"]
        if os.path.basename(exe).startswith("clamdscan"):
            args.insert(1, "--fdpass")
        else:
            args.insert(1, "--stdout")
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout, errors="replace")
    finally:
        os.unlink(listfile)
    hits = {}
    for line in r.stdout.splitlines():
        m = CLAM_LINE.match(line.strip())
        if m:
            hits[m.group("path")] = m.group("sig")
    return hits


def clamav_update() -> str:
    fc = clamav_info().get("freshclam")
    if not fc:
        raise RuntimeError("freshclam 이 없습니다. ClamAV 를 먼저 설치하세요.")
    r = subprocess.run([fc], capture_output=True, text=True, timeout=1800)
    return (r.stdout + r.stderr).strip()[-2000:]


def clamav_finding(sig: str) -> dict:
    return finding("CLAMAV", "critical", "알려진 악성코드", f"ClamAV 탐지: {sig}",
                   "오픈소스 백신 ClamAV 의 시그니처와 일치했습니다.", [sig])


# ───────────────────────── YARA ─────────────────────────

try:
    import yara  # type: ignore
except Exception:  # noqa: BLE001
    yara = None

YARA_FORGE_URL = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-{pkg}.zip"


def yara_rule_files() -> list[str]:
    dirs = [config.YARA_DIR, os.path.join(config.PROJECT_DIR, "rules", "yara")]
    files = []
    for d in dirs:
        files += glob.glob(os.path.join(d, "**", "*.yar"), recursive=True)
        files += glob.glob(os.path.join(d, "**", "*.yara"), recursive=True)
    return sorted(set(files))


def yara_info() -> dict:
    files = yara_rule_files()
    cli = shutil.which("yara")
    return {"available": bool(yara or cli) and bool(files), "module": bool(yara), "cli": cli, "rule_files": len(files),
            "installed": bool(yara or cli)}


def compile_yara():
    """yara-python 이 있으면 컴파일된 규칙 객체를 돌려준다 (실패한 파일은 건너뜀)."""
    if not yara:
        return None, []
    files = yara_rule_files()
    if not files:
        return None, []
    errors = []
    good = {}
    for i, f in enumerate(files):
        try:
            yara.compile(filepath=f)
            good[f"r{i}"] = f
        except Exception as e:  # noqa: BLE001
            errors.append(f"{os.path.basename(f)}: {e}")
    if not good:
        return None, errors
    return yara.compile(filepaths=good), errors


def yara_severity(meta: dict) -> str:
    score = meta.get("score")
    sev = str(meta.get("severity", "")).lower()
    if sev in ("critical", "high", "medium", "low", "info"):
        return sev
    try:
        s = int(score)
        return "critical" if s >= 90 else "high" if s >= 70 else "medium" if s >= 50 else "low"
    except (TypeError, ValueError):
        return "high"


def make_yara_hook(compiled):
    """분석 엔진에 끼워 넣을 hook: (data, node, blob) -> findings"""
    def hook(data, node, blob):
        out = []
        if not data or node.get("kind") in ("empty",):
            return out
        for m in compiled.match(data=data, timeout=60)[:20]:
            meta = dict(m.meta or {})
            desc = meta.get("description") or meta.get("desc") or "YARA 규칙과 일치했습니다."
            out.append(finding(f"YARA-{m.rule}"[:80], yara_severity(meta), "YARA", f"YARA: {m.rule}", str(desc)[:400],
                               [f"규칙 묶음: {m.namespace}" + (f" · 작성자: {meta.get('author')}" if meta.get("author") else "")]))
        return out
    return hook


def yara_cli_scan(paths: list[str], timeout: int = 3600) -> dict[str, list[str]]:
    """yara-python 이 없고 yara 명령만 있을 때: {경로: [규칙 이름]}"""
    cli = shutil.which("yara")
    files = yara_rule_files()
    if not cli or not files or not paths:
        return {}
    with tempfile.TemporaryDirectory() as td:
        index = os.path.join(td, "index.yar")
        with open(index, "w", encoding="utf-8") as f:
            f.write("\n".join(f'include "{p}"' for p in files))
        lst = os.path.join(td, "list.txt")
        with open(lst, "w", encoding="utf-8", errors="surrogateescape") as f:
            f.write("\n".join(paths))
        r = subprocess.run([cli, "-w", "--scan-list", index, lst], capture_output=True, text=True, timeout=timeout, errors="replace")
    hits: dict[str, list[str]] = {}
    for line in r.stdout.splitlines():
        parts = line.split(" ", 1)
        if len(parts) == 2:
            hits.setdefault(parts[1], []).append(parts[0])
    return hits


def yara_update(pkg: str = "core") -> dict:
    """YARA Forge 규칙 묶음(core/extended/full)을 내려받아 ~/.wvd/yara/forge 에 저장."""
    url = YARA_FORGE_URL.format(pkg=pkg)
    req = urllib.request.Request(url, headers={"User-Agent": "web-virus-detector-local/1.0"})
    with urllib.request.urlopen(req, timeout=300) as r:
        body = r.read()
    dest = os.path.join(config.YARA_DIR, "forge")
    shutil.rmtree(dest, ignore_errors=True)
    os.makedirs(dest, exist_ok=True)
    n = 0
    with zipfile.ZipFile(io.BytesIO(body)) as z:
        for name in z.namelist():
            if name.endswith((".yar", ".yara")) and ".." not in name:
                with open(os.path.join(dest, os.path.basename(name)), "wb") as f:
                    f.write(z.read(name))
                n += 1
    return {"files": n, "path": dest}


# ───────────────────────── macOS 코드 서명 ─────────────────────────

CODESIGN = shutil.which("codesign") if config.IS_MAC else None
SPCTL = shutil.which("spctl") if config.IS_MAC else None


def codesign_check(path: str) -> tuple[list, dict]:
    """서명 유효성 검증 + 서명자 정보."""
    if not CODESIGN:
        return [], {}
    findings, info = [], {}
    try:
        v = subprocess.run([CODESIGN, "--verify", "--strict", path], capture_output=True, text=True, timeout=60, errors="replace")
    except subprocess.TimeoutExpired:
        return [], {}
    err = v.stderr.strip()
    if v.returncode == 0:
        info["signature"] = "유효함"
    elif "not signed at all" in err:
        info["signature"] = "서명 없음"
    elif re.search(r"invalid signature|modified|tampered|a sealed resource is missing or invalid|code has no resources but signature indicates", err, re.I):
        info["signature"] = "손상됨"
        findings.append(finding("SIGN-TAMPERED", "high", "위장", "코드 서명이 손상됨 (변조 의심)",
                                "서명된 뒤에 파일 내용이 바뀌었습니다. 정상 앱에 악성 코드를 주입했을 때 나타나는 현상입니다.", [err[:300]]))
    else:
        info["signature"] = f"확인 불가 ({err[:120]})"
    try:
        d = subprocess.run([CODESIGN, "-dv", "--verbose=2", path], capture_output=True, text=True, timeout=60, errors="replace")
        auth = re.findall(r"^Authority=(.+)$", d.stderr, re.M)
        team = re.search(r"^TeamIdentifier=(.+)$", d.stderr, re.M)
        if auth:
            info["signer"] = auth[0]
        if team and team.group(1) != "not set":
            info["team_id"] = team.group(1)
        if "Signature=adhoc" in d.stderr:
            info["signature"] = "임시 서명(ad-hoc)" if info.get("signature") == "유효함" else info.get("signature")
    except subprocess.TimeoutExpired:
        pass
    return findings, info


def gatekeeper_check(app_path: str) -> tuple[list, dict]:
    if not SPCTL:
        return [], {}
    try:
        r = subprocess.run([SPCTL, "--assess", "--type", "execute", "-vv", app_path], capture_output=True, text=True, timeout=120, errors="replace")
    except subprocess.TimeoutExpired:
        return [], {}
    out = (r.stdout + r.stderr).strip()
    src = re.search(r"source=(.+)", out)
    info = {"gatekeeper": ("허용" if r.returncode == 0 else "거부") + (f" ({src.group(1).strip()})" if src else "")}
    findings = []
    if r.returncode != 0 and "rejected" in out:
        findings.append(finding("GATEKEEPER-REJECTED", "medium", "방어 회피", "Gatekeeper 가 허용하지 않는 앱",
                                "Apple 공증(notarization)을 받지 않았거나 서명이 없는 앱입니다. 개발 중인 앱·오픈소스 앱일 수 있지만, 출처를 확인하세요.", [out[:300]]))
    return findings, info
