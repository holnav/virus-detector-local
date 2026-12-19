"""격리함: 위험 파일을 실행할 수 없는 형태로 옮겨 두고, 필요하면 원래 자리로 복원한다.

- 격리: 원본 내용을 XOR 로 뒤섞어 ~/.wvd/quarantine/<id>.qtn 에 저장(실행·열기 불가) → 원본 삭제
- 복원: 원래 경로에 그대로 되돌림 (같은 이름의 파일이 있으면 거부)
- macOS 의 "인터넷에서 받은 파일" 표시(com.apple.quarantine)도 함께 보관했다가 되살려, 복원한 파일이 Gatekeeper 검사를 건너뛰지 않게 함
- 휴지통: 시스템 휴지통으로 이동 (되살릴 수 있음)
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import time
import uuid

from . import config

KEY = 0xA5
CHUNK = 4 * 1024 * 1024
XATTR = "/usr/bin/xattr"
MAC_FLAG = "com.apple.quarantine"


def _xor_copy(src: str, dst: str) -> str:
    h = hashlib.sha256()
    table = bytes(b ^ KEY for b in range(256))
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        for chunk in iter(lambda: fi.read(CHUNK), b""):
            h.update(chunk)
            fo.write(chunk.translate(table))
    os.chmod(dst, 0o600)
    return h.hexdigest()


def _unxor_copy(src: str, dst: str) -> str:
    h = hashlib.sha256()
    table = bytes(b ^ KEY for b in range(256))
    with open(src, "rb") as fi, open(dst, "xb") as fo:
        for chunk in iter(lambda: fi.read(CHUNK), b""):
            data = chunk.translate(table)
            h.update(data)
            fo.write(data)
    return h.hexdigest()


def _read_mac_flag(path: str) -> str | None:
    """com.apple.quarantine 값. 표시가 없거나 macOS 가 아니면 None."""
    if not config.IS_MAC:
        return None
    r = subprocess.run([XATTR, "-p", MAC_FLAG, path], capture_output=True, text=True, errors="replace", timeout=30)
    return (r.stdout.strip() or None) if r.returncode == 0 else None


def _write_mac_flag(path: str, value: str) -> None:
    if config.IS_MAC:
        subprocess.run([XATTR, "-w", MAC_FLAG, value, path], capture_output=True, check=True, timeout=30)


def quarantine(path: str, reason: str = "") -> dict:
    config.ensure_dirs()
    path = os.path.abspath(os.path.expanduser(path))
    if not os.path.isfile(path) or os.path.islink(path):
        raise FileNotFoundError("일반 파일만 격리할 수 있습니다")
    if path.startswith(config.QUARANTINE_DIR + os.sep):
        raise ValueError("이미 격리함에 있는 파일입니다")
    qid = uuid.uuid4().hex[:16]
    blob = os.path.join(config.QUARANTINE_DIR, qid + ".qtn")
    st = os.stat(path)
    flag = _read_mac_flag(path)
    sha = _xor_copy(path, blob)
    meta = {"id": qid, "original_path": path, "name": os.path.basename(path), "size": st.st_size, "mode": st.st_mode & 0o777,
            "sha256": sha, "reason": reason, "mac_quarantine": flag, "quarantined_at": time.strftime("%Y-%m-%d %H:%M:%S")}
    with open(os.path.join(config.QUARANTINE_DIR, qid + ".json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=True, indent=1)  # 경로를 바이트 그대로 보존 (복원 시 필요)
    try:
        os.remove(path)
    except OSError as e:
        os.remove(blob)
        os.remove(os.path.join(config.QUARANTINE_DIR, qid + ".json"))
        raise PermissionError(f"원본을 지울 수 없어 격리를 취소했습니다: {e}") from e
    return meta


def list_items() -> list[dict]:
    config.ensure_dirs()
    out = []
    for fn in sorted(os.listdir(config.QUARANTINE_DIR)):
        if fn.endswith(".json"):
            try:
                with open(os.path.join(config.QUARANTINE_DIR, fn), encoding="utf-8") as f:
                    out.append(json.load(f))
            except (OSError, ValueError):
                continue
    return sorted(out, key=lambda m: m.get("quarantined_at", ""), reverse=True)


def _meta(qid: str) -> dict:
    if not qid.isalnum():
        raise ValueError("잘못된 격리 ID")
    with open(os.path.join(config.QUARANTINE_DIR, qid + ".json"), encoding="utf-8") as f:
        return json.load(f)


def restore(qid: str, to: str | None = None) -> str:
    m = _meta(qid)
    dst = os.path.abspath(os.path.expanduser(to or m["original_path"]))
    if os.path.exists(dst):
        raise FileExistsError(f"같은 이름의 파일이 이미 있습니다: {dst}")
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    sha = _unxor_copy(os.path.join(config.QUARANTINE_DIR, qid + ".qtn"), dst)
    if sha != m["sha256"]:
        os.remove(dst)
        raise ValueError("격리 파일이 손상되어 복원하지 못했습니다")
    # 예전 버전이 격리한 항목에는 기록이 없으므로, 인터넷에서 받은 파일로 보고 표시를 붙인다
    flag = m["mac_quarantine"] if "mac_quarantine" in m else f"0081;{int(time.time()):x};wvd;"
    if flag:
        try:
            _write_mac_flag(dst, flag)
        except (OSError, subprocess.SubprocessError) as e:
            os.remove(dst)
            raise OSError("다운로드 파일 표시를 되살리지 못해 복원을 취소했습니다 (파일은 격리함에 그대로 있습니다)") from e
    os.chmod(dst, m.get("mode", 0o644) & 0o777)
    delete(qid)
    return dst


def delete(qid: str) -> None:
    _meta(qid)
    for ext in (".qtn", ".json"):
        p = os.path.join(config.QUARANTINE_DIR, qid + ext)
        if os.path.exists(p):
            os.remove(p)


def move_to_trash(path: str) -> str:
    """시스템 휴지통으로 이동 (영구 삭제가 아님)."""
    path = os.path.abspath(os.path.expanduser(path))
    if not os.path.lexists(path):
        raise FileNotFoundError(path)
    if config.IS_MAC:
        trash = os.path.expanduser("~/.Trash")
    elif config.IS_LINUX:
        trash = os.path.expanduser("~/.local/share/Trash/files")
        os.makedirs(trash, exist_ok=True)
    else:
        raise OSError("이 운영체제에서는 휴지통 이동을 지원하지 않습니다. 격리 기능을 사용하세요.")
    name = os.path.basename(path)
    dst = os.path.join(trash, name)
    if os.path.lexists(dst):
        base, ext = os.path.splitext(name)
        dst = os.path.join(trash, f"{base} {time.strftime('%H.%M.%S')}{ext}")
    shutil.move(path, dst)
    return dst


def reveal(path: str) -> None:
    """Finder(탐색기)에서 파일 위치 보기."""
    path = os.path.abspath(os.path.expanduser(path))
    if not os.path.lexists(path):
        raise FileNotFoundError(path)
    if config.IS_MAC:
        subprocess.run(["open", "-R", path], check=False)
    elif config.IS_WIN:
        subprocess.run(["explorer", "/select,", path], check=False)
    else:
        subprocess.run(["xdg-open", os.path.dirname(path)], check=False)
