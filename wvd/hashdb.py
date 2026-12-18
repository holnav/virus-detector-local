"""알려진 악성코드 SHA-256 데이터베이스 (SQLite).

- 기본 목록: data/hashes.txt (웹 버전과 동일)
- 업데이트: abuse.ch MalwareBazaar 최근 목록(매일) 또는 전체 덤프(수십만 건)를 ~/.wvd/hashes.db 에 저장
"""
from __future__ import annotations

import io
import os
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from . import config

HEX64 = re.compile(r"^[0-9a-f]{64}$")
# abuse.ch 는 2025년부터 내보내기에 Auth-Key 를 요구한다 (키는 주소 경로에 들어감). 무료 발급: https://auth.abuse.ch/
EXPORT_URL = "https://mb-api.abuse.ch/v2/files/exports/{key}/{name}"
SHA256_IN_LINE = re.compile(r"\b[0-9a-f]{64}\b")
UA = "web-virus-detector-local/1.0"


class HashDB:
    def __init__(self, path: str = config.HASH_DB):
        config.ensure_dirs()
        self.path = path
        self._lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS h (sha256 TEXT PRIMARY KEY, source TEXT)")
        self.db.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)")
        self.db.commit()
        self._import_bundled()

    def _import_bundled(self):
        p = os.path.join(config.DATA_DIR, "hashes.txt")
        try:
            mtime = str(int(os.path.getmtime(p)))
        except OSError:
            return
        if self.get_meta("bundled_mtime") == mtime:
            return
        with open(p, encoding="utf-8") as f:
            self.add_lines(f, "기본 데이터베이스")
        self.set_meta("bundled_mtime", mtime)

    def get_meta(self, k):
        r = self.db.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return r[0] if r else None

    def set_meta(self, k, v):
        with self._lock:
            self.db.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (k, str(v)))
            self.db.commit()

    def add_lines(self, lines, source: str) -> int:
        rows = []
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = re.split(r"[\s,;\"]+", line.strip('"'))
            h = parts[0].lower()
            if HEX64.match(h):
                rows.append((h, " ".join(parts[1:]) or source))
        with self._lock:
            before = self.count()
            self.db.executemany("INSERT OR IGNORE INTO h VALUES (?,?)", rows)
            self.db.commit()
            return self.count() - before

    def count(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM h").fetchone()[0]

    def lookup(self, sha256: str) -> str | None:
        r = self.db.execute("SELECT source FROM h WHERE sha256=?", (sha256,)).fetchone()
        return r[0] if r else None

    def info(self) -> dict:
        return {"count": self.count(), "updated": self.get_meta("updated"), "source": self.get_meta("update_source")}

    def add_text(self, text: str, source: str) -> int:
        """CSV/텍스트 어디에 있든 줄마다 첫 번째 SHA-256 을 뽑아 추가."""
        rows = []
        for line in text.splitlines():
            if line.startswith("#"):
                continue
            m = SHA256_IN_LINE.search(line.lower())
            if m:
                rows.append((m.group(), source))
        with self._lock:
            before = self.count()
            self.db.executemany("INSERT OR IGNORE INTO h VALUES (?,?)", rows)
            self.db.commit()
            return self.count() - before

    def update(self, full: bool = False) -> dict:
        """MalwareBazaar 에서 해시 목록(최근 48시간 또는 전체)을 받아 추가한다."""
        key = config.get_secret("abusech")
        if not key:
            raise RuntimeError("MalwareBazaar 는 무료 인증 키(Auth-Key)가 필요합니다. https://auth.abuse.ch/ 에서 발급받아 "
                               "설정 화면 또는 `python3 wvd.py key set abusech` 로 저장하세요.")
        names = ["full.csv.zip", "full.csv"] if full else ["recent.csv"]
        body, last_err = None, None
        for name in names:
            url = EXPORT_URL.format(key=urllib.parse.quote(key, safe=""), name=name)
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=600) as r:
                    body = r.read()
                break
            except urllib.error.HTTPError as e:
                last_err = e
                if e.code in (401, 403):
                    raise RuntimeError("abuse.ch 인증 키가 거부되었습니다. 키를 확인하세요.") from e
        if body is None:
            raise RuntimeError(f"해시 목록을 받지 못했습니다: {last_err}")
        if body[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(body)) as z:
                text = z.read(z.namelist()[0]).decode("utf-8", errors="replace")
        else:
            text = body.decode("utf-8", errors="replace")
        added = self.add_text(text, "MalwareBazaar")
        self.set_meta("updated", time.strftime("%Y-%m-%d %H:%M"))
        self.set_meta("update_source", "MalwareBazaar " + ("전체" if full else "최근 48시간"))
        return {"added": added, "total": self.count()}
