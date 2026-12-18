"""공통 유틸리티: 바이트 읽기, 엔트로피, 문자열 추출, 압축 해제, 탐지 항목 생성."""
from __future__ import annotations

import collections
import math
import re
import zlib


def _rd(b: bytes, o: int, n: int, order: str) -> int:
    if o < 0 or o + n > len(b):
        return 0
    return int.from_bytes(b[o:o + n], order)


def u16(b, o): return _rd(b, o, 2, "little")
def u32(b, o): return _rd(b, o, 4, "little")
def u64(b, o): return _rd(b, o, 8, "little")
def u16be(b, o): return _rd(b, o, 2, "big")
def u32be(b, o): return _rd(b, o, 4, "big")


def latin1(b: bytes, start: int = 0, end: int | None = None) -> str:
    return bytes(b[start:end]).decode("latin-1")


def decode_text(b: bytes) -> str:
    if b[:3] == b"\xef\xbb\xbf":
        return b[3:].decode("utf-8", errors="replace")
    if b[:2] == b"\xff\xfe":
        return b[2:].decode("utf-16-le", errors="replace")
    if b[:2] == b"\xfe\xff":
        return b[2:].decode("utf-16-be", errors="replace")
    return b.decode("utf-8", errors="replace")


def decode_name(raw: bytes, is_utf8: bool) -> str:
    if is_utf8:
        return raw.decode("utf-8", errors="replace")
    for enc in ("utf-8", "cp949", "cp437"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1")


def is_likely_text(b: bytes) -> bool:
    head = b[:8192]
    if not head:
        return True
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return True
    if b"\x00" in head:
        return False
    ctrl = sum(1 for c in head if c < 9 or (13 < c < 32 and c != 27))
    return ctrl / len(head) < 0.03


def entropy(b: bytes, start: int = 0, end: int | None = None) -> float:
    data = b[start:end]
    n = len(data)
    if n <= 0:
        return 0.0
    h = 0.0
    for c in collections.Counter(data).values():
        p = c / n
        h -= p * math.log2(p)
    return h


_cache: dict[int, tuple[re.Pattern, re.Pattern]] = {}


def extract_strings(b: bytes, min_len: int = 5, max_chars: int = 8 * 1024 * 1024) -> str:
    """바이너리에서 ASCII / UTF-16LE 문자열을 뽑아 줄바꿈으로 이어 붙인다."""
    if min_len not in _cache:
        _cache[min_len] = (
            re.compile(rb"[\x20-\x7e\t]{%d,4096}" % min_len),
            re.compile(rb"(?:[\x20-\x7e\t]\x00){%d,4096}" % min_len),
        )
    a_re, w_re = _cache[min_len]
    out: list[str] = []
    total = 0
    for m in a_re.finditer(b):
        s = m.group().decode("latin-1")
        out.append(s)
        total += len(s)
        if total > max_chars:
            return "\n".join(out)
    for m in w_re.finditer(b):
        s = m.group().decode("utf-16-le", errors="replace")
        out.append(s)
        total += len(s)
        if total > max_chars:
            break
    return "\n".join(out)


class InflateError(Exception):
    pass


def inflate(data: bytes, fmt: str, max_out: int = 256 * 1024 * 1024) -> tuple[bytes, bool]:
    """fmt: 'deflate-raw' | 'deflate' | 'gzip'. (결과, 잘림 여부)"""
    wbits = {"deflate-raw": -15, "deflate": 15, "gzip": 31}[fmt]
    d = zlib.decompressobj(wbits)
    try:
        out = d.decompress(data, max_out)
    except zlib.error as e:
        raise InflateError(str(e)) from e
    truncated = bool(d.unconsumed_tail)
    return out, truncated


def ext_of(name: str) -> str:
    base = name.replace("\\", "/").split("/")[-1]
    i = base.rfind(".")
    return base[i:].lower() if i > 0 else ""


def base_name(name: str) -> str:
    return name.replace("\\", "/").rstrip("/").split("/")[-1]


def clip(s, n: int = 240) -> str:
    s = str(s)
    return s[:n] + "…" if len(s) > n else s


def finding(id: str, severity: str, category: str, title: str, description: str = "", evidence=None) -> dict:
    f = {"id": id, "severity": severity, "category": category, "title": title, "description": description}
    if evidence:
        f["evidence"] = [e if isinstance(e, dict) else {"text": clip(e)} for e in evidence]
    return f
