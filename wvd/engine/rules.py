"""규칙 엔진: 웹 버전과 같은 data/rules.json 을 파이썬 정규식으로 컴파일해서 적용한다."""
from __future__ import annotations

import bisect
import re

from .util import clip

SEVERITIES = ["critical", "high", "medium", "low", "info"]

# JS 정규식의 UTF-16 대리 쌍 범위(\uD800-\uDBFF + \uDC00-\uDFFF)를 파이썬의 실제 코드 포인트 범위로 바꾼다
_SURR_RANGE = re.compile(r"\\u(D[89AB][0-9A-Fa-f]{2})\[\\u(D[C-Fc-f][0-9A-Fa-f]{2})-\\u(D[C-Fc-f][0-9A-Fa-f]{2})\]")


def _cp(hi: int, lo: int) -> int:
    return 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)


def js_to_py(src: str) -> str:
    def repl(m):
        hi = int(m.group(1), 16)
        a = _cp(hi, int(m.group(2), 16))
        b = _cp(hi, int(m.group(3), 16))
        return f"[\\U{a:08X}-\\U{b:08X}]"
    return _SURR_RANGE.sub(repl, src)


def _flags(s: str) -> int:
    f = 0
    if "i" in s:
        f |= re.I
    if "m" in s:
        f |= re.M
    if "s" in s:
        f |= re.S
    return f


class Rule:
    __slots__ = ("id", "title", "severity", "category", "description", "scopes", "exts", "exclude_exts", "paths", "match", "patterns",
                 "keys", "pkeys", "max_length")


# ───────── 사전 필터: 정규식이 일치하려면 반드시 들어 있어야 하는 문자열(소문자)을 정규식 구조에서 뽑는다 ─────────
try:
    from re import _constants as _C  # Python 3.11+
    from re import _parser as _P
except ImportError:  # pragma: no cover
    import sre_constants as _C  # type: ignore
    import sre_parse as _P  # type: ignore

_REPEATS = tuple(x for x in (getattr(_C, "MAX_REPEAT", None), getattr(_C, "MIN_REPEAT", None), getattr(_C, "POSSESSIVE_REPEAT", None)) if x is not None)


def _better(a, b):
    if a is None:
        return b
    if b is None:
        return a
    return b if min(map(len, b)) > min(map(len, a)) else a


def _required(items):
    """반드시 하나는 나와야 하는 문자열 집합 (모르면 None)."""
    best = None
    run: list[str] = []

    def flush():
        nonlocal best, run
        if run:
            best = _better(best, {"".join(run).lower()})
            run = []

    for op, av in items:
        if op is _C.LITERAL:
            run.append(chr(av))
            continue
        if op is _C.IN:
            chars = {chr(v).lower() for o, v in av if o is _C.LITERAL}
            if len(chars) == 1 and all(o is _C.LITERAL for o, _ in av):
                run.append(chars.pop())
                continue
        flush()
        if op is _C.SUBPATTERN:
            best = _better(best, _required(av[-1]))
        elif op is _C.BRANCH:
            subs = [_required(b) for b in av[1]]
            if subs and all(subs):
                best = _better(best, set().union(*subs))
        elif op in _REPEATS:
            mn, _mx, item = av
            if mn >= 1:
                best = _better(best, _required(item))
    flush()
    return best


def required_keys(pattern: str, flags: int):
    try:
        keys = _required(_P.parse(pattern, flags))
    except Exception:  # noqa: BLE001
        return None
    if not keys or min(map(len, keys)) < 3:
        return None
    return tuple(sorted(keys))


def compile_rules(rule_list) -> tuple[list[Rule], list[str]]:
    if isinstance(rule_list, dict):
        rule_list = rule_list.get("rules", [])
    rules, errors = [], []
    for r in rule_list:
        try:
            if not r.get("id") or not r.get("patterns"):
                raise ValueError("id/patterns 누락")
            fl = _flags(r.get("flags", "i"))
            pats = []
            pkeys = []
            for p in r["patterns"]:
                src, mn = (p, 1) if isinstance(p, str) else (p["re"], p.get("min", 1))
                py = js_to_py(src)
                pats.append((re.compile(py, fl), int(mn)))
                pkeys.append(required_keys(py, fl))
            match = r.get("match", "any")
            if match == "all":
                keys = None
                for k in pkeys:
                    keys = _better(set(keys) if keys else None, set(k) if k else None)
                keys = tuple(sorted(keys)) if keys else None
            else:
                keys = None if any(k is None for k in pkeys) else tuple(sorted(set().union(*pkeys)))
            ru = Rule()
            ru.id = r["id"]
            ru.title = r.get("title", r["id"])
            ru.severity = r.get("severity") if r.get("severity") in SEVERITIES else "medium"
            ru.category = r.get("category", "기타")
            ru.description = r.get("description", "")
            ru.scopes = set(r.get("scopes") or ["text"])
            ru.exts = {e.lower() for e in r["exts"]} if r.get("exts") is not None else None
            ru.exclude_exts = {e.lower() for e in r["excludeExts"]} if r.get("excludeExts") else None
            ru.paths = re.compile(r["paths"], re.I) if r.get("paths") else None
            ru.match = match
            ru.patterns = pats
            ru.keys = keys
            ru.pkeys = pkeys
            ru.max_length = int(r["maxLength"]) if r.get("maxLength") else None
            rules.append(ru)
        except Exception as e:  # noqa: BLE001
            errors.append(f"{r.get('id', '(이름 없음)')}: {e}")
    return rules, errors


def _snippet(text: str, starts: list[int] | None, idx: int, length: int) -> dict:
    if starts is not None:
        ln = bisect.bisect_right(starts, idx) - 1
        s = starts[ln]
        e = starts[ln + 1] - 1 if ln + 1 < len(starts) else len(text)
        a, z = s, e
        if z - a > 220:
            a = max(s, idx - 80)
            z = min(e, idx + max(length, 0) + 120)
        t = ("…" if a > s else "") + text[a:z].strip() + ("…" if z < e else "")
        return {"line": ln + 1, "text": clip(t, 300)}
    a = max(0, idx - 60)
    z = min(len(text), idx + length + 100)
    return {"text": clip(re.sub(r"\s+", " ", text[a:z]).strip(), 300)}


def run_rules(rules: list[Rule], text: str, scope: str, ext: str, rel_path: str) -> list[dict]:
    out = []
    if not text:
        return out
    with_line = scope in ("text", "vba")
    starts = None
    low = None
    for r in rules:
        if scope not in r.scopes:
            continue
        if r.exts is not None and ext not in r.exts:
            continue
        if r.exclude_exts and ext in r.exclude_exts:
            continue
        if r.paths is not None and not r.paths.search(rel_path):
            continue
        if r.max_length is not None and len(text) > r.max_length:
            continue
        need = len(r.patterns) if r.match == "all" else 1 if r.match == "any" else int(r.match or 1)
        present = None
        if r.keys or any(r.pkeys):
            if low is None:
                low = text.lower()
            # 패턴별 필수 문자열이 하나도 없으면 그 패턴은 일치할 수 없다 → 정규식 실행 생략
            present = [pk is None or any(k in low for k in pk) for pk in r.pkeys]
            if sum(present) < need:
                continue
        satisfied = 0
        evid = []
        for i, (rx, mn) in enumerate(r.patterns):
            if present is not None and not present[i]:
                if r.match == "all":
                    break
                continue
            count = 0
            local = []
            for m in rx.finditer(text):
                count += 1
                if len(local) < 2:
                    local.append((m.start(), m.end() - m.start()))
                if count >= mn and len(local) >= 2:
                    break
                if count > 5000:
                    break
            if count >= mn:
                satisfied += 1
                evid.extend(local)
            elif r.match == "all":
                break
        if satisfied >= need:
            if with_line and starts is None:
                starts = [0] + [m.end() for m in re.finditer("\n", text)]
            seen = set()
            evidence = []
            for idx, ln in evid:
                sn = _snippet(text, starts if with_line else None, idx, ln)
                key = sn.get("line", sn["text"])
                if key in seen:
                    continue
                seen.add(key)
                evidence.append(sn)
                if len(evidence) >= 4:
                    break
            out.append({"id": r.id, "severity": r.severity, "category": r.category, "title": r.title,
                        "description": r.description, "evidence": evidence})
    return out


# ───────── 침해 지표(IOC) ─────────
URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>`)\]}\\|^{]{3,200}", re.I)
IP_RE = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])")
BENIGN_HOSTS = re.compile(
    r"^(?:[a-z0-9-]+\.)*(?:w3\.org|schemas\.microsoft\.com|schemas\.openxmlformats\.org|openxmlformats\.org|purl\.org|xml\.org|"
    r"apache\.org|mozilla\.org|example\.(?:com|org|net)|ns\.adobe\.com|adobe\.com|microsoft\.com|apple\.com|xmlsoap\.org|"
    r"json-schema\.org|unicode\.org|ietf\.org|creativecommons\.org|opensource\.org|gnu\.org|github\.com|githubusercontent\.com|"
    r"npmjs\.(?:org|com)|python\.org|digicert\.com|verisign\.com|symantec\.com|globalsign\.(?:com|net)|sectigo\.com|"
    r"usertrust\.com|comodoca\.com|letsencrypt\.org|localhost)$", re.I)


def _public_ip(ip: str) -> bool:
    a, b = (int(x) for x in ip.split(".")[:2])
    if a in (0, 10, 127) or a >= 224:
        return False
    if (a == 169 and b == 254) or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or (a == 100 and 64 <= b <= 127):
        return False
    return True


def extract_iocs(text: str, limit: int = 25) -> list[dict]:
    if not text:
        return []
    urls: dict[str, None] = {}
    ips: dict[str, None] = {}
    for m in URL_RE.finditer(text):
        if len(urls) >= limit:
            break
        u = m.group().rstrip(".,;:")
        host = (u.split("/")[2] if u.count("/") >= 2 else "").split(":")[0].split("@")[-1]
        if not host or BENIGN_HOSTS.match(host):
            continue
        urls[u] = None
    for m in IP_RE.finditer(text):
        if len(ips) >= limit:
            break
        if _public_ip(m.group()):
            ips[m.group()] = None
    return [{"type": "URL", "value": v} for v in urls] + [{"type": "IP", "value": v} for v in ips]
