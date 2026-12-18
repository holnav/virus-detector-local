"""OLE 복합 문서(CFB) 파서 + VBA 매크로 소스 추출 + Excel 4.0(XLM) 매크로 시트 탐지."""
from __future__ import annotations

import re

from .util import finding, latin1, u16, u32

FREESECT = 0xFFFFFFFF
ENDOFCHAIN = 0xFFFFFFFE


class Stream:
    __slots__ = ("path", "name", "size", "_read")

    def __init__(self, path, name, size, read):
        self.path, self.name, self.size, self._read = path, name, size, read

    def read(self) -> bytes:
        return self._read()


def parse_cfb(b: bytes) -> list[Stream]:
    shift = u16(b, 30)
    mshift = u16(b, 32)
    if not 7 <= shift <= 16:
        raise ValueError("잘못된 섹터 크기")
    ssize, msize = 1 << shift, 1 << mshift
    num_fat = u32(b, 44)
    first_dir = u32(b, 48)
    cutoff = u32(b, 56) or 4096
    first_mini = u32(b, 60)
    difat = u32(b, 68)
    num_difat = u32(b, 72)

    def soff(n):
        return (n + 1) * ssize

    fat_secs = []
    for i in range(109):
        if len(fat_secs) >= num_fat:
            break
        s = u32(b, 76 + i * 4)
        if s == FREESECT:
            break
        fat_secs.append(s)
    per = ssize // 4
    for _ in range(num_difat):
        if difat >= ENDOFCHAIN or len(fat_secs) >= num_fat:
            break
        o = soff(difat)
        for i in range(per - 1):
            if len(fat_secs) >= num_fat:
                break
            fat_secs.append(u32(b, o + i * 4))
        difat = u32(b, o + (per - 1) * 4)
    fat = []
    for s in fat_secs:
        o = soff(s)
        chunk = b[o:o + ssize]
        fat.extend(int.from_bytes(chunk[j:j + 4], "little") for j in range(0, len(chunk) - 3, 4))

    def chain(start, table):
        out, seen = [], set()
        s = start
        while s < ENDOFCHAIN and s < len(table) and s not in seen:
            seen.add(s)
            out.append(s)
            s = table[s]
            if len(out) > 1_000_000:
                break
        return out

    def read_chain(start, size=None):
        parts = [b[soff(s):soff(s) + ssize] for s in chain(start, fat)]
        data = b"".join(parts)
        return data if size is None else data[:size]

    dirdata = read_chain(first_dir)
    entries = []
    for o in range(0, len(dirdata) - 127, 128):
        nlen = u16(dirdata, o + 64)
        name = dirdata[o:o + max(0, min(64, nlen) - 2)].decode("utf-16-le", errors="replace") if nlen >= 2 else ""
        entries.append({"name": name, "type": dirdata[o + 66], "left": u32(dirdata, o + 68), "right": u32(dirdata, o + 72),
                        "child": u32(dirdata, o + 76), "start": u32(dirdata, o + 116), "size": u32(dirdata, o + 120)})
    if not entries:
        raise ValueError("디렉터리 없음")
    root = entries[0]
    mini_stream = read_chain(root["start"], root["size"])
    mf = read_chain(first_mini) if first_mini < ENDOFCHAIN else b""
    minifat = [u32(mf, i) for i in range(0, len(mf) - 3, 4)]

    def read_stream(e):
        if e["size"] < cutoff:
            parts = [mini_stream[s * msize:(s + 1) * msize] for s in chain(e["start"], minifat)]
            return b"".join(parts)[:e["size"]]
        return read_chain(e["start"], e["size"])

    streams: list[Stream] = []

    def visit(idx, prefix, depth):
        stack, seen = [idx], set()
        while stack:
            i = stack.pop()
            if i >= len(entries) or i in seen or i == FREESECT:
                continue
            seen.add(i)
            e = entries[i]
            stack += [e["left"], e["right"]]
            path = f"{prefix}/{e['name']}" if prefix else e["name"]
            if e["type"] == 2:
                streams.append(Stream(path, e["name"], e["size"], lambda e=e: read_stream(e)))
            elif e["type"] == 1 and depth < 16 and e["child"] != FREESECT:
                visit(e["child"], path, depth + 1)

    if root["child"] != FREESECT:
        visit(root["child"], "", 0)
    return streams


def decompress_vba(buf: bytes, start: int) -> bytes | None:
    """MS-OVBA 2.4.1 압축 해제."""
    if start >= len(buf) or buf[start] != 1:
        return None
    out = bytearray()
    pos = start + 1
    n = len(buf)
    while pos + 2 <= n:
        header = u16(buf, pos)
        chunk_size = (header & 0x0FFF) + 3
        compressed = (header >> 15) & 1
        chunk_end = min(n, pos + chunk_size)
        pos += 2
        cstart = len(out)
        if not compressed:
            out += buf[pos:pos + 4096]
            pos += 4096
            continue
        while pos < chunk_end:
            flags = buf[pos]
            pos += 1
            for bit in range(8):
                if pos >= chunk_end:
                    break
                if not (flags >> bit) & 1:
                    out.append(buf[pos])
                    pos += 1
                else:
                    if pos + 2 > n:
                        return bytes(out)
                    token = u16(buf, pos)
                    pos += 2
                    dist = len(out) - cstart
                    bc = 4
                    while (1 << bc) < dist:
                        bc += 1
                    bc = min(bc, 12)
                    length = (token & (0xFFFF >> bc)) + 3
                    offset = (token >> (16 - bc)) + 1
                    frm = len(out) - offset
                    if frm < 0:
                        return bytes(out)
                    for k in range(length):
                        out.append(out[frm + k])
        if len(out) > 16 * 1024 * 1024:
            break
    return bytes(out)


def extract_vba_source(data: bytes) -> str | None:
    idx = data.find(b"\x00Attribut")
    if idx < 3:
        return None
    dec = decompress_vba(data, idx - 3)
    return latin1(dec) if dec else None


EXEC_EXT = re.compile(r"\.(exe|scr|pif|com|bat|cmd|vbs|vbe|js|jse|wsf|hta|ps1|lnk|dll|cpl|jar|msi)$", re.I)


def analyze_ole(b: bytes) -> dict:
    findings, info, embedded = [], {}, []
    vba = ""
    try:
        streams = parse_cfb(b)
    except Exception as e:  # noqa: BLE001
        findings.append(finding("OLE-CORRUPT", "low", "구조 이상", "OLE 구조를 해석할 수 없음", f"손상되었거나 변조된 문서입니다: {e}"))
        return {"findings": findings, "info": info, "vba": vba, "embedded": embedded}
    lower = [s.path.lower() for s in streams]
    info["streams"] = [s.path for s in streams][:60]

    def has(rx):
        r = re.compile(rx)
        return any(r.search(n) for n in lower)

    if has(r"(^|/)encryptedpackage$"):
        info["app"] = "암호화된 Office 문서"
        findings.append(finding("OLE-ENCRYPTED", "low", "방어 회피", "비밀번호로 암호화된 Office 문서",
                                "내용이 암호화되어 검사할 수 없습니다. 메일 본문에 비밀번호를 적어 보내는 방식은 백신 검사를 피하려는 피싱에서 자주 쓰입니다."))
    if has(r"(^|/)worddocument$"):
        info["app"] = "Word 문서"
    elif has(r"(^|/)(workbook|book)$"):
        info["app"] = "Excel 통합 문서"
    elif has(r"(^|/)powerpoint document$"):
        info["app"] = "PowerPoint 문서"
    elif has(r"^_vba_project$|(^|/)vba/dir$"):
        info["app"] = "VBA 프로젝트"
    elif has(r"(^|/)fileheader$") or has(r"(^|/)bodytext/"):
        info["app"] = "한글(HWP) 문서"

    sources = []
    for s in streams:
        p = s.path.lower()
        if re.search(r"(^|/)vba/", p) and not re.search(r"/(dir|_vba_project|projectwm|project)$", p) and "/__srp_" not in p:
            try:
                src = extract_vba_source(s.read())
                if src:
                    sources.append(f"' ===== 모듈: {s.name} =====\n{src}")
            except Exception:  # noqa: BLE001
                pass
    if sources:
        vba = "\n\n".join(sources)
        info["macros"] = len(sources)
        findings.append(finding("OLE-VBA-PRESENT", "low", "매크로", f"VBA 매크로 포함 ({len(sources)}개 모듈)",
                                "문서에 매크로 코드가 들어 있습니다. 출처가 불분명한 문서라면 \"콘텐츠 사용\"을 누르지 마세요. 아래에 매크로 코드에서 발견된 위험 요소가 따로 표시됩니다."))
    elif has(r"(^|/)vba/dir$") or has(r"(^|/)_vba_project$"):
        findings.append(finding("OLE-VBA-PRESENT", "low", "매크로", "VBA 매크로 프로젝트 포함",
                                "매크로 프로젝트가 있지만 소스 코드를 추출하지 못했습니다 (P-code 만 있거나 손상됨 — \"VBA 스톰핑\" 기법일 수 있음)."))

    wb = next((s for s in streams if re.search(r"(^|/)(workbook|book)$", s.path, re.I)), None)
    if wb:
        try:
            d = wb.read()
            o, n = 0, 0
            while o + 4 <= len(d) and n < 200000:
                n += 1
                typ, ln = u16(d, o), u16(d, o + 2)
                if typ == 0x0085 and ln >= 8:
                    hs, dt = d[o + 8] & 3, d[o + 9]
                    if dt == 1:
                        findings.append(finding("XLM-MACROSHEET", "high", "매크로", "Excel 4.0 (XLM) 매크로 시트",
                                                "오래된 Excel 4.0 매크로는 백신을 피하려는 악성 문서에서 주로 쓰입니다." + (" 시트가 숨김(very hidden) 처리되어 있습니다." if hs else "")))
                        break
                    if hs == 2:
                        findings.append(finding("XLS-VERYHIDDEN", "medium", "위장", "\"매우 숨김\" 처리된 시트",
                                                "Excel 화면에서는 숨김 해제가 불가능한 시트가 있습니다. 악성 코드나 데이터를 숨기는 데 자주 쓰입니다."))
                o += 4 + ln
        except Exception:  # noqa: BLE001
            pass

    if has(r"equation native$"):
        findings.append(finding("OLE-EQUATION", "critical", "익스플로잇", "수식 편집기 개체 (CVE-2017-11882 계열)",
                                "오래된 수식 편집기(Equation Editor) 개체는 문서를 여는 것만으로 코드를 실행하는 유명한 취약점 공격에 쓰입니다."))
    for s in streams:
        if not s.name.lower().endswith("\x01ole10native"):
            continue
        try:
            d = s.read()
            o = 6

            def readz():
                nonlocal o
                st = o
                e = d.find(b"\x00", o)
                e = len(d) if e < 0 else e
                o = e + 1
                return latin1(d, st, e)

            label = readz()
            readz()
            o += 8
            readz()
            size = u32(d, o)
            o += 4
            embedded.append({"name": label or "ole10native.bin", "data": d[o:o + size]})
            findings.append(finding("OLE-PACKAGE", "high" if EXEC_EXT.search(label) else "medium", "내장 개체",
                                    "문서 안에 파일이 내장됨 (OLE Package)", "더블클릭하면 실행되는 파일이 문서에 들어 있습니다.", [label]))
        except Exception:  # noqa: BLE001
            pass
    if has(r"(^|/)objectpool/"):
        findings.append(finding("OLE-OBJECTPOOL", "low", "내장 개체", "내장된 OLE 개체 존재", "문서에 다른 프로그램의 개체가 포함되어 있습니다."))
    if has(r"(^|/)scripts/(defaultjscript|jscriptversion)$"):
        findings.append(finding("HWP-SCRIPT", "medium", "매크로", "한글(HWP) 문서 스크립트 포함", "HWP 문서에 자바스크립트 매크로가 들어 있습니다. 악성 HWP 문서에서 쓰이는 기능입니다."))
    eps = [s.path for s in streams if re.search(r"\.(eps|ps)$", s.name, re.I)]
    if eps:
        findings.append(finding("HWP-EPS", "high", "익스플로잇", "문서 안에 PostScript(EPS) 개체",
                                "HWP 문서 속 EPS 개체는 고스트스크립트 취약점을 이용한 공격에 반복적으로 사용되었습니다.", eps))
    return {"findings": findings, "info": info, "vba": vba, "embedded": embedded}
