"""문서 분석: PDF, RTF, Windows 바로가기(LNK), OneNote."""
from __future__ import annotations

import re
import zlib

from .util import clip, extract_strings, finding, latin1, u64

PDF_KEYS = ["/JavaScript", "/JS", "/OpenAction", "/AA", "/Launch", "/EmbeddedFile", "/RichMedia", "/XFA", "/AcroForm",
            "/SubmitForm", "/GoToE", "/GoToR", "/ObjStm", "/JBIG2Decode", "/URI", "/ImportData"]
PDF_KEY_RE = {k: re.compile(re.escape(k) + r"(?![A-Za-z])") for k in PDF_KEYS}
EXEC_NAME = re.compile(r"\.(exe|scr|js|vbs|hta|bat|cmd|ps1|lnk|jar|dll|msi|iso)$", re.I)
JS_HINT = re.compile(r"(app\.|this\.|eval|unescape|function|var |getAnnots|util\.|Collab|String\.fromCharCode|/JavaScript|/JS)")


def analyze_pdf(b: bytes) -> dict:
    findings, info, embedded = [], {}, []
    raw = latin1(b, 0, min(len(b), 64 * 1024 * 1024))
    obf = 0

    def dehex(m):
        nonlocal obf
        obf += 1
        return re.sub(r"#([0-9A-Fa-f]{2})", lambda x: chr(int(x.group(1), 16)), m.group())

    norm = re.sub(r"/[A-Za-z0-9#]*#[0-9A-Fa-f]{2}[A-Za-z0-9#]*", dehex, raw)
    counts = {k: len(rx.findall(norm)) for k, rx in PDF_KEY_RE.items()}
    info["keywords"] = [f"{k} ×{v}" for k, v in counts.items() if v]
    info["pages"] = len(re.findall(r"/Type\s*/Page(?![s\w])", norm))
    has_js = counts["/JavaScript"] + counts["/JS"] > 0
    auto = counts["/OpenAction"] + counts["/AA"] > 0
    if has_js and auto:
        findings.append(finding("PDF-AUTO-JS", "high", "자동 실행", "문서를 열면 자동 실행되는 JavaScript",
                                "PDF 를 여는 순간(/OpenAction, /AA) 자바스크립트가 실행되도록 설정되어 있습니다. 악성 PDF 의 가장 전형적인 형태입니다."))
    elif has_js:
        findings.append(finding("PDF-JS", "medium", "스크립트", "JavaScript 포함", "입력 양식 계산 등 정상 용도도 있지만 대부분의 PDF 공격은 자바스크립트를 사용합니다."))
    if counts["/Launch"]:
        findings.append(finding("PDF-LAUNCH", "high", "다운로드/실행", "외부 프로그램 실행 동작 (/Launch)", "PDF 에서 다른 프로그램이나 명령을 실행하려고 합니다."))
    if counts["/EmbeddedFile"]:
        findings.append(finding("PDF-EMBEDDED", "medium", "내장 개체", "내장된 첨부 파일", "PDF 안에 다른 파일이 첨부되어 있습니다. 내장 파일도 함께 검사합니다."))
    if counts["/RichMedia"]:
        findings.append(finding("PDF-RICHMEDIA", "medium", "익스플로잇", "Flash/RichMedia 개체", "과거 Flash 취약점 공격에 쓰인 개체입니다."))
    if counts["/JBIG2Decode"]:
        findings.append(finding("PDF-JBIG2", "low", "익스플로잇", "JBIG2 이미지 필터", "여러 차례 원격 코드 실행 취약점이 발견된 이미지 디코더입니다."))
    if counts["/XFA"]:
        findings.append(finding("PDF-XFA", "low", "스크립트", "XFA 양식", "동적 XML 양식은 스크립트를 실행할 수 있습니다."))
    if counts["/SubmitForm"] + counts["/ImportData"] and has_js:
        findings.append(finding("PDF-SUBMIT", "medium", "데이터 유출", "양식 데이터를 외부로 전송", "입력한 내용을 외부 서버로 전송하는 동작이 있습니다 (피싱 양식일 수 있음)."))
    if obf:
        findings.append(finding("PDF-OBFUSCATED-NAMES", "medium", "난독화", "PDF 키워드 난독화 (#xx 인코딩)",
                                f"/J#61vaScript 처럼 키워드를 16진수로 감춘 부분이 {obf}곳 있습니다. 정상 PDF 생성기는 거의 이렇게 만들지 않습니다."))
    if info["pages"] == 1 and 1 <= counts["/URI"] <= 3 and len(b) < 300 * 1024:
        findings.append(finding("PDF-LINK-LURE", "info", "피싱", "링크가 있는 한 페이지짜리 PDF", "피싱 PDF 는 \"문서 보기\" 버튼 링크 하나만 있는 경우가 많습니다. 링크 주소를 확인하세요."))

    stream_texts = []
    total = 0
    n = 0
    for m in re.finditer(r"stream\r?\n", raw):
        if n >= 400 or total >= 64 * 1024 * 1024:
            break
        start = m.end()
        end = raw.find("endstream", start)
        if end < 0:
            break
        ds = raw.rfind("<<", 0, m.start())
        dct = norm[ds:m.start()] if ds >= 0 and m.start() - ds < 2048 else ""
        n += 1
        is_file = re.search(r"/Type\s*/EmbeddedFile", dct) is not None
        if not re.search(r"/FlateDecode|/Fl\b", dct):
            if is_file:
                embedded.append({"name": f"embedded_{n}.bin", "data": b[start:end]})
            continue
        try:
            d = zlib.decompressobj()
            data = d.decompress(b[start:end], 16 * 1024 * 1024)
        except zlib.error:
            continue
        total += len(data)
        if is_file:
            embedded.append({"name": f"embedded_{n}.bin", "data": data})
            continue
        t = latin1(data)
        if JS_HINT.search(t):
            stream_texts.append(t)
    names = re.findall(r"/(?:UF|F)\s*\(([^)]{1,200})\)", norm)
    for i, e in enumerate(embedded):
        if i < len(names):
            e["name"] = names[i]
    ex = [f for f in names if EXEC_NAME.search(f)]
    if ex:
        findings.append(finding("PDF-EMBEDDED-EXEC", "high", "내장 개체", "PDF 안에 실행 가능한 파일 첨부", "", ex))
    scan_text = "\n".join([norm[:8 * 1024 * 1024], *stream_texts])
    return {"findings": findings, "info": info, "embedded": embedded, "scan_text": scan_text}


def analyze_rtf(b: bytes) -> dict:
    findings, embedded = [], []
    t = latin1(b, 0, min(len(b), 64 * 1024 * 1024))
    if not t.startswith("{\\rtf"):
        findings.append(finding("RTF-BAD-HEADER", "medium", "위장", "변형된 RTF 헤더",
                                "Word 는 \"{\\rt\" 만으로도 RTF 로 열지만, 정상 문서는 \"{\\rtf1\" 로 시작합니다. 탐지를 피하려는 악성 RTF 에서 자주 보입니다."))
    nobj = t.count("\\objdata")
    if nobj:
        findings.append(finding("RTF-OBJECT", "medium", "내장 개체", f"내장 OLE 개체 {nobj}개", "RTF 문서에 다른 프로그램 개체가 들어 있습니다. 악성 RTF 는 대부분 이 기능을 이용합니다."))
    if "\\objupdate" in t:
        findings.append(finding("RTF-OBJUPDATE", "high", "자동 실행", "문서를 열 때 개체 자동 갱신 (\\objupdate)", "사용자 클릭 없이 내장 개체를 불러오게 하는 설정으로, 취약점 공격 문서에서 자주 사용됩니다."))
    hex_all = re.sub(r"[^0-9a-fA-F]", "", t).lower()
    if "4571756174696f6e2e33" in hex_all or re.search(r"equation\.3", t, re.I):
        findings.append(finding("RTF-EQUATION", "critical", "익스플로잇", "수식 편집기 개체 (CVE-2017-11882 계열)", "열기만 해도 코드가 실행되는 유명 취약점 공격에 쓰이는 개체입니다."))
    if "5061636b616765" in hex_all:
        findings.append(finding("RTF-PACKAGE", "medium", "내장 개체", "OLE Package 개체 (내장 파일)", "문서 안에 실행할 수 있는 파일이 들어 있을 수 있습니다."))
    if re.search(r"\\\*\\template\s+(https?:|\\\\\\\\)", t, re.I):
        findings.append(finding("RTF-REMOTE-TEMPLATE", "high", "다운로드/실행", "원격 템플릿 참조", "문서를 열 때 외부 서버에서 템플릿을 내려받습니다 (원격 템플릿 인젝션)."))
    if re.search(r"\{\\field\{\\\*\\fldinst[^}]*\bDDE(AUTO)?\b", t, re.I):
        findings.append(finding("RTF-DDE", "high", "자동 실행", "DDE 필드", "문서 필드를 이용해 외부 명령을 실행하려는 시도입니다."))
    k = 0
    for m in re.finditer(r"\\objdata\b\s*([0-9a-fA-F\s]+)", t):
        if k >= 10:
            break
        hx = re.sub(r"[^0-9a-fA-F]", "", m.group(1))
        if len(hx) < 64:
            continue
        data = bytes.fromhex(hx[: len(hx) // 2 * 2])
        c = data.find(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
        k += 1
        embedded.append({"name": f"rtf_object_{k}.bin", "data": data[c:] if c >= 0 else data})
    return {"findings": findings, "info": {}, "embedded": embedded, "scan_text": t[:8 * 1024 * 1024]}


LNK_INTERP = re.compile(r"\b(cmd\.exe|powershell(\.exe)?|pwsh|mshta(\.exe)?|wscript(\.exe)?|cscript(\.exe)?|rundll32(\.exe)?|regsvr32(\.exe)?|"
                        r"msiexec(\.exe)?|certutil(\.exe)?|bitsadmin(\.exe)?|forfiles(\.exe)?|conhost(\.exe)?|curl(\.exe)?)\b")


def analyze_lnk(b: bytes) -> dict:
    findings = []
    strings = extract_strings(b, 3, 2 * 1024 * 1024)
    low = strings.lower()
    m = LNK_INTERP.search(low)
    if m:
        key = m.group(1).replace(".exe", "")
        ev = " | ".join([s for s in strings.split("\n") if key in s.lower()][:3])
        findings.append(finding("LNK-INTERPRETER", "high", "다운로드/실행", f"바로가기가 {m.group(1)} 를 실행",
                                "문서 아이콘처럼 보이는 바로가기가 실제로는 명령 해석기를 실행합니다. 피싱 메일 첨부파일에서 매우 흔한 공격 방식입니다.", [clip(ev, 300)]))
    if len(b) > 200 * 1024:
        findings.append(finding("LNK-LARGE", "medium", "드로퍼", f"비정상적으로 큰 바로가기 파일 ({len(b) // 1024}KB)",
                                "정상 바로가기는 수 KB 입니다. 뒤에 숨긴 페이로드를 꺼내 쓰는 악성 LNK 일 가능성이 큽니다."))
    if re.search(r"\s{40,}", strings):
        findings.append(finding("LNK-PADDING", "medium", "위장", "명령줄을 공백으로 숨김", "속성 창에서 실제 명령이 보이지 않도록 긴 공백을 앞에 넣는 기법입니다."))
    return {"findings": findings, "info": {}, "strings": strings}


ONE_GUID = bytes([0xE7, 0x16, 0xE3, 0xBD, 0x65, 0x26, 0x11, 0x45, 0xA4, 0xC4, 0x8D, 0x4D, 0x0B, 0x7A, 0x9E, 0xAC])


def analyze_onenote(b: bytes) -> dict:
    findings, embedded = [], []
    pos = 0
    for k in range(50):
        i = b.find(ONE_GUID, pos)
        if i < 0:
            break
        size = u64(b, i + 16)
        start = i + 36
        if 0 < size and start + size <= len(b):
            embedded.append({"name": f"onenote_embedded_{k + 1}.bin", "data": b[start:start + size]})
        pos = i + 16
    if embedded:
        findings.append(finding("ONE-EMBEDDED", "medium", "내장 개체", f"OneNote 에 파일 {len(embedded)}개 내장",
                                "OneNote 문서에 파일이 숨어 있습니다. 2023년 이후 \"여기를 더블클릭\" 버튼 뒤에 스크립트를 숨기는 공격이 크게 늘었습니다."))
    return {"findings": findings, "info": {}, "embedded": embedded}
