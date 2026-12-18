"""실행 파일 분석: Windows PE, Linux ELF, macOS Mach-O (웹 버전 binaries.js 와 같은 로직)."""
from __future__ import annotations

import datetime
import time

from .util import entropy, finding, u16, u16be, u32, u32be, u64


def cstr(b: bytes, o: int, mx: int = 256) -> str:
    if o < 0 or o >= len(b):
        return ""
    e = b.find(b"\x00", o, min(len(b), o + mx))
    if e < 0:
        e = min(len(b), o + mx)
    return b[o:e].decode("latin-1")


PACKER_SECTIONS = {
    "upx0": "UPX", "upx1": "UPX", "upx2": "UPX", ".aspack": "ASPack", ".adata": "ASPack", ".themida": "Themida", ".winlice": "WinLicense",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect", "mpress1": "MPRESS", "mpress2": "MPRESS", ".petite": "Petite",
    ".nsp0": "NsPack", ".nsp1": "NsPack", ".packed": "알 수 없는 패커", ".enigma1": "Enigma", ".enigma2": "Enigma", ".perplex": "Perplex",
    "pec1": "PECompact", "pec2": "PECompact", ".mew": "MEW", ".y0da": "yoda", ".boom": "Boomerang", ".ccg": "CCG", ".spack": "Simple Pack",
}

API_COMBOS = [
    ("PE-API-INJECTION", "high", "코드 인젝션", "다른 프로세스에 코드 주입 가능 (API 조합)",
     "다른 프로세스의 메모리를 할당·작성하고 원격 스레드를 만드는 API 조합입니다. 악성코드의 프로세스 인젝션에 전형적으로 쓰입니다.",
     [["VirtualAllocEx", "NtAllocateVirtualMemory"], ["WriteProcessMemory", "NtWriteVirtualMemory"],
      ["CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC", "NtQueueApcThread"]]),
    ("PE-API-HOLLOWING", "high", "코드 인젝션", "프로세스 할로잉 가능 (API 조합)",
     "정상 프로세스의 메모리를 비우고 악성 코드로 바꿔치기하는 \"프로세스 할로잉\" 기법에 쓰이는 API 조합입니다.",
     [["NtUnmapViewOfSection", "ZwUnmapViewOfSection"], ["SetThreadContext", "Wow64SetThreadContext", "NtSetContextThread"], ["ResumeThread", "NtResumeThread"]]),
    ("PE-API-KEYLOG", "medium", "키로깅", "키 입력 가로채기 가능 (API 조합)",
     "키보드 후킹과 키 상태 조회 API를 함께 사용합니다. 키로거의 전형적인 구성입니다.",
     [["SetWindowsHookExA", "SetWindowsHookExW"], ["GetAsyncKeyState", "GetKeyState", "GetKeyboardState", "MapVirtualKeyA", "MapVirtualKeyW"],
      ["GetForegroundWindow", "GetWindowTextA", "GetWindowTextW", "CallNextHookEx"]]),
    ("PE-API-DOWNLOAD-EXEC", "medium", "다운로드/실행", "파일을 내려받아 실행 가능 (API 조합)",
     "인터넷에서 파일을 받고 실행하는 API를 모두 가지고 있습니다. 다운로더(드로퍼)의 전형적인 구성입니다.",
     [["URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenUrlA", "InternetOpenUrlW", "InternetReadFile", "WinHttpReadData", "HttpSendRequestA", "HttpSendRequestW"],
      ["WinExec", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW", "CreateProcessA", "CreateProcessW"]]),
    ("PE-API-RANSOM", "medium", "파괴/랜섬웨어", "파일 암호화 행위 가능 (API 조합)",
     "파일을 탐색하고 암호화한 뒤 지우거나 바꾸는 API 조합입니다. 랜섬웨어에서 자주 보입니다(백업·압축 프로그램에도 있을 수 있습니다).",
     [["CryptEncrypt", "BCryptEncrypt", "CryptGenKey", "BCryptGenerateSymmetricKey"], ["FindFirstFileW", "FindFirstFileA", "FindFirstFileExW"],
      ["FindNextFileW", "FindNextFileA"], ["MoveFileExW", "MoveFileW", "DeleteFileW", "SetFileAttributesW", "WriteFile"]]),
    ("PE-API-CRED", "medium", "정보 탈취", "저장된 자격 증명 접근 (API 조합)",
     "Windows 자격 증명 저장소나 DPAPI 로 보호된 데이터(브라우저 비밀번호 등)를 복호화하는 API를 사용합니다.",
     [["CredEnumerateA", "CredEnumerateW", "CryptUnprotectData", "LsaRetrievePrivateData", "VaultEnumerateItems"]]),
    ("PE-API-ANTIDEBUG", "low", "방어 회피", "디버거/분석 환경 탐지",
     "디버거가 붙어 있는지 확인하거나 스레드를 디버거로부터 숨기는 API를 사용합니다. 분석을 피하려는 악성코드에서 흔하지만 게임 보호 솔루션 등 정상 프로그램도 사용합니다.",
     [["CheckRemoteDebuggerPresent", "NtSetInformationThread", "ZwSetInformationThread", "NtQueryInformationProcess"]]),
    ("PE-API-SHELLCODE", "high", "코드 인젝션", "쉘코드 실행 기법 (콜백 악용)",
     "메모리를 실행 가능하게 만든 뒤 복사하고, 콜백 함수(EnumSystemLocales, Fiber 등)를 이용해 그 메모리를 실행하는 조합입니다. 쉘코드 로더의 전형적인 수법입니다.",
     [["VirtualAlloc", "VirtualProtect", "NtProtectVirtualMemory", "NtAllocateVirtualMemory"], ["RtlMoveMemory", "RtlCopyMemory"],
      ["EnumSystemLocalesA", "EnumSystemLocalesW", "CreateFiber", "ConvertThreadToFiber", "EnumDateFormatsA", "CertEnumSystemStore", "EnumChildWindows", "EnumWindows"]]),
    ("PE-API-SCREEN-CLIP", "low", "정보 탈취", "화면·클립보드 수집 가능",
     "화면 캡처와 클립보드 읽기 API를 함께 사용합니다. 원격 제어 도구나 정보 탈취형 악성코드에서 흔합니다.",
     [["BitBlt", "GetDIBits"], ["GetClipboardData", "OpenClipboard"]]),
]

DOS_MSG = b"This program cannot be run in DOS mode"


def analyze_pe(b: bytes) -> tuple[list, dict]:
    findings, info = [], {}
    if len(b) < 0x40:
        return findings, info
    pe = u32(b, 0x3C)
    if pe + 24 > len(b) or b[pe:pe + 4] != b"PE\x00\x00":
        info["note"] = "MZ 헤더만 있고 PE 구조는 없음 (DOS 프로그램이거나 손상됨)"
        return findings, info
    coff = pe + 4
    machine = u16(b, coff)
    nsec = u16(b, coff + 2)
    ts = u32(b, coff + 4)
    optsize = u16(b, coff + 16)
    chars = u16(b, coff + 18)
    opt = coff + 20
    is64 = u16(b, opt) == 0x20B
    info["arch"] = {0x14C: "x86", 0x8664: "x64", 0xAA64: "ARM64", 0x1C0: "ARM", 0x1C4: "ARMv7"}.get(machine, hex(machine))
    info["type"] = "DLL" if chars & 0x2000 else "EXE"
    entry = u32(b, opt + 16)
    subsystem = u16(b, opt + 68)
    info["subsystem"] = {1: "드라이버/네이티브", 2: "GUI", 3: "콘솔", 9: "Windows CE", 10: "EFI"}.get(subsystem, str(subsystem))
    dd = opt + (112 if is64 else 96)
    ndirs = min(16, u32(b, opt + (108 if is64 else 92)))

    def d(i):
        return (u32(b, dd + i * 8), u32(b, dd + i * 8 + 4)) if i < ndirs else (0, 0)

    if ts:
        info["compiled"] = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%d")
        if ts > time.time() + 2 * 86400 and ts < 0xF0000000:
            findings.append(finding("PE-FUTURE-TIMESTAMP", "low", "위장", "컴파일 시각이 미래",
                                    "컴파일 시각이 조작된 것으로 보입니다 (단, 재현 가능 빌드는 해시값을 넣기도 합니다).", [info["compiled"]]))
    sec0 = opt + optsize
    sections = []
    for i in range(min(nsec, 96)):
        o = sec0 + i * 40
        if o + 40 > len(b):
            break
        raw_size, raw_ptr = u32(b, o + 16), u32(b, o + 20)
        end = min(len(b), raw_ptr + raw_size)
        ent = entropy(b, raw_ptr, end) if raw_size and raw_ptr < len(b) else 0.0
        sections.append({"name": cstr(b, o, 8), "vsize": u32(b, o + 8), "va": u32(b, o + 12), "raw": raw_size, "ptr": raw_ptr,
                         "ch": u32(b, o + 36), "ent": round(ent, 2)})
    info["sections"] = [f"{s['name'] or '(이름없음)'} (엔트로피 {s['ent']})" for s in sections]

    def rva2off(rva):
        for s in sections:
            if s["va"] <= rva < s["va"] + max(s["vsize"], s["raw"]):
                return rva - s["va"] + s["ptr"]
        return rva if rva < (sections[0]["ptr"] if sections else 0x400) else -1

    packers = {PACKER_SECTIONS[s["name"].lower()] for s in sections if s["name"].lower() in PACKER_SECTIONS}
    if b"UPX!" in b[:0x1000]:
        packers.add("UPX")
    if packers:
        findings.append(finding("PE-PACKER", "medium", "난독화", f"실행 압축기/보호기 사용: {', '.join(sorted(packers))}",
                                "코드를 압축·암호화해 내용을 숨깁니다. 정상 프로그램도 쓰지만 악성코드가 백신을 피하려고 매우 자주 사용합니다."))
    hi = [s for s in sections if s["ent"] >= 7.2 and s["raw"] > 4096]
    if hi:
        findings.append(finding("PE-HIGH-ENTROPY", "low" if packers else "medium", "난독화", "암호화/압축된 것으로 보이는 섹션",
                                "엔트로피(무작위성)가 매우 높은 섹션이 있어 코드나 데이터가 암호화·압축되어 숨겨져 있을 가능성이 큽니다.",
                                [f"{s['name'] or '(이름없음)'}: 엔트로피 {s['ent']}" for s in hi]))
    wx = [s for s in sections if (s["ch"] & 0x80000000) and (s["ch"] & 0x20000000)]
    if wx:
        findings.append(finding("PE-WX-SECTION", "medium", "난독화", "쓰기와 실행이 동시에 가능한 섹션",
                                "실행 중에 코드를 스스로 고쳐 쓰는(자체 복호화) 구조로, 패커·악성코드에서 흔합니다.", [s["name"] or "(이름없음)" for s in wx]))
    ep = next((s for s in sections if s["va"] <= entry < s["va"] + max(s["vsize"], s["raw"])), None)
    if entry and not ep and sections:
        findings.append(finding("PE-EP-OUTSIDE", "medium", "난독화", "진입점이 어떤 섹션에도 속하지 않음",
                                "프로그램 시작 위치가 비정상적입니다. 변조되었거나 특수하게 만들어진 실행 파일일 수 있습니다."))
    elif ep and len(sections) > 1 and ep is sections[-1] and not ep["name"].lower().startswith((".text", "code")):
        findings.append(finding("PE-EP-LAST", "low", "난독화", "진입점이 마지막 섹션에 있음",
                                "패커나 파일 감염형 바이러스가 덧붙인 코드에서 자주 보이는 구조입니다.", [ep["name"]]))

    # 임포트
    imports: dict[str, list[str]] = {}
    imp_rva, _ = d(1)
    count = 0
    if imp_rva:
        o = rva2off(imp_rva)
        for _n in range(512):
            if o <= 0 or o + 20 > len(b):
                break
            oft, name_rva, ft = u32(b, o), u32(b, o + 12), u32(b, o + 16)
            if not oft and not name_rva and not ft:
                break
            o += 20
            no = rva2off(name_rva)
            if no < 0:
                continue
            dll = cstr(b, no).lower()
            fns = []
            t = rva2off(oft or ft)
            for _k in range(4096):
                if t <= 0 or t + 8 > len(b):
                    break
                if is64:
                    lo, hi_ = u32(b, t), u32(b, t + 4)
                    if not lo and not hi_:
                        break
                    is_ord, rva = bool(hi_ & 0x80000000), lo
                    t += 8
                else:
                    v = u32(b, t)
                    if not v:
                        break
                    is_ord, rva = bool(v & 0x80000000), v
                    t += 4
                if is_ord:
                    fns.append(f"#{rva & 0xFFFF}")
                    continue
                fo = rva2off(rva & 0x7FFFFFFF)
                if fo > 0:
                    fns.append(cstr(b, fo + 2, 128))
            count += len(fns)
            imports[dll] = fns
    all_fns = {f for fns in imports.values() for f in fns}
    info["imports"] = [f"{k} ({len(v)})" for k, v in imports.items()]
    for cid, sev, cat, title, desc, groups in API_COMBOS:
        hits = [[x for x in g if x in all_fns] for g in groups]
        if all(hits):
            findings.append(finding(cid, sev, cat, title, desc, [", ".join(x for h in hits for x in h)]))
    dotnet = d(14)[0] != 0
    info["dotnet"] = dotnet
    if imp_rva and not dotnet and 0 < count <= 6 and ({"LoadLibraryA", "LoadLibraryW", "LoadLibraryExA"} & all_fns) and "GetProcAddress" in all_fns:
        findings.append(finding("PE-FEW-IMPORTS", "medium", "난독화", "임포트가 거의 없음 (동적 로딩)",
                                "LoadLibrary/GetProcAddress 외에 가져오는 함수가 거의 없습니다. 실제 기능을 숨기는 패커·로더의 특징입니다.", [", ".join(sorted(all_fns))]))
    elif not imp_rva and not dotnet and info["type"] == "EXE" and subsystem not in (1, 10):
        findings.append(finding("PE-NO-IMPORTS", "low", "난독화", "임포트 테이블 없음", "외부 함수를 전혀 가져오지 않는 실행 파일은 드뭅니다. 패킹되었을 수 있습니다."))
    if {"URLDownloadToFileA", "URLDownloadToFileW"} & all_fns:
        findings.append(finding("PE-API-URLDOWNLOAD", "low", "다운로드/실행", "URLDownloadToFile 사용", "인터넷에서 파일을 바로 디스크로 내려받는 함수입니다. 다운로더 악성코드에서 많이 쓰입니다."))
    if d(9)[0]:
        findings.append(finding("PE-TLS", "low", "방어 회피", "TLS 콜백 존재", "프로그램 진입점보다 먼저 실행되는 코드가 있습니다. 디버거 탐지·언패킹 용도로 악용되기도 합니다."))
    sec_off, sec_size = d(4)
    info["signed"] = bool(sec_size and sec_off and sec_off < len(b))
    if not info["signed"]:
        findings.append(finding("PE-UNSIGNED", "info", "정보", "디지털 서명 없음",
                                "실행 파일에 코드 서명(Authenticode)이 없습니다. 개인/오픈소스 프로그램은 흔히 서명이 없지만 상용 소프트웨어라면 의심해 보세요."))
    last_raw = max((s["ptr"] + s["raw"] for s in sections), default=0)
    ov = sec_off + sec_size if info["signed"] and sec_off >= last_raw else last_raw
    if last_raw and len(b) - ov > 512 * 1024 and entropy(b, ov, min(len(b), ov + 4 * 1024 * 1024)) > 7.5:
        findings.append(finding("PE-OVERLAY", "low", "난독화", "파일 끝에 덧붙은 대용량 암호화/압축 데이터",
                                f"실행 파일 뒤에 {len(b) - ov:,} 바이트의 무작위 데이터가 붙어 있습니다. 설치 프로그램일 수도 있지만 드로퍼가 페이로드를 숨기는 방식이기도 합니다."))
    second = b.find(DOS_MSG, 0x200)
    if second > 0:
        findings.append(finding("PE-EMBEDDED-PE", "low", "드로퍼", "내부에 또 다른 실행 파일 포함",
                                "파일 안에 별도의 Windows 실행 파일이 들어 있습니다. 설치 프로그램일 수도 있고, 다른 악성코드를 떨어뜨리는 드로퍼일 수도 있습니다.", [f"오프셋 0x{second:x}"]))
    return findings, info


def analyze_elf(b: bytes) -> tuple[list, dict]:
    findings, info = [], {}
    is64 = b[4:5] == b"\x02"
    le = b[5:6] != b"\x02"
    r16 = u16 if le else u16be
    r32 = u32 if le else u32be

    def raddr(o):
        if is64:
            return u64(b, o) if le else (u32be(b, o) << 32) + u32be(b, o + 4)
        return r32(b, o)

    info["type"] = {1: "재배치 파일", 2: "실행 파일", 3: "공유 라이브러리/PIE", 4: "코어 덤프"}.get(r16(b, 16), "기타")
    info["arch"] = {3: "x86", 62: "x86-64", 40: "ARM", 183: "ARM64", 8: "MIPS", 20: "PowerPC", 243: "RISC-V"}.get(r16(b, 18), str(r16(b, 18)))
    phoff = raddr(32 if is64 else 28)
    phentsize = r16(b, 54 if is64 else 42)
    phnum = r16(b, 56 if is64 else 44)
    shnum = r16(b, 60 if is64 else 48)
    for i in range(min(phnum, 128)):
        o = phoff + i * phentsize
        if o + 32 > len(b):
            break
        typ = r32(b, o)
        flags = r32(b, o + 4) if is64 else r32(b, o + 24)
        if typ == 1 and flags & 1 and flags & 2:
            findings.append(finding("ELF-WX-SEGMENT", "medium", "난독화", "쓰기와 실행이 동시에 가능한 메모리 영역", "자체 복호화 코드를 가진 패커·악성코드에서 흔한 구조입니다."))
            break
    if shnum == 0 and info["type"] != "코어 덤프":
        findings.append(finding("ELF-NO-SECTIONS", "medium", "난독화", "섹션 헤더 없음",
                                "섹션 정보를 지워 분석을 어렵게 만든 실행 파일입니다. 패킹된 악성코드(봇넷, 채굴기)에서 자주 보입니다."))
    if b"UPX!" in b[:0x2000]:
        findings.append(finding("ELF-UPX", "medium", "난독화", "UPX 로 압축된 실행 파일", "Linux 악성코드(Mirai 계열 봇넷, 채굴기 등)는 UPX 압축을 매우 흔하게 사용합니다."))
    ent = entropy(b, 0, min(len(b), 8 * 1024 * 1024))
    info["entropy"] = round(ent, 2)
    if ent > 7.4 and len(b) > 32 * 1024:
        findings.append(finding("ELF-HIGH-ENTROPY", "low", "난독화", "전체적으로 암호화/압축된 실행 파일", f"파일 엔트로피 {info['entropy']}"))
    return findings, info


def _macho_slice(b: bytes, base: int, findings: list, info: dict):
    m = u32(b, base)
    le = m in (0xFEEDFACE, 0xFEEDFACF)
    is64 = m in (0xFEEDFACF, 0xCFFAEDFE)
    r32 = u32 if le else u32be
    cpu = r32(b, base + 4)
    ftype = r32(b, base + 12)
    ncmds = r32(b, base + 16)
    arch = {7: "x86", 0x1000007: "x86_64", 12: "ARM", 0x100000C: "ARM64"}.get(cpu, f"cpu {cpu}")
    info["arch"] = f"{info['arch']}, {arch}" if info.get("arch") else arch
    info["type"] = {1: "오브젝트", 2: "실행 파일", 6: "동적 라이브러리", 8: "번들", 7: "동적 링커"}.get(ftype, str(ftype))
    o = base + (32 if is64 else 28)
    signed = False
    dylibs, sus = [], []
    for _ in range(min(ncmds, 512)):
        if o + 8 > len(b):
            break
        cmd, size = r32(b, o), r32(b, o + 4)
        if size < 8:
            break
        if cmd == 0x1D:
            signed = True
        if cmd in (0xC, 0x80000018, 0x8000001F, 0xD):
            name = cstr(b, o + r32(b, o + 8), 512)
            dylibs.append(name)
            if cmd == 0x80000018 and not name.startswith(("/System/", "/usr/lib/", "@rpath/libswift", "@rpath/swift")):
                sus.append(name)
            if name.startswith(("/tmp/", "/private/tmp/", "/Users/Shared/", "/var/tmp/")):
                sus.append(name)
        o += size
    info["signed"] = info.get("signed", True) and signed
    info["dylibs"] = dylibs[:40]
    if sus:
        findings.append(finding("MACHO-DYLIB-HIJACK", "medium", "지속성", "비정상 경로의 라이브러리 로드",
                                "약한 참조(weak) 라이브러리나 임시 폴더의 라이브러리를 불러옵니다. 라이브러리 하이재킹에 악용될 수 있습니다.", sus))


def analyze_macho(b: bytes, fat: bool) -> tuple[list, dict]:
    findings, info = [], {}
    if fat:
        for i in range(min(u32be(b, 4), 16)):
            off = u32be(b, 8 + i * 20 + 8)
            if off + 32 < len(b):
                _macho_slice(b, off, findings, info)
    else:
        _macho_slice(b, 0, findings, info)
    if info.get("signed") is False and info.get("type") == "실행 파일":
        findings.append(finding("MACHO-UNSIGNED", "low", "방어 회피", "코드 서명 없음",
                                "macOS 실행 파일에 코드 서명이 전혀 없습니다. Apple Silicon 에서는 최소한의 서명이 필요하므로 정상 배포본에서는 드뭅니다."))
    if b"UPX!" in b[:0x4000]:
        findings.append(finding("MACHO-UPX", "medium", "난독화", "UPX 로 압축된 실행 파일", "macOS 에서 실행 압축은 드물며 분석 회피 목적일 가능성이 큽니다."))
    return findings, info
