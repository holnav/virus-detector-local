"""매직 바이트 기반 파일 형식 판별 + 파일 이름 기반 위장 탐지."""
from __future__ import annotations

import re

from .util import base_name, ext_of, finding, is_likely_text, u32, u32be

KIND_LABEL = {
    "pe": "Windows 실행 파일 (PE)",
    "elf": "Linux 실행 파일 (ELF)",
    "macho": "macOS 실행 파일 (Mach-O)",
    "macho-fat": "macOS 유니버설 바이너리",
    "java-class": "Java 클래스",
    "dex": "Android DEX",
    "zip": "ZIP 압축",
    "gzip": "GZIP 압축",
    "tar": "TAR 묶음",
    "ole": "MS Office/OLE 복합 문서",
    "pdf": "PDF 문서",
    "rtf": "RTF 문서",
    "lnk": "Windows 바로가기 (LNK)",
    "onenote": "OneNote 문서",
    "chm": "컴파일된 도움말 (CHM)",
    "iso": "디스크 이미지 (ISO)",
    "dmg": "macOS 디스크 이미지 (DMG)",
    "xar": "macOS 설치 패키지 (PKG/XAR)",
    "cab": "Windows CAB 압축",
    "rar": "RAR 압축",
    "cpio": "CPIO 묶음",
    "7z": "7-Zip 압축",
    "xz": "XZ 압축",
    "bzip2": "BZIP2 압축",
    "zstd": "Zstandard 압축",
    "png": "PNG 이미지",
    "jpeg": "JPEG 이미지",
    "gif": "GIF 이미지",
    "webp": "WebP 이미지",
    "bmp": "BMP 이미지",
    "wasm": "WebAssembly",
    "sqlite": "SQLite 데이터베이스",
    "media": "미디어 파일",
    "text": "텍스트",
    "binary": "바이너리 데이터",
    "empty": "빈 파일",
}


def detect_kind(b: bytes, size: int | None = None, tail: bytes | None = None) -> str:
    """b: 파일 앞부분(가능하면 전체). tail: 파일 마지막 512바이트(DMG 판별용)."""
    if not b:
        return "empty"
    if b[:2] == b"MZ":
        return "pe"
    if b[:4] == b"\x7fELF":
        return "elf"
    if b[:4] in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf"):
        return "macho"
    if b[:4] == b"\xca\xfe\xba\xbe":
        return "macho-fat" if len(b) > 8 and u32be(b, 4) < 30 else "java-class"
    if b[:4] == b"dex\n":
        return "dex"
    if b[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return "zip"
    if b[:2] == b"\x1f\x8b":
        return "gzip"
    if len(b) > 262 and b[257:262] == b"ustar":
        return "tar"
    if b[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "ole"
    if b[:4] == b"{\\rt":
        return "rtf"
    if b[:8] == b"\x4c\x00\x00\x00\x01\x14\x02\x00":
        return "lnk"
    if b[:16] == bytes([0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D, 0xAE, 0xB1, 0x53, 0x78, 0xD0, 0x29, 0x96, 0xD3]):
        return "onenote"
    if b[:4] == b"ITSF":
        return "chm"
    if b[:4] == b"xar!":
        return "xar"
    if b[:4] == b"MSCF":
        return "cab"
    if b[:6] in (b"070707", b"070701", b"070702") or b[:2] in (b"\xc7\x71", b"\x71\xc7"):
        return "cpio"
    if b[:4] == b"Rar!":
        return "rar"
    if b[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if b[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if b[:3] == b"BZh":
        return "bzip2"
    if b[:4] == b"\x28\xb5\x2f\xfd":
        return "zstd"
    if b[:4] == b"\x89PNG":
        return "png"
    if b[:3] == b"\xff\xd8\xff":
        return "jpeg"
    if b[:4] == b"GIF8":
        return "gif"
    if b[:4] == b"RIFF" and b[8:12] == b"WEBP":
        return "webp"
    if b[:4] == b"\x00asm":
        return "wasm"
    if b[:15] == b"SQLite format 3":
        return "sqlite"
    if b[:3] == b"ID3" or b[4:8] == b"ftyp" or b[:4] in (b"OggS", b"fLaC"):
        return "media"
    if len(b) > 0x8006 and b[0x8001:0x8006] == b"CD001":
        return "iso"
    if tail is not None and len(tail) >= 512 and tail[-512:-508] == b"koly":
        return "dmg"
    if b"%PDF" in b[:1024]:
        return "pdf"
    total = size if size is not None else len(b)
    if b[:2] == b"BM" and len(b) > 26 and u32(b, 2) == total:
        return "bmp"
    if is_likely_text(b):
        return "text"
    return "binary"


EXECUTABLE_KINDS = {"pe", "elf", "macho", "macho-fat"}
DOC_IMAGE_EXTS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".hwp", ".hwpx", ".txt", ".rtf", ".jpg", ".jpeg",
                  ".png", ".gif", ".bmp", ".webp", ".svg", ".mp3", ".mp4", ".avi", ".mov", ".wav", ".csv", ".json", ".xml",
                  ".html", ".htm", ".md"}
WIN_EXEC_EXTS = {".exe", ".scr", ".pif", ".com", ".cpl", ".msi", ".msp", ".hta", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh",
                 ".ps1", ".bat", ".cmd", ".lnk", ".jar", ".iso", ".img", ".vhd", ".vhdx", ".reg", ".chm", ".xll", ".dll",
                 ".appx", ".msix", ".appinstaller", ".url", ".scf", ".app", ".command", ".dmg", ".pkg"}
LURE_RE = re.compile(r"(invoice|payment|order|receipt|scan|document|resume|견적|송장|청구|이력서|계약|주문|결제|세금|급여|공문)", re.I)


def name_checks(name: str, kind: str, in_archive: bool) -> list[dict]:
    out = []
    base = base_name(name)
    ext = ext_of(base)
    if re.search("[‪-‮⁦-⁩]", base):
        out.append(finding("NAME-RTLO", "high", "위장", "파일 이름에 방향 제어 문자 포함",
                           "오른쪽→왼쪽(RTLO) 같은 유니코드 제어 문자를 써서 실제 확장자를 숨기는 전형적인 위장 기법입니다.", [base]))
    parts = base.lower().split(".")
    if len(parts) >= 3:
        prev = "." + parts[-2].strip()
        if prev in DOC_IMAGE_EXTS and ext in WIN_EXEC_EXTS:
            out.append(finding("NAME-DOUBLE-EXT", "high", "위장", "이중 확장자로 실행 파일 위장",
                               f"문서/이미지처럼 보이는 이름({prev}) 뒤에 실행 가능한 확장자({ext})가 숨어 있습니다.", [base]))
    if re.search(r"\s{6,}\.[a-z0-9]{2,5}$", base, re.I):
        out.append(finding("NAME-PADDING", "high", "위장", "공백으로 확장자를 밀어낸 파일 이름",
                           "긴 공백을 넣어 탐색기에서 실제 확장자가 보이지 않게 하는 위장 기법입니다.", [base]))
    if kind in EXECUTABLE_KINDS and ext in DOC_IMAGE_EXTS:
        out.append(finding("NAME-MISMATCH-EXEC", "high", "위장", "문서/이미지 확장자를 가진 실행 파일",
                           f"확장자는 {ext} 이지만 실제 내용은 {KIND_LABEL[kind]} 입니다.", [base]))
    if ext in (".scr", ".pif"):
        out.append(finding("EXT-SCR-PIF", "medium", "위험 형식", f"{ext} 실행 파일",
                           "화면 보호기(.scr)·PIF 형식은 정상 용도가 거의 없고 악성코드 배포에 자주 쓰입니다.", [base]))
    elif ext in (".hta", ".jse", ".vbe", ".wsf", ".wsh", ".cpl", ".xll", ".appinstaller", ".scf"):
        out.append(finding("EXT-RISKY", "low", "위험 형식", f"실행 가능한 위험 형식 ({ext})",
                           "이 형식은 더블클릭만으로 코드가 실행되어 피싱 공격에 자주 쓰입니다.", [base]))
    if in_archive and ext in (".iso", ".img", ".vhd", ".vhdx"):
        out.append(finding("EXT-DISK-IN-ARCHIVE", "medium", "방어 회피", "압축 파일 안의 디스크 이미지",
                           "디스크 이미지를 압축 파일에 넣는 방식은 Windows 보안 경고(MOTW)를 우회하는 데 자주 쓰입니다.", [base]))
    if in_archive and ext in (".lnk", ".hta", ".vbs", ".js", ".jse", ".wsf", ".bat", ".cmd", ".ps1", ".scr", ".exe") and LURE_RE.search(base):
        out.append(finding("NAME-LURE", "medium", "위장", "문서처럼 보이는 이름의 실행 파일",
                           "청구서·이력서·주문서 등 업무 문서처럼 보이게 이름 붙인 실행 파일은 피싱 메일 첨부파일의 전형적인 형태입니다.", [base]))
    return out
