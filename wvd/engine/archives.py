"""압축 파일 / 디스크 이미지 해제.

- ZIP, TAR(.gz/.bz2/.xz/.zst), GZIP/BZIP2/XZ/ZSTD: 파이썬 표준 라이브러리로 메모리에서 읽는다 (디스크에 풀지 않음).
- RAR, 7z, ISO, CAB, XAR(.pkg), CPIO: macOS/Linux 의 bsdtar(libarchive) 로 임시 폴더에 안전하게 풀어서 검사한다.
- DMG: macOS 의 hdiutil 로 읽기 전용 마운트해서 검사한다.
"""
from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import zipfile

from .util import decode_name, finding, latin1

# ───────── ZIP ─────────


def list_zip(fileobj) -> tuple[zipfile.ZipFile, list[dict]]:
    zf = zipfile.ZipFile(fileobj)
    entries = []
    for zi in zf.infolist()[:100000]:
        name = zi.filename
        if not zi.flag_bits & 0x800:
            # zipfile 은 UTF-8 플래그가 없으면 cp437 로 해석한다 → 한글(CP949) 이름 복원
            try:
                name = decode_name(zi.filename.encode("cp437"), False)
            except UnicodeEncodeError:
                pass
        entries.append({"name": name, "usize": zi.file_size, "csize": zi.compress_size, "encrypted": bool(zi.flag_bits & 1),
                        "dir": zi.is_dir(), "method": zi.compress_type, "zi": zi})
    return zf, entries


def read_zip_entry(zf: zipfile.ZipFile, e: dict, max_out: int) -> tuple[bytes, bool]:
    with zf.open(e["zi"]) as f:
        data = f.read(max_out + 1)
    return data[:max_out], len(data) > max_out


def list_tar(fileobj) -> tuple[tarfile.TarFile, list[tarfile.TarInfo]]:
    tf = tarfile.open(fileobj=fileobj, mode="r:*")
    members = []
    for m in tf:
        if m.isfile():
            members.append(m)
        if len(members) >= 100000:
            break
    return tf, members


# ───────── Office / JAR / APK 컨테이너 검사 ─────────

def container_checks(entries: list[dict], read) -> tuple[list, dict]:
    findings, info = [], {}
    lower = [e["name"].lower() for e in entries]

    def has(rx):
        r = re.compile(rx)
        return any(r.search(n) for n in lower)

    def texts(rx, mx=8):
        r = re.compile(rx)
        out = []
        for e in [x for x in entries if r.search(x["name"].lower())][:mx]:
            try:
                out.append((e["name"], read(e).decode("utf-8", errors="replace")))
            except Exception:  # noqa: BLE001
                pass
        return out

    ooxml = has(r"^\[content_types\]\.xml$")
    if ooxml:
        info["container"] = ("Word 문서 (OOXML)" if has(r"^word/") else "Excel 통합 문서 (OOXML)" if has(r"^xl/")
                             else "PowerPoint 문서 (OOXML)" if has(r"^ppt/") else "Office Open XML")
        if has(r"vbaproject\.bin$"):
            info["macros"] = True
        if has(r"^xl/macrosheets/"):
            findings.append(finding("OOXML-XLM", "high", "매크로", "Excel 4.0 (XLM) 매크로 시트", "오래된 Excel 4.0 매크로는 백신을 피하려는 악성 문서에서 주로 쓰입니다."))
        if has(r"(^|/)activex/"):
            findings.append(finding("OOXML-ACTIVEX", "medium", "내장 개체", "ActiveX 컨트롤 포함", "ActiveX 컨트롤은 매크로 없이도 코드를 실행하는 데 악용될 수 있습니다."))
        if has(r"/embeddings/oleobject\d*\.bin$"):
            findings.append(finding("OOXML-OLEOBJECT", "low", "내장 개체", "내장된 OLE 개체", "문서에 다른 프로그램의 개체가 포함되어 있습니다. 내장 개체도 함께 검사합니다."))
        for name, text in texts(r"\.rels$", 40):
            for rel in re.findall(r"<Relationship\b[^>]*>", text, re.I):
                if not re.search(r"TargetMode\s*=\s*[\"']External[\"']", rel, re.I):
                    continue
                tm = re.search(r"Target\s*=\s*[\"']([^\"']*)[\"']", rel, re.I)
                ty = re.search(r"Type\s*=\s*[\"']([^\"']*)[\"']", rel, re.I)
                target = tm.group(1) if tm else ""
                typ = (ty.group(1) if ty else "").split("/")[-1]
                if typ.lower() == "hyperlink":
                    continue
                ev = [f"{name}: {target}"]
                if re.match(r"^(mhtml:|ms-msdt:|ms-|search-ms:)", target, re.I) or re.search(r"!(x-usc:)?https?:", target, re.I):
                    findings.append(finding("OOXML-FOLLINA", "critical", "익스플로잇", "원격 HTML/프로토콜 핸들러 호출 (Follina 계열)",
                                            "문서를 열거나 미리보기만 해도 원격 코드를 실행하는 공격(CVE-2022-30190 등)의 형태입니다.", ev))
                elif "attachedtemplate" in typ.lower():
                    findings.append(finding("OOXML-REMOTE-TEMPLATE", "high", "다운로드/실행", "원격 템플릿 인젝션",
                                            "문서를 열 때 외부 서버에서 템플릿(주로 매크로 포함)을 내려받습니다. 매크로 탐지를 피하는 대표적인 기법입니다.", ev))
                elif re.search(r"oleObject|frame|subDocument", typ, re.I):
                    findings.append(finding("OOXML-REMOTE-OBJECT", "high", "다운로드/실행", f"외부 {typ} 참조", "문서가 외부 서버의 개체를 불러옵니다.", ev))
                elif re.match(r"^(https?:|\\\\|file:)", target, re.I):
                    findings.append(finding("OOXML-EXTERNAL-REF", "low", "네트워크", f"외부 리소스 참조 ({typ})",
                                            "문서가 열릴 때 외부 주소에 접속할 수 있습니다 (추적 픽셀, NTLM 해시 유출 등에 악용 가능).", ev))
        for name, text in texts(r"^word/(document|header\d*|footer\d*)\.xml$", 6):
            plain = re.sub(r"<[^>]+>", "", text)
            if re.search(r"\bDDE(AUTO)?\b", plain) and re.search(r"<w:(instrText|fldSimple)", text):
                findings.append(finding("OOXML-DDE", "high", "자동 실행", "DDE 필드 (명령 실행)", "문서 필드로 외부 프로그램을 실행하려고 합니다.", [name]))
        for name, text in texts(r"^xl/externallinks/.*\.xml$", 6):
            if re.search(r"<ddeLink", text, re.I):
                findings.append(finding("OOXML-DDELINK", "high", "자동 실행", "Excel DDE 링크", "외부 프로그램을 실행하는 DDE 링크입니다.", [name]))

    if has(r"^meta-inf/manifest\.mf$") and has(r"\.class$"):
        info["container"] = "Java 아카이브 (JAR)"
    if has(r"^androidmanifest\.xml$") and has(r"^classes\d*\.dex$"):
        info["container"] = "Android 앱 (APK)"
        man = next(e for e in entries if e["name"].lower() == "androidmanifest.xml")
        try:
            raw = read(man)
            txt = re.sub(r"[^\w.\n]", "", latin1(raw) + "\n" + raw.decode("utf-16-le", errors="ignore"))
            perms = sorted({p.replace("android.permission.", "") for p in re.findall(r"android\.permission\.[A-Z_]+", txt)})
            info["permissions"] = perms
            acc = "BIND_ACCESSIBILITY_SERVICE" in txt
            sms = bool({"READ_SMS", "RECEIVE_SMS", "SEND_SMS"} & set(perms))
            if acc and sms:
                findings.append(finding("APK-BANKER", "high", "정보 탈취", "접근성 서비스 + 문자 권한",
                                        "화면 제어(접근성)와 문자 읽기 권한을 함께 요구합니다. 금융 정보 탈취형 악성 앱(뱅킹 트로이목마)의 전형적인 조합입니다.", perms))
            elif acc:
                findings.append(finding("APK-ACCESSIBILITY", "medium", "원격제어", "접근성 서비스 사용", "다른 앱의 화면을 읽고 조작할 수 있는 강력한 권한입니다."))
            if "BIND_DEVICE_ADMIN" in txt:
                findings.append(finding("APK-DEVICE-ADMIN", "medium", "지속성", "기기 관리자 권한 요청", "삭제를 어렵게 만들거나 화면을 잠글 수 있습니다 (랜섬웨어 앱이 사용)."))
            if sms and "SEND_SMS" in perms and not acc:
                findings.append(finding("APK-SMS", "low", "과금/유출", "문자 발송 권한", "유료 문자 발송·인증번호 탈취에 악용될 수 있습니다."))
            if "REQUEST_INSTALL_PACKAGES" in perms:
                findings.append(finding("APK-INSTALLER", "low", "드로퍼", "다른 앱 설치 권한", "추가 악성 앱을 내려받아 설치하는 드로퍼가 자주 요청합니다."))
        except Exception:  # noqa: BLE001
            pass

    files = [e for e in entries if not e["dir"]]
    if not ooxml and 0 < len(files) <= 3:
        risky = [e["name"] for e in files if re.search(r"\.(lnk|hta|vbs|vbe|js|jse|wsf|scr|pif|cmd|bat|exe|iso|img|vhd|vhdx|ps1|msi|chm|cpl|command|app|pkg|dmg)$", e["name"], re.I)]
        if risky:
            findings.append(finding("ZIP-SINGLE-EXEC", "medium", "피싱", "압축 파일에 실행 가능한 파일만 들어 있음",
                                    "파일이 몇 개 없는 압축 파일 안에 바로 실행되는 형식이 들어 있습니다. 메일 첨부 악성코드의 전형적인 형태입니다.", risky))
    enc = [e for e in entries if e["encrypted"]]
    if enc:
        risky_enc = [e for e in enc if re.search(r"\.(exe|scr|js|vbs|hta|lnk|bat|cmd|ps1|dll|msi|iso|jar|app|pkg|dmg)$", e["name"], re.I)]
        findings.append(finding("ZIP-ENCRYPTED", "medium" if risky_enc else "low", "방어 회피", f"암호로 잠긴 파일 {len(enc)}개 (검사 불가)",
                                "암호가 걸린 파일은 내용을 검사할 수 없습니다. 악성코드는 백신을 피하려고 암호 압축을 자주 사용합니다.", [e["name"] for e in enc[:10]]))
    return findings, info


# ───────── 외부 도구로 풀기 (bsdtar / hdiutil) ─────────

BSDTAR = shutil.which("bsdtar") or (shutil.which("tar") if platform.system() == "Darwin" else None)
HDIUTIL = shutil.which("hdiutil")


def bsdtar_available() -> bool:
    if not BSDTAR:
        return False
    try:
        out = subprocess.run([BSDTAR, "--version"], capture_output=True, text=True, timeout=10).stdout
        return "libarchive" in out
    except Exception:  # noqa: BLE001
        return False


_BSDTAR_OK = bsdtar_available()


class ExtractError(Exception):
    pass


# bsdtar -tv 한 줄에서 "크기 월 일 시각(또는 연도)". 소유자·그룹 이름에 공백이 있어도 크기를 찾는다.
_SIZE = re.compile(r"(?=\s(\d+)\s+[A-Z][a-z]{2}\s+\d{1,2}\s+(?:\d{1,2}:\d{2}|\d{4})\s)")


def _list_env() -> dict:
    """날짜가 영어로 나오도록 LC_TIME 만 바꾼 환경 변수 (파일 이름 인코딩은 유지)."""
    env = dict(os.environ)
    if "LC_ALL" in env:
        env["LC_CTYPE"] = env.pop("LC_ALL")
    env["LC_TIME"] = "C"
    return env


def _list_sizes(path: str, timeout: int) -> tuple[int, int]:
    """bsdtar -tv 출력에서 (파일 수, 총 크기)를 대략 구한다.

    소유자 이름 등은 압축 파일을 만든 사람이 마음대로 정할 수 있으므로, 한 줄에 후보가 여럿이면 가장 큰 값을 쓴다.
    """
    r = subprocess.run([BSDTAR, "-tvf", path], capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL, errors="replace",
                       env=_list_env())
    if r.returncode != 0:
        msg = (r.stderr or "").strip().splitlines()[-1:] or ["알 수 없는 오류"]
        raise ExtractError(msg[0])
    return _list_sizes_from(r.stdout)


def _list_sizes_from(listing: str) -> tuple[int, int]:
    count = total = 0
    for line in listing.splitlines():
        if line.strip():
            count += 1
            total += max((int(m.group(1)) for m in _SIZE.finditer(line)), default=0)
    return count, total


def _dir_usage(root: str) -> tuple[int, int]:
    """root 아래 (항목 수, 총 크기)."""
    count = total = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        count += len(dirnames) + len(filenames)
        for fn in filenames:
            try:
                total += os.lstat(os.path.join(dirpath, fn)).st_size
            except OSError:
                continue
    return count, total


def _run_limited(cmd: list[str], dest: str, max_total: int, max_entries: int, timeout: int) -> tuple[int, str]:
    """cmd 를 실행하면서 dest 에 실제로 풀린 양을 지켜보고, 제한을 넘으면 중단한다. (종료 코드, 오류 출력)"""
    deadline = time.monotonic() + timeout
    with tempfile.TemporaryFile() as err:
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=err)
        try:
            while True:
                try:
                    p.wait(0.1)
                    done = True
                except subprocess.TimeoutExpired:
                    done = False
                count, total = _dir_usage(dest)
                if total > max_total:
                    raise ExtractError(f"압축을 푸는 중 크기 제한({max_total / 1048576:.0f}MB)을 넘어 중단했습니다")
                if count > max_entries:
                    raise ExtractError("압축을 푸는 중 내부 파일 개수 제한을 넘어 중단했습니다")
                if done:
                    break
                if time.monotonic() > deadline:
                    raise ExtractError("압축을 푸는 시간이 너무 오래 걸려 중단했습니다")
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
        err.seek(0)
        return p.returncode, err.read().decode("utf-8", "replace")


def extract_with_bsdtar(path: str, dest: str, max_total: int, max_entries: int, timeout: int = 300) -> None:
    if not _BSDTAR_OK:
        raise ExtractError("bsdtar(libarchive) 가 없어 이 형식을 풀 수 없습니다")
    count, total = _list_sizes(path, timeout)
    if total > max_total:
        raise ExtractError(f"압축을 풀면 {total / 1048576:.0f}MB 로 크기 제한({max_total / 1048576:.0f}MB)을 넘습니다")
    if count > max_entries:
        raise ExtractError(f"내부 파일이 {count}개로 개수 제한을 넘습니다")
    # bsdtar 는 기본적으로 '..' 경로·절대 경로를 거부한다(-P 를 쓰지 않음)
    # 목록에 적힌 크기는 속일 수 있으므로 실제로 풀린 양도 확인한다
    code, stderr = _run_limited([BSDTAR, "-xf", path, "-C", dest, "--no-same-owner"], dest, max_total, max_entries, timeout)
    if code != 0 and not os.listdir(dest):
        msg = stderr.strip().splitlines()[-1:] or ["알 수 없는 오류"]
        raise ExtractError(msg[0])


class MountedDMG:
    """hdiutil 로 DMG 를 읽기 전용으로 마운트하는 컨텍스트 매니저."""

    def __init__(self, path: str):
        self.path = path
        self.mnt = None

    def __enter__(self):
        if not HDIUTIL:
            raise ExtractError("hdiutil 이 없어 DMG 를 열 수 없습니다 (macOS 전용)")
        self.mnt = tempfile.mkdtemp(prefix="wvd-dmg-")
        r = subprocess.run([HDIUTIL, "attach", "-readonly", "-nobrowse", "-noautoopen", "-noverify", "-mountpoint", self.mnt, self.path],
                           capture_output=True, text=True, timeout=180, stdin=subprocess.DEVNULL, errors="replace")
        if r.returncode != 0:
            shutil.rmtree(self.mnt, ignore_errors=True)
            msg = (r.stderr or r.stdout or "").strip().splitlines()[-1:] or ["마운트 실패"]
            raise ExtractError(f"DMG 마운트 실패 (암호/사용권 동의가 필요한 이미지일 수 있음): {msg[0]}")
        return self.mnt

    def __exit__(self, *exc):
        if self.mnt:
            subprocess.run([HDIUTIL, "detach", self.mnt, "-force"], capture_output=True, timeout=120, stdin=subprocess.DEVNULL)
            shutil.rmtree(self.mnt, ignore_errors=True)


def walk_files(root: str, limit: int):
    """심볼릭 링크를 따라가지 않고 일반 파일만 (상대경로, 절대경로) 로 돌려준다."""
    n = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for fn in sorted(filenames):
            p = os.path.join(dirpath, fn)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            yield os.path.relpath(p, root), p
            n += 1
            if n >= limit:
                return
