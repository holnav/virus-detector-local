"""분석 진입점: 형식을 판별하고 알맞은 분석기를 실행한 뒤, 내장/압축된 파일을 재귀적으로 검사한다.

결과(node)는 웹 버전과 같은 구조의 dict 라서 같은 화면/보고서 코드로 보여 줄 수 있다.
"""
from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import lzma
import os
import re
import shutil
import tempfile

from . import archives
from .binaries import analyze_elf, analyze_macho, analyze_pe
from .docs import analyze_lnk, analyze_onenote, analyze_pdf, analyze_rtf
from .filetype import KIND_LABEL, detect_kind, name_checks
from .ole import analyze_ole
from .rules import extract_iocs, run_rules
from .util import base_name, decode_text, ext_of, extract_strings, finding

try:  # Python 3.14+
    from compression import zstd as _zstd  # type: ignore
except Exception:  # noqa: BLE001
    _zstd = None

TEXT_MAX = 20 * 1024 * 1024
DOS_MSG = b"This program cannot be run in DOS mode"
EXTERNAL_KINDS = {"rar", "7z", "iso", "cab", "xar", "cpio"}

DEFAULT_OPTIONS = {
    "max_bytes": 256 * 1024 * 1024,      # 파일 1개에서 내용 분석에 읽을 최대 크기 (해시는 항상 전체)
    "scan_archives": True,
    "max_depth": 5,
    "max_archive_bytes": 4 * 1024 ** 3,  # 최상위 파일 1개당 압축 해제 총량
    "max_entry_bytes": 512 * 1024 * 1024,
    "max_entries": 50000,
    "external_unpack": True,             # bsdtar / hdiutil 사용
}


class Blob:
    """메모리의 바이트 또는 디스크의 파일을 같은 방식으로 다루기 위한 래퍼."""

    def __init__(self, data: bytes | None = None, path: str | None = None, size: int | None = None, partial: bool = False):
        self.path = path
        self._data = data
        self.partial = partial  # 상위 압축 해제 단계에서 이미 잘린 데이터
        if size is not None:
            self.size = size
        elif data is not None:
            self.size = len(data)
        else:
            self.size = os.path.getsize(path)
        self._head: bytes | None = None

    def head(self, n: int) -> bytes:
        if self._data is not None:
            return self._data[:n]
        if self._head is None or len(self._head) < min(n, self.size):
            with open(self.path, "rb") as f:
                self._head = f.read(n)
        return self._head[:n]

    def tail(self, n: int = 512) -> bytes:
        if self._data is not None:
            return self._data[-n:]
        with open(self.path, "rb") as f:
            f.seek(max(0, self.size - n))
            return f.read(n)

    def sha256(self) -> str:
        if self._data is not None:
            return hashlib.sha256(self._data).hexdigest()
        h = hashlib.sha256()
        with open(self.path, "rb") as f:
            for chunk in iter(lambda: f.read(4 * 1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()

    def fileobj(self):
        return open(self.path, "rb") if self.path else io.BytesIO(self._data)

    def to_path(self, tmpdir: str, name: str) -> str:
        if self.path:
            return self.path
        fd, p = tempfile.mkstemp(dir=tmpdir, suffix="-" + base_name(name)[-40:])
        with os.fdopen(fd, "wb") as f:
            f.write(self._data)
        return p


class Analyzer:
    def __init__(self, rules, options: dict | None = None, hooks=None):
        self.rules = rules
        self.opts = {**DEFAULT_OPTIONS, **(options or {})}
        self.hooks = hooks or []  # [(data, node, blob) -> list[finding]]

    def analyze_path(self, path: str, display_path: str | None = None) -> dict:
        return self.analyze(Blob(path=path), display_path or path)

    def analyze(self, blob: Blob, display_path: str, name: str | None = None) -> dict:
        tmp = tempfile.mkdtemp(prefix="wvd-")
        ctx = {"budget_bytes": self.opts["max_archive_bytes"], "budget_entries": self.opts["max_entries"], "tmp": tmp, "handles": []}
        try:
            return self._node(blob, {"name": name or base_name(display_path), "path": display_path, "rel": display_path}, ctx, 0)
        finally:
            for h in reversed(ctx["handles"]):
                try:
                    h.close()
                except Exception:  # noqa: BLE001
                    pass
            shutil.rmtree(tmp, ignore_errors=True)

    # ─────────────────────────────────────────────
    def _node(self, blob: Blob, meta: dict, ctx: dict, depth: int) -> dict:
        o = self.opts
        name = base_name(meta["name"])
        data = blob.head(o["max_bytes"])
        truncated = blob.size > len(data)
        kind = detect_kind(data, blob.size, blob.tail(512) if truncated else data[-512:])
        node = {"name": name, "path": meta["path"], "size": blob.size, "kind": kind, "label": KIND_LABEL.get(kind, kind),
                "findings": [], "children": [], "iocs": [], "info": {}, "notes": []}
        if blob.partial:
            node["notes"].append("압축 해제 크기 제한으로 일부만 검사했습니다 (해시 대조 생략).")
        else:
            node["sha256"] = blob.sha256()
        if truncated:
            node["notes"].append(f"파일이 커서 내용 분석은 앞부분 {len(data) // 1048576}MB 만 수행했습니다 (해시는 전체 기준).")
        ext = ext_of(name)
        rel = meta.get("rel") or name
        iocs: dict[str, dict] = {}

        def add_rules(text, scope):
            node["findings"].extend(run_rules(self.rules, text, scope, ext, rel))

        def add_iocs(text):
            for i in extract_iocs(text):
                if len(iocs) < 30:
                    iocs.setdefault(i["value"], i)

        embedded: list[dict] = []  # {"name", "blob"}
        node["findings"].extend(name_checks(rel, kind, bool(meta.get("in_archive"))))

        try:
            if kind in ("pe", "elf", "macho", "macho-fat"):
                f, info = (analyze_pe(data) if kind == "pe" else analyze_elf(data) if kind == "elf" else analyze_macho(data, kind == "macho-fat"))
                node["findings"].extend(f)
                node["info"] = info
                s = extract_strings(data)
                add_rules(s, "strings")
                add_iocs(s)
            elif kind in ("java-class", "dex", "wasm", "binary", "chm"):
                s = extract_strings(data)
                add_rules(s, "strings")
                add_iocs(s)
                if kind == "chm":
                    node["findings"].append(finding("CHM-FILE", "low", "위험 형식", "컴파일된 HTML 도움말(CHM)", "CHM 파일은 열면 스크립트를 실행할 수 있어 악성코드 배포에 자주 쓰입니다."))
            elif kind == "zip":
                self._zip(blob, truncated, node, ctx, depth, embedded)
            elif kind == "tar":
                fo = blob.fileobj() if not truncated or blob.path else io.BytesIO(data)
                ctx["handles"].append(fo)
                self._tar(fo, node, ctx, depth, embedded)
            elif kind in ("gzip", "bzip2", "xz", "zstd"):
                self._stream(kind, blob, name, node, ctx, depth, embedded)
            elif kind == "dmg":
                self._dmg(blob, name, node, ctx, depth)
            elif kind in EXTERNAL_KINDS:
                if kind == "iso":
                    s = extract_strings(data)
                    add_rules(s, "strings")
                self._external(kind, blob, name, node, ctx, depth, embedded)
            elif kind == "ole":
                r = analyze_ole(data)
                node["findings"].extend(r["findings"])
                node["info"] = r["info"]
                if r["vba"]:
                    add_rules(r["vba"], "vba")
                    add_iocs(r["vba"])
                    node["extracted"] = {"label": "VBA 매크로 소스", "text": r["vba"][:64 * 1024]}
                embedded += [{"name": e["name"], "blob": Blob(data=e["data"])} for e in r["embedded"]]
            elif kind in ("pdf", "rtf"):
                r = analyze_pdf(data) if kind == "pdf" else analyze_rtf(data)
                node["findings"].extend(r["findings"])
                node["info"] = r["info"]
                add_rules(r["scan_text"], "doc")
                add_iocs(r["scan_text"])
                embedded += [{"name": e["name"], "blob": Blob(data=e["data"])} for e in r["embedded"]]
            elif kind == "lnk":
                r = analyze_lnk(data)
                node["findings"].extend(r["findings"])
                add_rules(r["strings"], "strings")
                add_iocs(r["strings"])
            elif kind == "onenote":
                r = analyze_onenote(data)
                node["findings"].extend(r["findings"])
                embedded += [{"name": e["name"], "blob": Blob(data=e["data"])} for e in r["embedded"]]
            elif kind == "text":
                if len(data) > TEXT_MAX:
                    node["notes"].append("텍스트가 커서 앞부분 20MB 만 검사했습니다.")
                text = decode_text(data[:TEXT_MAX])
                add_rules(text, "text")
                add_iocs(text)
            elif kind in ("png", "jpeg", "gif", "webp", "bmp"):
                head = data[:4 * 1024 * 1024].decode("latin-1")
                if re.search(r"<\?php|<%@?\s*(page|=)|<script[\s>]|eval\s*\(\s*(base64_decode|\$_)", head, re.I):
                    node["findings"].append(finding("IMG-EMBEDDED-CODE", "high", "웹셸", "이미지 안에 숨은 실행 코드",
                                                    "이미지 파일 안에 PHP/JSP/스크립트 코드가 들어 있습니다. 업로드 필터를 우회하는 웹셸 수법입니다."))
        except Exception as e:  # noqa: BLE001
            node["notes"].append(f"분석 중 오류: {type(e).__name__}: {e}")

        if kind not in ("pe", "zip", "gzip", "tar", "ole", "iso", "dmg", "text", "empty", "xar", "cpio", "7z", "rar", "cab", "bzip2", "xz", "zstd"):
            at = data.find(DOS_MSG)
            if at > 0:
                node["findings"].append(finding("EMBEDDED-PE", "low" if kind in ("macho", "macho-fat", "elf") else "medium", "드로퍼", f"{node['label']} 안에 Windows 실행 파일이 숨어 있음",
                                                "실행 파일이 아닌 형식 안에 실행 파일 코드가 들어 있습니다. 페이로드를 숨겨 전달하는 수법일 수 있습니다.", [f"오프셋 0x{at:x}"]))
        for h in self.hooks:
            try:
                node["findings"].extend(h(data, node, blob) or [])
            except Exception as e:  # noqa: BLE001
                node["notes"].append(f"추가 엔진 오류: {e}")
        node["iocs"] = list(iocs.values())
        self._children(embedded, node, ctx, depth)
        for k in ("notes", "children", "iocs", "info"):
            if not node[k]:
                del node[k]
        return node

    def _children(self, embedded, node, ctx, depth):
        for e in embedded:
            if ctx["budget_entries"] <= 0:
                node["notes"].append("압축 내부 파일 수 제한에 도달해 나머지는 건너뛰었습니다.")
                break
            ctx["budget_entries"] -= 1
            blob = e.get("blob")
            if blob is None:
                try:
                    blob = e["load"]()
                except Exception as err:  # noqa: BLE001
                    node["notes"].append(f"{e['name']}: {err}")
                    continue
            child = self._node(blob, {"name": e["name"], "path": f"{node['path']} ▸ {e['name']}", "rel": e["name"], "in_archive": True}, ctx, depth + 1)
            node["children"].append(child)

    def _can_descend(self, node, depth) -> bool:
        if not self.opts["scan_archives"] or depth >= self.opts["max_depth"]:
            node["notes"].append("압축 내부 검사 깊이 제한에 도달했거나 내부 검사가 꺼져 있습니다.")
            return False
        return True

    def _take(self, ctx, n):
        ctx["budget_bytes"] -= n

    def _zip(self, blob, truncated, node, ctx, depth, embedded):
        if truncated and not blob.path:
            node["notes"].append("잘린 압축 파일이라 내부를 열 수 없습니다.")
            return
        fo = blob.fileobj()
        ctx["handles"].append(fo)
        zf, entries = archives.list_zip(fo)
        ctx["handles"].append(zf)
        node["info"]["entries"] = sum(1 for e in entries if not e["dir"])
        o = self.opts

        def read(e):
            return archives.read_zip_entry(zf, e, 32 * 1024 * 1024)[0]

        f, info = archives.container_checks(entries, read)
        node["findings"].extend(f)
        node["info"].update(info)
        if info.get("container"):
            node["label"] = info["container"]
        declared = sum(e["usize"] for e in entries)
        if declared > 10 * 1024 ** 3 and blob.size < declared / 1000:
            node["findings"].append(finding("ZIP-BOMB", "high", "파괴", "압축 폭탄 의심",
                                            f"압축을 풀면 {declared / 1024 ** 3:.1f}GB 로 불어나는 파일입니다. 시스템을 마비시키려는 압축 폭탄일 수 있습니다."))
            return
        if not self._can_descend(node, depth):
            return
        skipped = 0
        for e in entries:
            if e["dir"] or e["encrypted"]:
                continue
            if e["usize"] > o["max_entry_bytes"] or e["usize"] > ctx["budget_bytes"]:
                skipped += 1
                continue
            if e["csize"] > 0 and e["usize"] / e["csize"] > 1000 and e["usize"] > 50 * 1024 * 1024:
                node["findings"].append(finding("ZIP-BOMB-ENTRY", "high", "파괴", "압축률이 비정상적인 파일 (압축 폭탄 의심)", "", [e["name"]]))
                continue

            def load(e=e):
                data, tr = archives.read_zip_entry(zf, e, min(o["max_entry_bytes"], max(0, ctx["budget_bytes"])))
                self._take(ctx, len(data))
                return Blob(data=data, size=e["usize"], partial=tr)

            embedded.append({"name": e["name"], "load": load})
        if skipped:
            node["notes"].append(f"크기 제한으로 내부 파일 {skipped}개를 건너뛰었습니다.")

    def _tar(self, fileobj, node, ctx, depth, embedded):
        if not self._can_descend(node, depth):
            return
        tf, members = archives.list_tar(fileobj)
        node["info"]["entries"] = len(members)
        o = self.opts
        for m in members:
            if m.size > o["max_entry_bytes"] or m.size > ctx["budget_bytes"]:
                node["notes"].append(f"{m.name}: 크기 제한으로 건너뜀")
                continue

            def load(m=m):
                f = tf.extractfile(m)
                data = f.read(o["max_entry_bytes"]) if f else b""
                self._take(ctx, len(data))
                return Blob(data=data, size=m.size)

            embedded.append({"name": m.name, "load": load})

    def _stream(self, kind, blob, name, node, ctx, depth, embedded):
        if not self._can_descend(node, depth):
            return
        limit = min(self.opts["max_entry_bytes"], max(0, ctx["budget_bytes"]))
        if kind == "zstd" and _zstd is None:
            node["notes"].append("이 파이썬 버전은 Zstandard 압축을 지원하지 않습니다 (3.14 이상 필요).")
            return
        opener = {"gzip": gzip.open, "bzip2": bz2.open, "xz": lzma.open, "zstd": getattr(_zstd, "open", None)}[kind]
        with blob.fileobj() as raw, opener(raw, "rb") as f:
            out = f.read(limit + 1)
        truncated = len(out) > limit
        out = out[:limit]
        self._take(ctx, len(out))
        if truncated:
            node["notes"].append("압축 해제 크기 제한으로 일부만 검사했습니다.")
        if len(out) > 262 and detect_kind(out[:1024]) == "tar":
            self._tar(io.BytesIO(out), node, ctx, depth, embedded)
        else:
            inner = name
            for sfx, rep in ((".tgz", ".tar"), (".gz", ""), (".bz2", ""), (".xz", ""), (".zst", ""), (".tbz2", ".tar"), (".txz", ".tar")):
                if inner.lower().endswith(sfx):
                    inner = inner[: -len(sfx)] + rep
                    break
            embedded.append({"name": inner or "data", "blob": Blob(data=out, partial=truncated)})

    def _external(self, kind, blob, name, node, ctx, depth, embedded):
        if not self.opts["external_unpack"]:
            node["notes"].append(f"{KIND_LABEL[kind]} 내부 검사가 설정에서 꺼져 있습니다.")
            return
        if not self._can_descend(node, depth):
            return
        dest = tempfile.mkdtemp(dir=ctx["tmp"], prefix="x-")
        try:
            src = blob.to_path(ctx["tmp"], name)
            archives.extract_with_bsdtar(src, dest, max(0, ctx["budget_bytes"]), ctx["budget_entries"])
        except Exception as e:  # noqa: BLE001
            msg = str(e)
            node["notes"].append(f"{KIND_LABEL[kind]} 내부를 열지 못했습니다: {msg}")
            if "password" in msg.lower() or "encrypt" in msg.lower() or "passphrase" in msg.lower():
                node["findings"].append(finding("ARCHIVE-ENCRYPTED", "low", "방어 회피", "암호로 잠긴 압축 파일 (검사 불가)",
                                                "암호가 걸린 압축 파일은 내용을 검사할 수 없습니다. 악성코드는 백신을 피하려고 암호 압축을 자주 사용합니다."))
            return
        n = 0
        for rel, p in archives.walk_files(dest, ctx["budget_entries"]):
            embedded.append({"name": rel, "blob": Blob(path=p)})
            n += 1
        node.setdefault("info", {})["entries"] = n
        if kind == "xar":
            node["findings"].append(finding("PKG-INSTALLER", "info", "정보", "macOS 설치 패키지",
                                            "설치 시 관리자 권한으로 실행되는 스크립트(preinstall/postinstall)를 포함할 수 있습니다. 내부 스크립트도 함께 검사합니다."))

    def _dmg(self, blob, name, node, ctx, depth):
        if not self.opts["external_unpack"] or not self._can_descend(node, depth):
            return
        try:
            src = blob.to_path(ctx["tmp"], name)
            with archives.MountedDMG(src) as mnt:
                embedded = [{"name": rel, "blob": Blob(path=p)} for rel, p in archives.walk_files(mnt, ctx["budget_entries"])]
                node.setdefault("info", {})["entries"] = len(embedded)
                self._children(embedded, node, ctx, depth)  # 마운트가 유지되는 동안 검사
        except Exception as e:  # noqa: BLE001
            node["notes"].append(str(e))
