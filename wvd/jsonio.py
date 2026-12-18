"""JSON 저장/전송 도우미.

파일 이름에 UTF-8 로 표현할 수 없는 바이트가 있으면 파이썬은 서로게이트 문자로 보관한다.
그대로 UTF-8 로 쓰면 오류가 나므로, 그런 경우에는 \\uXXXX 이스케이프(ensure_ascii)로 저장해 경로를 정확히 보존한다.
"""
from __future__ import annotations

import json


def dumps_bytes(obj, indent=None) -> bytes:
    try:
        return json.dumps(obj, ensure_ascii=False, indent=indent).encode("utf-8")
    except UnicodeEncodeError:
        return json.dumps(obj, ensure_ascii=True, indent=indent).encode("ascii")


def dump_file(obj, path: str, indent=None) -> None:
    with open(path, "wb") as f:
        f.write(dumps_bytes(obj, indent))


def text_bytes(s: str) -> bytes:
    return s.encode("utf-8", errors="replace")
