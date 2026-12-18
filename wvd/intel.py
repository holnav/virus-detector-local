"""평판 조회: 파일 자체가 아니라 SHA-256 해시만 VirusTotal / MalwareBazaar 에 보내 조회한다."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request

from . import config
from .engine.util import finding

UA = "web-virus-detector-local/1.0"
_last_vt = 0.0


def virustotal(sha256: str) -> dict:
    key = config.get_secret("virustotal")
    if not key:
        raise RuntimeError("VirusTotal API 키가 설정되지 않았습니다")
    global _last_vt
    wait = 15.5 - (time.time() - _last_vt)  # 무료 키: 분당 4회
    if wait > 0:
        time.sleep(wait)
    _last_vt = time.time()
    req = urllib.request.Request(f"https://www.virustotal.com/api/v3/files/{sha256}", headers={"x-apikey": key, "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            data = json.load(r)["data"]["attributes"]
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"source": "VirusTotal", "known": False}
        raise RuntimeError(f"VirusTotal 오류 {e.code}") from e
    st = data.get("last_analysis_stats", {})
    label = (data.get("popular_threat_classification") or {}).get("suggested_threat_label")
    return {"source": "VirusTotal", "known": True, "malicious": st.get("malicious", 0), "suspicious": st.get("suspicious", 0),
            "harmless": st.get("harmless", 0), "undetected": st.get("undetected", 0), "label": label,
            "names": (data.get("names") or [])[:5], "link": f"https://www.virustotal.com/gui/file/{sha256}"}


def malwarebazaar(sha256: str) -> dict:
    key = config.get_secret("abusech")
    headers = {"User-Agent": UA}
    if key:
        headers["Auth-Key"] = key
    body = urllib.parse.urlencode({"query": "get_info", "hash": sha256}).encode()
    req = urllib.request.Request("https://mb-api.abuse.ch/api/v1/", data=body, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            data = json.load(r)
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            raise RuntimeError("MalwareBazaar 는 abuse.ch Auth-Key 가 필요합니다") from e
        raise RuntimeError(f"MalwareBazaar 오류 {e.code}") from e
    if data.get("query_status") != "ok":
        return {"source": "MalwareBazaar", "known": False}
    d = (data.get("data") or [{}])[0]
    return {"source": "MalwareBazaar", "known": True, "malicious": 1, "label": d.get("signature"), "tags": d.get("tags") or [],
            "names": [d.get("file_name")] if d.get("file_name") else [], "link": f"https://bazaar.abuse.ch/sample/{sha256}/"}


def lookup(sha256: str) -> list[dict]:
    out = []
    if config.has_secret("virustotal"):
        try:
            out.append(virustotal(sha256))
        except Exception as e:  # noqa: BLE001
            out.append({"source": "VirusTotal", "error": str(e)})
    try:
        out.append(malwarebazaar(sha256))
    except Exception as e:  # noqa: BLE001
        out.append({"source": "MalwareBazaar", "error": str(e)})
    return out


def findings_from(results: list[dict]) -> list[dict]:
    out = []
    for r in results:
        if not r.get("known"):
            continue
        if r["source"] == "VirusTotal":
            m = r.get("malicious", 0)
            total = m + r.get("suspicious", 0) + r.get("harmless", 0) + r.get("undetected", 0)
            if m >= 5:
                sev = "critical"
            elif m >= 2:
                sev = "high"
            elif m >= 1 or r.get("suspicious"):
                sev = "medium"
            else:
                continue
            out.append(finding("INTEL-VT", sev, "평판 조회", f"VirusTotal: 백신 {m}/{total}개가 악성으로 판정",
                               "여러 백신 엔진의 검사 결과입니다. " + (f"대표 이름: {r['label']}" if r.get("label") else ""), [r["link"]]))
        elif r["source"] == "MalwareBazaar":
            out.append(finding("INTEL-MB", "critical", "알려진 악성코드", f"MalwareBazaar 등록 악성코드: {r.get('label') or '이름 없음'}",
                               "abuse.ch 악성코드 공유 데이터베이스에 등록된 샘플입니다.", [r["link"]]))
    return out
