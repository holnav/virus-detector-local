"""위험도 점수와 판정 (웹 버전 score.js 와 동일)."""
from __future__ import annotations

SEV = {
    "critical": {"w": 100, "rank": 4, "label": "심각"},
    "high": {"w": 40, "rank": 3, "label": "높음"},
    "medium": {"w": 15, "rank": 2, "label": "중간"},
    "low": {"w": 5, "rank": 1, "label": "낮음"},
    "info": {"w": 0, "rank": 0, "label": "정보"},
}

VERDICTS = [
    {"rank": 0, "key": "clean", "label": "정상"},
    {"rank": 1, "key": "notice", "label": "주의"},
    {"rank": 2, "key": "suspicious", "label": "의심"},
    {"rank": 3, "key": "danger", "label": "위험"},
    {"rank": 4, "key": "malicious", "label": "악성"},
]


def finalize(node: dict) -> dict:
    score = 0
    max_rank = 0
    for f in node.get("findings", []):
        s = SEV.get(f.get("severity"), SEV["medium"])
        score += s["w"]
        max_rank = max(max_rank, s["rank"])
    score = min(100, score)
    level = max_rank
    if score >= 80 and level < 3:
        level = 3
    elif score >= 40 and level < 2:
        level = 2
    node["score"], node["level"] = score, level
    agg, agg_score = level, score
    for c in node.get("children", []) or []:
        finalize(c)
        agg = max(agg, c["aggLevel"])
        agg_score = max(agg_score, c["aggScore"])
    node["aggLevel"], node["aggScore"] = agg, agg_score
    return node


def walk(node: dict, fn, depth: int = 0):
    fn(node, depth)
    for c in node.get("children", []) or []:
        walk(c, fn, depth + 1)
