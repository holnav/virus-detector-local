"""검사 결과 보고서 (HTML / 터미널 요약)."""
from __future__ import annotations

import html
import time

from .engine.score import SEV, VERDICTS, walk

COLORS = ["#1d8a55", "#2f6fd6", "#c98a04", "#e2541b", "#c4231b"]
SEV_COLOR = {"critical": COLORS[4], "high": COLORS[3], "medium": COLORS[2], "low": COLORS[1], "info": "#6b7280"}


def fmt_size(n) -> str:
    n = float(n or 0)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024
    return ""


def flagged_nodes(results: list[dict], min_level: int = 1) -> list[dict]:
    out = []
    for r in results:
        walk(r, lambda n, d: out.append(n) if n.get("findings") and n.get("level", 0) >= min_level else None)
    out.sort(key=lambda n: (-n.get("level", 0), -n.get("score", 0)))
    return out


def to_html(rep: dict) -> str:
    e = html.escape
    s = rep["summary"]
    rows = []
    for n in flagged_nodes(rep["results"]):
        lv = n.get("level", 0)
        items = []
        for f in sorted(n["findings"], key=lambda f: -SEV[f["severity"]]["rank"]):
            ev = "".join(f"<pre>{e(str(x.get('line', '')) + '행: ' if x.get('line') else '')}{e(x.get('text', ''))}</pre>" for x in f.get("evidence", []))
            items.append(f"<li><span class=s style='color:{SEV_COLOR[f['severity']]}'>[{SEV[f['severity']]['label']}]</span> <b>{e(f['title'])}</b> "
                         f"<small>{e(f.get('category', ''))} · {e(f['id'])}</small>{'<div class=d>' + e(f['description']) + '</div>' if f.get('description') else ''}{ev}</li>")
        sha = f" · SHA-256 <code>{e(n['sha256'])}</code>" if n.get("sha256") else ""
        rows.append(f"<section class=f style='border-left-color:{COLORS[lv]}'><div><span class=b style='background:{COLORS[lv]}'>{VERDICTS[lv]['label']}</span> "
                    f"<code>{e(n['path'])}</code></div><div class=m>{e(n.get('label', ''))} · {fmt_size(n.get('size'))}{sha}</div><ul>{''.join(items)}</ul></section>")
    eng = rep.get("engines", {})
    engines = ", ".join(x for x in [f"규칙 {eng.get('rules', '?')}개", f"해시 {eng.get('hashes', 0):,}개",
                                    "ClamAV" if eng.get("clamav") else "", "YARA" if eng.get("yara") else "", "코드 서명 검증" if eng.get("codesign") else ""] if x)
    return f"""<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>검사 보고서 {e(rep.get('id', ''))}</title><style>
body{{font:14px/1.55 -apple-system,"Apple SD Gothic Neo","Noto Sans KR","Malgun Gothic",sans-serif;max-width:1000px;margin:30px auto;padding:0 20px;color:#16181d}}
h1{{font-size:22px}}td{{padding:4px 14px 4px 0;vertical-align:top}}.f{{border:1px solid #e3e6eb;border-left:5px solid;border-radius:10px;padding:12px 16px;margin:12px 0}}
.b{{color:#fff;font-weight:700;font-size:12px;padding:2px 8px;border-radius:6px}}.m{{color:#5d6472;font-size:12.5px;margin:4px 0;word-break:break-all}}code{{font-size:12.5px;word-break:break-all}}
li{{margin:8px 0}}.d{{color:#5d6472}}pre{{background:#f0f2f5;padding:6px 8px;border-radius:6px;white-space:pre-wrap;word-break:break-all;font-size:12px;margin:4px 0}}small{{color:#5d6472}}
</style></head><body><h1>웹 바이러스 검사기 (로컬) · 검사 보고서</h1><table>
<tr><td>검사 시각</td><td>{e(str(rep.get('started') or ''))} · {rep.get('seconds', 0)}초</td></tr>
<tr><td>검사 대상</td><td>{'<br>'.join(e(t) for t in rep.get('targets', []))}</td></tr>
<tr><td>검사한 파일</td><td>{s['files']:,}개 (압축/내장 파일 {s['innerFiles']:,}개 별도) · {fmt_size(s['bytes'])}</td></tr>
<tr><td>판정</td><td>악성 {s['malicious']} · 위험 {s['dangerous']} · 의심 {s['suspicious']} · 주의 {s['notice']} · 정상 {s['clean']}{' (중간에 중지됨)' if s.get('cancelled') else ''}</td></tr>
<tr><td>사용한 엔진</td><td>{e(engines)}</td></tr></table>
<h2>탐지된 항목 ({len(rows)})</h2>{''.join(rows) or '<p>탐지된 항목이 없습니다.</p>'}
<p><small>정적 분석 결과이며 상용 백신의 정밀 검사를 완전히 대체하지는 않습니다. 생성: {time.strftime('%Y-%m-%d %H:%M')}</small></p></body></html>"""


def print_summary(rep: dict, color: bool = True, max_items: int = 50) -> None:
    c = (lambda code, t: f"\033[{code}m{t}\033[0m") if color else (lambda _c, t: t)
    lvc = ["32", "34", "33", "31", "1;31"]
    s = rep["summary"]
    print()
    print(c("1", f"검사 완료: 파일 {s['files']:,}개 (+내부 {s['innerFiles']:,}개) · {fmt_size(s['bytes'])} · {rep.get('seconds', 0)}초"))
    print(f"  {c(lvc[4], '악성 ' + str(s['malicious']))} · {c(lvc[3], '위험 ' + str(s['dangerous']))} · {c(lvc[2], '의심 ' + str(s['suspicious']))} · "
          f"{c(lvc[1], '주의 ' + str(s['notice']))} · {c(lvc[0], '정상 ' + str(s['clean']))}")
    items = flagged_nodes(rep["results"], 2)
    if items:
        print()
    for n in items[:max_items]:
        lv = n["level"]
        print(c(lvc[lv], f"[{VERDICTS[lv]['label']}] ") + n["path"])
        for f in sorted(n["findings"], key=lambda f: -SEV[f["severity"]]["rank"])[:4]:
            ev = f.get("evidence") or []
            extra = f"  ← {ev[0].get('line', '')}{'행: ' if ev[0].get('line') else ''}{ev[0]['text'][:100]}" if ev else ""
            print(f"    - {SEV[f['severity']]['label']}: {f['title']}{c('2', extra)}")
    if len(items) > max_items:
        print(f"  … 외 {len(items) - max_items}개 (보고서에서 전체 확인)")
    for err in rep.get("errors", [])[:5]:
        print(c("2", f"  참고: {err}"))
