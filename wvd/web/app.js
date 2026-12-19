// 로컬 버전 화면: 로컬 서버 API(/api/*) 와 통신한다. 모든 동적 텍스트는 textContent 로만 넣는다.
// 토큰은 주소의 # 뒤로 받는다(서버로 전송되지 않는 부분). 새로고침해도 쓸 수 있게 이 탭에만 보관하고 주소에서는 지운다.
const TOKEN = (() => {
  const t = location.hash.slice(1);
  if (t) {
    sessionStorage.setItem('wvd-token', t);
    history.replaceState(null, '', location.pathname);
  }
  return t || sessionStorage.getItem('wvd-token') || '';
})();
const $ = (id) => document.getElementById(id);
const SEV = { critical: { rank: 4, label: '심각' }, high: { rank: 3, label: '높음' }, medium: { rank: 2, label: '중간' }, low: { rank: 1, label: '낮음' }, info: { rank: 0, label: '정보' } };
const VERDICTS = ['정상', '주의', '의심', '위험', '악성'];

const state = {
  tab: 'scan', status: null, paths: [], jobId: null, results: [], next: 0, polling: false, job: null,
  filter: 'threats', search: '', sort: 'risk', shown: 200, watchPaths: [], viewingHistory: false,
};

/* ───────── 도우미 ───────── */
function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of kids.flat(Infinity)) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}
function toast(msg, ms = 3000) {
  const t = h('div', { class: 'toast', role: 'status' }, msg);
  document.body.append(t);
  setTimeout(() => t.remove(), ms);
}
async function api(path, body) {
  const r = await fetch(path, {
    method: body === undefined ? 'GET' : 'POST',
    headers: { 'X-WVD-Token': TOKEN, 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || `오류 ${r.status}`);
  return j;
}
const fmtSize = (n) => {
  n = Number(n || 0);
  if (n < 1024) return `${n} B`;
  const u = ['KB', 'MB', 'GB', 'TB'];
  let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return `${n.toFixed(n < 10 ? 1 : 0)} ${u[i]}`;
};
const fmtTime = (s) => (s < 60 ? `${s.toFixed(1)}초` : `${Math.floor(s / 60)}분 ${Math.round(s % 60)}초`);
const walk = (n, fn, d = 0) => { fn(n, d); for (const c of n.children || []) walk(c, fn, d + 1); };
const isRealPath = (p) => typeof p === 'string' && p.startsWith('/') && !p.includes(' ▸ ') && !p.startsWith('[');
function svgIcon(kind) {
  const NS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  const d = {
    ok: 'M12 2 3 6v6c0 5.5 3.8 10.3 9 11.5 5.2-1.2 9-6 9-11.5V6zm-1.2 14.2-3.6-3.6 1.4-1.4 2.2 2.2 5-5 1.4 1.4z',
    warn: 'M12 2 1 21h22zm-1 7h2v6h-2zm0 8h2v2h-2z',
    bad: 'M12 2 3 6v6c0 5.5 3.8 10.3 9 11.5 5.2-1.2 9-6 9-11.5V6zm-1 5h2v7h-2zm0 9h2v2h-2z',
    scan: 'M10 2a8 8 0 0 1 6.3 12.9l5.4 5.4-1.4 1.4-5.4-5.4A8 8 0 1 1 10 2zm0 2a6 6 0 1 0 0 12 6 6 0 0 0 0-12z',
  }[kind];
  const p = document.createElementNS(NS, 'path');
  p.setAttribute('d', d);
  p.setAttribute('fill', 'currentColor');
  svg.append(p);
  return svg;
}

/* ───────── 탭 ───────── */
function showTab(tab) {
  state.tab = tab;
  for (const b of document.querySelectorAll('.tab')) b.setAttribute('aria-selected', String(b.dataset.tab === tab));
  for (const p of document.querySelectorAll('[data-panel]')) p.hidden = p.dataset.panel !== tab;
  const showResults = ['scan', 'system', 'history'].includes(tab) && state.results.length + (state.job?.running ? 1 : 0) > 0;
  $('results').hidden = !showResults;
  $('progress').hidden = !(state.job?.running && ['scan', 'system'].includes(tab));
  if (tab === 'quarantine') loadQuarantine();
  if (tab === 'history') loadHistory();
  if (tab === 'settings' || tab === 'watch') loadStatus();
}

/* ───────── 상태 / 엔진 ───────── */
async function loadStatus() {
  const s = await api('/api/status');
  state.status = s;
  const st = s.settings;
  const chips = [
    ['규칙 ' + s.rules + '개', true], ['해시 ' + s.hashes.count.toLocaleString() + '개', true],
    ['ClamAV', s.clamav.available && st.use_clamav], ['YARA', s.yara.available && st.use_yara],
    ['코드 서명', s.codesign && st.verify_signatures], ['DMG/7z/ISO', s.bsdtar && st.external_unpack],
  ];
  $('engines').replaceChildren(...chips.map(([t, on]) => h('span', { class: `eng${on ? ' on' : ''}`, title: on ? '사용 중' : '사용 안 함' }, (on ? '● ' : '○ ') + t)));
  $('foot').textContent = `${s.platform} · 데이터 폴더 ~/.wvd · 규칙 ${s.rules}개 · 악성 해시 ${s.hashes.count.toLocaleString()}개`;
  // 설정 탭
  const kv = (el, rows) => el.replaceChildren(...rows.flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));
  kv($('eng-detail'), [
    ['패턴 규칙', `${s.rules}개`],
    ['ClamAV', s.clamav.available ? s.clamav.version || '설치됨' : '설치 안 됨'],
    ['YARA', s.yara.installed ? `${s.yara.module ? 'yara-python' : 'yara 명령'} · 규칙 파일 ${s.yara.rule_files}개` : '설치 안 됨'],
    ['압축·이미지 해제', `${s.bsdtar ? 'bsdtar(7z·RAR·ISO·PKG·CAB)' : 'bsdtar 없음'}${s.hdiutil ? ' · hdiutil(DMG)' : ''}`],
    ['코드 서명 검증', s.codesign ? 'codesign / Gatekeeper(spctl)' : '사용 불가'],
  ]);
  $('eng-help').textContent = (!s.clamav.available ? 'ClamAV 를 쓰려면 Homebrew 로 설치하세요: brew install clamav (설치 후 freshclam 설정 필요). ' : '') +
    (!s.yara.installed ? 'YARA 를 쓰려면: python3 -m pip install yara-python 후 "YARA 규칙" 업데이트.' : '');
  kv($('db-detail'), [
    ['악성 해시', `${s.hashes.count.toLocaleString()}개${s.hashes.updated ? ` (업데이트 ${s.hashes.updated})` : ' (아직 업데이트 안 함)'}`],
    ['YARA 규칙 파일', `${s.yara.rule_files}개`],
  ]);
  $('rules-url').value = st.rules_url || '';
  $('key-vt-state').textContent = s.keys.virustotal ? '· 저장됨' : '· 없음';
  $('key-ab-state').textContent = s.keys.abusech ? '· 저장됨' : '· 없음';
  $('s-maxmb').value = st.max_file_mb;
  $('s-workers').value = st.workers;
  $('s-external').checked = st.external_unpack;
  $('s-sign').checked = st.verify_signatures;
  $('s-clamav').checked = st.use_clamav;
  $('s-yara').checked = st.use_yara;
  $('s-exclude').value = (st.exclude || []).join('\n');
  $('opt-depth').value = st.max_depth;
  $('opt-skipdeps').checked = st.skip_deps;
  $('opt-intel').checked = st.intel_lookup;
  $('sched-state').textContent = s.schedule.installed ? `매일 ${s.schedule.time} 에 검사 중: ${(s.schedule.paths || []).join(', ')}` : '등록된 예약 검사가 없습니다.';
  const log = $('update-log');
  log.hidden = !s.update_log.length && !s.updating;
  log.textContent = (s.updating ? '업데이트 중…\n' : '') + s.update_log.join('\n');
  if (s.updating) setTimeout(loadStatus, 2000);
  // 감시
  state.watchPaths = s.watch.paths?.length ? s.watch.paths : st.watch_paths;
  $('watch-autoq').checked = st.auto_quarantine;
  $('watch-notify').checked = st.notify;
  renderWatch(s.watch);
  return s;
}

/* ───────── 경로 선택 ───────── */
function renderPaths() {
  $('paths').replaceChildren(...state.paths.map((p, i) => h('div', { class: 'path-chip' }, h('span', {}, p),
    h('button', { type: 'button', class: 'btn small ghost', 'aria-label': `${p} 제거`, onclick: () => { state.paths.splice(i, 1); renderPaths(); } }, '✕'))));
}
function addPath(p) {
  p = (p || '').trim();
  if (!p) return;
  if (!state.paths.includes(p)) state.paths.push(p);
  renderPaths();
}
function renderQuick() {
  const home = state.status?.home || '~';
  const q = [['다운로드', `${home}/Downloads`], ['데스크톱', `${home}/Desktop`], ['문서', `${home}/Documents`], ['응용 프로그램', '/Applications'], ['홈 폴더 전체', home]];
  $('quick').replaceChildren(...q.map(([label, p]) => h('button', { type: 'button', class: 'btn small', onclick: () => addPath(p) }, `+ ${label}`)));
}

/* ───────── 검사 작업 ───────── */
async function startJob(kind) {
  try {
    if (kind === 'scan') {
      if (!state.paths.length) { toast('검사할 폴더나 파일을 추가하세요.'); return; }
      await api('/api/scan', { paths: state.paths, options: { max_depth: Number($('opt-depth').value), skip_deps: $('opt-skipdeps').checked, intel_lookup: $('opt-intel').checked } });
    } else {
      await api('/api/system-check', {});
    }
    state.results = [];
    state.next = 0;
    state.shown = 200;
    state.filter = 'threats';
    state.viewingHistory = false;
    $('results').hidden = false;
    $('progress').hidden = false;
    poll();
  } catch (e) {
    toast(e.message, 5000);
  }
}

async function poll() {
  if (state.polling) return;
  state.polling = true;
  try {
    for (;;) {
      const j = await api(`/api/job?since=${state.next}`);
      if (j.none) break;
      state.job = j;
      state.jobId = j.id;
      state.results.push(...j.results);
      state.next = j.next;
      renderProgress();
      renderAll();
      if (!j.running) {
        // 마지막 단계(ClamAV·평판 조회)에서 바뀐 내용을 반영하려고 전체를 다시 받는다
        const full = await api('/api/job?since=0');
        state.job = full;
        state.results = full.results;
        state.next = full.next;
        renderAll();
        $('progress').hidden = true;
        setButtons(false);
        if (full.errors?.length) toast(full.errors.slice(-1)[0], 6000);
        break;
      }
      setButtons(true);
      await new Promise((r) => setTimeout(r, 700));
    }
  } catch (e) {
    toast(e.message, 5000);
  } finally {
    state.polling = false;
  }
}

function setButtons(busy) {
  for (const id of ['start-scan', 'start-system']) $(id).disabled = busy;
}

function renderProgress() {
  const j = state.job;
  if (!j) return;
  $('progress').hidden = !j.running || !['scan', 'system'].includes(state.tab);
  $('prog-title').textContent = `${j.label} · ${j.phase}`;
  const pct = j.bytes_total ? (j.bytes_done / j.bytes_total) * 100 : j.total ? (j.done / j.total) * 100 : 0;
  $('prog-bar').style.width = `${Math.min(100, pct).toFixed(1)}%`;
  $('prog-count').textContent = j.total ? ` ${j.done.toLocaleString()} / ${j.total.toLocaleString()}개 · ${fmtSize(j.bytes_done)} / ${fmtSize(j.bytes_total)}` : '';
  $('prog-file').textContent = j.current || '';
}

/* ───────── 결과 ───────── */
function counts() {
  const c = { files: state.results.length, inner: 0, bytes: 0, lv: [0, 0, 0, 0, 0] };
  for (const r of state.results) {
    c.bytes += r.size || 0;
    c.lv[r.aggLevel || 0]++;
    walk(r, (_, d) => { if (d > 0) c.inner++; });
  }
  return c;
}

function renderAll() {
  const c = counts();
  renderVerdict(c);
  renderStats(c);
  renderFilters(c);
  renderList();
  const id = state.jobId;
  for (const [el, fmt] of [[$('export-html'), 'html'], [$('export-json'), 'json']]) {
    el.href = id ? `/api/report/${encodeURIComponent(id)}.${fmt}?t=${encodeURIComponent(TOKEN)}` : '#';
  }
}

function renderVerdict(c) {
  const j = state.job;
  const top = c.lv[4] ? 4 : c.lv[3] ? 3 : c.lv[2] ? 2 : c.lv[1] ? 1 : 0;
  const what = j?.label === '시스템 점검' ? '항목' : '파일';
  let title; let desc; let icon;
  if (j?.running) {
    title = `${j.label} 중입니다…`;
    desc = `지금까지 ${c.files.toLocaleString()}개 ${what}을 확인했습니다.` + (c.lv[4] + c.lv[3] ? ` 위험 ${what} ${c.lv[4] + c.lv[3]}개 발견.` : '');
    icon = 'scan';
  } else if (top === 4) { title = `악성으로 의심되는 ${what} ${c.lv[4]}개를 발견했습니다`; desc = '실행하거나 열지 말고, 항목을 펼쳐 이유를 확인한 뒤 격리하세요.'; icon = 'bad'; }
  else if (top === 3) { title = `위험한 ${what} ${c.lv[3]}개를 발견했습니다`; desc = '악성 행위로 이어질 수 있는 요소가 있습니다. 출처를 확인하세요.'; icon = 'bad'; }
  else if (top === 2) { title = `의심스러운 ${what} ${c.lv[2]}개가 있습니다`; desc = '정상일 수도 있지만 확인이 필요합니다.'; icon = 'warn'; }
  else if (top === 1) { title = '큰 위험은 발견되지 않았습니다'; desc = `참고할 만한 ${what}이 ${c.lv[1]}개 있습니다.`; icon = 'ok'; }
  else { title = '위험 요소가 발견되지 않았습니다'; desc = '알려진 악성코드나 의심스러운 패턴이 없습니다.'; icon = 'ok'; }
  if (j && !j.running) {
    if (j.cancelled) desc = `중간에 중지되었습니다. ${desc}`;
    if (j.started) desc += ` · 소요 시간 ${fmtTime((j.ended || Date.now() / 1000) - j.started)}`;
    const e = j.engines || {};
    const used = [e.clamav && 'ClamAV', e.yara && 'YARA', e.codesign && '코드 서명 검증'].filter(Boolean);
    if (used.length) desc += ` · 추가 엔진: ${used.join(', ')}`;
  }
  $('verdict').className = `card verdict lv-${j?.running ? 1 : top}`;
  $('verdict').replaceChildren(h('div', { class: 'v-icon' }, svgIcon(icon)), h('div', {}, h('h2', {}, title), h('p', {}, desc)));
}

function renderStats(c) {
  const stat = (num, lbl, lv) => h('div', { class: `stat${lv != null ? ` lv-${lv}` : ''}` }, h('div', { class: 'num' }, num), h('div', { class: 'lbl' }, lbl));
  $('stats').replaceChildren(stat(c.files.toLocaleString(), c.inner ? `검사 대상 (+내부 ${c.inner.toLocaleString()})` : '검사 대상'),
    stat(fmtSize(c.bytes), '총 용량'), stat(c.lv[4], '악성', 4), stat(c.lv[3], '위험', 3), stat(c.lv[2], '의심', 2), stat(c.lv[1], '주의', 1));
}

const FILTERS = [
  { key: 'threats', label: '위협 전체', test: (r) => r.aggLevel >= 1, count: (c) => c.lv[1] + c.lv[2] + c.lv[3] + c.lv[4] },
  { key: '4', label: '악성', test: (r) => r.aggLevel === 4, count: (c) => c.lv[4] },
  { key: '3', label: '위험', test: (r) => r.aggLevel === 3, count: (c) => c.lv[3] },
  { key: '2', label: '의심', test: (r) => r.aggLevel === 2, count: (c) => c.lv[2] },
  { key: '1', label: '주의', test: (r) => r.aggLevel === 1, count: (c) => c.lv[1] },
  { key: 'all', label: '전체', test: () => true, count: (c) => c.files },
];
function renderFilters(c) {
  $('filters').replaceChildren(...FILTERS.map((f) => h('button', {
    type: 'button', class: 'chip', role: 'tab', 'aria-selected': String(state.filter === f.key),
    onclick: () => { state.filter = f.key; state.shown = 200; renderFilters(counts()); renderList(); },
  }, f.label, h('span', { class: 'n' }, f.count(c).toLocaleString()))));
}

function renderList() {
  const f = FILTERS.find((x) => x.key === state.filter) || FILTERS[0];
  const q = state.search.trim().toLowerCase();
  const match = (r) => {
    if (!q) return true;
    let hit = false;
    walk(r, (n) => { if (!hit && (n.path.toLowerCase().includes(q) || (n.label || '').toLowerCase().includes(q) || n.findings.some((x) => x.title.toLowerCase().includes(q) || x.id.toLowerCase().includes(q)))) hit = true; });
    return hit;
  };
  const rows = state.results.filter((r) => f.test(r) && match(r));
  if (state.sort === 'risk') rows.sort((a, b) => (b.aggLevel - a.aggLevel) || (b.aggScore - a.aggScore) || a.path.localeCompare(b.path));
  else if (state.sort === 'path') rows.sort((a, b) => a.path.localeCompare(b.path));
  else rows.sort((a, b) => (b.size || 0) - (a.size || 0));
  const list = $('list');
  if (!rows.length) {
    list.replaceChildren(h('div', { class: 'empty' }, state.job?.running ? '결과를 기다리는 중…' : state.results.length ? '조건에 맞는 항목이 없습니다. "전체" 를 눌러 모든 항목을 볼 수 있습니다.' : ''));
    $('list-more').hidden = true;
    return;
  }
  const open = new Set([...list.querySelectorAll(':scope > .row.open')].map((r) => r.dataset.path));
  list.replaceChildren(...rows.slice(0, state.shown).map((r) => rowEl(r, open.has(r.path), true)));
  $('list-more').hidden = rows.length <= state.shown;
  $('more').textContent = `더 보기 (${(rows.length - state.shown).toLocaleString()}개 남음)`;
}

function summaryLine(node) {
  const parts = [node.label || node.kind];
  const fs = (node.findings || []).filter((f) => f.severity !== 'info').sort((a, b) => SEV[b.severity].rank - SEV[a.severity].rank);
  if (fs.length) parts.push(fs.slice(0, 2).map((f) => f.title).join(', ') + (fs.length > 2 ? ` 외 ${fs.length - 2}건` : ''));
  if (node.children?.length) {
    let total = 0; let bad = 0;
    walk(node, (n, d) => { if (d > 0) { total++; if (n.level >= 2) bad++; } });
    parts.push(bad ? `내부 ${total}개 중 ${bad}개 위험` : `내부 파일 ${total}개`);
  }
  return parts.join(' · ');
}

function rowEl(node, startOpen = false, top = false) {
  const lv = node.aggLevel || 0;
  const head = h('div', { class: 'row-head', tabindex: '0', role: 'button', 'aria-expanded': 'false' },
    h('span', { class: `badge lv-${lv}` }, node.kind === 'error' ? '실패' : node.quarantined ? '격리됨' : VERDICTS[lv]),
    h('div', { class: 'row-path' }, h('div', { class: 'p', title: node.path }, h('bdi', {}, node.name && !isRealPath(node.path) && node.kind !== 'error' && top && node.kind === 'system' ? node.name : node.path)), h('div', { class: 't' }, summaryLine(node))),
    h('div', { class: 'row-meta' }, node.size ? fmtSize(node.size) : ''));
  const row = h('div', { class: 'row', 'data-path': node.path }, head);
  let detail = null;
  const toggle = () => {
    const open = !row.classList.contains('open');
    row.classList.toggle('open', open);
    head.setAttribute('aria-expanded', String(open));
    if (open && !detail) { detail = detailEl(node, top); row.append(detail); }
    if (detail) detail.hidden = !open;
  };
  head.addEventListener('click', toggle);
  head.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); } });
  if (startOpen) toggle();
  return row;
}

const INFO_LABELS = {
  app: '문서 종류', container: '컨테이너', arch: '아키텍처', type: '종류', subsystem: '서브시스템', compiled: '컴파일 날짜', signed: '서명 정보 포함',
  signature: '코드 서명', signer: '서명자', team_id: '개발자 팀 ID', gatekeeper: 'Gatekeeper', dotnet: '.NET', imports: '가져오는 라이브러리', sections: '섹션',
  dylibs: '연결 라이브러리', entropy: '엔트로피', macros: '매크로 모듈 수', streams: '내부 스트림', keywords: 'PDF 주요 키워드', pages: '페이지 수',
  entries: '내부 파일 수', permissions: '권한', note: '참고', label_name: '항목 이름', command: '실행 명령', run_at_load: '로그인 시 실행', keep_alive: '항상 실행 유지',
  program_type: '프로그램 형식', pid: 'PID', user: '사용자', cpu: 'CPU', browser: '브라우저', extension_id: '확장 ID', version: '버전', hosts: '접근 사이트',
};
function infoValue(k, v) {
  if (typeof v === 'boolean') return v ? '예' : '아니요';
  if (Array.isArray(v)) { const s = v.join(', '); return s.length > 600 ? `${s.slice(0, 600)}… (총 ${v.length}개)` : s; }
  return String(v);
}

function actionsFor(node) {
  if (!isRealPath(node.path) || node.quarantined) return null;
  const bar = h('div', { class: 'actions-bar' });
  const act = async (fn, okMsg) => { try { await fn(); toast(okMsg); } catch (e) { toast(e.message, 6000); } };
  bar.append(
    h('button', { type: 'button', class: 'btn small danger', onclick: () => act(async () => {
      const reason = (node.findings || []).map((f) => f.title)[0] || '사용자 격리';
      await api('/api/quarantine/add', { path: node.path, reason });
      node.quarantined = true;
      renderList();
    }, '격리함으로 옮겼습니다. 격리함 탭에서 복원할 수 있습니다.') }, '격리'),
    h('button', { type: 'button', class: 'btn small', onclick: () => {
      if (!confirm(`휴지통으로 옮길까요?\n${node.path}\n(휴지통에서 되살릴 수 있습니다)`)) return;
      act(async () => { await api('/api/trash', { path: node.path }); node.quarantined = true; renderList(); }, '휴지통으로 옮겼습니다.');
    } }, '휴지통으로'),
    h('button', { type: 'button', class: 'btn small', onclick: () => act(() => api('/api/reveal', { path: node.path }), 'Finder 에서 열었습니다.') }, 'Finder 에서 보기'),
  );
  if (node.sha256) {
    const out = h('div', { class: 'intel' });
    bar.append(h('button', { type: 'button', class: 'btn small', onclick: async (e) => {
      e.target.disabled = true;
      e.target.textContent = '조회 중… (해시만 전송)';
      try {
        const r = await api('/api/lookup', { sha256: node.sha256 });
        out.replaceChildren(...r.results.map((x) => h('div', {}, `${x.source}: `, x.error ? x.error : !x.known ? '등록된 정보 없음 (알려지지 않은 파일)' :
          x.source === 'VirusTotal' ? `백신 ${x.malicious}개 악성 / ${x.suspicious}개 의심 / ${x.undetected}개 미탐${x.label ? ` · ${x.label}` : ''}` : `악성코드 등록됨 · ${x.label || ''}`)));
      } catch (err) { out.replaceChildren(h('div', {}, err.message)); }
      e.target.textContent = '평판 조회';
      e.target.disabled = false;
    } }, '평판 조회'), out);
  }
  return bar;
}

function detailEl(node, top) {
  const box = h('div', { class: 'detail' });
  if (top) { const a = actionsFor(node); if (a) box.append(a); }
  const kv = h('dl', { class: 'kv' });
  const add = (k, v) => kv.append(h('dt', {}, k), h('dd', {}, v));
  add('경로', node.path);
  add('형식', node.label || node.kind);
  if (node.size) add('크기', `${fmtSize(node.size)} (${Number(node.size).toLocaleString()} 바이트)`);
  if (node.sha256 && /^[0-9a-f]{64}$/.test(node.sha256)) {
    add('SHA-256', h('span', {}, h('span', { class: 'mono' }, node.sha256), ' ',
      h('a', { href: `https://www.virustotal.com/gui/file/${node.sha256}`, target: '_blank', rel: 'noopener noreferrer' }, 'VirusTotal 에서 보기')));
  }
  if (node.score != null) add('위험 점수', `${node.score} / 100 (${VERDICTS[node.level]})`);
  for (const [k, v] of Object.entries(node.info || {})) {
    if (v == null || (Array.isArray(v) && !v.length)) continue;
    add(INFO_LABELS[k] || k, infoValue(k, v));
  }
  box.append(kv);
  const fs = [...(node.findings || [])].sort((a, b) => SEV[b.severity].rank - SEV[a.severity].rank);
  if (fs.length) {
    box.append(h('div', { class: 'sub-h' }, `탐지 항목 ${fs.length}건`), h('ul', { class: 'findings' }, fs.map((f) => h('li', { class: `finding sev-${f.severity}` },
      h('div', { class: 'finding-head' }, h('span', { class: `sev sev-${f.severity}` }, SEV[f.severity].label), h('strong', {}, f.title), h('span', { class: 'cat' }, f.category), h('span', { class: 'id' }, f.id)),
      f.description ? h('p', {}, f.description) : null,
      f.evidence?.length ? h('ul', { class: 'evidence' }, f.evidence.map((e) => h('li', {}, e.line ? h('span', { class: 'ln' }, `${e.line}행`) : null, e.text))) : null))));
  } else if (!node.children?.length) box.append(h('p', { class: 'muted small' }, '탐지된 항목이 없습니다.'));
  if (node.notes?.length) box.append(h('div', { class: 'sub-h' }, '참고'), h('ul', { class: 'notes' }, node.notes.map((n) => h('li', {}, n))));
  if (node.iocs?.length) box.append(h('div', { class: 'sub-h' }, '발견된 외부 주소 (IOC)'), h('div', { class: 'iocs' }, node.iocs.map((i) => h('span', { class: 'ioc' }, i.value))));
  if (node.extracted?.text) box.append(h('details', {}, h('summary', { class: 'sub-h' }, `${node.extracted.label} 보기`), h('pre', { class: 'code' }, node.extracted.text)));
  if (node.children?.length) {
    const kids = [...node.children].sort((a, b) => (b.aggLevel - a.aggLevel) || a.path.localeCompare(b.path));
    const risky = kids.filter((k) => k.aggLevel >= 1);
    const clean = kids.filter((k) => !k.aggLevel);
    box.append(h('div', { class: 'sub-h' }, `내부 파일 ${kids.length}개`));
    const wrap = h('div', { class: 'children' }, risky.slice(0, 300).map((k) => rowEl(k)));
    if (clean.length) {
      const btn = h('button', { type: 'button', class: 'btn small ghost' }, `정상 파일 ${clean.length}개 보기`);
      btn.addEventListener('click', () => btn.replaceWith(...clean.slice(0, 500).map((k) => rowEl(k))));
      wrap.append(h('div', { class: 'list-more' }, btn));
    }
    box.append(wrap);
  }
  return box;
}

/* ───────── 실시간 감시 ───────── */
function renderWatch(w) {
  $('watch-paths').replaceChildren(...state.watchPaths.map((p, i) => h('div', { class: 'path-chip' }, h('span', {}, p),
    h('button', { type: 'button', class: 'btn small ghost', disabled: w.running ? true : null, onclick: async () => { state.watchPaths.splice(i, 1); await api('/api/settings', { watch_paths: state.watchPaths }); renderWatch(w); } }, '✕'))));
  $('watch-start').hidden = w.running;
  $('watch-stop').hidden = !w.running;
  $('watch-state').textContent = w.running ? `감시 중 · 검사한 새 파일 ${w.scanned || 0}개` : '꺼져 있음';
  $('watch-events').replaceChildren(...(w.events || []).map((e) => h('li', { class: e.kind }, h('span', { class: 't' }, e.time), h('span', {}, e.message))));
  if (w.running && state.tab === 'watch') setTimeout(async () => { if (state.tab === 'watch') renderWatch(await api('/api/watch')); }, 3000);
}

/* ───────── 격리함 / 기록 ───────── */
async function loadQuarantine() {
  const { items } = await api('/api/quarantine');
  if (!items.length) { $('q-list').replaceChildren(h('p', { class: 'empty' }, '격리된 파일이 없습니다.')); return; }
  $('q-list').replaceChildren(h('table', { class: 'tbl' },
    h('thead', {}, h('tr', {}, h('th', {}, '원래 위치'), h('th', {}, '이유'), h('th', {}, '격리 시각'), h('th', {}, ''))),
    h('tbody', {}, items.map((m) => h('tr', {},
      h('td', { class: 'mono' }, m.original_path, h('div', { class: 'muted small' }, `${fmtSize(m.size)} · SHA-256 ${m.sha256.slice(0, 16)}…`)),
      h('td', {}, m.reason || ''), h('td', {}, m.quarantined_at),
      h('td', {}, h('div', { class: 'actions-bar' },
        h('button', { type: 'button', class: 'btn small', onclick: async () => {
          if (!confirm(`원래 위치로 복원할까요?\n${m.original_path}\n(오탐이 확실할 때만 복원하세요)`)) return;
          try { const r = await api('/api/quarantine/restore', { id: m.id }); toast(`복원했습니다: ${r.path}`); loadQuarantine(); } catch (e) { toast(e.message, 6000); }
        } }, '복원'),
        h('button', { type: 'button', class: 'btn small danger', onclick: async () => {
          if (!confirm(`격리함에서 영구 삭제할까요?\n${m.original_path}\n이 작업은 되돌릴 수 없습니다.`)) return;
          try { await api('/api/quarantine/delete', { id: m.id }); toast('영구 삭제했습니다.'); loadQuarantine(); } catch (e) { toast(e.message, 6000); }
        } }, '영구 삭제'))))))));
}

async function loadHistory() {
  const { items } = await api('/api/reports');
  if (!items.length) { $('h-list').replaceChildren(h('p', { class: 'empty' }, '저장된 검사 기록이 없습니다.')); return; }
  $('h-list').replaceChildren(h('table', { class: 'tbl' },
    h('thead', {}, h('tr', {}, h('th', {}, '시각'), h('th', {}, '종류'), h('th', {}, '대상'), h('th', {}, '결과'))),
    h('tbody', {}, items.map((r) => {
      const s = r.summary || {};
      const tr = h('tr', { class: 'clickable', tabindex: '0' }, h('td', {}, r.started || r.id), h('td', {}, r.label || '검사'),
        h('td', { class: 'mono' }, (r.targets || []).join(', ') || '시스템'),
        h('td', {}, `악성 ${s.malicious || 0} · 위험 ${s.dangerous || 0} · 의심 ${s.suspicious || 0} · 파일 ${(s.files || 0).toLocaleString()}개`));
      const open = async () => {
        const res = await fetch(`/api/report/${encodeURIComponent(r.id)}.json?t=${encodeURIComponent(TOKEN)}`);
        const rep = await res.json();
        state.job = { id: rep.id, label: rep.label, running: false, engines: rep.engines, cancelled: rep.summary?.cancelled };
        state.jobId = rep.id;
        state.results = rep.results || [];
        state.filter = 'threats';
        state.viewingHistory = true;
        $('results').hidden = false;
        renderAll();
        $('results').scrollIntoView({ behavior: 'smooth' });
      };
      tr.addEventListener('click', open);
      tr.addEventListener('keydown', (e) => { if (e.key === 'Enter') open(); });
      return tr;
    }))));
}

/* ───────── 이벤트 ───────── */
function bind() {
  for (const b of document.querySelectorAll('.tab')) b.addEventListener('click', () => showTab(b.dataset.tab));
  $('path-input').addEventListener('keydown', (e) => { if (e.key === 'Enter') { addPath(e.target.value); e.target.value = ''; } });
  $('add-path').addEventListener('click', () => { addPath($('path-input').value); $('path-input').value = ''; });
  const pick = async (kind) => { try { const r = await api('/api/pick', { kind }); if (r.path) addPath(r.path); } catch (e) { toast(e.message); } };
  $('pick-folder').addEventListener('click', () => pick('folder'));
  $('pick-file').addEventListener('click', () => pick('file'));
  $('start-scan').addEventListener('click', () => startJob('scan'));
  $('start-system').addEventListener('click', () => startJob('system'));
  $('cancel').addEventListener('click', () => api('/api/cancel', {}).then(() => toast('중지를 요청했습니다.')));
  $('search').addEventListener('input', (e) => { state.search = e.target.value; state.shown = 200; renderList(); });
  $('sort').addEventListener('change', (e) => { state.sort = e.target.value; renderList(); });
  $('more').addEventListener('click', () => { state.shown += 200; renderList(); });
  for (const id of ['export-html', 'export-json']) $(id).addEventListener('click', (e) => { if (!state.jobId) e.preventDefault(); });

  // 감시
  $('watch-add').addEventListener('click', async () => {
    const v = $('watch-input').value.trim();
    if (!v) return;
    state.watchPaths.push(v);
    $('watch-input').value = '';
    await api('/api/settings', { watch_paths: state.watchPaths });
    loadStatus();
  });
  $('watch-autoq').addEventListener('change', (e) => api('/api/settings', { auto_quarantine: e.target.checked }));
  $('watch-notify').addEventListener('change', (e) => api('/api/settings', { notify: e.target.checked }));
  $('watch-start').addEventListener('click', async () => { try { renderWatch(await api('/api/watch/start', {})); } catch (e) { toast(e.message); } });
  $('watch-stop').addEventListener('click', async () => { await api('/api/watch/stop', {}); loadStatus(); });

  // 설정
  for (const b of document.querySelectorAll('[data-update]')) {
    b.addEventListener('click', async () => {
      const what = b.dataset.update;
      if (what === 'hashes-full' && !confirm('MalwareBazaar 전체 해시 목록(수십 MB)을 내려받습니다. 계속할까요?')) return;
      try { await api('/api/update', { what: [what] }); toast('업데이트를 시작했습니다.'); setTimeout(loadStatus, 800); } catch (e) { toast(e.message); }
    });
  }
  $('save-url').addEventListener('click', async () => { await api('/api/settings', { rules_url: $('rules-url').value.trim() }); toast('저장했습니다.'); });
  for (const b of document.querySelectorAll('[data-key]')) {
    b.addEventListener('click', async () => {
      const input = b.dataset.key === 'virustotal' ? $('key-vt') : $('key-ab');
      if (!input.value.trim()) { toast('키를 입력하세요.'); return; }
      try { await api('/api/key', { name: b.dataset.key, value: input.value.trim() }); input.value = ''; toast('키를 안전하게 저장했습니다.'); loadStatus(); } catch (e) { toast(e.message); }
    });
  }
  for (const b of document.querySelectorAll('[data-key-del]')) {
    b.addEventListener('click', async () => { await api('/api/key', { name: b.dataset.keyDel, value: '' }); toast('키를 삭제했습니다.'); loadStatus(); });
  }
  $('save-settings').addEventListener('click', async () => {
    try {
      await api('/api/settings', {
        max_file_mb: Number($('s-maxmb').value), workers: Number($('s-workers').value), external_unpack: $('s-external').checked,
        verify_signatures: $('s-sign').checked, use_clamav: $('s-clamav').checked, use_yara: $('s-yara').checked,
        exclude: $('s-exclude').value.split('\n').map((x) => x.trim()).filter(Boolean),
      });
      toast('설정을 저장했습니다.');
      loadStatus();
    } catch (e) { toast(e.message); }
  });
  $('sched-install').addEventListener('click', async () => {
    try {
      const r = await api('/api/schedule', { time: $('sched-time').value, paths: $('sched-paths').value.split(',').map((x) => x.trim()).filter(Boolean) });
      toast(r.message, 6000);
      loadStatus();
    } catch (e) { toast(e.message); }
  });
  $('sched-remove').addEventListener('click', async () => { const r = await api('/api/schedule', { action: 'uninstall' }); toast(r.message); loadStatus(); });
}

bind();
loadStatus().then(() => { renderQuick(); api('/api/job').then((j) => { if (!j.none && j.running) poll(); }); }).catch((e) => toast(e.message, 8000));
