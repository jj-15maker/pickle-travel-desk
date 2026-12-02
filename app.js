/* 피클 여행 비서실
   여행 데이터는 data.enc.json 에 AES-256-GCM 으로 암호화되어 있고,
   PIN 을 넣어야 이 기기에서 열립니다. (평문 데이터는 저장소에 없습니다.) */
(() => {
  const STORE_KEY = 'pickle-travel-desk:v1';
  const PIN_KEY = 'pickle_travel_pin';
  const $ = (sel) => document.querySelector(sel);
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  const TAG_CLASS = {
    flight: 't-flight', stay: 't-stay', car: 't-car', hike: 't-hike',
    clinic: 't-clinic', tour: 't-tour', meeting: 't-meeting', food: 't-food',
    memo: 't-memo', move: 't-move'
  };

  let data = null;
  let payload = null;
  const today = kstToday();

  function kstToday() {
    const now = new Date();
    const kst = new Date(now.toLocaleString('en-US', { timeZone: 'Asia/Seoul' }));
    kst.setHours(0, 0, 0, 0);
    return kst;
  }
  function parseDate(str) { const [y, m, d] = str.split('-').map(Number); return new Date(y, m - 1, d); }
  function daysBetween(a, b) { return Math.round((b - a) / 86400000); }

  function dday(trip) {
    const start = parseDate(trip.start);
    const end = parseDate(trip.end);
    const diff = daysBetween(today, start);
    if (diff > 0) return { text: `D-${diff}`, tone: 'before' };
    if (diff === 0) return { text: 'D-DAY', tone: 'now' };
    if (today <= end) return { text: `여행 중 D+${-diff}`, tone: 'now' };
    return { text: '다녀옴', tone: 'after' };
  }

  /* ---------------- 체크 상태 ---------------- */
  function loadState() {
    try { return JSON.parse(localStorage.getItem(STORE_KEY)) || {}; }
    catch (e) { return {}; }
  }
  function saveState(s) {
    try { localStorage.setItem(STORE_KEY, JSON.stringify(s)); } catch (e) { /* 사생활 보호 모드 등 */ }
  }
  const state = loadState();
  const isChecked = (tripId, itemId) => !!(state[tripId] && state[tripId][itemId]);
  function toggleCheck(tripId, itemId, on) {
    state[tripId] = state[tripId] || {};
    if (on) state[tripId][itemId] = true; else delete state[tripId][itemId];
    saveState(state);
  }
  const checkedCount = (trip) => trip.checklist.filter((c) => isChecked(trip.id, c.id)).length;

  /* ---------------- 암호화 (Web Crypto, PBKDF2-SHA256 10만 회 → AES-256-GCM) ---------------- */
  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function deriveKey(pin, saltB64) {
    const baseKey = await crypto.subtle.importKey('raw', new TextEncoder().encode(pin), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: b64ToBytes(saltB64), iterations: 100000, hash: 'SHA-256' },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
  }

  async function decryptData(pin, enc) {
    if (!enc || enc.v !== 1) throw new Error('unsupported payload');
    const key = await deriveKey(pin, enc.salt);
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64ToBytes(enc.iv) }, key, b64ToBytes(enc.ct));
    return JSON.parse(new TextDecoder().decode(plain));
  }

  /* ---------------- 잠금 화면 ---------------- */
  function showLock(message) {
    $('#dash').hidden = true;
    $('#lockbtn').hidden = true;
    $('#lock').hidden = false;
    closeSheet();
    closeUpdateModal();
    closeBig();
    const err = $('#lock-error');
    if (message) { err.textContent = message; err.hidden = false; } else { err.hidden = true; }
    setTimeout(() => { try { $('#lock-input').focus({ preventScroll: true }); } catch (e) {} }, 60);
  }

  function hideLock() {
    $('#lock').hidden = true;
    $('#dash').hidden = false;
    $('#lockbtn').hidden = false;
    $('#lock-error').hidden = true;
    $('#lock-input').value = '';
  }

  function renderAll(d) {
    indexPlaces(d);
    renderHero(d);
    renderStats(d);
    renderTrips(d);
    renderTransit(d);
    renderAlerts(d);
    renderWeather(d);
    renderFx(d);
    renderPhrases(d);
    renderBigs(d);
    hideLock();
  }

  async function unlockWith(pin, remember) {
    const d = await decryptData(pin, payload);
    data = d;
    if (remember) {
      try { localStorage.setItem(PIN_KEY, pin); } catch (e) {}
    } else {
      try { localStorage.removeItem(PIN_KEY); } catch (e) {}
    }
    renderAll(d);
  }

  function lockNow() {
    try { localStorage.removeItem(PIN_KEY); } catch (e) {}
    data = null;
    ['#stats', '#trip-grid', '#transit', '#alerts', '#weather', '#sheet-body', '#fx', '#phrases', '#bigs'].forEach((sel) => { const el = $(sel); if (el) el.innerHTML = ''; });
    $('#hero-bubble').textContent = '';
    closeBig();
    showLock();
  }

  /* ---------------- 공용 UI ---------------- */
  function toast(msg) {
    const el = $('#toast');
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.remove('show'), 1600);
  }

  function copyText(text, msg) {
    const done = () => toast(msg || '예약번호를 복사했어요');
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done).catch(fallback);
    } else fallback();
    function fallback() {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand('copy'); done(); } catch (e) { toast('복사가 안 됐어요 — 길게 눌러 복사해 주세요'); }
      document.body.removeChild(ta);
    }
  }

  /* ---------------- 업데이트 요청 (수동 갱신) ---------------- */
  const UPDATE_REQUEST = '지금까지 나눈 새 대화 내용, 새 메일, 최신 날씨를 확인해서 내 여행 대시보드(pickle-travel-desk) 바로 업데이트해 줘.';
  const UPD_COPIED = '업데이트 요청 문구가 복사되었습니다. 피클 채팅창에 그대로 붙여넣기 해서 보내 주세요!';
  const UPD_FAILED = '문구를 자동으로 복사하지 못했어요. 아래 문구를 길게 눌러 복사한 뒤 피클 채팅창에 붙여넣어 주세요.';

  function legacyCopy(text) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '0';
    ta.style.left = '-9999px';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    let ok = false;
    try {
      ta.select();
      ta.setSelectionRange(0, text.length);
      ok = document.execCommand('copy');
    } catch (e) { ok = false; }
    document.body.removeChild(ta);
    return ok;
  }

  function writeClipboard(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text).then(() => true).catch(() => legacyCopy(text));
    }
    return Promise.resolve(legacyCopy(text));
  }

  let updLastFocus = null;

  function openUpdateModal(copied) {
    updLastFocus = document.activeElement;
    $('#upd-quote').textContent = UPDATE_REQUEST;
    $('#upd-desc').textContent = copied ? UPD_COPIED : UPD_FAILED;
    $('#upd-overlay').hidden = false;
    document.body.style.overflow = 'hidden';
    setTimeout(() => { try { $('#upd-copy').focus({ preventScroll: true }); } catch (e) {} }, 40);
  }

  function closeUpdateModal() {
    const overlay = $('#upd-overlay');
    if (!overlay || overlay.hidden) return;
    overlay.hidden = true;
    if ($('#overlay') && $('#overlay').hidden) document.body.style.overflow = '';
    if (updLastFocus && updLastFocus.focus) updLastFocus.focus({ preventScroll: true });
  }

  /* ---------------- render ---------------- */
  function renderHero(d) {
    $('#hero-bubble').textContent = d.site.heroBubble;
    const dateLabel = new Intl.DateTimeFormat('ko-KR', { year: 'numeric', month: '2-digit', day: '2-digit', timeZone: 'Asia/Seoul' })
      .format(new Date()).replace(/\.\s?/g, '.').replace(/\.$/, '');
    $('#live-label').textContent = `· ${dateLabel}`;
    $('#updated').textContent = d.site.updatedLabel;
    $('#attrib').innerHTML = d.weather && d.weather.attribution ? mdToHtml(d.weather.attribution) : '';
  }

  function mdToHtml(md) {
    return esc(md)
      .replace(/&amp;#xF8FF;/g, '&#xF8FF;')
      .replace(/\[([^\]]+)\]\((https?:[^)]+)\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>');
  }

  function renderStats(d) {
    const bookings = d.trips.reduce((n, t) => n + t.bookings.length, 0);
    const todos = d.trips.reduce((n, t) => n + (t.todos ? t.todos.length : 0), 0);
    const items = [
      { value: d.trips.length, unit: '건', label: '다가오는 여행', cls: 'is-green' },
      { value: bookings, unit: '건', label: '확정 예약', cls: 'is-blue' },
      { value: todos, unit: '건', label: '남은 확인', cls: 'is-amber' },
      { value: (d.alerts || []).length, unit: '건', label: '예약 알림', cls: 'is-coral' }
    ];
    $('#stats').innerHTML = items.map((it) => `
      <div class="stat ${it.cls}">
        <b>${it.value}${it.unit}</b>
        <span>${esc(it.label)}</span>
      </div>`).join('');
    $('#trip-count').textContent = `${d.trips.length}건 · 오늘 기준`;
  }

  function renderTrips(d) {
    $('#trip-grid').innerHTML = d.trips.map((t) => {
      const dd = dday(t);
      const done = checkedCount(t);
      const total = t.checklist.length;
      const pct = total ? Math.round((done / total) * 100) : 0;
      return `
      <button class="trip-card theme-${esc(t.theme)}" data-trip="${esc(t.id)}" aria-label="${esc(t.title)} 상세 보기">
        <span class="trip-badge">${esc(dd.text)}</span>
        <span class="trip-emoji">${t.emoji}</span>
        <span class="trip-title">${esc(t.title)}</span>
        <span class="trip-sub">${esc(t.subtitle)}</span>
        <span class="trip-dates">${esc(t.dates)}</span>
        <span class="trip-chips">${t.chips.map((c) => `<span class="chip">${esc(c)}</span>`).join('')}</span>
        <span class="trip-meta">
          ${t.summary.map((s) => `<span><em>${esc(s.k)}</em>${esc(s.v)}</span>`).join('')}
        </span>
        <span class="trip-progress" aria-label="체크리스트 ${done}/${total}"><i style="width:${pct}%"></i></span>
        <span class="trip-btn"><span>상세 보기</span><i>→</i></span>
      </button>`;
    }).join('');

    document.querySelectorAll('.trip-card').forEach((btn) => {
      btn.addEventListener('click', () => openTrip(btn.dataset.trip));
    });
  }

  function renderTransit(d) {
    const t = d.transit;
    if (!t) { $('#transit').innerHTML = ''; return; }
    const dt = parseDate(t.date);
    const mmdd = `${dt.getMonth() + 1}/${dt.getDate()}`;
    const wd = ['일', '월', '화', '수', '목', '금', '토'][dt.getDay()];
    const left = daysBetween(today, dt);
    const leftLabel = left > 0 ? `D-${left}` : left === 0 ? '오늘' : '지남';
    $('#transit').innerHTML = `
      <div class="card transit-card">
        <div class="transit-date">${mmdd}<br>(${wd})<br><span style="font-weight:700;opacity:.75">${leftLabel}</span></div>
        <div class="transit-main">
          <div class="transit-top">
            <strong>${esc(t.title)}</strong>
            <span class="status pending">${esc(t.status)}</span>
          </div>
          <p class="transit-detail">${esc(t.detail)}</p>
          <p class="transit-note">${esc(t.note)}</p>
        </div>
      </div>`;
  }

  function renderAlerts(d) {
    const rows = (d.alerts || []).map((a) => {
      const dt = parseDate(a.date);
      const dd = `${dt.getMonth() + 1}/${dt.getDate()}`;
      const wd = ['일', '월', '화', '수', '목', '금', '토'][dt.getDay()];
      return `
        <div class="alert-row">
          <div class="alert-when"><b>${dd} (${wd})</b><span>${esc(a.time)}</span></div>
          <div class="alert-main"><strong>${esc(a.title)}</strong><p>${esc(a.detail)}</p></div>
        </div>`;
    });
    $('#alerts').innerHTML = rows.join('') || '<div class="alert-row"><div class="alert-main"><strong>등록된 알림이 없어요</strong></div></div>';
  }

  function renderWeather(d) {
    const w = d.weather;
    const box = $('#weather');
    if (!w || !w.items || !w.items.length) {
      box.style.display = 'none';
      const head = box.previousElementSibling;
      if (head && head.classList.contains('section-head')) head.style.display = 'none';
      return;
    }
    $('#weather-meta').textContent = 'Apple Weather';
    box.innerHTML = w.items.map((it) => `
      <div class="weather-row">
        <div class="weather-place"><b>${esc(it.place)}</b><span>${esc(it.code)}</span></div>
        <div class="weather-now">${esc(it.now)}</div>
        <div class="weather-note">${esc(it.today)}<br>${esc(it.note)}</div>
      </div>`).join('');
  }

  /* ---------------- 지도 · 장소 ---------------- */
  const placeIndex = {};

  function indexPlaces(d) {
    Object.keys(placeIndex).forEach((k) => delete placeIndex[k]);
    (d.trips || []).forEach((t) => (t.places || []).forEach((p) => { placeIndex[p.id] = p; }));
  }

  function placeOf(trip, id) {
    return (trip.places || []).find((p) => p.id === id) || placeIndex[id] || null;
  }

  function mapHref(p) {
    return 'https://maps.google.com/?q=' + encodeURIComponent(p.map || p.addr || p.name);
  }

  /* ---------------- 큰 글씨 보기 ---------------- */
  let bigLastFocus = null;

  function bigSize(text, min, max) {
    const len = Array.from(String(text || '')).length;
    const perLine = len <= 7 ? len : Math.ceil(len / 2);
    return Math.max(min, Math.min(max, Math.floor(300 / Math.max(perLine, 1))));
  }

  function openBig(html) {
    bigLastFocus = document.activeElement;
    $('#big-body').innerHTML = html;
    $('#big-overlay').hidden = false;
    document.body.style.overflow = 'hidden';
    setTimeout(() => { try { $('#big-close').focus({ preventScroll: true }); } catch (e) {} }, 40);
  }

  function closeBig() {
    const ov = $('#big-overlay');
    if (!ov || ov.hidden) return;
    ov.hidden = true;
    $('#big-body').innerHTML = '';
    if ($('#overlay').hidden && $('#upd-overlay').hidden) document.body.style.overflow = '';
    if (bigLastFocus && bigLastFocus.focus) bigLastFocus.focus({ preventScroll: true });
  }

  function openTaxi(p) {
    const x = p.taxi || {};
    const name = x.name || p.name;
    const addr = x.addr || p.addr || '';
    const addrKo = x.addrKo || p.addrKo || '';
    const tel = x.tel || p.tel;
    const addrHtml = String(addr).split('\n').map((ln) => esc(ln)).join('<br>');
    openBig(`
      <p class="big-kicker">${x.lang === 'ko' ? '기사님께 이 화면을 보여 주세요' : '運転手さんに見せてください · 기사님께 보여 주세요'}</p>
      <div class="big-name" style="font-size:${bigSize(name, 26, 34)}px">${esc(name)}</div>
      ${x.reading ? `<p class="big-reading">${esc(x.reading)}</p>` : ''}
      <div class="big-addr">${addrHtml}${addrKo ? `<span>${esc(addrKo)}</span>` : ''}</div>
      ${x.phrase ? `<div class="big-phrase">${esc(x.phrase)}<span>${esc(x.phraseKo || '')}</span></div>` : ''}
      ${tel ? `<p class="big-tel">☎ ${esc(tel)}</p>` : ''}
    `);
  }

  function openPhrase(p) {
    openBig(`
      <p class="big-kicker">현지에서 이 화면을 보여 주세요</p>
      <div class="big-jp" style="font-size:${bigSize(p.jp, 24, 44)}px">${esc(p.jp)}</div>
      <p class="big-reading">${esc(p.reading)}</p>
      <div class="big-ko">${esc(p.ko)}</div>
    `);
  }

  /* ---------------- 여행 도구: 엔화 계산기 ---------------- */
  const FX_KEY = 'pickle-travel-desk:fx';
  let fxRate = 0;
  let fxBase = 100;
  let fxJpy = 0;

  function fmtNum(n, digits) {
    try { return Number(n).toLocaleString('ko-KR', { maximumFractionDigits: digits == null ? 4 : digits }); }
    catch (e) { return String(n); }
  }

  function fxCalc() {
    const out = $('#fx-out');
    if (!out) return;
    const krw = Math.round((fxJpy * fxRate) / (fxBase || 100));
    out.textContent = krw.toLocaleString('ko-KR') + '원';
    $('#fx-sub').textContent = fxJpy
      ? `${fxJpy.toLocaleString('ko-KR')}엔 · 1엔 = ${fmtNum(fxRate / (fxBase || 100))}원`
      : '금액을 입력하거나 아래 금액을 눌러 보세요';
  }

  function renderFx(d) {
    const box = $('#fx');
    const fx = d.tools && d.tools.fx;
    if (!fx) { box.style.display = 'none'; return; }
    box.style.display = '';

    let saved = null;
    try { saved = JSON.parse(localStorage.getItem(FX_KEY)); } catch (e) {}
    const custom = !!(saved && Number(saved.rate) > 0);
    fxBase = fx.base || 100;
    fxRate = custom ? Number(saved.rate) : fx.rate;
    fxJpy = 0;

    const baseNote = `기준 100엔 = ${fmtNum(fx.rate)}원 · ${String(fx.date || '').replace(/-/g, '.')} ${fx.source || ''}`.trim();
    const note = custom ? `직접 입력한 환율 · 100엔 = ${fmtNum(fxRate)}원` : baseNote;

    box.innerHTML = `
      <div class="fx-head"><b>엔화 → 원화 계산기</b><span id="fx-rate-label">100엔 = ${fmtNum(fxRate)}원</span></div>
      <div class="fx-input-wrap">
        <span class="fx-cur">¥</span>
        <input id="fx-input" type="text" inputmode="numeric" autocomplete="off" placeholder="0" aria-label="엔화 금액" />
        <span class="fx-cur">엔</span>
      </div>
      <div class="fx-result"><b id="fx-out">0원</b><span id="fx-sub">금액을 입력하거나 아래 금액을 눌러 보세요</span></div>
      <div class="fx-chips">${(fx.chips || []).map((c) => `<button class="fx-chip" type="button" data-jpy="${c}">${Number(c).toLocaleString('ko-KR')}엔</button>`).join('')}</div>
      <div class="fx-foot">
        <span id="fx-note">${esc(note)}</span>
        <button id="fx-edit" type="button">환율 수정</button>
      </div>
      <div class="fx-edit-wrap" id="fx-edit-wrap" hidden>
        <label for="fx-rate-input">100엔 =</label>
        <input id="fx-rate-input" type="text" inputmode="decimal" value="${fmtNum(fxRate)}" aria-label="100엔 기준 환율" />
        <button id="fx-rate-save" type="button">적용</button>
        <button id="fx-rate-reset" type="button">기본값</button>
      </div>`;

    const input = $('#fx-input');
    if (input) {
      input.addEventListener('input', () => {
        const digits = input.value.replace(/[^\d]/g, '').slice(0, 9);
        fxJpy = Number(digits) || 0;
        input.value = digits ? Number(digits).toLocaleString('ko-KR') : '';
        try { input.setSelectionRange(input.value.length, input.value.length); } catch (e) {}
        fxCalc();
      });
    }

    box.querySelectorAll('[data-jpy]').forEach((b) => {
      b.addEventListener('click', () => {
        fxJpy = Number(b.dataset.jpy) || 0;
        if (input) input.value = fxJpy.toLocaleString('ko-KR');
        fxCalc();
      });
    });

    $('#fx-edit').addEventListener('click', () => {
      const wrap = $('#fx-edit-wrap');
      wrap.hidden = !wrap.hidden;
      if (!wrap.hidden) {
        $('#fx-rate-input').value = fxRate;
        try { $('#fx-rate-input').focus({ preventScroll: true }); } catch (e) {}
      }
    });

    $('#fx-rate-save').addEventListener('click', () => {
      const v = Number(String($('#fx-rate-input').value).replace(/[^\d.]/g, ''));
      if (!v || v <= 0 || v > 10000) { toast('환율을 다시 확인해 주세요'); return; }
      fxRate = v;
      try { localStorage.setItem(FX_KEY, JSON.stringify({ rate: v, savedAt: new Date().toISOString() })); } catch (e) {}
      $('#fx-rate-label').textContent = `100엔 = ${fmtNum(fxRate)}원`;
      $('#fx-note').textContent = `직접 입력한 환율 · 100엔 = ${fmtNum(fxRate)}원`;
      $('#fx-edit-wrap').hidden = true;
      fxCalc();
      toast('환율을 적용했어요');
    });

    $('#fx-rate-reset').addEventListener('click', () => {
      try { localStorage.removeItem(FX_KEY); } catch (e) {}
      fxRate = fx.rate;
      $('#fx-rate-input').value = fmtNum(fxRate);
      $('#fx-rate-label').textContent = `100엔 = ${fmtNum(fxRate)}원`;
      $('#fx-note').textContent = baseNote;
      fxCalc();
      toast('기본 환율로 돌렸어요');
    });

    fxCalc();
  }

  /* ---------------- 여행 도구: 일본어 회화 ---------------- */
  function renderPhrases(d) {
    const box = $('#phrases');
    const list = (d.tools && d.tools.phrases) || [];
    if (!list.length) { box.style.display = 'none'; return; }
    box.style.display = '';
    box.innerHTML = `
      <div class="card-title"><b>일본어 회화</b><span>누르면 큰 글씨로 커져요</span></div>
      ${list.map((p) => `
        <button class="phrase-row" type="button" data-phrase="${esc(p.id)}">
          <span class="phrase-main"><span class="phrase-jp">${esc(p.jp)}</span><span class="phrase-ko">${esc(p.ko)}</span></span>
          <span class="phrase-go">크게</span>
        </button>`).join('')}`;
    box.querySelectorAll('[data-phrase]').forEach((el) => {
      el.addEventListener('click', () => {
        const p = list.find((x) => x.id === el.dataset.phrase);
        if (p) openPhrase(p);
      });
    });
  }

  /* ---------------- 여행 도구: 큰 글씨 바로가기 ---------------- */
  function renderBigs(d) {
    const box = $('#bigs');
    const ids = (d.tools && d.tools.bigList) || [];
    const list = ids.map((id) => placeIndex[id]).filter(Boolean);
    if (!list.length) { box.style.display = 'none'; return; }
    box.style.display = '';
    box.innerHTML = `
      <div class="card-title"><b>큰 글씨로 보여 주기</b><span>기사님·직원분께 화면째로</span></div>
      <div class="bigs-chips">
        ${list.map((p) => `<button class="big-chip" type="button" data-bigplace="${esc(p.id)}">${esc(String(p.name).split(' (')[0])}</button>`).join('')}
      </div>`;
    box.querySelectorAll('[data-bigplace]').forEach((el) => {
      el.addEventListener('click', () => {
        const p = placeIndex[el.dataset.bigplace];
        if (p) openTaxi(p);
      });
    });
  }

  /* ---------------- 상세 시트 ---------------- */
  let lastFocus = null;

  function openSheet(html) {
    lastFocus = document.activeElement;
    $('#sheet-body').innerHTML = html;
    $('#overlay').hidden = false;
    document.body.style.overflow = 'hidden';
    $('#sheet-body').scrollTop = 0;
    $('#sheet-close').focus({ preventScroll: true });
  }

  function closeSheet() {
    const overlay = $('#overlay');
    if (!overlay || overlay.hidden) return;
    overlay.hidden = true;
    $('#sheet-body').innerHTML = '';
    document.body.style.overflow = '';
    if (lastFocus && lastFocus.focus) lastFocus.focus({ preventScroll: true });
  }

  function openTrip(id) {
    const t = (data ? data.trips : []).find((x) => x.id === id);
    if (!t) return;
    const dd = dday(t);
    const done = checkedCount(t);
    const total = t.checklist.length;
    const pct = total ? Math.round((done / total) * 100) : 0;

    const daysHtml = t.days.map((day) => `
      <div class="day">
        <div class="day-head"><b>${esc(day.date)}</b><span>${esc(day.title)}</span></div>
        <ul class="tl">
          ${day.items.map((i) => {
            const p = i.place ? placeOf(t, i.place) : null;
            return `<li class="${TAG_CLASS[i.tag] || ''}"><time>${esc(i.time)}</time><span>${esc(i.text)}${p ? ` <a class="mini-map" href="${esc(mapHref(p))}" target="_blank" rel="noopener">지도</a>` : ''}</span></li>`;
          }).join('')}
        </ul>
      </div>`).join('');

    const placesHtml = (t.places || []).map((p) => `
      <div class="place">
        <div class="place-head">
          <b>${esc(p.name)}</b>
          ${p.taxi ? `<button class="taxi-btn" type="button" data-taxi="${esc(p.id)}">큰 글씨</button>` : ''}
        </div>
        ${p.note ? `<p class="place-note">${esc(p.note)}</p>` : ''}
        <p class="place-addr">${esc(p.addr)}${p.addrKo ? `<br><span>${esc(p.addrKo)}</span>` : ''}${p.tel ? `<br>☎ ${esc(p.tel)}` : ''}</p>
        <div class="place-actions">
          <a class="place-map" href="${esc(mapHref(p))}" target="_blank" rel="noopener">🗺️ 지도 열기</a>
        </div>
      </div>`).join('');

    const bookingsHtml = t.bookings.map((b) => {
      const codes = String(b.code).split('·').map((s) => s.trim()).filter(Boolean);
      const bp = b.place ? placeOf(t, b.place) : null;
      return `
      <div class="booking">
        <div class="booking-head"><b>${esc(b.title)}</b><span class="btype">${esc(b.type)}</span></div>
        <ul>${b.rows.map((r) => `<li>${esc(r)}</li>`).join('')}</ul>
        <div class="code-row">${codes.map((c) => `<button class="code" type="button" data-copy="${esc(c)}" aria-label="예약번호 ${esc(c)} 복사"><span>${esc(c)}</span><i>복사</i></button>`).join('')}</div>
        ${bp ? `<div class="booking-map"><a class="place-map" href="${esc(mapHref(bp))}" target="_blank" rel="noopener">🗺️ ${esc(bp.name)} 지도</a></div>` : ''}
        ${b.note ? `<p class="note">${esc(b.note)}</p>` : ''}
      </div>`;
    }).join('');

    const checkHtml = t.checklist.map((c) => `
      <label class="check">
        <input type="checkbox" data-check="${esc(t.id)}|${esc(c.id)}" ${isChecked(t.id, c.id) ? 'checked' : ''} />
        <span class="box" aria-hidden="true"></span>
        <span class="txt">${esc(c.text)}</span>
      </label>`).join('');

    const budgetHtml = t.budget ? `
      <div class="budget">
        <div class="budget-total"><span>확정 지출</span><b>${esc(t.budget.total)}</b></div>
        ${t.budget.rows.map((r) => `<div class="budget-row"><span>${esc(r.label)}</span><span>${esc(r.value)}</span></div>`).join('')}
        <p class="budget-note">${esc(t.budget.note)}</p>
      </div>` : '';

    const todoHtml = (t.todos || []).map((x) => `
      <div class="todo"><span class="dot"></span><div><b>${esc(x.text)}</b><p>${esc(x.detail)}</p></div></div>`).join('');

    openSheet(`
      <div class="sheet-hero theme-${esc(t.theme)}">
        <div class="row"><h3 id="sheet-title">${t.emoji} ${esc(t.title)}</h3><span class="dday">${esc(dd.text)}</span></div>
        <p>${esc(t.subtitle)} · ${esc(t.dates)}</p>
        <div class="chips">${t.chips.map((c) => `<span class="chip">${esc(c)}</span>`).join('')}</div>
      </div>

      <div class="block">
        <h4>일정<span>${t.days.length}일</span></h4>
        ${daysHtml}
      </div>

      <div class="block">
        <h4>장소 · 지도<span>탭하면 구글 지도</span></h4>
        ${placesHtml}
      </div>

      <div class="block">
        <h4>예약 ${t.bookings.length}건<span>번호를 누르면 복사돼요</span></h4>
        ${bookingsHtml}
      </div>

      <div class="block">
        <h4>체크리스트<span id="check-count">${done}/${total} 완료</span></h4>
        <div class="check-wrap">
          <div class="check-progress"><i id="check-bar" style="width:${pct}%"></i></div>
          <div class="check-list">${checkHtml}</div>
        </div>
      </div>

      ${t.budget ? `<div class="block"><h4>예산</h4>${budgetHtml}</div>` : ''}

      ${todoHtml ? `<div class="block"><h4>남은 할 일<span>${(t.todos || []).length}건</span></h4>${todoHtml}</div>` : ''}
    `);

    const body = $('#sheet-body');
    body.querySelectorAll('[data-copy]').forEach((el) => {
      el.addEventListener('click', () => {
        copyText(el.dataset.copy, '예약번호를 복사했어요');
        const tag = el.querySelector('i');
        if (tag) {
          tag.textContent = '복사됨 ✓';
          el.classList.add('is-done');
          clearTimeout(el._copyTimer);
          el._copyTimer = setTimeout(() => {
            tag.textContent = '복사';
            el.classList.remove('is-done');
          }, 1600);
        }
      });
    });
    body.querySelectorAll('[data-taxi]').forEach((el) => {
      el.addEventListener('click', () => {
        const p = placeOf(t, el.dataset.taxi);
        if (p) openTaxi(p);
      });
    });
    body.querySelectorAll('[data-check]').forEach((input) => {
      input.addEventListener('change', () => {
        const [tripId, itemId] = input.dataset.check.split('|');
        toggleCheck(tripId, itemId, input.checked);
        const trip = data.trips.find((x) => x.id === tripId);
        const n = checkedCount(trip);
        const p = trip.checklist.length ? Math.round((n / trip.checklist.length) * 100) : 0;
        $('#check-count').textContent = `${n}/${trip.checklist.length} 완료`;
        $('#check-bar').style.width = `${p}%`;
        const cardBar = document.querySelector(`.trip-card[data-trip="${tripId}"] .trip-progress i`);
        if (cardBar) cardBar.style.width = `${p}%`;
        if (n === trip.checklist.length) toast('준비물 다 챙겼어요 👏');
      });
    });
  }

  /* ---------------- 부팅 ---------------- */
  async function boot() {
    try {
      const res = await fetch('data.enc.json', { cache: 'no-store' });
      if (!res.ok) throw new Error(res.status);
      payload = await res.json();
    } catch (e) {
      showLock('데이터를 불러오지 못했어요. 잠시 뒤 새로고침해 주세요.');
      $('#lock-input').disabled = true;
      $('#lock-submit').disabled = true;
      return;
    }

    let saved = null;
    try { saved = localStorage.getItem(PIN_KEY); } catch (e) {}
    if (saved) {
      try { await unlockWith(saved, true); return; } catch (e) { /* 저장된 PIN이 더 이상 맞지 않음 */ }
    }
    showLock();
  }

  /* ---------------- 이벤트 ---------------- */
  $('#lock-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const pin = $('#lock-input').value.trim();
    const err = $('#lock-error');
    if (!pin) { err.textContent = 'PIN을 입력해 주세요.'; err.hidden = false; return; }
    const btn = $('#lock-submit');
    btn.disabled = true;
    btn.textContent = '여는 중…';
    try {
      await unlockWith(pin, $('#lock-remember').checked);
      toast('여행 비서실을 열었어요');
    } catch (e) {
      err.textContent = 'PIN이 맞지 않아요. 다시 입력해 주세요.';
      err.hidden = false;
      $('#lock-input').value = '';
      $('#lock-input').focus();
    } finally {
      btn.disabled = false;
      btn.textContent = '잠금 해제';
    }
  });

  $('#lock-input').addEventListener('input', (e) => {
    e.target.value = e.target.value.replace(/[^0-9]/g, '');
  });

  $('#lockbtn').addEventListener('click', lockNow);

  $('#updbtn').addEventListener('click', () => {
    writeClipboard(UPDATE_REQUEST).then((copied) => openUpdateModal(copied));
  });
  $('#upd-copy').addEventListener('click', () => {
    writeClipboard(UPDATE_REQUEST).then((copied) => {
      $('#upd-desc').textContent = copied ? UPD_COPIED : '복사가 안 됐어요. 아래 문구를 길게 눌러 직접 복사해 주세요.';
      if (copied) toast('문구를 다시 복사했어요');
    });
  });
  $('#upd-close').addEventListener('click', closeUpdateModal);
  $('#big-close').addEventListener('click', closeBig);
  $('#big-overlay').addEventListener('click', (e) => { if (e.target.id === 'big-overlay') closeBig(); });
  $('#upd-overlay').addEventListener('click', (e) => { if (e.target.id === 'upd-overlay') closeUpdateModal(); });
  $('#sheet-close').addEventListener('click', closeSheet);
  $('#overlay').addEventListener('click', (e) => { if (e.target.id === 'overlay') closeSheet(); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeSheet(); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeUpdateModal(); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeBig(); });

  if ('serviceWorker' in navigator) {
    window.addEventListener('load', () => {
      navigator.serviceWorker.register('sw.js').catch(() => {});
    });
  }

  boot();
})();
