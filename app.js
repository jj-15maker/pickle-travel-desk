/* 피클 여행 비서실 v2
   - 여행 데이터(data.enc.json)는 AES-256-GCM 으로 암호화되어 있고 PIN 으로만 열립니다.
   - 날씨(Open-Meteo)와 환율(open.er-api.com → frankfurter.app)은 앱이 열릴 때 직접 받아옵니다. (토큰 미사용) */
(() => {
  'use strict';

  window.__pickleErrors = [];
  window.addEventListener('error', function (e) { try { window.__pickleErrors.push(String((e && e.message) || e)); } catch (x) {} });
  window.addEventListener('unhandledrejection', function (e) { try { window.__pickleErrors.push('promise: ' + String(e && e.reason)); } catch (x) {} });

  const STORE_KEY = 'pickle-travel-desk:v1';
  const PIN_KEY = 'pickle_travel_pin';
  const FX_KEY = 'pickle-travel-desk:fx';
  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.prototype.slice.call((root || document).querySelectorAll(sel));
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  const TAG_CLASS = {
    flight: 'tag-flight', stay: 'tag-stay', car: 'tag-car', hike: 'tag-hike',
    clinic: 'tag-clinic', tour: 'tag-tour', meeting: 'tag-meeting', food: 'tag-food',
    memo: 'tag-memo', move: 'tag-move'
  };
  const TAG_EMOJI = {
    flight: '✈️', stay: '🏨', car: '🚗', hike: '⛰️', clinic: '💊',
    tour: '♨️', meeting: '📋', food: '🍽️', memo: '📝', move: '🚕'
  };

  let payload = null;
  let data = null;

  const S = {
    tab: 'home',
    seg: { jeju: 'days', fukuoka: 'days' },
    openDay: {},          // tripId -> day index (null 이면 모두 접힘)
    openItem: {},         // "tripId:day:item" -> true
    slotPick: {},         // slotId -> option id
    phraseCat: 'all',
    calc: { jpy: '', krw: '' },
    qr: null,             // 선택된 QR 인원
    sheet: null           // 시트 렌더 함수 (다시 그릴 때 사용)
  };

  const live = { status: 'idle', at: null, wx: null, fx: null, error: '' };

  /* ───────────────────────── 날짜 ───────────────────────── */
  function kstNow() {
    const now = new Date();
    const utc = now.getTime() + now.getTimezoneOffset() * 60000;
    return new Date(utc + 9 * 3600000);
  }
  function kstToday() {
    const d = kstNow();
    d.setHours(0, 0, 0, 0);
    return d;
  }
  function parseISO(str) {
    const p = String(str || '').split('-').map(Number);
    return new Date(p[0], (p[1] || 1) - 1, p[2] || 1);
  }
  function daysBetween(a, b) {
    const x = new Date(a.getFullYear(), a.getMonth(), a.getDate());
    const y = new Date(b.getFullYear(), b.getMonth(), b.getDate());
    return Math.round((y - x) / 86400000);
  }
  function ddayOf(trip) {
    const start = parseISO(trip.start);
    const end = parseISO(trip.end);
    const today = kstToday();
    const diff = daysBetween(today, start);
    if (diff > 0) return { text: 'D-' + diff, tone: 'before' };
    if (diff === 0) return { text: 'D-DAY', tone: 'now' };
    if (today <= end) return { text: '여행 중 D+' + (-diff), tone: 'now' };
    return { text: '다녀옴', tone: 'after' };
  }
  function parseClock(t) {
    const m = /^(\d{1,2}):(\d{2})/.exec(String(t || ''));
    if (!m) return null;
    return { h: Number(m[1]), m: Number(m[2]) };
  }
  function timeLabel() {
    const n = live.at;
    if (!n) return '';
    return String(n.getHours()).padStart(2, '0') + ':' + String(n.getMinutes()).padStart(2, '0');
  }

  /* ───────────────────────── 체크 상태 ───────────────────────── */
  function loadState() {
    try { return JSON.parse(localStorage.getItem(STORE_KEY)) || {}; }
    catch (e) { return {}; }
  }
  function saveState(s) {
    try { localStorage.setItem(STORE_KEY, JSON.stringify(s)); } catch (e) { /* 사생활 보호 모드 */ }
  }
  let checkState = loadState();
  function isChecked(tripId, itemId) { return !!(checkState[tripId] && checkState[tripId][itemId]); }
  function toggleCheck(tripId, itemId, on) {
    checkState[tripId] = checkState[tripId] || {};
    if (on) checkState[tripId][itemId] = true; else delete checkState[tripId][itemId];
    saveState(checkState);
  }
  function checkedCount(trip) { return (trip.checklist || []).filter((c) => isChecked(trip.id, c.id)).length; }

  /* ───────────────────────── 암호화 ───────────────────────── */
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
      baseKey, { name: 'AES-GCM', length: 256 }, false, ['decrypt']
    );
  }
  async function decryptData(pin, enc) {
    if (!enc || enc.v !== 1) throw new Error('unsupported payload');
    const key = await deriveKey(pin, enc.salt);
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64ToBytes(enc.iv) }, key, b64ToBytes(enc.ct));
    return JSON.parse(new TextDecoder().decode(plain));
  }

  /* ───────────────────────── 공통 UI ───────────────────────── */
  function toast(msg) {
    const el = $('#toast');
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.remove('show'), 1900);
  }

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

  function copyAndTell(text, msg) {
    return writeClipboard(text).then((ok) => {
      toast(ok ? (msg || '복사했어요') : '복사가 안 됐어요 — 길게 눌러 복사해 주세요');
      return ok;
    });
  }

  /* ───────────────────────── 시트 ───────────────────────── */
  let sheetOpener = null;

  function openSheet(title, sub, html, rerender) {
    sheetOpener = document.activeElement;
    S.sheet = rerender || null;
    $('#sheet-title').textContent = title || '';
    const subEl = $('#sheet-sub');
    if (sub) { subEl.textContent = sub; subEl.hidden = false; } else { subEl.textContent = ''; subEl.hidden = true; }
    $('#sheet-body').innerHTML = html;
    $('#sheet-body').scrollTop = 0;
    $('#sheet').hidden = false;
    document.body.style.overflow = 'hidden';
    setTimeout(() => { try { $('#sheet-close').focus({ preventScroll: true }); } catch (e) {} }, 40);
  }

  function closeSheet() {
    const ov = $('#sheet');
    if (!ov || ov.hidden) return;
    ov.hidden = true;
    S.sheet = null;
    $('#sheet-body').innerHTML = '';
    if ($('#full').hidden) document.body.style.overflow = '';
    if (sheetOpener && sheetOpener.focus) { try { sheetOpener.focus({ preventScroll: true }); } catch (e) {} }
  }

  function refreshSheet() {
    if (typeof S.sheet === 'function') {
      const t = $('#sheet-title').textContent;
      S.sheet();
      if (t) $('#sheet-title').textContent = t;
    }
  }

  /* ───────────────────────── 전체화면 ───────────────────────── */
  let fullOpener = null;
  let wakeLock = null;

  function acquireWake() {
    try {
      if ('wakeLock' in navigator && navigator.wakeLock.request) {
        navigator.wakeLock.request('screen').then((l) => { wakeLock = l; }).catch(() => {});
      }
    } catch (e) { /* 미지원 */ }
  }
  function releaseWake() {
    if (wakeLock) { try { wakeLock.release(); } catch (e) {} wakeLock = null; }
  }

  function openFull(html, opts) {
    fullOpener = document.activeElement;
    const ov = $('#full');
    ov.className = 'full-overlay' + (opts && opts.bright ? ' qr-bright' : '');
    $('#full-body').innerHTML = html;
    ov.hidden = false;
    document.body.style.overflow = 'hidden';
    acquireWake();
    if (opts && opts.fullscreen && document.documentElement.requestFullscreen) {
      document.documentElement.requestFullscreen().catch(() => {});
    }
    setTimeout(() => { try { $('#full-close').focus({ preventScroll: true }); } catch (e) {} }, 40);
  }

  function closeFull() {
    const ov = $('#full');
    if (!ov || ov.hidden) return;
    ov.hidden = true;
    ov.className = 'full-overlay';
    $('#full-body').innerHTML = '';
    releaseWake();
    if (document.fullscreenElement && document.exitFullscreen) document.exitFullscreen().catch(() => {});
    if ($('#sheet').hidden) document.body.style.overflow = '';
    if (fullOpener && fullOpener.focus) { try { fullOpener.focus({ preventScroll: true }); } catch (e) {} }
  }

  /* ───────────────────────── 장소 ───────────────────────── */
  const placeIndex = {};
  function indexPlaces(d) {
    Object.keys(placeIndex).forEach((k) => delete placeIndex[k]);
    (d.trips || []).forEach((t) => (t.places || []).forEach((p) => { placeIndex[p.id] = p; }));
  }
  function placeOf(trip, id) {
    if (!id) return null;
    return (trip && (trip.places || []).find((p) => p.id === id)) || placeIndex[id] || null;
  }
  function mapHref(p) { return 'https://maps.google.com/?q=' + encodeURIComponent(p.map || p.addr || p.name); }

  /* ───────────────────────── 실시간 데이터 ───────────────────────── */
  const WMO = {
    0: ['맑음', '☀️'], 1: ['대체로 맑음', '🌤️'], 2: ['구름 조금', '⛅'], 3: ['흐림', '☁️'],
    45: ['안개', '🌫️'], 48: ['서리 안개', '🌫️'],
    51: ['약한 이슬비', '🌦️'], 53: ['이슬비', '🌦️'], 55: ['강한 이슬비', '🌧️'],
    56: ['어는 이슬비', '🌧️'], 57: ['어는 이슬비', '🌧️'],
    61: ['약한 비', '🌦️'], 63: ['비', '🌧️'], 65: ['강한 비', '🌧️'],
    66: ['어는 비', '🌧️'], 67: ['어는 비', '🌧️'],
    71: ['약한 눈', '🌨️'], 73: ['눈', '🌨️'], 75: ['강한 눈', '❄️'], 77: ['싸락눈', '🌨️'],
    80: ['소나기', '🌦️'], 81: ['소나기', '🌧️'], 82: ['강한 소나기', '⛈️'],
    85: ['눈 소나기', '🌨️'], 86: ['눈 소나기', '❄️'],
    95: ['뇌우', '⛈️'], 96: ['뇌우·우박', '⛈️'], 99: ['뇌우·우박', '⛈️']
  };
  function wmo(code) { return WMO[code] || ['—', '🌡️']; }

  function wxNormalize(place, raw) {
    const cur = (raw && raw.current) || {};
    const daily = (raw && raw.daily) || {};
    const days = {};
    if (daily.time) {
      daily.time.forEach((t, i) => {
        days[t] = {
          max: daily.temperature_2m_max ? Math.round(daily.temperature_2m_max[i]) : null,
          min: daily.temperature_2m_min ? Math.round(daily.temperature_2m_min[i]) : null,
          code: daily.weather_code ? daily.weather_code[i] : null,
          rain: daily.precipitation_probability_max ? daily.precipitation_probability_max[i] : null
        };
      });
    }
    let now = null;
    if (cur.temperature_2m != null) {
      const w = wmo(cur.weather_code);
      now = {
        temp: Math.round(cur.temperature_2m),
        feels: cur.apparent_temperature != null ? Math.round(cur.apparent_temperature) : null,
        desc: w[0],
        emoji: w[1],
        humidity: cur.relative_humidity_2m != null ? Math.round(cur.relative_humidity_2m) : null
      };
    }
    const firstKey = daily.time && daily.time[0];
    return {
      id: place.code, place: place.place, now: now, days: days,
      today: firstKey ? days[firstKey] : null
    };
  }

  async function fetchWeather() {
    const places = (data.weather && data.weather.places) || [];
    if (!places.length) throw new Error('no places');
    const lat = places.map((p) => p.lat).join(',');
    const lon = places.map((p) => p.lon).join(',');
    const url = 'https://api.open-meteo.com/v1/forecast?latitude=' + lat + '&longitude=' + lon +
      '&current=temperature_2m,apparent_temperature,relative_humidity_2m,weather_code' +
      '&daily=weather_code,temperature_2m_max,temperature_2m_min,precipitation_probability_max' +
      '&timezone=Asia%2FSeoul&forecast_days=16';
    const res = await fetch(url, { cache: 'no-store' });
    if (!res.ok) throw new Error('weather ' + res.status);
    const json = await res.json();
    const arr = Array.isArray(json) ? json : [json];
    return places.map((p, i) => wxNormalize(p, arr[i] || {}));
  }

  async function fetchFx() {
    let lastErr = null;
    try {
      const res = await fetch('https://open.er-api.com/v6/latest/JPY', { cache: 'no-store' });
      if (!res.ok) throw new Error('fx ' + res.status);
      const json = await res.json();
      const krw = json && json.rates && json.rates.KRW;
      if (!(krw > 0)) throw new Error('no KRW rate');
      return { per100: krw * 100, source: 'open.er-api.com', at: parseApiTime(json.time_last_update_utc) };
    } catch (e) { lastErr = e; }
    try {
      const res = await fetch('https://api.frankfurter.dev/v1/latest?base=JPY&symbols=KRW', { cache: 'no-store' });
      if (!res.ok) throw new Error('fx2 ' + res.status);
      const json = await res.json();
      const krw = json && json.rates && json.rates.KRW;
      if (!(krw > 0)) throw new Error('no KRW rate');
      return { per100: krw * 100, source: 'frankfurter.app', at: parseApiTime(json.date) };
    } catch (e) { lastErr = e; }
    throw lastErr || new Error('fx failed');
  }

  function parseApiTime(s) {
    if (!s) return null;
    const d = new Date(s);
    return isNaN(d.getTime()) ? null : d;
  }

  function updateLivePill() {
    const pill = $('#live-refresh');
    const word = $('#live-word');
    if (!pill) return;
    pill.classList.remove('is-loading', 'is-error');
    if (live.status === 'loading') { pill.classList.add('is-loading'); word.textContent = '확인 중'; }
    else if (live.status === 'error') { pill.classList.add('is-error'); word.textContent = '오프라인'; }
    else { word.textContent = '실시간'; }
  }

  let loadingPromise = null;
  function loadLive(force) {
    if (!data) return Promise.resolve();
    if (loadingPromise) return loadingPromise;
    if (!force && live.status === 'ok' && live.at && (Date.now() - live.at.getTime()) < 600000) return Promise.resolve();

    live.status = 'loading';
    updateLivePill();
    if (data.weather) data.weather.liveAt = null;

    loadingPromise = Promise.allSettled([fetchWeather(), fetchFx()]).then((results) => {
      const [w, f] = results;
      if (w.status === 'fulfilled') { live.wx = w.value; data.weather.live = w.value; }
      if (f.status === 'fulfilled') { live.fx = f.value; }
      const anyOk = w.status === 'fulfilled' || f.status === 'fulfilled';
      live.status = anyOk ? 'ok' : 'error';
      live.at = new Date();
      live.error = anyOk ? '' : String((w.reason && w.reason.message) || (f.reason && f.reason.message) || '');
      updateLivePill();
      if (!loadingPromise) return;
      loadingPromise = null;
      const sheetOpen = !$('#sheet').hidden || !$('#full').hidden;
      if (!sheetOpen) renderKeepScroll();
      else if (typeof S.sheet === 'function') refreshSheet();
    });
    return loadingPromise;
  }

  function fxRatePer100() {
    const saved = getSavedRate();
    if (saved) return saved;
    if (live.fx && live.fx.per100) return live.fx.per100;
    const fx = data && data.tools && data.tools.fx;
    return fx ? Number(fx.rate) : 0;
  }
  function fxSourceLabel() {
    const saved = getSavedRate();
    if (saved) return '직접 입력한 환율';
    if (live.fx && live.fx.per100) return live.fx.source + ' 실시간';
    const fx = data && data.tools && data.tools.fx;
    return fx ? (fx.source || '저장된 환율') + ' · ' + String(fx.date || '').replace(/-/g, '.') : '환율 정보 없음';
  }
  function getSavedRate() {
    try {
      const s = JSON.parse(localStorage.getItem(FX_KEY));
      if (s && Number(s.rate) > 0) return Number(s.rate);
    } catch (e) {}
    return 0;
  }
  function setSavedRate(rate) {
    try {
      if (!rate) localStorage.removeItem(FX_KEY);
      else localStorage.setItem(FX_KEY, JSON.stringify({ rate: rate, savedAt: new Date().toISOString() }));
    } catch (e) {}
  }

  /* ───────────────────────── 렌더 ───────────────────────── */
  function renderKeepScroll() {
    const y = window.scrollY;
    render();
    window.scrollTo(0, y);
  }

  function render() {
    if (!data) return;
    const v = $('#view');
    if (S.tab === 'home') v.innerHTML = homeHTML();
    else if (S.tab === 'tools') v.innerHTML = toolsHTML();
    else {
      const trip = data.trips.find((t) => t.id === S.tab);
      v.innerHTML = trip ? tripHTML(trip) : '<div class="empty">여행을 찾지 못했어요</div>';
    }
    updateTabs();
    updateAppbar();
    if (S.qr) { /* QR 시트는 별도 유지 */ }
  }

  function updateTabs() {
    $$('#tabbar .tab').forEach((b) => {
      const on = b.dataset.tab === S.tab;
      b.classList.toggle('is-active', on);
      b.setAttribute('aria-current', on ? 'page' : 'false');
    });
  }

  function updateAppbar() {
    const sub = $('#appbar-sub');
    let trip = null;
    if (S.tab === 'jeju' || S.tab === 'fukuoka') trip = (data.trips || []).find((t) => t.id === S.tab);
    if (!trip) trip = nextTrip();
    if (trip) {
      const dd = ddayOf(trip);
      sub.textContent = trip.title + ' ' + dd.text;
    } else {
      sub.textContent = (data.site && data.site.tagline) || '일정·예약·준비물을 한 손에';
    }
  }

  function nextTrip() {
    const today = kstToday();
    const upcoming = (data.trips || []).filter((t) => parseISO(t.end) >= today);
    upcoming.sort((a, b) => parseISO(a.start) - parseISO(b.start));
    return upcoming[0] || (data.trips || [])[0] || null;
  }

  /* ───────────────────────── 홈 ───────────────────────── */
  function homeHTML() {
    const d = data;
    const trips = d.trips || [];
    const bookings = countBookings();
    const todos = countTodos();
    const cl = checklistTotals();
    const budgetTotal = trips.reduce((n, t) => n + parseWon(t.budget && t.budget.total), 0);
    const today = kstToday();
    const upcoming = trips.filter((t) => parseISO(t.end) >= today).length;

    return '' +
      '<section class="hero">' +
        '<div class="hero-media"><img class="hero-img" src="assets/pickle-hero.jpg" alt="책상에 앉아 여행을 정리하는 피클 캐릭터" /></div>' +
        '<div class="hero-body">' +
          '<p class="hero-kicker">ㅍ 피클 여행 비서실</p>' +
          '<h2>다가오는 여행 ' + upcoming + '건 · 확정 예약 ' + bookings + '건</h2>' +
          '<p class="hero-sub">카드를 누르면 준비물·주의사항·지도까지 바로 떠요.</p>' +
          '<div class="hero-dday">' + trips.map((t) => {
            const dd = ddayOf(t);
            return '<span class="dday' + (dd.tone === 'now' ? ' is-now' : '') + '">' + t.emoji + ' ' + esc(t.title.split(' ')[0]) + ' ' + esc(dd.text) + '</span>';
          }).join('') + '</div>' +
        '</div>' +
      '</section>' +

      shortcutsHTML() +
      boardingBannerHTML() +
      liveHeadHTML() +
      '<div class="live-grid">' + weatherCardsHTML() + fxCardHTML() + '</div>' +

      '<section class="sec"><h2>한눈에</h2><span>숫자를 누르면 내역이 열려요</span></section>' +
      '<div class="stats">' +
        statHTML('trips', upcoming + '건', '다가오는 여행', 'is-green', '일정·예약 보기', '🧳') +
        statHTML('bookings', bookings + '건', '확정 예약', 'is-blue', '예약번호 모음', '🎫') +
        statHTML('todos', todos + '건', '남은 할 일', 'is-amber', '할 일 확인', '📌') +
        statHTML('checks', cl.pct + '%', '체크리스트 완료', 'is-coral', cl.done + '/' + cl.total + ' 완료', '✅') +
        '<button class="stat stat-wide" type="button" data-act="stat" data-stat="budget">' +
          '<span class="stat-ico" aria-hidden="true">💰</span>' +
          '<b style="font-size:22px">' + won(budgetTotal) + '</b>' +
          '<span>확정 지출 · 경비와 정산 보기 →</span>' +
        '</button>' +
      '</div>' +

      '<section class="sec"><h2>다음 일정</h2><span>' + esc(kstLabel()) + ' 기준</span></section>' +
      '<div class="next-list">' + nextEventsHTML(3) + '</div>' +

      '<section class="sec"><h2>여행</h2><span>' + trips.length + '건</span></section>' +
      trips.map(tripCardHTML).join('') +

      ((d.alerts || []).length ? '<section class="sec"><h2>예약 알림</h2><span>피클이 챙겨 두는 것들</span></section><section class="card">' + alertsHTML() + '</section>' : '') +

      (d.transit ? '<section class="sec"><h2>이동</h2><span>' + esc(d.transit.label || '') + '</span></section>' + transitHTML() : '') +

      '<p class="footnote">' +
        '피클이 정리한 페이지예요 · ' + esc(d.site.updatedLabel || '') +
        '<br><button class="btn btn-sm btn-soft" type="button" data-act="update-request" style="margin-top:10px">🔄 피클에게 대화 반영 요청</button>' +
        '<br><span id="attrib">' + (d.weather && d.weather.attribution ? mdLink(d.weather.attribution) : '') + '</span>' +
      '</p>';
  }

  function kstLabel() {
    const n = kstNow();
    const wd = ['일', '월', '화', '수', '목', '금', '토'][n.getDay()];
    return (n.getMonth() + 1) + '/' + n.getDate() + ' (' + wd + ')';
  }

  function statHTML(id, big, label, cls, hint, icon) {
    return '<button class="stat ' + cls + '" type="button" data-act="stat" data-stat="' + id + '">' +
      (icon ? '<span class="stat-ico" aria-hidden="true">' + icon + '</span>' : '') +
      '<b>' + esc(big) + '</b><span>' + esc(label) + '</span><i>' + esc(hint) + ' →</i></button>';
  }

  function shortcutsHTML() {
    const items = [
      data.vjw ? ['qr', '📷', '비짓재팬'] : ['checklist', '✅', '체크리스트'],
      ['calc', '🧮', '환율 계산'],
      ['phrases', '💬', '일본어'],
      ['taxi', '🚕', '택시 큰글씨']
    ];
    return '<div class="shortcuts">' + items.map(function (it) {
      return '<button class="shortcut" type="button" data-act="' + it[0] + '">' +
        '<span aria-hidden="true">' + it[1] + '</span>' + it[2] + '</button>';
    }).join('') + '</div>';
  }

  function boardingBannerHTML() {
    const b = data.boardingPass;
    if (!b) return '';
    if (b.iso) {
      const diff = daysBetween(kstToday(), parseISO(b.iso));
      if (diff < 0 || diff > 2) return '';
    }
    return '<button class="bp-banner" type="button" data-act="bp">' +
      '<span class="bp-brand">' + esc(b.airline || '항공') + '</span>' +
      '<span class="bp-main"><b>🎫 탑승권 QR 열기</b><span>' + esc(b.flight) + ' · ' + esc(b.route) + ' · ' + esc(b.depart) + ' 출발</span></span>' +
      '<span class="bp-meta">' + esc(b.seat) + '<br>' + esc(b.gate) + '</span>' +
      '<span class="bp-go" aria-hidden="true">›</span></button>';
  }

  function liveHeadHTML() {
    const stamp = live.status === 'ok' && live.at ? timeLabel() + ' 기준' : (live.status === 'error' ? '저장된 값으로 표시' : '불러오는 중');
    return '<div class="live-head">' +
      '<div><h2>지금 날씨 · 환율</h2>' +
      '<p class="live-updated"><b>자동 반영</b> · ' + esc(stamp) + '</p></div>' +
      '<button class="btn btn-sm btn-soft" type="button" data-act="refresh">🔄 새로고침</button>' +
      '</div>';
  }

  function weatherCardsHTML() {
    const places = (data.weather && data.weather.places) || [];
    const items = (data.weather && data.weather.items) || [];
    return places.map((p) => {
      const lw = (live.wx || []).find((x) => x.id === p.code) || null;
      const fb = items.find((x) => x.code === p.code) || null;
      const trip = (data.trips || []).find((t) => t.id === p.tripId);
      let nowHtml = '';
      if (lw && lw.now) {
        nowHtml = '<div class="wx-now"><span class="wx-emoji" aria-hidden="true">' + lw.now.emoji + '</span>' +
          '<span class="wx-temp">' + lw.now.temp + '°</span>' +
          '<span class="wx-desc">' + esc(lw.now.desc) + '</span></div>' +
          (lw.today ? '<div class="wx-range">최고 ' + lw.today.max + '° · 최저 ' + lw.today.min + '°' +
            (lw.today.rain != null ? ' · 강수확률 최대 ' + lw.today.rain + '%' : '') + '</div>' : '');
      } else if (fb) {
        nowHtml = '<div class="wx-now"><span class="wx-emoji" aria-hidden="true">🌡️</span>' +
          '<span class="wx-desc">' + esc(fb.now || '') + '</span></div>' +
          '<div class="wx-range">' + esc(fb.today || '') + '</div>';
      } else {
        nowHtml = '<div class="wx-range">날씨를 불러오지 못했어요</div>';
      }

      let tripHtml = '';
      if (trip) {
        const rows = (trip.days || []).filter((day) => day.iso && lw && lw.days[day.iso]).slice(0, 4).map((day) => {
          const w = lw.days[day.iso];
          const md = day.iso.slice(5, 7).replace(/^0/, '') + '/' + day.iso.slice(8).replace(/^0/, '');
          return '<span><b>' + md + '</b>' + wmo(w.code)[1] + ' ' + w.max + '°/' + w.min + '°' + (w.rain != null ? ' · ' + w.rain + '%' : '') + '</span>';
        });
        if (rows.length) tripHtml = '<div class="wx-trip">' + rows.join('') + '</div>';
        else if (fb && fb.note) tripHtml = '<p class="wx-note">' + esc(fb.note) + '</p>';
      }

      return '<div class="wx">' +
        '<div class="wx-top"><span class="wx-place">' + esc(p.place) + '</span><span class="wx-when">' + (lw ? '실시간' : '저장값') + '</span></div>' +
        nowHtml + tripHtml +
        '</div>';
    }).join('');
  }

  function fxCardHTML() {
    const rate = fxRatePer100();
    return '<button class="fx-card" type="button" data-act="calc">' +
      '<div class="fx-card-main"><b>100엔 = ' + fmtRate(rate) + '원</b>' +
      '<span>엔화 ↔ 원화 계산기 · ' + esc(fxSourceLabel()) + '</span></div>' +
      '<span class="fx-card-go" aria-hidden="true">›</span></button>';
  }

  function fmtRate(n) {
    if (!n) return '—';
    return Number(n).toLocaleString('ko-KR', { maximumFractionDigits: 2 });
  }

  function nextEventsHTML(limit) {
    const ev = upcomingEvents(limit);
    if (!ev.length) return '<div class="empty">다가오는 일정이 없어요</div>';
    return ev.map((e) => {
      if (e.kind === 'transit') {
        return '<button class="next-item" type="button" data-act="transit">' +
          '<span class="next-when"><b>' + esc(e.md) + '</b><span>' + esc(e.time) + '</span></span>' +
          '<span class="next-main"><strong>' + esc(e.title) + '</strong>' +
          '<span>' + esc(e.tripLabel) + '</span></span>' +
          '<span class="next-go" aria-hidden="true">›</span></button>';
      }
      const day = e.day;
      const md = day.date.split(' ')[0];
      return '<button class="next-item" type="button" data-act="goto-item" data-trip="' + esc(e.trip.id) + '" data-day="' + e.dayIndex + '" data-item="' + e.itemIndex + '">' +
        '<span class="next-when"><b>' + esc(md) + '</b><span>' + esc(String(e.item.time).slice(0, 5)) + '</span></span>' +
        '<span class="next-main"><strong>' + esc(e.item.text) + '</strong>' +
        '<span>' + esc(e.trip.title) + ' · ' + esc(day.title) + '</span></span>' +
        '<span class="next-go" aria-hidden="true">›</span></button>';
    }).join('');
  }

  function upcomingEvents(limit) {
    const today = kstToday();
    const out = [];
    if (data.transit) {
      const tr = data.transit;
      const dt = parseISO(tr.date);
      const tm = parseClock(String(tr.detail || '').match(/\d{2}:\d{2}/) ? String(tr.detail).match(/\d{2}:\d{2}/)[0] : '');
      if (tm) dt.setHours(tm.h, tm.m, 0, 0); else dt.setHours(9, 0, 0, 0);
      out.push({ kind: 'transit', dt: dt, md: (dt.getMonth() + 1) + '/' + dt.getDate(), time: String(tr.detail).match(/\d{2}:\d{2}/) ? String(tr.detail).match(/\d{2}:\d{2}/)[0] : '', title: tr.title, tripLabel: tr.label + ' · ' + tr.status });
    }
    (data.trips || []).forEach((t) => {
      (t.days || []).forEach((day, dayIndex) => {
        if (!day.iso) return;
        const base = parseISO(day.iso);
        (day.items || []).forEach((item, itemIndex) => {
          const tm = parseClock(item.time);
          const dt = new Date(base.getTime());
          if (tm) dt.setHours(tm.h, tm.m, 0, 0); else dt.setHours(23, 59, 0, 0);
          out.push({ kind: 'item', dt: dt, trip: t, day: day, dayIndex: dayIndex, item: item, itemIndex: itemIndex });
        });
      });
    });
    out.sort((a, b) => a.dt - b.dt);
    return out.filter((e) => e.dt >= today).slice(0, limit);
  }

  function tripCardHTML(t) {
    const dd = ddayOf(t);
    const done = checkedCount(t);
    const total = (t.checklist || []).length;
    const pct = total ? Math.round((done / total) * 100) : 0;
    return '<button class="trip-card theme-' + esc(t.theme) + '" type="button" data-act="trip" data-trip="' + esc(t.id) + '">' +
      '<span class="trip-top">' +
        '<span class="trip-name"><span class="emoji" aria-hidden="true">' + t.emoji + '</span>' + esc(t.title) + '</span>' +
        '<span class="dday' + (dd.tone === 'now' ? ' is-now' : '') + '">' + esc(dd.text) + '</span>' +
      '</span>' +
      '<p class="trip-dates">' + esc(t.dates) + ' · ' + esc(t.subtitle) + '</p>' +
      '<span class="trip-chips">' + (t.chips || []).map((c) => '<span class="chip">' + esc(c) + '</span>').join('') + '</span>' +
      '<span class="progress"><i style="width:' + pct + '%"></i></span>' +
      '<span class="trip-foot"><span class="trip-meta"><b>' + (t.days || []).length + '일</b> · 예약 ' + (t.bookings || []).length + '건 · 준비 ' + done + '/' + total + '</span>' +
      '<span class="trip-go">여행 가이드 ›</span></span>' +
      '</button>';
  }

  function alertsHTML() {
    const today = kstToday();
    return (data.alerts || []).map((a) => {
      const dt = parseISO(a.date);
      const md = (dt.getMonth() + 1) + '/' + dt.getDate();
      const wd = ['일', '월', '화', '수', '목', '금', '토'][dt.getDay()];
      const past = dt < today;
      return '<div class="alert-row"' + (past ? ' style="opacity:.55"' : '') + '>' +
        '<div class="alert-when"><b>' + md + ' (' + wd + ')</b><span>' + esc(a.time) + '</span></div>' +
        '<div class="alert-main"><strong>' + esc(a.title) + '</strong><p>' + esc(a.detail) + '</p></div>' +
        '</div>';
    }).join('');
  }

  function transitHTML() {
    const t = data.transit;
    const dt = parseISO(t.date);
    const md = (dt.getMonth() + 1) + '/' + dt.getDate();
    const wd = ['일', '월', '화', '수', '목', '금', '토'][dt.getDay()];
    const left = daysBetween(kstToday(), dt);
    const leftLabel = left > 0 ? 'D-' + left : left === 0 ? '오늘' : '지남';
    return '<div class="card"><div class="transit">' +
      '<div class="transit-date">' + md + '<br>(' + wd + ')<br>' + leftLabel + '</div>' +
      '<div class="transit-main"><strong>' + esc(t.title) + '</strong>' +
      '<p class="transit-detail">' + esc(t.detail) + '</p>' +
      '<p class="transit-note">' + esc(t.note) + '</p></div>' +
      '</div></div>';
  }

  /* ───────────────────────── 여행 화면 ───────────────────────── */
  function tripHTML(t) {
    const dd = ddayOf(t);
    const seg = S.seg[t.id] || 'days';
    const done = checkedCount(t);
    const total = (t.checklist || []).length;
    const pct = total ? Math.round((done / total) * 100) : 0;
    const nx = upcomingEvents(40).filter(function (e) { return e.trip && e.trip.id === t.id; })[0];
    return '' +
      '<section class="trip-hero theme-' + esc(t.theme) + '">' +
        '<div class="trip-hero-top">' +
          '<h2>' + t.emoji + ' ' + esc(t.title) + '</h2>' +
          '<span class="dday' + (dd.tone === 'now' ? ' is-now' : '') + '">' + esc(dd.text) + '</span>' +
        '</div>' +
        '<p class="trip-hero-sub">' + esc(t.dates) + ' · ' + esc(t.subtitle) + '</p>' +
        '<div class="trip-chips">' + (t.chips || []).map((c) => '<span class="chip">' + esc(c) + '</span>').join('') + '</div>' +
        (nx ? '<button class="trip-hero-next" type="button" data-act="goto-item" data-trip="' + esc(t.id) + '" data-day="' + nx.dayIndex + '" data-item="' + nx.itemIndex + '">⏱ 다음 · ' + esc(nx.day.date.split(' ')[0]) + ' ' + esc(String(nx.item.time).slice(0, 5)) + ' ' + esc(nx.item.text.split(' · ')[0]) + '</button>' : '') +
        '<div class="trip-hero-foot"><span class="progress"><i style="width:' + pct + '%"></i></span>' +
        '<span class="trip-hero-prep">준비 <b>' + done + '/' + total + '</b></span></div>' +
      '</section>' +

      '<div class="quick-row">' + quickActions(t) + '</div>' +

      '<div class="segment" role="tablist">' +
        segBtn(t.id, 'days', '일정', seg) +
        segBtn(t.id, 'book', '예약·상품', seg) +
        segBtn(t.id, 'prep', '준비물', seg) +
        segBtn(t.id, 'money', '경비', seg) +
      '</div>' +

      (seg === 'days' ? daysSection(t) : seg === 'book' ? bookSection(t) : seg === 'prep' ? prepSection(t) : moneySection(t));
  }

  function segBtn(tripId, id, label, on) {
    return '<button class="seg' + (on === id ? ' is-on' : '') + '" type="button" role="tab" aria-selected="' + (on === id) + '" data-act="seg" data-trip="' + esc(tripId) + '" data-seg="' + id + '">' + label + '</button>';
  }

  function quickActions(t) {
    const out = [];
    if (t.id === 'jeju' && data.boardingPass) out.push('<button class="btn btn-sm btn-primary" type="button" data-act="bp">🎫 탑승권 QR</button>');
    if (t.id === 'fukuoka' && data.vjw) out.push('<button class="btn btn-sm btn-primary" type="button" data-act="qr">📷 비짓재팬 QR</button>');
    (t.cards || []).forEach((c) => out.push('<button class="btn btn-sm" type="button" data-act="card" data-card="' + esc(c.id) + '" data-trip="' + esc(t.id) + '">' + c.emoji + ' ' + esc(c.short || shortTitle(c.title)) + '</button>'));
    return out.join('');
  }

  function shortTitle(s) {
    return String(s).split(' · ')[0].replace(/^\[[^\]]+\]\s*/, '');
  }

  function daysSection(t) {
    const slots = (data.freeSlots || []).filter((s) => s.tripId === t.id);
    let open = S.openDay[t.id];
    if (open === undefined) {
      open = defaultDayIndex(t);
      S.openDay[t.id] = open;
    }
    const days = (t.days || []).map((day, di) => {
      const isOpen = open === di;
      const body = isOpen ? '<div class="day-body">' + itemsHTML(t, day, di) + '</div>' : '';
      const dateParts = String(day.date).split(' ');
      const daySlots = slots.filter((s) => String(s.date).split(' ')[0] === dateParts[0]);
      const slotHtml = isOpen ? daySlots.map((s) => slotHTML(s, t)).join('') : '';
      const isToday = day.iso && day.iso === isoToday();
      return '<div class="day' + (isOpen ? ' is-open' : '') + '">' +
        '<button class="day-head" type="button" data-act="toggle-day" data-trip="' + esc(t.id) + '" data-day="' + di + '" aria-expanded="' + isOpen + '">' +
          '<span class="day-date">' + esc(dateParts[0]) + '<span>' + esc(dateParts[1] || '') + '</span></span>' +
          '<span class="day-title">' + (isToday ? '<span class="day-today">오늘</span>' : '') + esc(day.title) + '<span>' + (day.items || []).length + '개 일정</span></span>' +
          dayWxChip(t, day) +
          '<span class="day-chev" aria-hidden="true">⌄</span>' +
        '</button>' + body + slotHtml + '</div>';
    }).join('');

    return '<div style="margin-top:12px">' + days + '</div>' +
      '<p class="footnote">일정을 누르면 준비물·주의사항·지도가 펼쳐져요. 💡 카드에서 고르면 피클에게 확정을 요청할 수 있어요.</p>';
  }

  function defaultDayIndex(t) {
    const today = kstToday();
    const days = t.days || [];
    for (let i = 0; i < days.length; i++) {
      if (days[i].iso && parseISO(days[i].iso) >= today) return i;
    }
    return 0;
  }

  function isoToday() {
    const n = kstNow();
    return n.getFullYear() + '-' + String(n.getMonth() + 1).padStart(2, '0') + '-' + String(n.getDate()).padStart(2, '0');
  }

  function dayWxChip(t, day) {
    const places = (data.weather && data.weather.places) || [];
    const pl = places.filter(function (p) { return p.tripId === t.id; })[0];
    const lw = pl && (live.wx || []).filter(function (x) { return x.id === pl.code; })[0];
    if (!lw || !day.iso || !lw.days[day.iso]) return '';
    const w = lw.days[day.iso];
    return '<span class="day-wx" aria-label="예보">' + wmo(w.code)[1] + ' ' + w.max + '°/' + w.min + '°</span>';
  }

  function itemsHTML(t, day, di) {
    return (day.items || []).map((it, ii) => {
      const key = t.id + ':' + di + ':' + ii;
      const on = !!S.openItem[key];
      const place = it.place ? placeOf(t, it.place) : null;
      return '<div class="item-wrap">' +
        '<button class="item" type="button" data-act="toggle-item" data-key="' + esc(key) + '" aria-expanded="' + on + '">' +
          '<span class="item-time">' + esc(it.time) + '</span>' +
          '<span class="item-main"><span class="item-text">' + esc(it.text) + '</span>' +
            '<span class="item-sub"><span class="tag ' + (TAG_CLASS[it.tag] || '') + '">' + (TAG_EMOJI[it.tag] || '•') + ' ' + esc(tagName(it.tag)) + '</span>' +
              (place ? '<span class="tag">📍 ' + esc(place.name) + '</span>' : '') +
            '</span>' +
          '</span>' +
          '<span class="item-chev" aria-hidden="true">⌄</span>' +
        '</button>' +
        (on ? '<div class="guide">' + guideHTML(t, it, place) + '</div>' : '') +
        '</div>';
    }).join('');
  }

  function tagName(tag) {
    return ({ flight: '항공', stay: '숙소', car: '차량', hike: '산행', clinic: '진료', tour: '투어', meeting: '학회', food: '식사', memo: '메모', move: '이동' })[tag] || '일정';
  }

  function guideHTML(t, it, place) {
    const d = it.detail || {};
    let h = '';
    if (d.lead) h += '<p class="guide-lead">' + esc(d.lead) + '</p>';
    if (d.move || d.pay) {
      h += '<div class="guide-meta">' +
        (d.move ? '<span>🕒 ' + esc(d.move) + '</span>' : '') +
        (d.pay ? '<span>💳 ' + esc(d.pay) + '</span>' : '') +
        '</div>';
    }
    if (d.prep && d.prep.length) h += '<h4>🎒 준비물</h4><ul>' + d.prep.map((x) => '<li>' + esc(x) + '</li>').join('') + '</ul>';
    if (d.warn && d.warn.length) h += '<h4 class="warn">⚠️ 주의</h4><ul>' + d.warn.map((x) => '<li>' + esc(x) + '</li>').join('') + '</ul>';
    if (d.tips && d.tips.length) h += '<h4>💡 팁</h4><ul>' + d.tips.map((x) => '<li>' + esc(x) + '</li>').join('') + '</ul>';

    const acts = [];
    if (d.bp && data.boardingPass) acts.push('<button class="btn btn-sm btn-primary" type="button" data-act="bp">🎫 탑승권 QR 열기</button>');
    if (place) acts.push('<a class="btn btn-sm" href="' + esc(mapHref(place)) + '" target="_blank" rel="noopener">📍 지도</a>');
    if (place && place.taxi) acts.push('<button class="btn btn-sm" type="button" data-act="taxi" data-place="' + esc(place.id) + '">🚕 큰 글씨</button>');
    if (d.card) acts.push('<button class="btn btn-sm btn-soft" type="button" data-act="card" data-card="' + esc(d.card) + '" data-trip="' + esc(t.id) + '">📋 상품 정보</button>');
    (d.codes || []).forEach((c) => acts.push('<button class="btn btn-sm" type="button" data-act="copy" data-copy="' + esc(c) + '">📋 ' + esc(c) + ' 복사</button>'));
    if (acts.length) h += '<div class="guide-actions">' + acts.join('') + '</div>';
    if (!h) h = '<p class="guide-lead">이 일정은 아직 세부 안내가 없어요. 피클에게 물어보면 정리해 드려요.</p>';
    return h;
  }

  function slotHTML(slot, trip) {
    const pickId = S.slotPick[slot.id] || ((slot.options || []).find((o) => o.pick) || {}).id || ((slot.options || [])[0] || {}).id;
    const chosen = (slot.options || []).find((o) => o.id === pickId) || null;
    return '<section class="slot" aria-label="비어있는 시간 추천">' +
      '<p class="slot-kicker">💡 비어있는 시간 · 추천 코스</p>' +
      '<h3>' + esc(slot.title) + '</h3>' +
      '<p class="slot-lead">' + esc(slot.lead) + '</p>' +
      '<div class="slot-opts">' + (slot.options || []).map((o) =>
        '<button class="slot-opt' + (o.id === pickId ? ' is-on' : '') + '" type="button" data-act="slot-opt" data-slot="' + esc(slot.id) + '" data-opt="' + esc(o.id) + '">' +
          '<span class="slot-radio" aria-hidden="true"></span>' +
          '<span><b>' + esc(o.name) + (o.pick ? '<span class="slot-pick">추천</span>' : '') + '</b>' +
          '<p>' + esc(o.desc) + '</p><small>' + esc(o.meta || '') + '</small></span>' +
        '</button>').join('') + '</div>' +
      '<div class="slot-cta">' +
        '<button class="btn btn-primary btn-block" type="button" data-act="slot-confirm" data-slot="' + esc(slot.id) + '">' +
          (chosen ? '‘' + esc(chosen.name) + '’로 피클에게 확정 요청' : '피클에게 확정 요청') + '</button>' +
        '<p class="slot-hint">문구가 복사되면 피클 채팅에 붙여넣어 주세요.</p>' +
      '</div></section>';
  }

  function shortOpt(s) {
    return String(s).length > 14 ? String(s).slice(0, 14) + '…' : String(s);
  }

  function placesHTML(t) {
    return '<div class="card">' + (t.places || []).map((p) => '<div class="place"><div class="place-head"><b>' + esc(p.name) + '</b>' +
      (p.taxi ? '<button class="btn btn-sm" type="button" data-act="taxi" data-place="' + esc(p.id) + '">🚕 큰 글씨</button>' : '') + '</div>' +
      (p.note ? '<p class="place-note">' + esc(p.note) + '</p>' : '') +
      '<p class="place-addr">' + esc(p.addr || '') + (p.addrKo ? '<br>' + esc(p.addrKo) : '') + (p.tel ? '<br>☎ ' + esc(p.tel) : '') + '</p>' +
      '<div class="place-actions"><a class="btn btn-sm" href="' + esc(mapHref(p)) + '" target="_blank" rel="noopener">📍 지도 열기</a></div></div>').join('') + '</div>';
  }

  function bookSection(t) {
    const bookings = (t.bookings || []).map((b) => {
      const codes = String(b.code || '').split('·').map((s) => s.trim()).filter(Boolean);
      const p = b.place ? placeOf(t, b.place) : null;
      return '<div class="booking">' +
        '<div class="booking-head"><b>' + esc(b.title) + '</b><span class="tag">' + esc(b.type) + '</span></div>' +
        '<ul>' + (b.rows || []).map((r) => '<li>' + esc(r) + '</li>').join('') + '</ul>' +
        (codes.length ? '<div class="codes">' + codes.map((c) => codeBtn(c)).join('') + '</div>' : '') +
        (p ? '<div class="codes"><a class="btn btn-sm" href="' + esc(mapHref(p)) + '" target="_blank" rel="noopener">📍 ' + esc(p.name) + '</a></div>' : '') +
        (b.note ? '<p class="note">' + esc(b.note) + '</p>' : '') +
        '</div>';
    }).join('');

    const cards = (t.cards || []).map((c) => productCardHTML(t, c)).join('');

    const wish = (t.wishlist || []).length ? '<section class="sec"><h2>가고 싶은 곳</h2><span>피클 메모</span></section>' +
      '<div class="card">' + t.wishlist.map((w) => '<div class="wish"><span class="wish-emoji">' + w.emoji + '</span><div><b>' + esc(w.name) + '</b><p>' + esc(w.note) + '</p>' +
        (w.map ? '<div class="codes" style="margin-top:6px"><a class="btn btn-sm" href="https://maps.google.com/?q=' + encodeURIComponent(w.map) + '" target="_blank" rel="noopener">📍 지도</a></div>' : '') +
        '</div></div>').join('') + '</div>' : '';

    return '<div style="margin-top:12px">' +
      (cards ? '<section class="sec" style="margin-top:6px"><h2>예약 상품</h2><span>누르면 상세</span></section>' + cards : '') +
      '<section class="sec"><h2>예약 ' + (t.bookings || []).length + '건</h2><span>번호를 누르면 복사돼요</span></section>' +
      bookings +
      (wish ? wish : '') +
      ((t.bucket || []).length ? '<section class="sec"><h2>먹고 싶은 것</h2><span>해보면 체크</span></section><div class="check-card">' +
        t.bucket.map((b) => checkHTML(t.id, b)).join('') + '</div>' : '') +
      '<section class="sec"><h2>장소</h2><span>지도 · 택시 큰 글씨</span></section>' + placesHTML(t) +
      '</div>';
  }

  function codeBtn(code) {
    return '<button class="code" type="button" data-act="copy" data-copy="' + esc(code) + '" aria-label="' + esc(code) + ' 복사">' +
      '<span>' + esc(code) + '</span><i>복사</i></button>';
  }

  function productCardHTML(t, c) {
    return '<div class="pcard">' +
      '<div class="pcard-top"><span class="pcard-emoji" aria-hidden="true">' + c.emoji + '</span>' +
      '<div class="pcard-title"><b>' + esc(c.title) + '</b><span>' + esc(c.sub || '') + '</span></div>' +
      '<span class="tag">' + esc(c.badge || '') + '</span></div>' +
      '<dl class="kv">' + (c.rows || []).map((r) => '<div class="kv-row"><dt>' + esc(r.k) + '</dt><dd>' + esc(r.v) + '</dd></div>').join('') + '</dl>' +
      (c.note ? '<p class="note" style="font-size:13.5px;color:var(--muted);margin:10px 0 0;line-height:1.5">' + esc(c.note) + '</p>' : '') +
      '<div class="codes">' +
        '<button class="btn btn-sm btn-soft" type="button" data-act="card" data-card="' + esc(c.id) + '" data-trip="' + esc(t.id) + '">상세 보기</button>' +
        (c.mapPlace ? '<a class="btn btn-sm" href="' + esc(mapHref(placeOf(t, c.mapPlace))) + '" target="_blank" rel="noopener">📍 지도</a>' : '') +
      '</div></div>';
  }

  function prepSection(t) {
    const done = checkedCount(t);
    const total = (t.checklist || []).length;
    const pct = total ? Math.round((done / total) * 100) : 0;
    return '<div style="margin-top:12px">' +
      '<div class="check-card"><div class="check-head"><b>' + esc(t.title) + ' 준비물</b><span id="prep-count">' + done + '/' + total + '</span></div>' +
        '<div class="check-bar"><i id="prep-bar" style="width:' + pct + '%"></i></div>' +
        '<div>' + (t.checklist || []).map((c) => checkHTML(t.id, c)).join('') + '</div>' +
      '</div>' +
      ((t.todos || []).length ? '<section class="sec"><h2>남은 할 일</h2><span>' + t.todos.length + '건</span></section><div class="card">' +
        t.todos.map((x) => '<div class="todo"><span class="todo-dot"></span><div><b>' + esc(x.text) + '</b><p>' + esc(x.detail) + '</p></div></div>').join('') + '</div>' : '') +
      (t.emergency ? '<section class="sec"><h2>긴급 연락</h2><span>현지</span></section><div class="card">' +
        t.emergency.map((e) => '<div class="budget-row"><span>' + esc(e.label) + '</span><span>' + esc(e.value) + '</span></div>').join('') + '</div>' : '') +
      '<section class="sec"><h2>공용 준비물</h2><span>두 여행 공통</span></section>' +
      '<div class="check-card">' + ((data.tools && data.tools.checklists) || []).map((c) => checkHTML('shared', c, c.cat)).join('') + '</div>' +
      '</div>';
  }

  function checkHTML(tripId, c, cat) {
    const on = isChecked(tripId, c.id);
    const label = c.text || c.name || '';
    const sub = cat || c.note || '';
    return '<label class="check"><input type="checkbox" data-check="' + esc(tripId) + '|' + esc(c.id) + '"' + (on ? ' checked' : '') + ' />' +
      '<span class="box" aria-hidden="true"></span>' +
      '<span class="txt">' + esc(label) + (sub ? '<span class="cat">' + esc(sub) + '</span>' : '') + '</span></label>';
  }

  function moneySection(t) {
    const b = t.budget || {};
    const s = t.settlement || null;
    return '<div style="margin-top:12px">' +
      '<div class="card">' +
        '<div class="budget-total"><span>확정 지출</span><b>' + esc(b.total || '—') + '</b></div>' +
        (b.rows || []).map((r) => '<div class="budget-row"><span>' + esc(r.label) + '</span><span>' + esc(r.value) + '</span></div>').join('') +
        (b.note ? '<p class="budget-note">' + esc(b.note) + '</p>' : '') +
      '</div>' +
      (s ? '<section class="sec"><h2>정산</h2><span>지원·청구</span></section><div class="card">' +
        s.rows.map((r) => '<div class="budget-row"><span>' + esc(r.label) + '</span><span>' + esc(r.value) + '</span></div>').join('') +
        '<p class="budget-note">' + esc(s.note) + '</p></div>' : '') +
      '</div>';
  }

  /* ───────────────────────── 도구함 ───────────────────────── */
  function toolsHTML() {
    return '' +
      '<section class="sec" style="margin-top:10px"><h2>엔화 계산기</h2><span>' + esc(fxSourceLabel()) + '</span></section>' +
      calcHTML() +
      '<section class="sec" id="phrases-sec"><h2>상황별 일본어</h2><span>누르면 큰 글씨</span></section>' +
      phrasesHTML() +
      '<section class="sec"><h2>도구</h2><span>여행 중 필요한 것</span></section>' +
      (data.boardingPass ? toolRow('🎫', '탑승권 QR', (data.boardingPass.flight || '') + ' · ' + (data.boardingPass.route || '') + ' · ' + (data.boardingPass.depart || '') + ' 출발', 'bp') : '') +
      toolRow('📋', '예약번호 모음', countBookings() + '건 · 눌러서 복사', 'bookings') +
      toolRow('🚕', '택시 · 큰 글씨', '주소를 기사님께 화면으로', 'taxi') +
      toolRow('✅', '체크리스트', '두 여행 + 공용 준비물', 'checklist') +
      toolRow('💰', '경비 · 정산', '확정 지출과 청구', 'budget') +
      (data.vjw ? toolRow('📷', '비짓재팬 QR', '3인 QR · 밝게 크게 보기', 'qr') : '') +
      toolRow('📍', '지도 · 장소', '숙소·공항·병원 바로 열기', 'places') +
      toolRow('📲', '폰에 앱처럼 담기', '홈 화면에 추가하는 방법', 'install') +
      toolRow('🔄', '피클에게 대화 반영 요청', '아침 8시 자동 반영 + 수동 요청', 'update') +
      '<p class="footnote">날씨·환율은 앱을 열 때마다 자동으로 받아 와요. 일정·예약 변경은 매일 아침 8시에 한 번에 반영돼요.</p>';
  }

  function toolRow(icon, title, sub, act) {
    return '<button class="tool" type="button" data-act="tool" data-tool="' + act + '">' +
      '<span class="tool-ico" aria-hidden="true">' + icon + '</span>' +
      '<span class="tool-main"><b>' + esc(title) + '</b><span>' + esc(sub) + '</span></span>' +
      '<span class="tool-go" aria-hidden="true">›</span></button>';
  }

  function calcHTML() {
    const rate = fxRatePer100();
    return '<div class="card"><div class="calc">' +
      '<div class="calc-field"><span class="calc-cur">¥</span>' +
        '<input class="calc-jpy" type="text" inputmode="numeric" autocomplete="off" placeholder="0" aria-label="엔화 금액" value="' + esc(S.calc.jpy) + '" />' +
      '</div>' +
      '<div class="calc-field"><span class="calc-cur">₩</span>' +
        '<input class="calc-krw" type="text" inputmode="numeric" autocomplete="off" placeholder="0" aria-label="원화 금액" value="' + esc(S.calc.krw) + '" />' +
      '</div>' +
      '<p class="calc-note">1엔 = ' + (rate ? fmtRate(rate / 100) : '—') + '원 · 100엔 = ' + fmtRate(rate) + '원<br>' + esc(fxSourceLabel()) + '</p>' +
      '<div class="calc-chips">' + [1000, 3000, 5000, 10000, 30000].map((n) => '<button class="btn btn-sm" type="button" data-act="calc-chip" data-jpy="' + n + '">' + n.toLocaleString('ko-KR') + '엔</button>').join('') + '</div>' +
      '<div class="row-actions"><button class="btn btn-sm" type="button" data-act="rate-edit">환율 직접 수정</button>' +
      (getSavedRate() ? '<button class="btn btn-sm" type="button" data-act="rate-reset">실시간 환율로</button>' : '') + '</div>' +
      '</div></div>';
  }

  function calcSync(source, scope) {
    const rate = fxRatePer100();
    const box = scope ? scope.closest('.calc') : document.querySelector('.calc');
    if (!box || !rate) return;
    const jpyEl = box.querySelector('.calc-jpy');
    const krwEl = box.querySelector('.calc-krw');
    if (!jpyEl || !krwEl) return;
    if (source === 'jpy') {
      const jpy = Number(String(jpyEl.value).replace(/[^\d]/g, '')) || 0;
      S.calc.jpy = jpy ? jpy.toLocaleString('ko-KR') : '';
      S.calc.krw = jpy ? Math.round(jpy * rate / 100).toLocaleString('ko-KR') : '';
      krwEl.value = S.calc.krw;
    } else {
      const krw = Number(String(krwEl.value).replace(/[^\d]/g, '')) || 0;
      S.calc.krw = krw ? krw.toLocaleString('ko-KR') : '';
      S.calc.jpy = krw ? Math.round(krw * 100 / rate).toLocaleString('ko-KR') : '';
      jpyEl.value = S.calc.jpy;
    }
  }

  function phrasesHTML() {
    const cats = (data.tools && data.tools.phraseCats) || [];
    const list = (data.tools && data.tools.phrases) || [];
    const cat = S.phraseCat || 'all';
    const shown = cat === 'all' ? list : list.filter((p) => p.cat === cat);
    return '<div class="phr-cats">' + cats.map((c) =>
      '<button class="phr-cat' + (c.id === cat ? ' is-on' : '') + '" type="button" data-act="phrase-cat" data-cat="' + esc(c.id) + '">' + esc(c.label) + '</button>').join('') +
      '</div>' +
      shown.map((p) => '<button class="phr" type="button" data-act="phrase" data-phrase="' + esc(p.id) + '">' +
        '<span class="phr-main"><span class="phr-jp">' + esc(p.jp) + '</span>' +
        '<span class="phr-reading">' + esc(p.reading) + '</span>' +
        '<span class="phr-ko">' + esc(p.ko) + '</span></span>' +
        '<span class="phr-go">크게</span></button>').join('');
  }

  /* ───────────────────────── 시트 내용 ───────────────────────── */
  function openStatSheet(id) {
    if (id === 'trips') {
      return openSheet('다가오는 여행', '누르면 여행 가이드로 이동해요', (data.trips || []).map((t) => {
        const dd = ddayOf(t);
        return '<div class="booking">' +
          '<div class="booking-head"><b>' + t.emoji + ' ' + esc(t.title) + '</b><span class="tag">' + esc(dd.text) + '</span></div>' +
          '<ul><li>' + esc(t.dates) + '</li><li>' + esc(t.subtitle) + '</li><li>예약 ' + (t.bookings || []).length + '건 · 체크리스트 ' + checkedCount(t) + '/' + (t.checklist || []).length + '</li></ul>' +
          '<div class="codes"><button class="btn btn-sm btn-soft" type="button" data-act="trip" data-trip="' + esc(t.id) + '">여행 가이드 열기</button></div>' +
          '</div>';
      }).join(''));
    }
    if (id === 'bookings') {
      return openBookingsSheet();
    }
    if (id === 'todos') {
      const html = (data.trips || []).map((t) => {
        if (!(t.todos || []).length) return '';
        return '<section class="sec" style="margin-top:8px"><h2>' + t.emoji + ' ' + esc(t.title) + '</h2><span>' + t.todos.length + '건</span></section>' +
          '<div class="card">' + t.todos.map((x) => '<div class="todo"><span class="todo-dot"></span><div><b>' + esc(x.text) + '</b><p>' + esc(x.detail) + '</p></div></div>').join('') + '</div>';
      }).join('');
      return openSheet('남은 할 일', '피클이 대화에서 모은 것들이에요', html || '<div class="empty">남은 할 일이 없어요</div>');
    }
    if (id === 'checks') {
      return openChecklistSheet(null);
    }
    if (id === 'budget') {
      const html = (data.trips || []).map((t) => {
        const b = t.budget || {};
        const s = t.settlement;
        return '<section class="sec" style="margin-top:8px"><h2>' + t.emoji + ' ' + esc(t.title) + '</h2><span>' + esc(b.total || '') + '</span></section>' +
          '<div class="card">' + (b.rows || []).map((r) => '<div class="budget-row"><span>' + esc(r.label) + '</span><span>' + esc(r.value) + '</span></div>').join('') +
          (b.note ? '<p class="budget-note">' + esc(b.note) + '</p>' : '') +
          (s ? '<div class="budget-total" style="margin-top:12px"><span>정산</span><b>' + esc(s.rows[0] ? s.rows[0].value : '') + '</b></div>' +
            s.rows.slice(1).map((r) => '<div class="budget-row"><span>' + esc(r.label) + '</span><span>' + esc(r.value) + '</span></div>').join('') +
            '<p class="budget-note">' + esc(s.note) + '</p>' : '') +
          '</div>';
      }).join('');
      return openSheet('경비 · 정산', '확정 지출과 지원·청구 내역', html);
    }
  }

  function openBookingsSheet() {
    const html = (data.trips || []).map((t) => {
      return '<section class="sec" style="margin-top:8px"><h2>' + t.emoji + ' ' + esc(t.title) + '</h2><span>' + (t.bookings || []).length + '건</span></section>' +
        (t.bookings || []).map((b) => {
          const codes = String(b.code || '').split('·').map((s) => s.trim()).filter(Boolean);
          const p = b.place ? placeOf(t, b.place) : null;
          return '<div class="booking"><div class="booking-head"><b>' + esc(b.title) + '</b><span class="tag">' + esc(b.type) + '</span></div>' +
            '<ul>' + (b.rows || []).map((r) => '<li>' + esc(r) + '</li>').join('') + '</ul>' +
            (codes.length ? '<div class="codes">' + codes.map(codeBtn).join('') + '</div>' : '') +
            (p ? '<div class="codes"><a class="btn btn-sm" href="' + esc(mapHref(p)) + '" target="_blank" rel="noopener">📍 지도</a></div>' : '') +
            '</div>';
        }).join('');
    }).join('');
    return openSheet('예약번호 모음', '번호를 누르면 바로 복사돼요', html);
  }

  function openChecklistSheet(tripId) {
    const trips = tripId ? (data.trips || []).filter((t) => t.id === tripId) : (data.trips || []);
    const html = trips.map((t) => {
      const done = checkedCount(t);
      const total = (t.checklist || []).length;
      const pct = total ? Math.round((done / total) * 100) : 0;
      return '<div class="check-card"><div class="check-head"><b>' + t.emoji + ' ' + esc(t.title) + '</b><span data-count="' + esc(t.id) + '">' + done + '/' + total + '</span></div>' +
        '<div class="check-bar"><i data-bar="' + esc(t.id) + '" style="width:' + pct + '%"></i></div>' +
        (t.checklist || []).map((c) => checkHTML(t.id, c)).join('') + '</div>';
    }).join('');
    const shared = '<section class="sec"><h2>공용 준비물</h2><span>두 여행 공통</span></section><div class="check-card">' +
      ((data.tools && data.tools.checklists) || []).map((c) => checkHTML('shared', c, c.cat)).join('') + '</div>';
    return openSheet('체크리스트', '여행별 준비물과 공용 준비물', html + shared);
  }

  function openTaxiSheet() {
    const all = [];
    (data.trips || []).forEach((t) => (t.places || []).forEach((p) => { if (p.taxi) all.push({ trip: t, place: p }); }));
    const html = all.map((x) => '<button class="tool" type="button" data-act="taxi" data-place="' + esc(x.place.id) + '">' +
      '<span class="tool-ico" aria-hidden="true">🚕</span>' +
      '<span class="tool-main"><b>' + esc(x.place.name) + '</b><span>' + esc(x.trip.emoji + ' ' + x.trip.title) + '</span></span>' +
      '<span class="tool-go" aria-hidden="true">›</span></button>').join('');
    return openSheet('택시 · 큰 글씨', '기사님께 화면을 보여 주세요', html || '<div class="empty">등록된 장소가 없어요</div>');
  }

  function openPlacesSheet(tripId) {
    const trips = tripId ? (data.trips || []).filter((t) => t.id === tripId) : (data.trips || []);
    const html = trips.map((t) => '<section class="sec" style="margin-top:8px"><h2>' + t.emoji + ' ' + esc(t.title) + '</h2></section>' + placesHTML(t)).join('');
    return openSheet('지도 · 장소', '숙소·공항·병원을 바로 열어요', html);
  }

  function openCardSheet(tripId, cardId) {
    const t = (data.trips || []).find((x) => x.id === tripId);
    if (!t) return;
    const c = (t.cards || []).find((x) => x.id === cardId);
    if (!c) return;
    const p = c.mapPlace ? placeOf(t, c.mapPlace) : null;
    const html = '<div class="pcard" style="border:0;box-shadow:none;padding:0;background:transparent">' +
      ((c.lists || []).length ? (c.lists || []).map((l) => '<h4 style="margin:14px 0 6px;font-size:15px">' + esc(l.title) + '</h4><ul style="margin:0;padding-left:20px">' +
        l.items.map((x) => '<li style="font-size:15px;color:var(--ink-2);line-height:1.5;margin:3px 0">' + esc(x) + '</li>').join('') + '</ul>').join('') : '') +
      '<dl class="kv">' + (c.rows || []).map((r) => '<div class="kv-row"><dt>' + esc(r.k) + '</dt><dd>' + esc(r.v) + '</dd></div>').join('') + '</dl>' +
      (c.note ? '<p class="note" style="font-size:13.5px;color:var(--muted);margin:12px 0 0;line-height:1.5">' + esc(c.note) + '</p>' : '') +
      ((c.codes || []).length ? '<div class="codes">' + c.codes.map(codeBtn).join('') + '</div>' : '') +
      (p ? '<div class="codes"><a class="btn" href="' + esc(mapHref(p)) + '" target="_blank" rel="noopener">📍 ' + esc(p.name) + ' 지도</a>' +
        (p.taxi ? '<button class="btn" type="button" data-act="taxi" data-place="' + esc(p.id) + '">🚕 큰 글씨</button>' : '') + '</div>' : '') +
      '</div>';
    openSheet(c.title, c.sub, html);
  }

  function openQRSheet(personId) {
    const v = data.vjw;
    if (!v) return;
    const people = v.people || [];
    S.qr = personId || S.qr || (people[0] && people[0].id);
    const p = people.find((x) => x.id === S.qr) || people[0];
    const html = '<div class="qr-tabs">' + people.map((x) =>
      '<button class="qr-tab' + (x.id === p.id ? ' is-on' : '') + '" type="button" data-act="qr-person" data-person="' + esc(x.id) + '">' +
      esc(x.ko) + '<small>' + esc(x.rel) + '</small></button>').join('') + '</div>' +
      '<div class="qr-figure"><img class="qr-img" src="' + p.qr + '" alt="' + esc(p.en) + ' 비짓재팬 QR" />' +
      '<p class="qr-caption"><b>' + esc(p.en) + '</b></p></div>' +
      '<div class="codes" style="margin-top:12px">' +
        '<button class="btn btn-primary btn-block" type="button" data-act="qr-full" data-person="' + esc(p.id) + '">🔆 밝게 크게 보기</button>' +
      '</div>' +
      '<p class="qr-note">' + esc(v.note) + '</p>' +
      '<p class="qr-note">항공 ' + esc(v.flight) + ' · 숙소 ' + esc(v.hotel) + ' · ' + esc(v.issued) + '</p>' +
      '<p class="qr-note">밝게 보기는 화면을 흰색으로 바꾸고 화면 꺼짐을 막아요. 폰 밝기도 함께 올려 주세요.</p>';
    openSheet(v.title, v.sub, html, () => openQRSheet(S.qr));
  }

  function openBoardPassSheet() {
    const b = data.boardingPass;
    if (!b) return;
    const rows = [
      ['항공편', b.flight + ' · ' + b.route],
      ['날짜', b.date],
      ['출발', b.depart + ' · 탑승 ' + b.board + ' (10분 전 마감)'],
      ['좌석', b.seat + ' · ' + b.cls],
      ['탑승구', b.gate],
      ['예약', b.booking + ' · ' + b.baggage]
    ];
    const html = '<div class="qr-figure"><img class="qr-img" src="' + b.qr + '" alt="' + esc(b.flight) + ' 탑승권 바코드" />' +
      '<p class="qr-caption"><b>' + esc(b.name) + '</b> · ' + esc(b.flight) + ' 청주 → 제주</p></div>' +
      '<div class="codes" style="margin-top:12px">' +
        '<button class="btn btn-primary btn-block" type="button" data-act="bp-full">🔆 밝게 크게 보기</button>' +
      '</div>' +
      '<dl class="kv">' + rows.map((r) => '<div class="kv-row"><dt>' + esc(r[0]) + '</dt><dd>' + esc(r[1]) + '</dd></div>').join('') + '</dl>' +
      '<p class="qr-note">' + esc(b.note) + '</p>' +
      '<p class="qr-note">' + esc(b.issued) + '</p>' +
      '<p class="qr-note">밝게 보기는 화면을 흰색으로 바꾸고 화면 꺼짐을 막아요. 폰 밝기도 함께 올려 주세요.</p>';
    openSheet(b.title, b.sub, html, openBoardPassSheet);
  }

  function openBoardPassFull() {
    const b = data.boardingPass;
    if (!b) return;
    openFull('<div class="qr-full bp-full"><img src="' + b.qr + '" alt="' + esc(b.flight) + ' 탑승권 바코드" />' +
      '<p class="bp-line"><b>' + esc(b.flight) + '</b> 청주 → 제주 · ' + esc(b.seat) + '</p>' +
      '<p style="font-size:15px;color:#333">' + esc(b.depart) + ' 출발 · 탑승 ' + esc(b.board) + ' · ' + esc(b.gate) + '</p>' +
      '<p style="font-size:13.5px;color:#666">화면을 스캔대에 대 주세요 · 화면 밝기를 최대로</p></div>', { bright: true, fullscreen: true });
  }

  function openUpdateSheet() {
    const text = UPDATE_REQUEST;
    writeClipboard(text);
    const html = '<div class="guide"><p class="guide-lead">요청 문구를 복사했어요. 피클 채팅창에 그대로 붙여넣어 보내 주세요.</p>' +
      '<div class="guide" style="background:#fff"><p class="guide-lead" style="font-weight:600;font-size:14.5px">' + esc(text) + '</p></div>' +
      '<div class="codes"><button class="btn btn-soft" type="button" data-act="copy" data-copy="' + esc(text) + '">📋 다시 복사</button></div>' +
      '<p class="qr-note">일정·예약·할 일 변경은 매일 아침 8시에 자동으로 반영되고, 날씨·환율은 앱을 열 때마다 자동으로 갱신돼요.</p></div>';
    openSheet('피클에게 대화 반영 요청', null, html);
  }

  function openTransitSheet() {
    const t = data.transit;
    if (!t) return;
    const dt = parseISO(t.date);
    const md = (dt.getMonth() + 1) + '/' + dt.getDate();
    const wd = ['일', '월', '화', '수', '목', '금', '토'][dt.getDay()];
    const left = daysBetween(kstToday(), dt);
    const html = '<div class="card"><div class="budget-total"><span>' + esc(md + ' (' + wd + ')') + '</span><b>' + esc(left > 0 ? 'D-' + left : left === 0 ? '오늘' : '지남') + '</b></div>' +
      '<div class="budget-row"><span>구간</span><span>' + esc(t.title) + '</span></div>' +
      '<div class="budget-row"><span>시간</span><span>' + esc(t.detail) + '</span></div>' +
      '<div class="budget-row"><span>상태</span><span>' + esc(t.status) + '</span></div>' +
      '<p class="budget-note">' + esc(t.note) + '</p>' +
      '<div class="codes">' + (String(t.note).match(/\d{8}-\d{3}-\d{2}-\d{4}/g) || []).map(codeBtn).join('') + '</div>' +
      '</div>';
    openSheet('고속버스 예매', '아산(온양) ↔ 서울경부', html);
  }

  function openInstallSheet() {    openSheet('폰에 앱처럼 담기', null,
      '<div class="guide"><p class="guide-lead">홈 화면에 추가하면 앱처럼 열려요.</p>' +
      '<h4>iPhone (Safari)</h4><ul><li>공유 버튼 → 홈 화면에 추가</li></ul>' +
      '<h4>Android (Chrome)</h4><ul><li>⋮ 메뉴 → 홈 화면에 추가</li></ul>' +
      '<h4>잠금</h4><ul><li>PIN은 이 기기에만 저장돼요. 우측 상단 🔒를 누르면 바로 잠겨요.</li></ul></div>');
  }

  function openRateSheet() {
    const rate = fxRatePer100();
    const html = '<div class="calc"><div class="calc-field"><span class="calc-cur">¥100 =</span>' +
      '<input id="rate-input" type="text" inputmode="decimal" value="' + fmtRate(rate) + '" aria-label="100엔 기준 환율" /></div>' +
      '<div class="row-actions"><button class="btn btn-primary" type="button" data-act="rate-save">적용</button>' +
      (getSavedRate() ? '<button class="btn" type="button" data-act="rate-reset">실시간으로</button>' : '') + '</div>' +
      '<p class="calc-note">기본값은 실시간 환율이에요. 현장 환율이 다르면 직접 넣어 두세요.</p></div>';
    openSheet('환율 직접 수정', null, html);
  }

  function openConfirmSheet(text) {
    writeClipboard(text).then((ok) => {
      const html = '<div class="guide"><p class="guide-lead">' + (ok ? '확정 요청 문구를 복사했어요.' : '문구를 복사하지 못했어요. 아래 문구를 길게 눌러 복사해 주세요.') + '</p>' +
        '<div style="background:#fff;border:1px dashed #D9D0BB;border-radius:12px;padding:12px;font-size:14.5px;line-height:1.55;color:#4F4635">' + esc(text) + '</div>' +
        '<div class="codes"><button class="btn btn-soft" type="button" data-act="copy" data-copy="' + esc(text) + '">📋 다시 복사</button></div>' +
        '<p class="qr-note">피클 채팅창에 붙여넣어 보내면 일정을 확정하고 필요한 예약·이동까지 챙겨 드려요.</p></div>';
      openSheet('피클에게 확정 요청', null, html);
    });
  }

  const UPDATE_REQUEST = '지금까지 나눈 새 대화 내용, 새 메일, 최신 날씨를 확인해서 내 여행 대시보드(pickle-travel-desk) 바로 업데이트해 줘.';

  /* ───────────────────────── 액션 ───────────────────────── */
  function onViewClick(e) {
    const el = e.target.closest('[data-act]');
    if (!el) return;
    const act = el.dataset.act;
    if (act === 'trip') { goTrip(el.dataset.trip); return; }
    if (act === 'stat') { openStatSheet(el.dataset.stat); return; }
    if (act === 'seg') { S.seg[el.dataset.trip] = el.dataset.seg; renderKeepScroll(); return; }
    if (act === 'toggle-day') {
      const t = el.dataset.trip;
      const idx = Number(el.dataset.day);
      S.openDay[t] = S.openDay[t] === idx ? null : idx;
      renderKeepScroll();
      return;
    }
    if (act === 'toggle-item') {
      const k = el.dataset.key;
      S.openItem[k] = !S.openItem[k];
      renderKeepScroll();
      return;
    }
    if (act === 'goto-item') {
      const tid = el.dataset.trip;
      const di = Number(el.dataset.day);
      const ii = Number(el.dataset.item);
      S.tab = tid;
      S.seg[tid] = 'days';
      S.openDay[tid] = di;
      S.openItem[tid + ':' + di + ':' + ii] = true;
      closeSheet();
      render();
      window.scrollTo(0, 0);
      return;
    }
    if (act === 'copy') {
      copyAndTell(el.dataset.copy).then((ok) => {
        if (ok) {
          el.classList.add('is-done');
          const i = el.querySelector('i');
          if (i) {
            i.textContent = '복사됨 ✓';
            clearTimeout(el._t);
            el._t = setTimeout(() => { i.textContent = '복사'; el.classList.remove('is-done'); }, 1600);
          }
        }
      });
      return;
    }
    if (act === 'taxi') { openTaxi(el.dataset.place); return; }
    if (act === 'places') { openPlacesSheet(el.dataset.trip); return; }
    if (act === 'checklist') { openChecklistSheet(el.dataset.trip || null); return; }
    if (act === 'tool') { openTool(el.dataset.tool); return; }
    if (act === 'card') { openCardSheet(el.dataset.trip, el.dataset.card); return; }
    if (act === 'qr') { openQRSheet(); return; }
    if (act === 'bp') { openBoardPassSheet(); return; }
    if (act === 'bp-full') { openBoardPassFull('/'); return; }
    if (act === 'qr-person') { openQRSheet(el.dataset.person); return; }
    if (act === 'qr-full') { openQRFull(el.dataset.person); return; }
    if (act === 'slot-opt') { S.slotPick[el.dataset.slot] = el.dataset.opt; renderKeepScroll(); return; }
    if (act === 'slot-confirm') { confirmSlot(el.dataset.slot); return; }
    if (act === 'refresh') { loadLive(true); toast('날씨·환율을 다시 확인할게요'); return; }
    if (act === 'phrase') { openPhrase(el.dataset.phrase); return; }
    if (act === 'phrase-cat') { S.phraseCat = el.dataset.cat; renderKeepScroll(); return; }
    if (act === 'calc') { openCalcSheet(); return; }
    if (act === 'phrases') {
      S.tab = 'tools';
      render();
      setTimeout(function () {
        const el = document.getElementById('phrases-sec');
        if (el) el.scrollIntoView({ block: 'start', behavior: 'smooth' });
      }, 40);
      return;
    }
    if (act === 'calc-chip') {
      const jpy = Number(el.dataset.jpy) || 0;
      S.calc.jpy = jpy.toLocaleString('ko-KR');
      S.calc.krw = Math.round(jpy * fxRatePer100() / 100).toLocaleString('ko-KR');
      if (!$('#sheet').hidden) refreshSheet(); else renderKeepScroll();
      return;
    }
    if (act === 'rate-edit') { openRateSheet(); return; }
    if (act === 'rate-save') {
      const v = Number(String(($('#rate-input') || {}).value || '').replace(/[^\d.]/g, ''));
      if (!v || v <= 0 || v > 10000) { toast('환율을 다시 확인해 주세요'); return; }
      setSavedRate(v);
      closeSheet();
      renderKeepScroll();
      toast('환율을 적용했어요');
      return;
    }
    if (act === 'rate-reset') {
      setSavedRate(0);
      closeSheet();
      renderKeepScroll();
      toast('실시간 환율로 돌렸어요');
      return;
    }
    if (act === 'update-request') { openUpdateSheet(); return; }
    if (act === 'transit') { openTransitSheet(); return; }
  }

  function goTrip(id) {
    S.tab = id;
    closeSheet();
    render();
    window.scrollTo(0, 0);
  }

  function openTool(name) {
    if (name === 'bookings') openBookingsSheet();
    else if (name === 'taxi') openTaxiSheet();
    else if (name === 'checklist') openChecklistSheet(null);
    else if (name === 'budget') openStatSheet('budget');
    else if (name === 'qr') openQRSheet();
    else if (name === 'bp') openBoardPassSheet();
    else if (name === 'places') openPlacesSheet(null);
    else if (name === 'install') openInstallSheet();
    else if (name === 'update') openUpdateSheet();
  }

  function openCalcSheet() {
    openSheet('엔화 ↔ 원화 계산기', '실시간 환율로 바로 계산돼요', calcHTML(), () => {
      const body = $('#sheet-body');
      if (body) body.innerHTML = calcHTML();
    });
  }

  function confirmSlot(slotId) {
    const slot = (data.freeSlots || []).find((s) => s.id === slotId);
    if (!slot) return;
    const trip = (data.trips || []).find((t) => t.id === slot.tripId);
    const pick = S.slotPick[slotId] || ((slot.options || []).find((o) => o.pick) || {}).id;
    const opt = (slot.options || []).find((o) => o.id === pick);
    if (!opt) return;
    const text = '[여행 비서실 일정 확정 요청] ' + trip.title + ' · ' + slot.date + ' ' + slot.when + ' — ‘' + opt.name + '’로 확정해 줘. 필요한 예약·이동 시간까지 챙겨 줘.';
    openConfirmSheet(text);
  }

  function openTaxi(placeId) {
    const p = placeIndex[placeId];
    if (!p) return;
    const x = p.taxi || {};
    const name = x.name || p.name;
    const addr = String(x.addr || p.addr || '').split('\n').map(esc).join('<br>');
    const addrKo = x.addrKo || p.addrKo || '';
    openFull('' +
      '<p class="big-kicker">' + (x.lang === 'ko' ? '기사님께 이 화면을 보여 주세요' : '運転手さんに見せてください · 기사님께 보여 주세요') + '</p>' +
      '<div class="big-name" style="font-size:' + bigSize(name, 28, 36) + 'px">' + esc(name) + '</div>' +
      (x.reading ? '<p class="big-reading">' + esc(x.reading) + '</p>' : '') +
      '<div class="big-addr">' + addr + (addrKo ? '<span>' + esc(addrKo) + '</span>' : '') + '</div>' +
      (x.phrase ? '<div class="big-phrase">' + esc(x.phrase) + '<span>' + esc(x.phraseKo || '') + '</span></div>' : '') +
      (x.tel || p.tel ? '<p class="big-tel">☎ ' + esc(x.tel || p.tel) + '</p>' : ''));
  }

  function openPhrase(id) {
    const p = ((data.tools && data.tools.phrases) || []).find((x) => x.id === id);
    if (!p) return;
    openFull('<p class="big-kicker">현지에서 이 화면을 보여 주세요</p>' +
      '<div class="big-jp" style="font-size:' + bigSize(p.jp, 26, 44) + 'px">' + esc(p.jp) + '</div>' +
      '<p class="big-reading">' + esc(p.reading) + '</p>' +
      '<div class="big-ko">' + esc(p.ko) + '</div>');
  }

  function openQRFull(personId) {
    const v = data.vjw;
    if (!v) return;
    const p = (v.people || []).find((x) => x.id === personId) || (v.people || [])[0];
    if (!p) return;
    openFull('<div class="qr-full"><img src="' + p.qr + '" alt="' + esc(p.en) + ' 비짓재팬 QR" />' +
      '<p><b>' + esc(p.ko) + '</b> · ' + esc(p.en) + '</p>' +
      '<p style="font-size:14px;color:#666">입국심사·세관 공용 QR · 폰 밝기를 최대로</p></div>', { bright: true, fullscreen: true });
  }

  function bigSize(text, min, max) {
    const len = Array.from(String(text || '')).length;
    const perLine = len <= 8 ? len : Math.ceil(len / 2);
    return Math.max(min, Math.min(max, Math.floor(320 / Math.max(perLine, 1))));
  }

  /* ───────────────────────── 체크박스 ───────────────────────── */
  function onCheck(e) {
    const input = e.target;
    if (!input || !input.dataset || !input.dataset.check) return;
    const parts = input.dataset.check.split('|');
    const tripId = parts[0];
    const itemId = parts[1];
    toggleCheck(tripId, itemId, input.checked);

    if (tripId === 'shared') { toast(input.checked ? '챙겼어요 ✓' : '해제했어요'); return; }
    const trip = (data.trips || []).find((x) => x.id === tripId);
    if (!trip) return;
    const n = checkedCount(trip);
    const total = (trip.checklist || []).length;
    const pct = total ? Math.round((n / total) * 100) : 0;

    const cnt = $('[data-count="' + tripId + '"]');
    if (cnt) cnt.textContent = n + '/' + total;
    const bar = $('[data-bar="' + tripId + '"]');
    if (bar) bar.style.width = pct + '%';
    const prepCount = $('#prep-count');
    if (prepCount && S.seg[tripId] === 'prep') prepCount.textContent = n + '/' + total;
    const prepBar = $('#prep-bar');
    if (prepBar) prepBar.style.width = pct + '%';

    if (n === total && total > 0) toast('준비물 다 챙겼어요 👏');
  }

  /* ───────────────────────── 계산기 입력 ───────────────────────── */
  function onInput(e) {
    const el = e.target;
    if (!el || !el.classList) return;
    if (el.classList.contains('calc-jpy')) {
      const digits = el.value.replace(/[^\d]/g, '').slice(0, 9);
      el.value = digits ? Number(digits).toLocaleString('ko-KR') : '';
      calcSync('jpy', el);
    } else if (el.classList.contains('calc-krw')) {
      const digits = el.value.replace(/[^\d]/g, '').slice(0, 10);
      el.value = digits ? Number(digits).toLocaleString('ko-KR') : '';
      calcSync('krw', el);
    }
  }

  /* ───────────────────────── 요약 값 ───────────────────────── */
  function countBookings() { return (data.trips || []).reduce((n, t) => n + (t.bookings || []).length, 0); }
  function countTodos() { return (data.trips || []).reduce((n, t) => n + (t.todos || []).length, 0); }
  function checklistTotals() {
    let done = 0, total = 0;
    (data.trips || []).forEach((t) => { done += checkedCount(t); total += (t.checklist || []).length; });
    return { done: done, total: total, pct: total ? Math.round((done / total) * 100) : 0 };
  }
  function parseWon(s) { const n = Number(String(s || '').replace(/[^\d]/g, '')); return isNaN(n) ? 0 : n; }
  function won(n) { return n ? n.toLocaleString('ko-KR') + '원' : '—'; }
  function mdLink(md) {
    return esc(md).replace(/&amp;#xF8FF;/g, '&#xF8FF;').replace(/\[([^\]]+)\]\((https?:[^)]+)\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>');
  }

  /* ───────────────────────── 잠금 ───────────────────────── */
  function showLock(message) {
    $('#dash').hidden = true;
    $('#lock').hidden = false;
    closeSheet();
    closeFull();
    const err = $('#lock-error');
    if (message) { err.textContent = message; err.hidden = false; } else { err.hidden = true; }
    setTimeout(() => { try { $('#lock-input').focus({ preventScroll: true }); } catch (e) {} }, 60);
  }

  function hideLock() {
    $('#lock').hidden = true;
    $('#dash').hidden = false;
    $('#lock-error').hidden = true;
    $('#lock-input').value = '';
  }

  async function unlockWith(pin, remember) {
    const d = await decryptData(pin, payload);
    data = d;
    indexPlaces(d);
    if (remember) { try { localStorage.setItem(PIN_KEY, pin); } catch (e) {} }
    else { try { localStorage.removeItem(PIN_KEY); } catch (e) {} }
    hideLock();
    S.tab = 'home';
    S.openDay = {};
    render();
    updateLivePill();
    loadLive(true);
  }

  function lockNow() {
    try { localStorage.removeItem(PIN_KEY); } catch (e) {}
    data = null;
    $('#view').innerHTML = '';
    showLock();
  }

  /* ───────────────────────── 부팅 ───────────────────────── */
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
      try { await unlockWith(saved, true); return; } catch (e) { /* 저장된 PIN 무효 */ }
    }
    showLock();
  }

  /* ───────────────────────── 이벤트 ───────────────────────── */
  function bind() {
    $('#view').addEventListener('click', onViewClick);
    $('#view').addEventListener('input', onInput);
    $('#view').addEventListener('change', onCheck);
    $('#sheet-body').addEventListener('click', onViewClick);
    $('#sheet-body').addEventListener('input', onInput);
    $('#sheet-body').addEventListener('change', onCheck);

    $('#tabbar').addEventListener('click', (e) => {
      const b = e.target.closest('.tab');
      if (!b) return;
      if (S.tab === b.dataset.tab) { window.scrollTo({ top: 0, behavior: 'smooth' }); return; }
      S.tab = b.dataset.tab;
      render();
      window.scrollTo(0, 0);
    });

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
      } catch (e2) {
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
    $('#live-refresh').addEventListener('click', () => { loadLive(true); toast('새로고침 중…'); });
    $('#sheet-close').addEventListener('click', closeSheet);
    $('#sheet').addEventListener('click', (e) => { if (e.target.id === 'sheet') closeSheet(); });
    $('#full-close').addEventListener('click', closeFull);
    $('#full').addEventListener('click', (e) => { if (e.target.id === 'full') closeFull(); });

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') { if (!$('#full').hidden) closeFull(); else closeSheet(); }
    });

    window.addEventListener('scroll', () => {
      const bar = $('.appbar');
      if (bar) bar.classList.toggle('is-scrolled', window.scrollY > 4);
    }, { passive: true });

    document.addEventListener('visibilitychange', () => {
      if (!document.hidden && data) loadLive(false);
    });

    if ('serviceWorker' in navigator) {
      window.addEventListener('load', () => { navigator.serviceWorker.register('sw.js').catch(() => {}); });
    }
  }

  /* 테스트·디버그용 (읽기 전용 렌더 함수) */
  window.__pickleDesk = {
    setData: (d) => { data = d; indexPlaces(d); },
    renderHome: () => homeHTML(),
    renderTrip: (id) => tripHTML((data.trips || []).find((t) => t.id === id)),
    renderTripSeg: (id, seg) => { S.seg[id] = seg; return tripHTML((data.trips || []).find((t) => t.id === id)); },
    renderTools: () => toolsHTML(),
    summary: () => ({ bookings: countBookings(), todos: countTodos(), checklist: checklistTotals() })
  };

  bind();
  boot();
})();
