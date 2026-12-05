/* ==========================================================================
   巴陵接駁救護 V3.3 — Zero-Trust Security-Hardened PWA Core
   All 11 Field UI Adjustments + Strict OWASP XSS/Pollution/Race Immunity
   ========================================================================== */

(() => {
  'use strict';

  const SVG_NS = 'http://www.w3.org/2000/svg';
  const ALLOWED_EXTERNAL_HOSTS = Object.freeze(new Set(['www.google.com', 'maps.app.goo.gl', 'line.me']));
  const SAFE_QR_PATH_RE = /^\.\/assets\/qr\/[a-z0-9_]+\.png$/;
  const HMS_RE = /^(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d$/;
  const DT_RE = /^\d{4}\/(?:0[1-9]|1[0-2])\/(?:0[1-9]|[12]\d|3[01]) (?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d$/;
  const DEFAULT_CALLSIGN = '巴陵 95';
  const CALLSIGN_PRESETS = Object.freeze(['巴陵 95', '巴陵 93', '巴陵 91']);

  function deepFreeze(obj) {
    if (obj && typeof obj === 'object' && !Object.isFrozen(obj)) {
      Object.freeze(obj);
      Object.keys(obj).forEach((k) => deepFreeze(obj[k]));
    }
    return obj;
  }

  // --------------------------------------------------------------------------
  // 1. Clinical Checklist Data (Zero HTML, Includes Req #3 Shock Sign Checkboxes)
  // --------------------------------------------------------------------------
  const RESP_FAILURE_ITEMS = deepFreeze([
    { key: 'rf1', plain: '嗜睡、意識混亂、對刺激反應變差或昏迷', parts: [['t', '嗜睡、意識混亂、對刺激反應變差或昏迷']] },
    {
      key: 'rf2',
      plain: '（成人 ＜ 10 或 ＞ 30 次/分）、不規則、瀕死呼吸或呼吸過快後轉微弱',
      parts: [['t', '（成人 '], ['red', '＜ 10'], ['t', ' 或 '], ['red', '＞ 30 次/分'], ['t', '）、不規則、瀕死呼吸或呼吸過快後轉微弱']]
    },
    { key: 'rf3', plain: '呼吸變淺、胸廓起伏微弱，或因過度疲憊導致呼吸肌無力', parts: [['t', '呼吸變淺、胸廓起伏微弱，或因過度疲憊導致呼吸肌無力']] },
    { key: 'rf4', plain: '只能發出單字或完全無法言語', parts: [['t', '只能發出單字或完全無法言語']] },
    { key: 'rf5', plain: '明顯發紺（嘴唇、指端發紫）', parts: [['t', '明顯發紺（嘴唇、指端發紫）']] },
    {
      key: 'rf6',
      plain: '嚴重低血氧（通常 ＜ 90%），且給氧後難以改善',
      parts: [['t', '嚴重低血氧（通常 '], ['red', '＜ 90%'], ['t', '），且給氧後難以改善']]
    }
  ]);

  const CHECKLIST_SECTIONS = deepFreeze({
    anaphylaxisCore: [
      { id: 'ana_c1', plain: '意識不清', parts: [['t', '意識不清']] },
      { id: 'ana_c2', plain: '出現喘鳴音（Stridor）或哮喘音（Wheezing）', parts: [['t', '出現 '], ['redb', '喘鳴音（Stridor）或哮喘音（Wheezing）']] },
      { id: 'ana_c4', plain: '有發生在嘴唇、舌頭及眼眶周圍等黏膜組織等血管性水腫', parts: [['t', '有發生在嘴唇、舌頭及眼眶周圍等黏膜組織等 '], ['redb', '血管性水腫']] },
      {
        id: 'ana_c5',
        plain: '收縮壓小於 90 mmHg 或其他休克徵狀',
        parts: [['t', '收縮壓小於 '], ['redb', '90 mmHg'], ['t', ' 或其他休克徵狀']]
      },
      { id: 'ana_c6', plain: '呼吸衰竭（須符合下方「呼吸衰竭細項」任一表現）', parts: [['redb', '呼吸衰竭'], ['t', '（須符合下方「呼吸衰竭細項」任一表現）']] }
    ],
    // Req #3: 休克表徵：體溫濕冷、膚色蒼白發紺
    anaphylaxisShockSigns: [
      { id: 'ana_sh1', plain: '休克表徵：體溫濕冷', parts: [['t', '體溫濕冷']] },
      { id: 'ana_sh2', plain: '休克表徵：膚色蒼白發紺', parts: [['t', '膚色蒼白發紺']] }
    ],
    anaphylaxisResp: RESP_FAILURE_ITEMS.map((i) => ({ id: `ana_${i.key}`, plain: i.plain, parts: i.parts })),
    intubationResp: RESP_FAILURE_ITEMS.map((i) => ({ id: `int_${i.key}`, plain: i.plain, parts: i.parts })),
    intubationMust: {
      id: 'int_bvm',
      plain: '經放置口咽呼吸道、袋瓣罩甦醒球（BVM）及人工呼吸 2 分鐘後，血氧濃度仍無法維持 ＞ 90%',
      parts: [['t', '經放置口咽呼吸道、袋瓣罩甦醒球（BVM）及人工呼吸 '], ['redb', '2 分鐘'], ['t', ' 後，血氧濃度仍無法維持 '], ['redb', '＞ 90%']]
    }
  });

  const ANAPHY_RESP_IDS = Object.freeze(CHECKLIST_SECTIONS.anaphylaxisResp.map((i) => i.id));
  const ANAPHY_SHOCK_IDS = Object.freeze(CHECKLIST_SECTIONS.anaphylaxisShockSigns.map((i) => i.id));

  const VALID_CHECKLIST_IDS = Object.freeze(
    new Set([
      ...CHECKLIST_SECTIONS.anaphylaxisCore.map((i) => i.id),
      ...ANAPHY_SHOCK_IDS,
      ...ANAPHY_RESP_IDS,
      ...CHECKLIST_SECTIONS.intubationResp.map((i) => i.id),
      CHECKLIST_SECTIONS.intubationMust.id
    ])
  );

  // --------------------------------------------------------------------------
  // 2. Verified 10 Shuttle Locations & 7 Official Fire Stations (Immutable)
  // --------------------------------------------------------------------------
  const SHUTTLE_LOCATIONS = deepFreeze([
    { id: 'fx01', station: 'fuxing', stationName: '復興分隊', num: '01', name: '綠箱土雞城', sub: '新北市三峽區圳頭路 1-3 號（台7乙線）', lat: 24.8909693, lng: 121.3751004, navDest: '237新北市三峽區圳頭路1-3號綠竹鄉土雞城', shortUrl: 'https://maps.app.goo.gl/HbeLRUnv7ENFxgEN6?g_st=ic', qrPath: './assets/qr/fuxing_qr_1.png' },
    { id: 'fx02', station: 'fuxing', stationName: '復興分隊', num: '02', name: '慈湖', sub: '桃園市大溪區（台7線北橫入口段）', lat: 24.840422, lng: 121.291867, navDest: '24.840422,121.291867', shortUrl: 'https://maps.app.goo.gl/rLiwVKe4Qj8yL9sr5', qrPath: './assets/qr/fuxing_qr_2.png' },
    { id: 'fx03', station: 'fuxing', stationName: '復興分隊', num: '03', name: '樂灣糧倉園區', sub: '桃園市大溪區（台7線往復興方向）', lat: 24.825322, lng: 121.3077692, navDest: '24.825322,121.3077692', shortUrl: 'https://maps.app.goo.gl/xrxwQKr5Fn3dRcFs9', qrPath: './assets/qr/fuxing_qr_3.png' },
    { id: 'fx04', station: 'fuxing', stationName: '復興分隊', num: '04', name: '三民大竹筍 後面小圓環', sub: '桃園市復興區三民（台7線／台7乙交會）', lat: 24.8288666, lng: 121.3315517, navDest: '24.8288666,121.3315517', shortUrl: 'https://maps.app.goo.gl/4NtC2DKAZ2mR5dTbA?g_st=ic', qrPath: './assets/qr/fuxing_qr_4.png' },
    { id: 'fx05', station: 'fuxing', stationName: '復興分隊', num: '05', name: '全家便利商店 關西華光店', sub: '新竹縣關西鎮錦山里2鄰21-8號（羅馬公路）', lat: 24.772364, lng: 121.233531, navDest: '306新竹縣關西鎮錦山里2鄰21-8號全家便利商店關西華光店', shortUrl: 'https://maps.app.goo.gl/EcaQVLfomvwRku628?g_st=ic', qrPath: './assets/qr/fuxing_qr_5.png' },
    { id: 'bl01', station: 'baling', stationName: '巴陵分隊', num: '01', name: '下高義', sub: '台7線 復興路八段', lat: 24.710296, lng: 121.360756, navDest: '24.710296,121.360756', shortUrl: 'https://maps.app.goo.gl/NJTVP8KrDm1MiqYDA', qrPath: './assets/qr/baling_qr_1.png' },
    { id: 'bl02', station: 'baling', stationName: '巴陵分隊', num: '02', name: '榮華所', sub: '台7線 復興路七段', lat: 24.73864, lng: 121.348481, navDest: '24.73864,121.348481', shortUrl: 'https://maps.app.goo.gl/ENraqFKJxRHc9yz67', qrPath: './assets/qr/baling_qr_2.png' },
    { id: 'bl03', station: 'baling', stationName: '巴陵分隊', num: '03', name: '雪霧鬧隧道', sub: '台7線 復興路七段', lat: 24.746988, lng: 121.353252, navDest: '24.746988,121.353252', shortUrl: 'https://maps.app.goo.gl/UNq4aBH9ZoAVB5C9A', qrPath: './assets/qr/baling_qr_3.png' },
    { id: 'bl04', station: 'baling', stationName: '巴陵分隊', num: '04', name: '北橫之星渡假民宿', sub: '台7線 復興路六段', lat: 24.7671306, lng: 121.3510384, navDest: '24.7671306,121.3510384', shortUrl: 'https://maps.app.goo.gl/pUEkPSL1dL5upCm49', qrPath: './assets/qr/baling_qr_4.png' },
    { id: 'bl05', station: 'baling', stationName: '巴陵分隊', num: '05', name: '復興區羅浮遊客中心', sub: '桃園市復興區羅浮（台7線／羅馬公路口）', lat: 24.7928674, lng: 121.3670884, navDest: '24.7928674,121.3670884', shortUrl: 'https://maps.app.goo.gl/7Mn3KUzG2DjJgYnM8', qrPath: './assets/qr/baling_qr_5.png' }
  ]);

  const REFERENCE_ORIGINS = deepFreeze({
    baling: { name: '巴陵分隊（參考起點）', shortName: '巴陵分隊', lat: 24.678102, lng: 121.384196 },
    fuxing: { name: '復興分隊（參考起點）', shortName: '復興分隊', lat: 24.814442, lng: 121.348305 }
  });

  const SUPPORT_UNITS = deepFreeze({
    fuxing:   { key: 'fuxing',   name: '復興分隊', lat: 24.814442, lng: 121.348305 },
    daxi:     { key: 'daxi',     name: '大溪分隊', lat: 24.889728, lng: 121.285565 },
    zhending: { key: 'zhending', name: '圳頂分隊', lat: 24.904649, lng: 121.282383 },
    gaoping:  { key: 'gaoping',  name: '高平分隊', lat: 24.841885, lng: 121.181669 },
    longtan:  { key: 'longtan',  name: '龍潭分隊', lat: 24.869921, lng: 121.219108 },
    bade:     { key: 'bade',     name: '八德分隊', lat: 24.939363, lng: 121.296308 }
  });

  const VALID_LOCATION_IDS = Object.freeze(new Set(SHUTTLE_LOCATIONS.map((l) => l.id)));

  // --------------------------------------------------------------------------
  // 3. Application State
  // --------------------------------------------------------------------------
  const STORAGE_KEY_CHECKS = 'baling_ems_v3_checks';
  const STORAGE_KEY_UNIT = 'baling_ems_v3_unit';
  const STORAGE_KEY_THEME = 'baling_ems_v3_theme';
  const STORAGE_KEY_SUPPORT = 'baling_ems_v3_support_unit';
  const STORAGE_KEY_LOC = 'baling_ems_v3_selected_loc';

  const state = {
    activePage: 'page-workflow',
    checks: Object.create(null),
    unitCallsign: DEFAULT_CALLSIGN,
    originMode: 'gps',
    gps: {
      status: 'searching',
      lat: null,
      lng: null,
      accuracy: null,
      updatedAt: null,
      label: '',
      watchId: null,
      lastRouteLat: null,
      lastRouteLng: null
    },
    routes: Object.create(null),
    routeSource: 'none',
    myRouteSeq: 0,
    myAbortController: null,
    supportUnit: 'fuxing',
    supportRoutesCache: Object.create(null),
    supportInFlight: Object.create(null),
    stationFilter: 'all',
    alsFirstOnly: false, // Req #11: ALS車先到 mode
    selectedLocationId: null, // Synced into Step 3 「約定接駁點」
    deferredInstallPrompt: null,
    lastShareBlob: null,
    lastShareFilename: '',
    lastShareDataUrl: ''
  };

  // --------------------------------------------------------------------------
  // 4. Security Sanitizers & Pure Helpers
  // --------------------------------------------------------------------------
  const hasOwn = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);
  const pad2 = (n) => String(n).padStart(2, '0');
  const formatTimeHMS = (d = new Date()) => `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
  const formatDateTime = (d = new Date()) => `${d.getFullYear()}/${pad2(d.getMonth() + 1)}/${pad2(d.getDate())} ${formatTimeHMS(d)}`;
  const formatFileStamp = (d = new Date()) => `${d.getFullYear()}${pad2(d.getMonth() + 1)}${pad2(d.getDate())}_${pad2(d.getHours())}${pad2(d.getMinutes())}${pad2(d.getSeconds())}`;

  function isValidCoord(lat, lng) {
    return typeof lat === 'number' && typeof lng === 'number' && Number.isFinite(lat) && Number.isFinite(lng) && lat >= -90 && lat <= 90 && lng >= -180 && lng <= 180;
  }

  function sanitizeCallsign(raw) {
    if (typeof raw !== 'string') return DEFAULT_CALLSIGN;
    const cleaned = raw
      .replace(/[\u0000-\u001F\u007F-\u009F\u202A-\u202E\u2066-\u2069<>'"`\\]/g, '')
      .trim()
      .slice(0, 40);
    return cleaned || DEFAULT_CALLSIGN;
  }

  function sanitizeExternalUrl(rawUrl) {
    try {
      const parsed = new URL(rawUrl);
      if (parsed.protocol !== 'https:' || !ALLOWED_EXTERNAL_HOSTS.has(parsed.hostname)) return '#';
      return parsed.href;
    } catch (_) {
      return '#';
    }
  }

  function haversineMeters(lat1, lng1, lat2, lng2) {
    if (!isValidCoord(lat1, lng1) || !isValidCoord(lat2, lng2)) return 0;
    const R = 6371000;
    const toRad = (deg) => (deg * Math.PI) / 180;
    const dLat = toRad(lat2 - lat1);
    const dLng = toRad(lng2 - lng1);
    const a = Math.sin(dLat / 2) ** 2 + Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLng / 2) ** 2;
    return 2 * R * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  }

  function formatDistance(meters) {
    if (typeof meters !== 'number' || !Number.isFinite(meters) || meters < 0) return '—';
    return meters < 1000 ? `${Math.round(meters)} 公尺` : `${(meters / 1000).toFixed(1)} 公里`;
  }

  function formatDuration(seconds) {
    if (typeof seconds !== 'number' || !Number.isFinite(seconds) || seconds < 0) return '—';
    const mins = Math.max(1, Math.round(seconds / 60));
    if (mins < 60) return `約 ${mins} 分鐘`;
    const h = Math.floor(mins / 60);
    const m = mins % 60;
    return m === 0 ? `約 ${h} 小時` : `約 ${h} 時 ${m} 分`;
  }

  function buildGoogleMapsNavUrl(loc) {
    const dest = encodeURIComponent(loc.navDest);
    let url = `https://www.google.com/maps/dir/?api=1&destination=${dest}&travelmode=driving`;
    if (state.gps.status === 'locked' && isValidCoord(state.gps.lat, state.gps.lng)) {
      url += `&origin=${state.gps.lat.toFixed(6)},${state.gps.lng.toFixed(6)}`;
    }
    return sanitizeExternalUrl(url);
  }

  let toastTimer = null;
  function showToast(msg) {
    const elNode = document.getElementById('mac-toast');
    if (!elNode) return;
    elNode.textContent = String(msg).slice(0, 120);
    elNode.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => elNode.classList.remove('show'), 2600);
  }

  function createSvgIcon(size, strokeWidth, specs) {
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('width', String(size));
    svg.setAttribute('height', String(size));
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', String(strokeWidth));
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    specs.forEach(([tag, attrs]) => {
      const node = document.createElementNS(SVG_NS, tag);
      Object.entries(attrs).forEach(([k, v]) => node.setAttribute(k, String(v)));
      svg.appendChild(node);
    });
    return svg;
  }

  const ICON_SPECS = deepFreeze({
    check: [['polyline', { points: '20 6 9 17 4 12' }]],
    clock: [['circle', { cx: 12, cy: 12, r: 9 }], ['polyline', { points: '12 7 12 12 15.5 14' }]],
    qr: [
      ['rect', { x: 3, y: 3, width: 7, height: 7, rx: 1 }],
      ['rect', { x: 14, y: 3, width: 7, height: 7, rx: 1 }],
      ['rect', { x: 3, y: 14, width: 7, height: 7, rx: 1 }],
      ['path', { d: 'M14 14h3v3h-3zM20 14v3h-3M14 20h3M20 20h0' }]
    ],
    nav: [['polygon', { points: '3 11 22 2 13 21 11 13 3 11' }]],
    me: [['circle', { cx: 12, cy: 12, r: 3 }], ['circle', { cx: 12, cy: 12, r: 8 }]],
    support: [
      ['path', { d: 'M10 17h4V5H2v12h3' }],
      ['path', { d: 'M20 17h2v-3.34a4 4 0 0 0-1.17-2.83L19 9h-5v8h1' }],
      ['circle', { cx: 7.5, cy: 17.5, r: 2.5 }],
      ['circle', { cx: 17.5, cy: 17.5, r: 2.5 }]
    ]
  });

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = text;
    return node;
  }

  // --------------------------------------------------------------------------
  // 5. Persistence, Callsign Presets (Req #5) & Theme (Req #6)
  // --------------------------------------------------------------------------
  function loadSavedState() {
    try {
      const rawChecks = localStorage.getItem(STORAGE_KEY_CHECKS);
      if (rawChecks && rawChecks.length < 16384) {
        const parsed = JSON.parse(rawChecks);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          const clean = Object.create(null);
          Object.keys(parsed).forEach((k) => {
            if (!VALID_CHECKLIST_IDS.has(k)) return;
            const entry = parsed[k];
            if (entry && typeof entry === 'object' && typeof entry.time === 'string' && HMS_RE.test(entry.time) && typeof entry.full === 'string' && DT_RE.test(entry.full)) {
              clean[k] = { time: entry.time, full: entry.full };
            }
          });
          state.checks = clean;
        }
      }
    } catch (_) {
      state.checks = Object.create(null);
    }

    try {
      const savedUnit = localStorage.getItem(STORAGE_KEY_UNIT);
      if (savedUnit) state.unitCallsign = sanitizeCallsign(savedUnit);
    } catch (_) {}

    try {
      const savedSupport = localStorage.getItem(STORAGE_KEY_SUPPORT);
      if (savedSupport && hasOwn(SUPPORT_UNITS, savedSupport)) state.supportUnit = savedSupport;
    } catch (_) {}

    try {
      const savedLoc = localStorage.getItem(STORAGE_KEY_LOC);
      if (savedLoc && VALID_LOCATION_IDS.has(savedLoc)) state.selectedLocationId = savedLoc;
    } catch (_) {}

    try {
      const savedTheme = localStorage.getItem(STORAGE_KEY_THEME);
      if (savedTheme === 'dark' || savedTheme === 'light') {
        document.documentElement.setAttribute('data-theme', savedTheme);
      }
    } catch (_) {}
  }

  function saveChecks() {
    try {
      const plainObj = {};
      Object.keys(state.checks).forEach((k) => {
        if (VALID_CHECKLIST_IDS.has(k)) plainObj[k] = state.checks[k];
      });
      localStorage.setItem(STORAGE_KEY_CHECKS, JSON.stringify(plainObj));
    } catch (_) {}
  }

  function syncCallsignUi() {
    const inp = document.getElementById('unit-callsign-input');
    if (inp && inp.value !== state.unitCallsign) inp.value = state.unitCallsign;

    document.querySelectorAll('[data-callsign-preset]').forEach((btn) => {
      btn.classList.toggle('active', btn.getAttribute('data-callsign-preset') === state.unitCallsign);
    });

    const step2Call = document.getElementById('step2-callsign');
    if (step2Call) step2Call.textContent = state.unitCallsign;
    renderStep3SelectedLocation();
  }

  function setCallsign(raw, persist = true) {
    state.unitCallsign = sanitizeCallsign(raw);
    if (persist) {
      try { localStorage.setItem(STORAGE_KEY_UNIT, state.unitCallsign); } catch (_) {}
    }
    syncCallsignUi();
  }

  function toggleTheme() {
    const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    try { localStorage.setItem(STORAGE_KEY_THEME, next); } catch (_) {}
    updateThemeLabel();
    showToast(next === 'dark' ? '已切換為夜間模式' : '已切換為日間模式');
  }

  function updateThemeLabel() {
    const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
    const lbl = document.getElementById('theme-label');
    if (lbl) lbl.textContent = isDark ? '日間模式' : '夜間模式';
    const metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) metaTheme.setAttribute('content', isDark ? '#000000' : '#e8f3fb');
  }

  // --------------------------------------------------------------------------
  // 6. Zero-Flicker Scroll-Up Collapsible Headers (Page 1, Page 2 & Page 3)
  // --------------------------------------------------------------------------
  let lastScrollY = 0;
  let collapseLockUntil = 0;
  let scrollRafPending = false;

  function resetCollapsibleHeaders() {
    lastScrollY = 0;
    collapseLockUntil = performance.now() + 320;
    ['header-workflow', 'header-checklist', 'header-locations'].forEach((id) => {
      document.getElementById(id)?.classList.remove('is-collapsed');
    });
  }

  function applyCollapsibleHeaderState() {
    scrollRafPending = false;
    const now = performance.now();
    const y = Math.max(0, window.scrollY || 0);
    const activeHdr = document.querySelector('.page-panel.active .collapsible-header');
    if (!activeHdr) {
      lastScrollY = y;
      return;
    }

    const collapsed = activeHdr.classList.contains('is-collapsed');
    if (now < collapseLockUntil) {
      lastScrollY = y;
      return;
    }

    const scrollingDown = y > lastScrollY + 2;
    const scrollingUp = y < lastScrollY - 2;
    const maxScroll = Math.max(0, document.documentElement.scrollHeight - window.innerHeight);

    if (!collapsed && scrollingDown && y > 110 && maxScroll > 260) {
      activeHdr.classList.add('is-collapsed');
      collapseLockUntil = now + 320;
    } else if (collapsed && (y <= 14 || (scrollingUp && y < 24))) {
      activeHdr.classList.remove('is-collapsed');
      collapseLockUntil = now + 320;
    }

    lastScrollY = y;
  }

  function updateCollapsibleHeaders() {
    if (scrollRafPending) return;
    scrollRafPending = true;
    requestAnimationFrame(applyCollapsibleHeaderState);
  }

  // --------------------------------------------------------------------------
  // 7. Horizontal Peek Carousels for Step 1 & Step 4 (Req #7 & Req #10)
  // --------------------------------------------------------------------------
  function initCarousel(name) {
    const wrap = document.querySelector(`[data-carousel="${name}"]`);
    const track = document.getElementById(`track-${name}`);
    if (!wrap || !track) return;

    const slides = Array.from(track.querySelectorAll('.carousel-slide'));
    const prevBtn = wrap.querySelector(`[data-carousel-prev="${name}"]`);
    const nextBtn = wrap.querySelector(`[data-carousel-next="${name}"]`);
    const navBtns = Array.from(wrap.querySelectorAll(`[data-carousel-nav="${name}"] .carousel-pill`));

    let currentIdx = 0;

    function getNearestIndex() {
      const trackCenter = track.scrollLeft + track.clientWidth / 2;
      let best = 0;
      let bestDist = Infinity;
      slides.forEach((s, idx) => {
        const slideCenter = s.offsetLeft + s.offsetWidth / 2;
        const d = Math.abs(slideCenter - trackCenter);
        if (d < bestDist) { bestDist = d; best = idx; }
      });
      return best;
    }

    function updateIndicators() {
      currentIdx = getNearestIndex();
      navBtns.forEach((b, idx) => b.classList.toggle('active', idx === currentIdx));
      if (prevBtn) prevBtn.classList.toggle('is-edge', currentIdx <= 0);
      if (nextBtn) nextBtn.classList.toggle('is-edge', currentIdx >= slides.length - 1);
    }

    function scrollToSlide(idx) {
      const clamped = Math.max(0, Math.min(slides.length - 1, idx));
      const slide = slides[clamped];
      if (!slide) return;
      const targetLeft = slide.offsetLeft - (track.clientWidth - slide.offsetWidth) / 2;
      track.scrollTo({ left: Math.max(0, targetLeft), behavior: 'smooth' });
    }

    prevBtn?.addEventListener('click', () => scrollToSlide(currentIdx - 1));
    nextBtn?.addEventListener('click', () => scrollToSlide(currentIdx + 1));
    navBtns.forEach((b) => {
      b.addEventListener('click', () => scrollToSlide(Number(b.getAttribute('data-slide-to') || 0)));
    });

    let rafId = null;
    track.addEventListener('scroll', () => {
      if (rafId != null) return;
      rafId = requestAnimationFrame(() => {
        rafId = null;
        updateIndicators();
      });
    }, { passive: true });

    updateIndicators();
  }

  // --------------------------------------------------------------------------
  // 8. Page Navigation & Jump to Checklist Section
  // --------------------------------------------------------------------------
  const VALID_PAGES = Object.freeze(new Set(['page-workflow', 'page-checklist', 'page-locations']));
  const VALID_SECTIONS = Object.freeze(new Set(['section-anaphylaxis', 'section-intubation']));

  let intubGuardScrollTargetId = 'section-intubation';

  function openIntubationGuardModal(q) {
    const modal = document.getElementById('modal-intub-guard');
    const msgEl = document.getElementById('intub-guard-msg');
    if (q.intRespHit && !q.intMustHit) {
      intubGuardScrollTargetId = 'ck-intubation-must';
      if (msgEl) {
        msgEl.textContent = '「二、呼吸衰竭需活人插管個案」須同時符合兩大條件。目前僅勾選「條件 1｜呼吸衰竭表現」，尚未勾選「處置後條件（放置口咽呼吸道、BVM 及人工呼吸 2 分鐘後血氧仍無法維持 ＞ 90%）」，請補勾選或重置後再離開本畫面。';
      }
    } else {
      intubGuardScrollTargetId = 'section-intubation';
      if (msgEl) {
        msgEl.textContent = '「二、呼吸衰竭需活人插管個案」須同時符合兩大條件。目前僅勾選「處置後條件」，尚未勾選「條件 1｜呼吸衰竭表現（至少一項）」，請補勾選或重置後再離開本畫面。';
      }
    }
    if (modal) modal.hidden = false;
  }

  function switchPage(pageId, scrollToTop = true) {
    if (!VALID_PAGES.has(pageId)) return;
    if (state.activePage === 'page-checklist' && pageId !== 'page-checklist') {
      const q = getChecklistQualification();
      if (q.intRespHit !== q.intMustHit) {
        openIntubationGuardModal(q);
        return;
      }
    }
    state.activePage = pageId;
    document.querySelectorAll('.page-panel').forEach((panel) => {
      panel.classList.toggle('active', panel.id === pageId);
    });
    document.querySelectorAll('[data-page-target]').forEach((btn) => {
      btn.setAttribute('aria-selected', btn.getAttribute('data-page-target') === pageId ? 'true' : 'false');
    });
    if (scrollToTop) {
      window.scrollTo({ top: 0, behavior: 'instant' });
      resetCollapsibleHeaders();
    }
  }

  function jumpToChecklistSection(sectionId) {
    if (!VALID_SECTIONS.has(sectionId)) return;
    switchPage('page-checklist', false);
    requestAnimationFrame(() => {
      const target = document.getElementById(sectionId);
      if (!target) return;
      target.scrollIntoView({ behavior: 'smooth', block: 'start' });
      target.classList.add('jump-highlight');
      setTimeout(() => target.classList.remove('jump-highlight'), 1400);
    });
  }

  // --------------------------------------------------------------------------
  // 9. Page 2 — Dynamic Checklist (Req #2 Auto-Check Parent + Req #3 Shock Signs + Req #9 Handover Mirror)
  // --------------------------------------------------------------------------
  const rowRefs = Object.create(null);

  function renderTimestampPill(container, timeStr) {
    container.replaceChildren();
    if (!timeStr) return;
    container.appendChild(createSvgIcon(11, 2.4, ICON_SPECS.clock));
    container.appendChild(el('span', null, timeStr));
  }

  function setItemCheckedState(itemId, checked, now = new Date()) {
    if (!VALID_CHECKLIST_IDS.has(itemId)) return;
    const ref = rowRefs[itemId];
    if (checked) {
      if (!state.checks[itemId]) {
        state.checks[itemId] = { time: formatTimeHMS(now), full: formatDateTime(now) };
      }
      if (ref) {
        ref.input.checked = true;
        ref.label.classList.add('checked', `${ref.variant}-checked`);
        renderTimestampPill(ref.tsEl, state.checks[itemId].time);
      }
    } else {
      delete state.checks[itemId];
      if (ref) {
        ref.input.checked = false;
        ref.label.classList.remove('checked', `${ref.variant}-checked`);
        renderTimestampPill(ref.tsEl, '');
      }
    }
  }

  function createChecklistRow(item, variant) {
    const rec = state.checks[item.id];
    const isChecked = Boolean(rec);

    const label = el('label', `ck-row${isChecked ? ` checked ${variant}-checked` : ''}`);
    label.dataset.itemId = item.id;
    label.dataset.variant = variant;

    const input = document.createElement('input');
    input.type = 'checkbox';
    input.className = 'ck-input';
    input.checked = isChecked;
    input.setAttribute('aria-label', item.plain);

    const box = el('span', 'ck-box-ui');
    box.setAttribute('aria-hidden', 'true');
    box.appendChild(createSvgIcon(14, 3.2, ICON_SPECS.check));

    const body = el('span', 'ck-body');
    item.parts.forEach(([kind, text]) => {
      if (kind === 't') body.appendChild(document.createTextNode(text));
      else if (kind === 'red') body.appendChild(el('span', 'hl-red', text));
      else if (kind === 'redb') body.appendChild(el('strong', 'hl-red', text));
    });

    const tsEl = el('span', 'ck-timestamp tabular');
    if (isChecked) renderTimestampPill(tsEl, rec.time);
    body.appendChild(tsEl);

    label.append(input, box, body);
    rowRefs[item.id] = { label, input, tsEl, variant };

    input.addEventListener('change', () => {
      const now = new Date();
      setItemCheckedState(item.id, input.checked, now);

      // Req #2 + Bug #2 fix: Bi-directional sync between respiratory failure sub-items & parent ana_c6
      if (ANAPHY_RESP_IDS.includes(item.id)) {
        const anyRespChecked = ANAPHY_RESP_IDS.some((id) => Boolean(state.checks[id]));
        setItemCheckedState('ana_c6', anyRespChecked, now);
      } else if (item.id === 'ana_c6' && !input.checked) {
        ANAPHY_RESP_IDS.forEach((id) => setItemCheckedState(id, false, now));
      }

      // Req #3: Checking any shock sign sub-item (體溫濕冷 / 膚色蒼白發紺) auto-checks parent shock item (ana_c5)
      if (ANAPHY_SHOCK_IDS.includes(item.id) && input.checked) {
        setItemCheckedState('ana_c5', true, now);
      }

      saveChecks();
      updateChecklistSummary();
      renderStep3Handover();
    });

    return label;
  }

  function renderChecklist() {
    Object.keys(rowRefs).forEach((k) => delete rowRefs[k]);
    syncCallsignUi();

    // Section 1 Core + Nested Shock Signs Sub-group right under ana_c5 (Req #3)
    const anaCoreContainer = document.getElementById('ck-anaphylaxis-core');
    if (anaCoreContainer) {
      const frag = document.createDocumentFragment();
      CHECKLIST_SECTIONS.anaphylaxisCore.forEach((item) => {
        frag.appendChild(createChecklistRow(item, 'anaphy'));
        if (item.id === 'ana_c5') {
          const subGroup = el('div', 'ck-sub-group');
          subGroup.appendChild(el('div', 'ck-sub-group-label', '▸ 休克表徵細項：'));
          CHECKLIST_SECTIONS.anaphylaxisShockSigns.forEach((sh) => {
            subGroup.appendChild(createChecklistRow(sh, 'anaphy'));
          });
          frag.appendChild(subGroup);
        }
      });
      anaCoreContainer.replaceChildren(frag);
    }

    const fill = (id, list, variant) => {
      const container = document.getElementById(id);
      if (!container) return;
      const frag = document.createDocumentFragment();
      list.forEach((item) => frag.appendChild(createChecklistRow(item, variant)));
      container.replaceChildren(frag);
    };

    fill('ck-anaphylaxis-resp', CHECKLIST_SECTIONS.anaphylaxisResp, 'anaphy');
    fill('ck-intubation-resp', CHECKLIST_SECTIONS.intubationResp, 'cyan');
    fill('ck-intubation-must', [CHECKLIST_SECTIONS.intubationMust], 'must');

    updateChecklistSummary();
    renderStep3Handover();
  }

  // Req #9: Mirror checked CHECK LIST items inside Page 1 Step 3 「確認病情與交班」 WITHOUT timestamps
  function renderStep3Handover() {
    const box = document.getElementById('step3-handover');
    if (!box) return;

    const anaAll = [
      ...CHECKLIST_SECTIONS.anaphylaxisCore,
      ...CHECKLIST_SECTIONS.anaphylaxisShockSigns,
      ...CHECKLIST_SECTIONS.anaphylaxisResp
    ].filter((i) => Boolean(state.checks[i.id]));

    const intAll = [
      ...CHECKLIST_SECTIONS.intubationResp,
      CHECKLIST_SECTIONS.intubationMust
    ].filter((i) => Boolean(state.checks[i.id]));

    if (anaAll.length === 0 && intAll.length === 0) {
      box.className = 'handover-empty';
      box.textContent = '尚未於 CHECK LIST 勾選項目（勾選後自動帶入交班重點）';
      return;
    }

    box.className = 'handover-box';
    const frag = document.createDocumentFragment();

    const appendGroup = (title, isIntub, list) => {
      if (list.length === 0) return;
      frag.appendChild(el('div', `handover-group-title${isIntub ? ' intub' : ''}`, title));
      const ul = el('ul', 'handover-list');
      list.forEach((item) => ul.appendChild(el('li', null, item.plain)));
      frag.appendChild(ul);
    };

    appendGroup('▸ 致命性過敏性休克已勾選：', false, anaAll);
    appendGroup('▸ 呼吸衰竭需活人插管已勾選：', true, intAll);

    box.replaceChildren(frag);
  }

  function getChecklistQualification() {
    const total = Object.keys(state.checks).length;
    const isAnaphylaxisQualified =
      CHECKLIST_SECTIONS.anaphylaxisCore.some((i) => Boolean(state.checks[i.id])) ||
      CHECKLIST_SECTIONS.anaphylaxisShockSigns.some((i) => Boolean(state.checks[i.id])) ||
      CHECKLIST_SECTIONS.anaphylaxisResp.some((i) => Boolean(state.checks[i.id]));
    const intRespHit = CHECKLIST_SECTIONS.intubationResp.some((i) => Boolean(state.checks[i.id]));
    const intMustHit = Boolean(state.checks[CHECKLIST_SECTIONS.intubationMust.id]);
    const isIntubationQualified = intRespHit && intMustHit;
    return { total, isAnaphylaxisQualified, isIntubationQualified, intRespHit, intMustHit };
  }

  function updateChecklistSummary() {
    const q = getChecklistQualification();
    document.querySelectorAll('.ck-count-badge').forEach((badge) => {
      badge.textContent = String(q.total);
      badge.hidden = q.total === 0;
    });
    const collapsedCount = document.getElementById('collapsed-ck-count');
    if (collapsedCount) collapsedCount.textContent = `已勾選 ${q.total} 項`;

    const pillsEl = document.getElementById('checklist-status-pills');
    if (pillsEl) {
      const frag = document.createDocumentFragment();
      frag.appendChild(el('span', 'tag-pill tag-cyan tabular', `已勾選 ${q.total} 項`));
      if (q.isAnaphylaxisQualified) frag.appendChild(el('span', 'tag-pill tag-crimson', '符合：致命性過敏性休克'));
      if (q.isIntubationQualified) frag.appendChild(el('span', 'tag-pill tag-emerald', '符合：呼吸衰竭需活人插管'));
      else if (q.intRespHit || q.intMustHit) frag.appendChild(el('span', 'tag-pill tag-amber', '插管評估進行中'));
      pillsEl.replaceChildren(frag);
    }
  }

  function clearAllChecks() {
    const count = Object.keys(state.checks).length;
    if (count === 0) { showToast('目前沒有已勾選的項目'); return; }
    if (!window.confirm(`確定要清除全部 ${count} 項勾選紀錄與時間戳記嗎？`)) return;
    state.checks = Object.create(null);
    saveChecks();
    renderChecklist();
    showToast('已清除全部檢核項目與時間戳記');
  }

  function resetChecklistSection(sectionKey) {
    const ids =
      sectionKey === 'anaphylaxis'
        ? [
            ...CHECKLIST_SECTIONS.anaphylaxisCore.map((i) => i.id),
            ...ANAPHY_SHOCK_IDS,
            ...ANAPHY_RESP_IDS
          ]
        : [
            ...CHECKLIST_SECTIONS.intubationResp.map((i) => i.id),
            CHECKLIST_SECTIONS.intubationMust.id
          ];

    const hitCount = ids.filter((id) => Boolean(state.checks[id])).length;
    const label = sectionKey === 'anaphylaxis' ? '一、致命性過敏性休克' : '二、呼吸衰竭需活人插管個案';
    if (hitCount === 0) {
      showToast(`「${label}」目前沒有已勾選項目`);
      return;
    }
    ids.forEach((id) => { delete state.checks[id]; });
    saveChecks();
    renderChecklist();
    showToast(`已重置「${label}」共 ${hitCount} 項勾選`);
  }

  function resetAllSelections() {
    if (!window.confirm('確定要重置全部選擇嗎？\n（將清除 CHECK LIST 全部勾選、已約定接駁點、篩選條件並重設呼號為「巴陵 95」，不影響本機授權）')) {
      return;
    }
    state.checks = Object.create(null);
    saveChecks();

    state.selectedLocationId = null;
    try { localStorage.removeItem(STORAGE_KEY_LOC); } catch (_) {}

    state.stationFilter = 'all';
    state.alsFirstOnly = false;
    document.querySelectorAll('[data-filter]').forEach((p) => {
      p.classList.toggle('active', p.getAttribute('data-filter') === 'all');
    });
    const alsBtn = document.getElementById('btn-als-first');
    if (alsBtn) {
      alsBtn.classList.remove('active');
      alsBtn.textContent = 'ALS車先到';
    }

    setCallsign(DEFAULT_CALLSIGN, true);
    renderChecklist();
    renderLocations();
    renderStep3SelectedLocation();

    // Reset horizontal carousels back to first slide
    ['indications', 'outcomes'].forEach((name) => {
      document.querySelector(`[data-carousel-nav="${name}"] [data-slide-to="0"]`)?.click();
    });

    showToast('已重置全部選擇（不影響本機授權）');
  }

  // --------------------------------------------------------------------------
  // 10. Page 2 — High-DPI Retina Canvas Renderer (Req #4: Native Share Removed)
  // --------------------------------------------------------------------------
  function drawRoundRect(ctx, x, y, w, h, r) {
    const rad = Math.min(r, w / 2, h / 2);
    ctx.beginPath();
    ctx.moveTo(x + rad, y);
    ctx.arcTo(x + w, y, x + w, y + h, rad);
    ctx.arcTo(x + w, y + h, x, y + h, rad);
    ctx.arcTo(x, y + h, x, y, rad);
    ctx.arcTo(x, y, x + w, y, rad);
    ctx.closePath();
  }

  function wrapChineseText(ctx, text, maxWidth) {
    const lines = [];
    let current = '';
    for (const ch of text) {
      const test = current + ch;
      if (ctx.measureText(test).width > maxWidth && current.length > 0) {
        lines.push(current);
        current = ch;
      } else {
        current = test;
      }
    }
    if (current) lines.push(current);
    return lines;
  }

  function renderChecklistToCanvas() {
    const W = 1200;
    const PAD = 48;
    const CARD_W = W - PAD * 2;
    const FONT_SANS = '-apple-system, BlinkMacSystemFont, "Noto Sans CJK TC", "Noto Sans TC", "PingFang TC", "Microsoft JhengHei", sans-serif';

    const scratch = document.createElement('canvas');
    const mctx = scratch.getContext('2d');

    const measureRow = (item, rowWidth = CARD_W - 48) => {
      const rec = state.checks[item.id];
      const textMaxW = rowWidth - 84;
      mctx.font = `${rec ? '700' : '500'} 25px ${FONT_SANS}`;
      const baseLines = wrapChineseText(mctx, item.plain, textMaxW);
      let totalLines = baseLines.length;
      if (rec) {
        const lastLineW = mctx.measureText(baseLines[baseLines.length - 1] || '').width;
        mctx.font = `700 22px ${FONT_SANS}`;
        const bw = mctx.measureText(`✓ ${rec.time}`).width + 20;
        if (lastLineW + 14 + bw > textMaxW) totalLines += 1;
      }
      return { item, rec, h: Math.max(66, totalLines * 36 + 26) };
    };

    const s1CoreOrdered = [];
    CHECKLIST_SECTIONS.anaphylaxisCore.forEach((item) => {
      s1CoreOrdered.push(measureRow(item, CARD_W - 48));
      if (item.id === 'ana_c5') {
        CHECKLIST_SECTIONS.anaphylaxisShockSigns.forEach((sh) => s1CoreOrdered.push(measureRow(sh, CARD_W - 76)));
      }
    });
    const s1Resp = CHECKLIST_SECTIONS.anaphylaxisResp.map((i) => measureRow(i, CARD_W - 48));
    const s2Resp = CHECKLIST_SECTIONS.intubationResp.map((i) => measureRow(i, CARD_W - 48));
    const s2Must = measureRow(CHECKLIST_SECTIONS.intubationMust, CARD_W - 48);
    const sumH = (arr) => arr.reduce((acc, r) => acc + r.h + 10, 0);

    const headerH = 224;
    const s1H = 92 + sumH(s1CoreOrdered) + 54 + sumH(s1Resp) + 26;
    const s2H = 92 + 44 + sumH(s2Resp) + 58 + s2Must.h + 36;
    const footerH = 88;
    const H = PAD + headerH + 24 + s1H + 24 + s2H + 20 + footerH + PAD;

    const canvas = document.createElement('canvas');
    canvas.width = W;
    canvas.height = H;
    const ctx = canvas.getContext('2d');

    const bgGrad = ctx.createLinearGradient(0, 0, W, H);
    bgGrad.addColorStop(0, '#d8eefc');
    bgGrad.addColorStop(0.45, '#e8f5fb');
    bgGrad.addColorStop(1, '#dcf3ec');
    ctx.fillStyle = bgGrad;
    ctx.fillRect(0, 0, W, H);

    let y = PAD;

    // Header Card
    ctx.save();
    ctx.shadowColor = 'rgba(15, 23, 42, 0.10)';
    ctx.shadowBlur = 28;
    ctx.shadowOffsetY = 10;
    drawRoundRect(ctx, PAD, y, CARD_W, headerH, 28);
    ctx.fillStyle = 'rgba(255, 255, 255, 0.86)';
    ctx.fill();
    ctx.restore();
    drawRoundRect(ctx, PAD, y, CARD_W, headerH, 28);
    ctx.strokeStyle = 'rgba(255, 255, 255, 0.95)';
    ctx.lineWidth = 2;
    ctx.stroke();

    ['#ff5f57', '#febc2e', '#28c840'].forEach((c, idx) => {
      ctx.beginPath();
      ctx.arc(PAD + 34 + idx * 24, y + 32, 7.5, 0, Math.PI * 2);
      ctx.fillStyle = c;
      ctx.fill();
    });

    const nowStr = formatDateTime(new Date());
    ctx.fillStyle = '#0e7490';
    ctx.font = `700 20px ${FONT_SANS}`;
    ctx.fillText('巴陵接駁救護 V3 ｜ 現場評估檢核紀錄', PAD + 114, y + 39);
    ctx.textAlign = 'right';
    ctx.fillStyle = '#475569';
    ctx.font = `600 20px ${FONT_SANS}`;
    ctx.fillText(`匯出時間：${nowStr}`, PAD + CARD_W - 28, y + 39);
    ctx.textAlign = 'left';

    ctx.strokeStyle = 'rgba(15, 23, 42, 0.08)';
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.moveTo(PAD + 24, y + 58);
    ctx.lineTo(PAD + CARD_W - 24, y + 58);
    ctx.stroke();

    ctx.fillStyle = '#0f172a';
    ctx.font = `800 36px ${FONT_SANS}`;
    ctx.fillText('TP 支援適應症評估 CHECK LIST', PAD + 28, y + 108);

    const safeUnit = sanitizeCallsign(state.unitCallsign);
    const gpsText = isValidCoord(state.gps.lat, state.gps.lng)
      ? `定位座標：${state.gps.lat.toFixed(5)}, ${state.gps.lng.toFixed(5)}${state.gps.status === 'simulated' ? '（參考起點）' : ''}`
      : '定位座標：未取得 GPS';
    ctx.fillStyle = '#334155';
    ctx.font = `600 22px ${FONT_SANS}`;
    ctx.fillText(`出勤呼號：${safeUnit}    ｜    ${gpsText}`, PAD + 28, y + 148, CARD_W - 56);

    const q = getChecklistQualification();
    let px = PAD + 28;
    const py = y + 168;
    const drawPill = (label, bg, fg, border) => {
      ctx.font = `700 20px ${FONT_SANS}`;
      const pw = ctx.measureText(label).width + 28;
      drawRoundRect(ctx, px, py, pw, 36, 18);
      ctx.fillStyle = bg;
      ctx.fill();
      ctx.strokeStyle = border;
      ctx.lineWidth = 1.5;
      ctx.stroke();
      ctx.fillStyle = fg;
      ctx.fillText(label, px + 14, py + 25);
      px += pw + 12;
    };
    drawPill(`已勾選 ${q.total} 項`, 'rgba(8,145,178,0.12)', '#0e7490', 'rgba(8,145,178,0.35)');
    if (q.isAnaphylaxisQualified) drawPill('符合：致命性過敏性休克', 'rgba(220,38,38,0.12)', '#b91c1c', 'rgba(220,38,38,0.35)');
    if (q.isIntubationQualified) drawPill('符合：呼吸衰竭需活人插管', 'rgba(5,150,105,0.14)', '#047857', 'rgba(5,150,105,0.38)');

    y += headerH + 24;

    const drawRow = (rowObj, x, ry, width, accentColor, accentSoft, accentBorder) => {
      const checked = Boolean(rowObj.rec);
      drawRoundRect(ctx, x, ry, width, rowObj.h, 16);
      ctx.fillStyle = checked ? accentSoft : 'rgba(248, 250, 252, 0.88)';
      ctx.fill();
      ctx.strokeStyle = checked ? accentBorder : 'rgba(15, 23, 42, 0.10)';
      ctx.lineWidth = checked ? 2 : 1.2;
      ctx.stroke();

      const bx = x + 18;
      const by = ry + 18;
      drawRoundRect(ctx, bx, by, 30, 30, 8);
      if (checked) {
        ctx.fillStyle = accentColor;
        ctx.fill();
        ctx.strokeStyle = '#ffffff';
        ctx.lineWidth = 3.6;
        ctx.lineCap = 'round';
        ctx.lineJoin = 'round';
        ctx.beginPath();
        ctx.moveTo(bx + 7, by + 15);
        ctx.lineTo(bx + 13, by + 21);
        ctx.lineTo(bx + 23, by + 9);
        ctx.stroke();
      } else {
        ctx.fillStyle = '#ffffff';
        ctx.fill();
        ctx.strokeStyle = '#94a3b8';
        ctx.lineWidth = 2.2;
        ctx.stroke();
      }

      ctx.font = `${checked ? '700' : '500'} 25px ${FONT_SANS}`;
      const textX = x + 64;
      const textMaxW = width - 84;
      const baseLines = wrapChineseText(ctx, rowObj.item.plain, textMaxW);
      let lineY = ry + 41;
      baseLines.forEach((line, idx) => {
        ctx.fillStyle = '#0f172a';
        ctx.fillText(line, textX, lineY);
        if (checked && idx === baseLines.length - 1) {
          const lw = ctx.measureText(line).width;
          ctx.font = `700 22px ${FONT_SANS}`;
          const badgeText = `✓ ${rowObj.rec.time}`;
          const bw = ctx.measureText(badgeText).width + 20;
          if (lw + 14 + bw <= textMaxW) {
            drawRoundRect(ctx, textX + lw + 12, lineY - 24, bw, 30, 15);
            ctx.fillStyle = accentColor;
            ctx.fill();
            ctx.fillStyle = '#ffffff';
            ctx.fillText(badgeText, textX + lw + 22, lineY - 1);
          } else {
            lineY += 34;
            drawRoundRect(ctx, textX, lineY - 24, bw, 30, 15);
            ctx.fillStyle = accentColor;
            ctx.fill();
            ctx.fillStyle = '#ffffff';
            ctx.fillText(badgeText, textX + 10, lineY - 1);
          }
        }
        lineY += 36;
      });
    };

    // Section 1
    drawRoundRect(ctx, PAD, y, CARD_W, s1H, 24);
    ctx.fillStyle = 'rgba(255, 255, 255, 0.88)';
    ctx.fill();
    ctx.strokeStyle = 'rgba(220, 38, 38, 0.25)';
    ctx.lineWidth = 2;
    ctx.stroke();
    ctx.fillStyle = '#b91c1c';
    ctx.font = `800 29px ${FONT_SANS}`;
    ctx.fillText('一、致命性過敏性休克 CHECK LIST', PAD + 26, y + 48);
    ctx.fillStyle = '#475569';
    ctx.font = `600 20px ${FONT_SANS}`;
    ctx.fillText('經動植物螫咬傷或服用食藥物後，有下列致命性過敏反應臨床表現（已勾選附註時間）：', PAD + 26, y + 78, CARD_W - 52);

    let cy = y + 96;
    s1CoreOrdered.forEach((r) => {
      const indent = ANAPHY_SHOCK_IDS.includes(r.item.id) ? 28 : 0;
      drawRow(r, PAD + 24 + indent, cy, CARD_W - 48 - indent, '#dc2626', 'rgba(220,38,38,0.09)', 'rgba(220,38,38,0.34)');
      cy += r.h + 10;
    });
    ctx.fillStyle = '#0e7490';
    ctx.font = `800 22px ${FONT_SANS}`;
    ctx.fillText('▸ 其中「呼吸衰竭」細項：', PAD + 26, cy + 32);
    cy += 48;
    s1Resp.forEach((r) => { drawRow(r, PAD + 24, cy, CARD_W - 48, '#dc2626', 'rgba(220,38,38,0.09)', 'rgba(220,38,38,0.34)'); cy += r.h + 10; });

    y += s1H + 24;

    // Section 2
    drawRoundRect(ctx, PAD, y, CARD_W, s2H, 24);
    ctx.fillStyle = 'rgba(255, 255, 255, 0.88)';
    ctx.fill();
    ctx.strokeStyle = 'rgba(8, 145, 178, 0.28)';
    ctx.lineWidth = 2;
    ctx.stroke();
    ctx.fillStyle = '#0e7490';
    ctx.font = `800 29px ${FONT_SANS}`;
    ctx.fillText('二、呼吸衰竭需活人插管個案 CHECK LIST', PAD + 26, y + 48);
    ctx.fillStyle = '#475569';
    ctx.font = `600 20px ${FONT_SANS}`;
    ctx.fillText('須同時符合「呼吸衰竭表現」及下方處置後條件：', PAD + 26, y + 78);

    let cy2 = y + 96;
    ctx.fillStyle = '#0e7490';
    ctx.font = `800 22px ${FONT_SANS}`;
    ctx.fillText('▸ 條件 1｜呼吸衰竭表現：', PAD + 26, cy2 + 24);
    cy2 += 40;
    s2Resp.forEach((r) => { drawRow(r, PAD + 24, cy2, CARD_W - 48, '#0891b2', 'rgba(8,145,178,0.10)', 'rgba(8,145,178,0.36)'); cy2 += r.h + 10; });

    ctx.strokeStyle = 'rgba(5, 150, 105, 0.35)';
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(PAD + 28, cy2 + 24);
    ctx.lineTo(PAD + 330, cy2 + 24);
    ctx.moveTo(PAD + CARD_W - 330, cy2 + 24);
    ctx.lineTo(PAD + CARD_W - 28, cy2 + 24);
    ctx.stroke();
    ctx.textAlign = 'center';
    ctx.fillStyle = '#047857';
    ctx.font = `800 22px ${FONT_SANS}`;
    ctx.fillText('且（須同時滿足以下處置後條件）', W / 2, cy2 + 32);
    ctx.textAlign = 'left';

    cy2 += 52;
    drawRow(s2Must, PAD + 24, cy2, CARD_W - 48, '#059669', 'rgba(5,150,105,0.11)', 'rgba(5,150,105,0.38)');

    y += s2H + 20;
    ctx.fillStyle = '#475569';
    ctx.font = `600 20px ${FONT_SANS}`;
    ctx.fillText('桃園市政府消防局 巴陵接駁救護作業規範（第三版 V3 PWA）', PAD + 12, y + 40);
    ctx.textAlign = 'right';
    ctx.fillText(`共勾選 ${q.total} 項 ｜ ${nowStr}`, PAD + CARD_W - 12, y + 40);
    ctx.textAlign = 'left';

    return canvas;
  }

  function buildLineShareTextSummary() {
    const q = getChecklistQualification();
    const lines = [
      '【巴陵接駁救護｜適應症評估 CHECK LIST】',
      `呼號：${sanitizeCallsign(state.unitCallsign)}`,
      `時間：${formatDateTime(new Date())}`
    ];
    if (isValidCoord(state.gps.lat, state.gps.lng)) {
      lines.push(`位置：${state.gps.lat.toFixed(5)}, ${state.gps.lng.toFixed(5)}`);
    }
    const collect = (title, items) => {
      const hits = items.filter((i) => Boolean(state.checks[i.id]));
      if (!hits.length) return;
      lines.push('', `▸ ${title}`);
      hits.forEach((i) => lines.push(`☑ ${i.plain} [${state.checks[i.id].time}]`));
    };
    collect('致命性過敏性休克', [...CHECKLIST_SECTIONS.anaphylaxisCore, ...CHECKLIST_SECTIONS.anaphylaxisShockSigns, ...CHECKLIST_SECTIONS.anaphylaxisResp]);
    collect('呼吸衰竭需活人插管個案', [...CHECKLIST_SECTIONS.intubationResp, CHECKLIST_SECTIONS.intubationMust]);
    if (q.total === 0) lines.push('', '（尚未勾選任何細項）');
    return lines.join('\n');
  }

  let shareExportSeq = 0;

  async function openLineShareModal() {
    shareExportSeq += 1;
    const seq = shareExportSeq;
    const canvas = renderChecklistToCanvas();
    const filename = `als_shuttle_checklist_${formatFileStamp()}.png`;
    const dataUrl = canvas.toDataURL('image/png');
    state.lastShareFilename = filename;
    state.lastShareDataUrl = dataUrl;
    state.lastShareBlob = null;

    const previewImg = document.getElementById('share-preview-img');
    if (previewImg) previewImg.src = dataUrl;
    const modal = document.getElementById('modal-share');
    if (modal) modal.hidden = false;

    const blob = await new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));
    canvas.width = 0;
    canvas.height = 0;

    if (seq !== shareExportSeq) return;
    state.lastShareBlob = blob;
  }

  function downloadShareImage() {
    if (!state.lastShareDataUrl || !state.lastShareDataUrl.startsWith('data:image/png;base64,')) return;
    const a = document.createElement('a');
    a.href = state.lastShareDataUrl;
    a.download = state.lastShareFilename || 'baling_ems_checklist.png';
    document.body.appendChild(a);
    a.click();
    a.remove();
    showToast('已下載檢核表圖片（PNG）');
  }

  async function copyShareImageToClipboard() {
    if (!state.lastShareBlob) return;
    try {
      if (navigator.clipboard && window.ClipboardItem) {
        await navigator.clipboard.write([new ClipboardItem({ 'image/png': state.lastShareBlob })]);
        showToast('已複製圖片！可直接於 LINE 貼上');
        return;
      }
      throw new Error('unsupported');
    } catch (_) {
      downloadShareImage();
    }
  }

  function openLineTextShare() {
    const safeUrl = sanitizeExternalUrl(`https://line.me/R/share?text=${encodeURIComponent(buildLineShareTextSummary())}`);
    if (safeUrl !== '#') window.open(safeUrl, '_blank', 'noopener,noreferrer');
  }

  // --------------------------------------------------------------------------
  // 11. Concurrency-Safe OSRM Routing Engine
  // --------------------------------------------------------------------------
  function computeOfflineTable(originLat, originLng) {
    const MOUNTAIN_FACTOR = 1.35;
    const AVG_SPEED_MPS = (38 * 1000) / 3600;
    const res = Object.create(null);
    SHUTTLE_LOCATIONS.forEach((loc) => {
      const d = haversineMeters(originLat, originLng, loc.lat, loc.lng) * MOUNTAIN_FACTOR;
      res[loc.id] = { distanceM: d, durationS: d / AVG_SPEED_MPS, mode: 'offline' };
    });
    return res;
  }

  async function queryOsrmTable(originLat, originLng, externalSignal) {
    if (!isValidCoord(originLat, originLng)) return null;
    const coords = [
      `${originLng.toFixed(6)},${originLat.toFixed(6)}`,
      ...SHUTTLE_LOCATIONS.map((l) => `${l.lng.toFixed(6)},${l.lat.toFixed(6)}`)
    ].join(';');

    const url = `https://router.project-osrm.org/table/v1/driving/${coords}?sources=0&annotations=duration,distance`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5500);
    const onExternalAbort = () => controller.abort();
    if (externalSignal) {
      if (externalSignal.aborted) { clearTimeout(timer); return null; }
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }

    try {
      const res = await fetch(url, { signal: controller.signal, credentials: 'omit', referrerPolicy: 'no-referrer' });
      clearTimeout(timer);
      if (!res.ok) return null;
      const data = await res.json();
      if (!data || data.code !== 'Ok' || !Array.isArray(data.distances) || !Array.isArray(data.durations)) return null;
      const distRow = data.distances[0];
      const durRow = data.durations[0];
      if (!Array.isArray(distRow) || !Array.isArray(durRow)) return null;

      const out = Object.create(null);
      let validCount = 0;
      SHUTTLE_LOCATIONS.forEach((loc, idx) => {
        const d = distRow[idx + 1];
        const t = durRow[idx + 1];
        if (typeof d === 'number' && Number.isFinite(d) && d >= 0 && d < 5000000 && typeof t === 'number' && Number.isFinite(t) && t >= 0 && t < 86400) {
          out[loc.id] = { distanceM: d, durationS: t, mode: 'osrm' };
          validCount += 1;
        }
      });
      return validCount > 0 ? out : null;
    } catch (_) {
      clearTimeout(timer);
      return null;
    } finally {
      if (externalSignal) externalSignal.removeEventListener('abort', onExternalAbort);
    }
  }

  async function fetchMyRoutes(originLat, originLng) {
    if (!isValidCoord(originLat, originLng)) return;
    state.myRouteSeq += 1;
    const seq = state.myRouteSeq;
    if (state.myAbortController) state.myAbortController.abort();
    state.myAbortController = new AbortController();

    const offline = computeOfflineTable(originLat, originLng);
    state.routes = offline;
    state.routeSource = 'offline';
    updateGpsUi();
    renderLocations();

    const osrm = await queryOsrmTable(originLat, originLng, state.myAbortController.signal);
    if (seq !== state.myRouteSeq) return;
    if (osrm) {
      const merged = Object.create(null);
      SHUTTLE_LOCATIONS.forEach((l) => { merged[l.id] = osrm[l.id] || offline[l.id]; });
      state.routes = merged;
      state.routeSource = 'osrm';
      state.gps.lastRouteLat = originLat;
      state.gps.lastRouteLng = originLng;
      updateGpsUi();
      renderLocations();
    }
  }

  async function loadSupportUnitRoutes(unitKey) {
    if (!hasOwn(SUPPORT_UNITS, unitKey)) return;
    const unit = SUPPORT_UNITS[unitKey];
    const cached = state.supportRoutesCache[unitKey];
    if (cached && cached.mode === 'osrm') { renderLocations(); return; }

    const offline = computeOfflineTable(unit.lat, unit.lng);
    if (!cached) state.supportRoutesCache[unitKey] = { routes: offline, mode: 'offline' };
    renderLocations();

    if (state.supportInFlight[unitKey]) return;
    state.supportInFlight[unitKey] = true;
    try {
      const osrm = await queryOsrmTable(unit.lat, unit.lng, null);
      if (osrm) {
        const merged = Object.create(null);
        SHUTTLE_LOCATIONS.forEach((l) => { merged[l.id] = osrm[l.id] || offline[l.id]; });
        state.supportRoutesCache[unitKey] = { routes: merged, mode: 'osrm' };
        if (state.supportUnit === unitKey) renderLocations();
      }
    } finally {
      delete state.supportInFlight[unitKey];
    }
  }

  function setSupportUnit(unitKey) {
    if (!hasOwn(SUPPORT_UNITS, unitKey)) return;
    state.supportUnit = unitKey;
    try { localStorage.setItem(STORAGE_KEY_SUPPORT, unitKey); } catch (_) {}
    document.querySelectorAll('.support-select').forEach((sel) => { if (sel.value !== unitKey) sel.value = unitKey; });
    loadSupportUnitRoutes(unitKey);
    showToast(`支援單位已切換為「${SUPPORT_UNITS[unitKey].name}」`);
  }

  // --------------------------------------------------------------------------
  // 12. Automatic GPS + 「目前位置」 Button
  // --------------------------------------------------------------------------
  function updateOriginButtonsUi() {
    document.getElementById('btn-use-current-gps')?.classList.toggle('active-origin', state.originMode === 'gps');
    document.getElementById('btn-sim-baling')?.classList.toggle('active-origin', state.originMode === 'baling');
    document.getElementById('btn-sim-fuxing')?.classList.toggle('active-origin', state.originMode === 'fuxing');
  }

  function updateGpsUi() {
    const bannerTitle = document.getElementById('gps-banner-title');
    const bannerSub = document.getElementById('gps-banner-sub');
    const collapsedPill = document.getElementById('collapsed-origin-pill');
    const g = state.gps;
    updateOriginButtonsUi();

    if (g.status === 'locked' && isValidCoord(g.lat, g.lng)) {
      const acc = typeof g.accuracy === 'number' && Number.isFinite(g.accuracy) ? `±${Math.round(g.accuracy)}m` : '高精準';
      if (bannerTitle) bannerTitle.textContent = `目前位置（GPS 已定位，精準度 ${acc}）`;
      if (bannerSub) bannerSub.textContent = `座標 ${g.lat.toFixed(5)}, ${g.lng.toFixed(5)} ｜ ${state.routeSource === 'osrm' ? '即時道路導航估算' : '山區離線距離估算'} ｜ 更新 ${g.updatedAt}`;
      if (collapsedPill) collapsedPill.textContent = 'GPS 已定位';
    } else if (g.status === 'searching') {
      if (bannerTitle) bannerTitle.textContent = '正在取得目前位置 GPS 定位...';
      if (bannerSub) bannerSub.textContent = '請允許瀏覽器定位權限，即可自動計算目前位置至各接駁點車程。';
      if (collapsedPill) collapsedPill.textContent = '定位中';
    } else if (g.status === 'simulated' && isValidCoord(g.lat, g.lng)) {
      if (bannerTitle) bannerTitle.textContent = `使用參考起點：${g.label}`;
      if (bannerSub) bannerSub.textContent = `座標 ${g.lat.toFixed(5)}, ${g.lng.toFixed(5)} ｜ ${state.routeSource === 'osrm' ? '即時道路導航估算' : '山區離線距離估算'}（點按「目前位置」可切回即時 GPS）`;
      if (collapsedPill) collapsedPill.textContent = hasOwn(REFERENCE_ORIGINS, state.originMode) ? REFERENCE_ORIGINS[state.originMode].shortName : '參考起點';
    } else {
      if (bannerTitle) bannerTitle.textContent = g.status === 'denied' ? '尚未授權 GPS 定位權限' : '暫時無法取得目前位置 GPS';
      if (bannerSub) bannerSub.textContent = '請確認裝置定位已開啟後點按「目前位置」，或先以巴陵／復興分隊試算。';
      if (collapsedPill) collapsedPill.textContent = '待定位';
    }
  }

  function onPositionSuccess(pos) {
    if (state.originMode !== 'gps' || !pos || !pos.coords) return;
    const { latitude, longitude, accuracy } = pos.coords;
    if (!isValidCoord(latitude, longitude)) return;
    const moved = state.gps.lastRouteLat == null ? Infinity : haversineMeters(state.gps.lastRouteLat, state.gps.lastRouteLng, latitude, longitude);

    state.gps.status = 'locked';
    state.gps.lat = latitude;
    state.gps.lng = longitude;
    state.gps.accuracy = accuracy;
    state.gps.updatedAt = formatTimeHMS(new Date());
    state.gps.label = '';
    updateGpsUi();
    if (moved > 150 || state.routeSource !== 'osrm') fetchMyRoutes(latitude, longitude);
  }

  function onPositionError(err) {
    if (state.originMode !== 'gps') return;
    state.gps.status = err && err.code === 1 ? 'denied' : 'error';
    updateGpsUi();
    renderLocations();
  }

  function requestCurrentGPS(isUserClick = false) {
    state.originMode = 'gps';
    if (!('geolocation' in navigator)) {
      state.gps.status = 'error';
      updateGpsUi();
      if (isUserClick) showToast('此瀏覽器不支援 GPS 定位');
      return;
    }
    state.gps.status = 'searching';
    state.gps.lastRouteLat = null;
    updateGpsUi();
    if (isUserClick) showToast('正在定位目前位置...');

    navigator.geolocation.getCurrentPosition(onPositionSuccess, onPositionError, {
      enableHighAccuracy: true,
      timeout: 12000,
      maximumAge: isUserClick ? 0 : 10000
    });

    if (state.gps.watchId != null) navigator.geolocation.clearWatch(state.gps.watchId);
    state.gps.watchId = navigator.geolocation.watchPosition(onPositionSuccess, () => {}, {
      enableHighAccuracy: true,
      timeout: 15000,
      maximumAge: 10000
    });
  }

  function useReferenceOrigin(key) {
    if (!hasOwn(REFERENCE_ORIGINS, key)) return;
    // Bug #3 fix: Stop background GPS watcher when switching to reference origin to save battery
    if (state.gps.watchId != null && 'geolocation' in navigator) {
      navigator.geolocation.clearWatch(state.gps.watchId);
      state.gps.watchId = null;
    }
    const ref = REFERENCE_ORIGINS[key];
    state.originMode = key;
    state.gps.status = 'simulated';
    state.gps.lat = ref.lat;
    state.gps.lng = ref.lng;
    state.gps.accuracy = null;
    state.gps.updatedAt = formatTimeHMS(new Date());
    state.gps.label = ref.name;
    state.gps.lastRouteLat = null;
    updateGpsUi();
    fetchMyRoutes(ref.lat, ref.lng);
    showToast(`已以「${ref.shortName}」試算各接駁點車程與距離`);
  }

  // --------------------------------------------------------------------------
  // 13. Page 3 — Location Cards + ALS車先到 + Step 3 約定接駁點同步
  // --------------------------------------------------------------------------
  function getRoundedMinutes(durationS) {
    if (typeof durationS !== 'number' || !Number.isFinite(durationS) || durationS < 0) return null;
    return Math.max(1, Math.round(durationS / 60));
  }

  function setSelectedLocation(locId, keepSelectedOnly = false) {
    if (locId === null) {
      state.selectedLocationId = null;
      try { localStorage.removeItem(STORAGE_KEY_LOC); } catch (_) {}
      renderLocations();
      renderStep3SelectedLocation();
      showToast('已清除約定接駁點');
      return;
    }
    if (!VALID_LOCATION_IDS.has(locId)) return;
    if (!keepSelectedOnly && state.selectedLocationId === locId) {
      state.selectedLocationId = null;
      try { localStorage.removeItem(STORAGE_KEY_LOC); } catch (_) {}
      renderLocations();
      renderStep3SelectedLocation();
      showToast('已取消約定接駁點');
      return;
    }
    state.selectedLocationId = locId;
    try { localStorage.setItem(STORAGE_KEY_LOC, locId); } catch (_) {}
    const loc = SHUTTLE_LOCATIONS.find((l) => l.id === locId);
    renderLocations();
    renderStep3SelectedLocation();
    if (!keepSelectedOnly && loc) {
      showToast(`已約定接駁點：${loc.name}（已同步至第 1 頁三方通話）`);
    }
  }

  function renderStep3SelectedLocation() {
    const box = document.getElementById('step3-selected-loc');
    if (!box) return;

    const loc = state.selectedLocationId
      ? SHUTTLE_LOCATIONS.find((l) => l.id === state.selectedLocationId)
      : null;

    if (!loc) {
      box.className = 'selected-loc-empty';
      const frag = document.createDocumentFragment();
      frag.appendChild(el('span', null, '尚未選擇接駁點（前往第 3 頁點選「設為約定點」或點擊導航即自動同步）'));
      const pickBtn = el('button', 'btn btn-sm selected-loc-pick-btn', '前往選擇接駁點 →');
      pickBtn.type = 'button';
      pickBtn.addEventListener('click', () => switchPage('page-locations'));
      frag.appendChild(pickBtn);
      box.replaceChildren(frag);
      return;
    }

    const myRoute = state.routes[loc.id];
    const supUnit = SUPPORT_UNITS[state.supportUnit];
    const supRoute = state.supportRoutesCache[state.supportUnit]?.routes?.[loc.id];
    const myMins = myRoute ? getRoundedMinutes(myRoute.durationS) : null;
    const supMins = supRoute ? getRoundedMinutes(supRoute.durationS) : null;
    const leadMin = myMins != null && supMins != null ? myMins - supMins : null;

    box.className = 'selected-loc-box';
    const frag = document.createDocumentFragment();

    const head = el('div', 'selected-loc-head');
    head.appendChild(el('span', 'tag-pill tag-emerald', '✓ 已約定接駁點'));
    head.appendChild(el('span', 'selected-loc-station tabular', `${loc.stationName} ${loc.num}`));
    frag.appendChild(head);

    frag.appendChild(el('div', 'selected-loc-name', loc.name));
    frag.appendChild(el('div', 'selected-loc-sub', loc.sub));

    const meta = el('div', 'selected-loc-meta tabular');
    const myLine = myRoute
      ? `我車（${state.unitCallsign}）：${formatDuration(myRoute.durationS)}・${formatDistance(myRoute.distanceM)}`
      : `我車（${state.unitCallsign}）：待定位`;
    meta.appendChild(el('div', 'selected-loc-eta-line', myLine));

    let supLine = `支援（${supUnit.name}）：${supRoute ? `${formatDuration(supRoute.durationS)}・${formatDistance(supRoute.distanceM)}` : '計算中...'}`;
    if (leadMin != null && leadMin > 0) supLine += `（ALS 先到 ${leadMin} 分）`;
    else if (leadMin === 0) supLine += '（ALS 同步抵達）';
    meta.appendChild(el('div', 'selected-loc-eta-line sup', supLine));
    frag.appendChild(meta);

    const actions = el('div', 'selected-loc-actions');
    const navLink = el('a', 'btn btn-primary btn-sm', '開啟導航');
    navLink.href = buildGoogleMapsNavUrl(loc);
    navLink.target = '_blank';
    navLink.rel = 'noopener noreferrer';

    const changeBtn = el('button', 'btn btn-sm', '更換');
    changeBtn.type = 'button';
    changeBtn.addEventListener('click', () => switchPage('page-locations'));

    const clearBtn = el('button', 'btn btn-danger btn-sm', '清除');
    clearBtn.type = 'button';
    clearBtn.addEventListener('click', () => setSelectedLocation(null));

    actions.append(navLink, changeBtn, clearBtn);
    frag.appendChild(actions);

    box.replaceChildren(frag);
  }

  function buildLocationCard(loc) {
    const myRoute = state.routes[loc.id];
    const supUnit = SUPPORT_UNITS[state.supportUnit];
    const supRoute = state.supportRoutesCache[state.supportUnit]?.routes?.[loc.id];
    const isSelected = state.selectedLocationId === loc.id;

    // Calculate ALS lead time from displayed rounded integer minutes so on-screen arithmetic is 100% consistent
    const myMins = myRoute ? getRoundedMinutes(myRoute.durationS) : null;
    const supMins = supRoute ? getRoundedMinutes(supRoute.durationS) : null;
    const leadMin = myMins != null && supMins != null ? myMins - supMins : null;
    const isSweetSpot = leadMin != null && leadMin >= 10 && leadMin <= 20;

    const a = el('a', `loc-card${isSweetSpot ? ' sweet-spot' : ''}${isSelected ? ' is-selected' : ''}`);
    a.href = buildGoogleMapsNavUrl(loc);
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    a.dataset.station = loc.station;
    a.dataset.locId = loc.id;
    a.setAttribute('aria-label', `開啟 Google Maps 導航至 ${loc.stationName} ${loc.num} ${loc.name}`);
    a.addEventListener('click', () => {
      setSelectedLocation(loc.id, true);
    });

    const top = el('div', 'loc-top');
    const idWrap = el('div', 'loc-id-wrap');
    idWrap.appendChild(el('span', 'loc-num tabular', loc.num));
    const titleBox = el('div');
    titleBox.appendChild(el('h4', 'loc-title', loc.name));
    titleBox.appendChild(el('p', 'loc-sub', loc.sub));
    idWrap.appendChild(titleBox);

    const topActions = el('div', 'loc-top-actions');
    const selectBtn = el('button', `loc-select-btn${isSelected ? ' selected' : ''}`, isSelected ? '✓ 已約定' : '設為約定點');
    selectBtn.type = 'button';
    selectBtn.setAttribute('aria-pressed', isSelected ? 'true' : 'false');
    selectBtn.setAttribute('aria-label', isSelected ? `取消約定 ${loc.name}` : `將 ${loc.name} 設為約定接駁點`);
    selectBtn.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
      setSelectedLocation(loc.id, false);
    });

    const qrBtn = el('button', 'loc-qr-btn');
    qrBtn.type = 'button';
    qrBtn.title = '顯示此接駁點 QR Code';
    qrBtn.setAttribute('aria-label', `顯示 ${loc.name} QR Code`);
    qrBtn.appendChild(createSvgIcon(18, 1.9, ICON_SPECS.qr));
    qrBtn.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
      openQrModal(loc);
    });
    topActions.append(selectBtn, qrBtn);
    top.append(idWrap, topActions);

    const myOriginLabel =
      state.originMode === 'gps'
        ? '目前位置'
        : hasOwn(REFERENCE_ORIGINS, state.originMode)
          ? REFERENCE_ORIGINS[state.originMode].shortName
          : '目前位置';

    const myEtaStr = myRoute ? formatDuration(myRoute.durationS) : state.gps.status === 'searching' ? '定位中...' : '待定位';
    const myDistStr = myRoute ? formatDistance(myRoute.distanceM) : '—';
    const supEtaStr = supRoute ? formatDuration(supRoute.durationS) : '計算中...';
    const supDistStr = supRoute ? formatDistance(supRoute.distanceM) : '—';

    const makeTelemetryRow = (rowCls, iconSpec, whoText, etaText, distText) => {
      const row = el('div', `telemetry-row ${rowCls}`);
      const who = el('span', 'telemetry-who');
      who.append(createSvgIcon(13, 2.2, iconSpec), el('span', null, whoText));
      const vals = el('span', 'telemetry-vals tabular');
      vals.append(el('span', 't-eta', etaText), el('span', 't-dist', distText));
      row.append(who, vals);
      return row;
    };

    const telemetry = el('div', 'telemetry-stack');
    telemetry.append(
      makeTelemetryRow('me-row', ICON_SPECS.me, myOriginLabel, myEtaStr, myDistStr),
      makeTelemetryRow('support-row', ICON_SPECS.support, `支援：${supUnit.name}`, supEtaStr, supDistStr)
    );

    const footer = el('div', 'loc-footer');
    const badges = el('div', 'loc-badges');
    if (leadMin != null && leadMin >= 0) {
      if (isSweetSpot) {
        badges.appendChild(el('span', 'tag-pill tag-emerald', `優先推薦｜ALS 先到 ${leadMin} 分`));
      } else if (leadMin === 0) {
        badges.appendChild(el('span', 'tag-pill tag-indigo', 'ALS 同步抵達'));
      } else {
        badges.appendChild(el('span', 'tag-pill tag-indigo', `ALS 先到 ${leadMin} 分`));
      }
    }
    if (myRoute || supRoute) {
      const isOsrm = myRoute?.mode === 'osrm' || supRoute?.mode === 'osrm';
      badges.appendChild(el('span', `tag-pill ${isOsrm ? 'tag-cyan' : 'tag-amber'}`, isOsrm ? '道路估算' : '離線估算'));
    }

    const cta = el('span', 'nav-cta');
    cta.append(createSvgIcon(15, 2.2, ICON_SPECS.nav), el('span', null, 'Google Maps 導航'));
    footer.append(badges, cta);

    a.append(top, telemetry, footer);
    return a;
  }

  function renderLocations() {
    const fuxingGroup = document.getElementById('group-fuxing');
    const balingGroup = document.getElementById('group-baling');
    const alsGroup = document.getElementById('group-als-first');
    const adviceBanner = document.getElementById('als-advice-banner');

    if (adviceBanner) adviceBanner.hidden = !state.alsFirstOnly;

    const fillGrid = (gridId, items, emptyMsg) => {
      const grid = document.getElementById(gridId);
      if (!grid) return;
      const frag = document.createDocumentFragment();
      if (items.length === 0 && emptyMsg) {
        frag.appendChild(el('div', 'empty-state-card', emptyMsg));
      } else {
        items.forEach((loc) => frag.appendChild(buildLocationCard(loc)));
      }
      grid.replaceChildren(frag);
    };

    // Req #11: ALS車先到 mode -> filter ONLY where ALS arrives before/with us, sorted by ALS fastest arrival
    if (state.alsFirstOnly) {
      if (fuxingGroup) fuxingGroup.hidden = true;
      if (balingGroup) balingGroup.hidden = true;
      if (alsGroup) {
        alsGroup.hidden = false;
        const supRoutes = state.supportRoutesCache[state.supportUnit]?.routes;
        const filtered = SHUTTLE_LOCATIONS
          .filter((l) => state.stationFilter === 'all' || l.station === state.stationFilter)
          .filter((l) => {
            const mr = state.routes[l.id];
            const sr = supRoutes?.[l.id];
            if (!mr || !sr) return false;
            return getRoundedMinutes(sr.durationS) <= getRoundedMinutes(mr.durationS);
          })
          .sort((a, b) => (supRoutes[a.id]?.durationS ?? Infinity) - (supRoutes[b.id]?.durationS ?? Infinity));

        const hasMyLoc = Object.keys(state.routes).length > 0;
        const emptyMsg = !hasMyLoc
          ? '尚未取得我方位置（請按「目前位置」或選擇「巴陵／復興分隊試算」後即可篩選 ALS 先到接駁點）。'
          : `目前所選條件下沒有「${SUPPORT_UNITS[state.supportUnit].name}」先抵達的接駁點，建議改選「全部地點」或更換其他支援分隊。`;
        fillGrid('grid-als-first', filtered, emptyMsg);
      }
      renderStep3SelectedLocation();
      return;
    }

    if (alsGroup) alsGroup.hidden = true;
    const showFuxing = state.stationFilter === 'all' || state.stationFilter === 'fuxing';
    const showBaling = state.stationFilter === 'all' || state.stationFilter === 'baling';

    if (fuxingGroup) {
      fuxingGroup.hidden = !showFuxing;
      fillGrid('grid-fuxing', SHUTTLE_LOCATIONS.filter((l) => l.station === 'fuxing'));
    }
    if (balingGroup) {
      balingGroup.hidden = !showBaling;
      fillGrid('grid-baling', SHUTTLE_LOCATIONS.filter((l) => l.station === 'baling'));
    }
    renderStep3SelectedLocation();
  }

  function openQrModal(loc) {
    const modal = document.getElementById('modal-qr');
    if (!modal) return;
    document.getElementById('qr-modal-title').textContent = `${loc.stationName} ${loc.num}｜${loc.name}`;
    document.getElementById('qr-modal-sub').textContent = loc.sub;
    document.getElementById('qr-modal-img').src = SAFE_QR_PATH_RE.test(loc.qrPath) ? loc.qrPath : '';
    document.getElementById('qr-modal-nav-link').href = buildGoogleMapsNavUrl(loc);
    document.getElementById('qr-modal-pin-link').href = sanitizeExternalUrl(loc.shortUrl);
    modal.hidden = false;
  }

  // --------------------------------------------------------------------------
  // 14. PWA Registration & Install (加入桌面)
  // --------------------------------------------------------------------------
  function initPwa() {
    if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost' || location.hostname === '127.0.0.1')) {
      navigator.serviceWorker.register('./sw.js', { scope: './' }).catch(() => {});
    }
    window.addEventListener('beforeinstallprompt', (e) => {
      e.preventDefault();
      state.deferredInstallPrompt = e;
    });
    window.addEventListener('appinstalled', () => {
      state.deferredInstallPrompt = null;
      showToast('已成功加入桌面');
    });
  }

  async function handleInstallClick() {
    if (state.deferredInstallPrompt) {
      state.deferredInstallPrompt.prompt();
      await state.deferredInstallPrompt.userChoice;
      state.deferredInstallPrompt = null;
      return;
    }
    const modal = document.getElementById('modal-install');
    if (modal) modal.hidden = false;
  }

  // --------------------------------------------------------------------------
  // 15. Bind Events & Boot
  // --------------------------------------------------------------------------
  function bindEvents() {
    document.querySelectorAll('[data-page-target]').forEach((btn) => {
      btn.addEventListener('click', () => switchPage(btn.getAttribute('data-page-target')));
    });

    document.querySelectorAll('[data-jump-checklist]').forEach((card) => {
      const targetId = card.getAttribute('data-jump-checklist');
      card.addEventListener('click', () => jumpToChecklistSection(targetId));
      card.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          jumpToChecklistSection(targetId);
        }
      });
    });

    // Req #5: Callsign presets (巴陵 95 / 93 / 91) + custom input
    document.querySelectorAll('[data-callsign-preset]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const val = btn.getAttribute('data-callsign-preset');
        if (CALLSIGN_PRESETS.includes(val)) setCallsign(val, true);
      });
    });

    document.getElementById('unit-callsign-input')?.addEventListener('input', (e) => {
      setCallsign(e.target.value, true);
    });

    // Tap collapsed header to expand smoothly without flicker
    [
      document.getElementById('header-workflow'),
      document.getElementById('header-checklist'),
      document.getElementById('header-locations')
    ].forEach((hdr) => {
      hdr?.addEventListener('click', (e) => {
        if (hdr.classList.contains('is-collapsed') && !e.target.closest('button, input, a')) {
          hdr.classList.remove('is-collapsed');
          collapseLockUntil = performance.now() + 350;
        }
      });
    });

    window.addEventListener('scroll', updateCollapsibleHeaders, { passive: true });

    document.getElementById('btn-reset-all')?.addEventListener('click', resetAllSelections);
    document.getElementById('btn-theme')?.addEventListener('click', toggleTheme);
    document.getElementById('btn-install-pwa')?.addEventListener('click', handleInstallClick);

    document.getElementById('btn-use-current-gps')?.addEventListener('click', () => requestCurrentGPS(true));
    document.getElementById('btn-gps-quick')?.addEventListener('click', () => requestCurrentGPS(true));
    document.getElementById('btn-sim-baling')?.addEventListener('click', () => useReferenceOrigin('baling'));
    document.getElementById('btn-sim-fuxing')?.addEventListener('click', () => useReferenceOrigin('fuxing'));

    document.querySelectorAll('.support-select').forEach((sel) => {
      sel.value = state.supportUnit;
      sel.addEventListener('change', (e) => setSupportUnit(e.target.value));
    });

    document.getElementById('btn-clear-checks')?.addEventListener('click', clearAllChecks);
    document.getElementById('btn-reset-anaphylaxis')?.addEventListener('click', () => resetChecklistSection('anaphylaxis'));
    document.getElementById('btn-reset-intubation')?.addEventListener('click', () => resetChecklistSection('intubation'));
    document.getElementById('btn-intub-guard-goto')?.addEventListener('click', () => {
      const modal = document.getElementById('modal-intub-guard');
      if (modal) modal.hidden = true;
      const target = document.getElementById(intubGuardScrollTargetId) || document.getElementById('section-intubation');
      if (target) {
        target.scrollIntoView({ behavior: 'smooth', block: 'center' });
        const sec = document.getElementById('section-intubation');
        if (sec) {
          sec.classList.add('jump-highlight');
          setTimeout(() => sec.classList.remove('jump-highlight'), 1500);
        }
      }
    });
    document.getElementById('btn-intub-guard-reset')?.addEventListener('click', () => {
      resetChecklistSection('intubation');
      const modal = document.getElementById('modal-intub-guard');
      if (modal) modal.hidden = true;
    });
    document.getElementById('btn-share-line')?.addEventListener('click', openLineShareModal);
    document.getElementById('btn-share-line-top')?.addEventListener('click', openLineShareModal);

    document.getElementById('btn-download-png')?.addEventListener('click', downloadShareImage);
    document.getElementById('btn-copy-png')?.addEventListener('click', copyShareImageToClipboard);
    document.getElementById('btn-line-text')?.addEventListener('click', openLineTextShare);

    const validFilters = new Set(['all', 'fuxing', 'baling']);
    document.querySelectorAll('[data-filter]').forEach((pill) => {
      pill.addEventListener('click', () => {
        const next = pill.getAttribute('data-filter');
        if (!validFilters.has(next)) return;
        state.stationFilter = next;
        document.querySelectorAll('[data-filter]').forEach((p) => p.classList.toggle('active', p === pill));
        renderLocations();
      });
    });

    // Req #11: ALS車先到 toggle button
    document.getElementById('btn-als-first')?.addEventListener('click', (e) => {
      state.alsFirstOnly = !state.alsFirstOnly;
      e.currentTarget.classList.toggle('active', state.alsFirstOnly);
      e.currentTarget.textContent = state.alsFirstOnly ? '✓ ALS車先到' : 'ALS車先到';
      renderLocations();
    });

    document.querySelectorAll('[data-close-modal]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const modal = btn.closest('.modal-backdrop');
        if (modal) modal.hidden = true;
      });
    });
    document.querySelectorAll('.modal-backdrop').forEach((backdrop) => {
      backdrop.addEventListener('click', (e) => { if (e.target === backdrop) backdrop.hidden = true; });
    });
    window.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') document.querySelectorAll('.modal-backdrop').forEach((m) => { m.hidden = true; });
    });
  }

  let telemetryBooted = false;
  function startAuthorizedTelemetry() {
    if (telemetryBooted) return;
    telemetryBooted = true;
    requestCurrentGPS(false);
    loadSupportUnitRoutes(state.supportUnit);
  }

  document.addEventListener('DOMContentLoaded', () => {
    loadSavedState();
    updateThemeLabel();
    syncCallsignUi();
    renderChecklist();
    renderLocations();
    initCarousel('indications');
    initCarousel('outcomes');
    bindEvents();
    initPwa();
    if (window.ALS_AUTH && window.ALS_AUTH.isAuthorized()) {
      startAuthorizedTelemetry();
    } else {
      window.addEventListener('als-auth-unlocked', startAuthorizedTelemetry, { once: true });
    }
  });
})();
