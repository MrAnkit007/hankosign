/* HankoSign Phase 5 — "Fill it yourself" client.
   Runs entirely in the browser: pdf.js renders, tap detection
   (assets/formdetect.js) finds letter boxes / boxes / lines locally,
   items are drawn locally, output is written locally with bundled
   pdf-lib (assets/pdflib/). Nothing leaves the device except two
   explicit user actions: "Save a copy here" (uploads the original +
   items JSON to the same-origin saveUrl) and opt-in details sync
   (same-origin detailsUrl). Zero external requests; every URL below
   is relative/same-origin. User text is only ever set via
   textContent; innerHTML is used solely for static icon templates.
   Mounts into #fill-root; config in window.HANKO_FILL =
   {csrf, saveUrl, detailsUrl, savedSigUrl, userName, userEmail,
    detailsSyncEnabled, serverDetails}. Styling: parent theme.css,
   all classes prefixed fill-. */
(function () {
  'use strict';
  var cfg = window.HANKO_FILL || {};
  var MAX_PAGES = 60, MAX_BYTES = 25 * 1024 * 1024, MASK_SCALE = 2;
  var FONT = 'Arial, Helvetica, sans-serif';
  var INKS = [{ name: 'Black', c: '#111418' }, { name: 'Blue', c: '#1D3FB0' }];
  var DETAILS_KEY = 'hankosign-fill-details-v1';
  var SESSION_MS = 7 * 24 * 3600 * 1000;
  var STARTER = [
    ['name', 'Full name', ''], ['father', "Father's name", ''],
    ['mother', "Mother's name", ''], ['dob', 'Date of birth', 'DD/MM/YYYY'],
    ['mobile', 'Mobile', ''], ['email', 'Email', ''],
    ['address', 'Address', ''], ['city', 'City', ''],
    ['state', 'State', ''], ['pin', 'PIN / postcode', '']
  ];

  var S = {
    name: '', kind: '', bytes: null, doc: null, password: null,
    imgSrc: null, pic: null, pages: [], items: [], images: {},
    sel: null, editing: null, tool: 'text', ink: 0, zoom: 1,
    undo: [], masks: new Map(), acro: null, acroChoice: null,
    sync: !!cfg.detailsSyncEnabled, outBlob: null, outHow: '', outNotes: [],
    phase: 'landing' /* fill-session state machine, see docs/STATE-MACHINES.md */
  };
  /* landing -> filling -> result -> saved (and back to filling/landing).
     Illegal moves are refused, never forced: the UI only offers legal
     ones, so a refusal here means a stale sheet/button, not user error. */
  var FILL_PHASES = {
    landing: ['filling'],
    filling: ['filling', 'result', 'landing'],
    result: ['filling', 'result', 'saved', 'landing'],
    saved: ['filling', 'result', 'saved', 'landing']
  };
  function fillPhase(to) {
    if ((FILL_PHASES[S.phase] || []).indexOf(to) === -1) return false;
    S.phase = to;
    return true;
  }

  /* ---------------------------------------------------------- helpers */
  function $(id) { return document.getElementById(id); }
  function clamp(v, a, b) { return Math.min(b, Math.max(a, v)); }
  function uid() { return Math.random().toString(36).slice(2, 10); }
  function fmtBytes(b) {
    return b >= 1e6 ? (b / 1e6).toFixed(2) + ' MB' : Math.max(1, Math.round(b / 1e3)) + ' KB';
  }
  function today() {
    var d = new Date();
    return String(d.getDate()).padStart(2, '0') + '/' +
      String(d.getMonth() + 1).padStart(2, '0') + '/' + d.getFullYear();
  }
  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  function btn(cls, text, onClick) {
    var b = el('button', cls, text);
    b.type = 'button';
    if (onClick) b.addEventListener('click', onClick);
    return b;
  }
  var ICONS = {
    type: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M5 6V4h14v2M12 4v16M9 20h6"/></svg>',
    tick: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 12.5l5 5L20 6.5"/></svg>',
    cross: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg>',
    date: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18M8 3v4M16 3v4"/></svg>',
    sign: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 17c3-6 5-9 6-9s1 5 3 5 4-6 5-6 2 4 4 4"/><path d="M3 21h18"/></svg>',
    photo: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="5" width="18" height="15" rx="2"/><circle cx="9" cy="10" r="1.6"/><path d="M3 17l5-4 4 3 3-2 6 4"/></svg>',
    ink: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" aria-hidden="true"><path d="M12 3c3.5 4.2 6 7.6 6 10.5a6 6 0 1 1-12 0C6 10.6 8.5 7.2 12 3z"/></svg>',
    undo: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 5L4 9l4 4"/><path d="M4 9h9a7 7 0 0 1 0 14h-3"/></svg>',
    zoom: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3M11 8v6M8 11h6"/></svg>',
    save: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 3h11l5 5v13H5z"/><path d="M8 3v5h8V3M8 21v-7h8v7"/></svg>',
    download: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3v12M6 10l6 6 6-6M4 21h16"/></svg>',
    share: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 15V3M7 7l5-4 5 4"/><path d="M5 13v8h14v-8"/></svg>',
    back: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 5l-7 7 7 7"/></svg>',
    trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M4 7h16M9 7V4h6v3M6 7l1 14h10l1-14"/></svg>',
    resize: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 15l6-6M11 9h4v4"/></svg>',
    open: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 16V4M7 8l5-4 5 4"/><path d="M4 16v4h16v-4"/></svg>'
  };
  function iconBtn(cls, icon, label, onClick) {
    var b = btn(cls, null, onClick);
    var s = el('span', 'fill-icon');
    s.innerHTML = ICONS[icon] || ''; /* static template only */
    b.appendChild(s);
    if (label) b.appendChild(el('span', 'fill-btn-label', label));
    b.setAttribute('aria-label', label || icon);
    return b;
  }
  function loadScript(src) {
    return new Promise(function (res, rej) {
      var found = document.querySelector('script[src="' + src + '"]');
      if (found && found.dataset.ok) return res();
      var s = document.createElement('script');
      s.src = src;
      s.onload = function () { s.dataset.ok = '1'; res(); };
      s.onerror = function () { rej(new Error('A bundled file could not load. Reload and try again.')); };
      document.head.appendChild(s);
    });
  }
  function pdfjs() {
    var ready = window.pdfjsLib ? Promise.resolve()
      : loadScript('assets/pdfjs/pdf.min.js');
    return ready.then(function () {
      try { window.pdfjsLib.GlobalWorkerOptions.workerSrc = 'assets/pdfjs/pdf.worker.min.js'; } catch (e) { /* worker optional */ }
      return window.pdfjsLib;
    });
  }
  function detectLib() {
    if (window.HankoFormDetect) return Promise.resolve(window.HankoFormDetect);
    return loadScript('assets/formdetect.js').then(function () { return window.HankoFormDetect; });
  }
  function pdfLib() {
    if (window.PDFLib) return Promise.resolve(window.PDFLib);
    return loadScript('assets/pdflib/pdf-lib.min.js').then(function () { return window.PDFLib; });
  }
  function loadImg(src) {
    return new Promise(function (res, rej) {
      var i = new Image();
      i.onload = function () { res(i); };
      i.onerror = function () { rej(new Error("That picture can't be opened here. Try a JPG or a screenshot of it.")); };
      i.src = src;
    });
  }
  function fileToImg(file) {
    var u = URL.createObjectURL(file);
    return loadImg(u).then(function (img) {
      setTimeout(function () { URL.revokeObjectURL(u); }, 1000);
      return img;
    });
  }
  function dataUrlBytes(src) {
    var parts = src.split(','), bin = atob(parts[1] || '');
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  /* ------------------------------------------------- details storage */
  function normDetails(d) {
    var out = { fields: {}, custom: [] };
    if (!d || typeof d !== 'object') return out;
    if (d.fields && typeof d.fields === 'object') {
      STARTER.forEach(function (f) {
        if (typeof d.fields[f[0]] === 'string' && d.fields[f[0]]) out.fields[f[0]] = d.fields[f[0]];
      });
      if (Array.isArray(d.custom)) {
        d.custom.forEach(function (c) {
          if (c && typeof c.label === 'string' && typeof c.value === 'string' && c.value) {
            out.custom.push({ label: c.label.slice(0, 60), value: c.value.slice(0, 300) });
          }
        });
      }
    } else { /* flat object from server */
      STARTER.forEach(function (f) {
        if (typeof d[f[0]] === 'string' && d[f[0]]) out.fields[f[0]] = d[f[0]];
      });
    }
    return out;
  }
  function loadDetails() {
    try {
      var raw = localStorage.getItem(DETAILS_KEY);
      if (raw) return normDetails(JSON.parse(raw));
    } catch (e) { /* private mode */ }
    return { fields: {}, custom: [] };
  }
  var details = loadDetails();
  if (S.sync && cfg.serverDetails) {
    var server = normDetails(cfg.serverDetails);
    if (Object.keys(server.fields).length || server.custom.length) {
      details = server;
      storeDetailsLocal();
    }
  }
  /* A name the person saved in My details (this device or synced) is
     theirs; cfg.userName is only the account name, which can be an
     organisation name. Keep the two apart: the account name may seed
     the typing chips, but it must never outrank My details for the
     typed signature. */
  var detailsNameSaved = !!details.fields.name;
  if (!details.fields.name && cfg.userName) details.fields.name = cfg.userName;
  if (!details.fields.email && cfg.userEmail) details.fields.email = cfg.userEmail;
  function storeDetailsLocal() {
    try { localStorage.setItem(DETAILS_KEY, JSON.stringify(details)); } catch (e) { /* ignore */ }
  }
  function postDetails(payload) {
    if (!cfg.detailsUrl) return Promise.resolve(null);
    payload.csrf = cfg.csrf || '';
    return fetch(cfg.detailsUrl, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': cfg.csrf || '' },
      body: JSON.stringify(payload)
    }).then(function (r) { return r.json().catch(function () { return null; }); })
      .catch(function () { return null; });
  }
  function saveDetails() {
    storeDetailsLocal();
    if (S.sync) return postDetails({ details: details });
    return Promise.resolve(null); /* sync off: details never leave the device */
  }

  /* ------------------------------------------- session (IndexedDB) */
  var idb = {
    db: null,
    open: function () {
      if (!this.db) {
        this.db = new Promise(function (res, rej) {
          var r = indexedDB.open('hankosign-fill', 1);
          r.onupgradeneeded = function () { r.result.createObjectStore('kv'); };
          r.onsuccess = function () { res(r.result); };
          r.onerror = function () { rej(r.error); };
        });
      }
      return this.db;
    },
    get: function (k) {
      return this.open().then(function (db) {
        return new Promise(function (res) {
          var q = db.transaction('kv').objectStore('kv').get(k);
          q.onsuccess = function () { res(q.result || null); };
          q.onerror = function () { res(null); };
        });
      }).catch(function () { return null; });
    },
    put: function (k, v) {
      return this.open().then(function (db) {
        db.transaction('kv', 'readwrite').objectStore('kv').put(v, k);
      }).catch(function () { /* private mode: no session */ });
    },
    del: function (k) {
      return this.open().then(function (db) {
        db.transaction('kv', 'readwrite').objectStore('kv').delete(k);
      }).catch(function () { /* ignore */ });
    }
  };
  var saveT = null;
  function saveSession() {
    clearTimeout(saveT);
    saveT = setTimeout(function () {
      if (!S.kind) return;
      var used = {}, images = {};
      S.items.forEach(function (i) { if (i.type === 'img') used[i.imgId] = true; });
      Object.keys(used).forEach(function (id) { if (S.images[id]) images[id] = S.images[id].src; });
      /* Password is never persisted; a password PDF will ask again. */
      idb.put('session', {
        name: S.name, kind: S.kind, bytes: S.bytes, imgSrc: S.imgSrc,
        items: S.items, images: images, at: Date.now(), expires: Date.now() + SESSION_MS
      });
    }, 600);
  }

  /* ------------------------------------------------------------- DOM */
  var root = $('fill-root');
  if (!root) return;
  root.className = (root.className ? root.className + ' ' : '') + 'fill-root';

  var toastEl = el('div', 'fill-toast'); toastEl.hidden = true;
  var busyEl = el('div', 'fill-busy');
  var busyText = el('span', 'fill-busy-text', '');
  busyEl.appendChild(el('span', 'fill-spinner'));
  busyEl.appendChild(busyText);
  busyEl.hidden = true;
  var toastT = null;
  function toast(t, ms) {
    toastEl.textContent = t; toastEl.hidden = false;
    clearTimeout(toastT);
    toastT = setTimeout(function () { toastEl.hidden = true; }, ms || 2800);
  }
  function busy(t) { busyEl.hidden = !t; if (t) busyText.textContent = t; }

  /* Landing */
  var land = el('section', 'fill-land');
  land.appendChild(el('h2', 'fill-title', 'Fill a form yourself'));
  land.appendChild(el('p', 'fill-lede',
    'Open a PDF form or a photo of a paper form, tap each box or line to type, ' +
    'tick, date, sign and add a photo, then download it. Filling happens on ' +
    'this device; nothing is uploaded unless you choose "Save a copy here" at the end.'));
  var resumeBox = el('div', 'fill-resume'); resumeBox.hidden = true;
  var resumeName = el('strong', 'fill-resume-name', '');
  var resumeInfo = el('span', 'fill-resume-info', '');
  var resumeGo = btn('fill-btn fill-btn-primary', 'Continue your last form');
  var resumeDrop = btn('fill-btn fill-btn-ghost', 'Discard');
  resumeBox.appendChild(resumeName); resumeBox.appendChild(resumeInfo);
  var resumeBtns = el('div', 'fill-resume-btns');
  resumeBtns.appendChild(resumeGo); resumeBtns.appendChild(resumeDrop);
  resumeBox.appendChild(resumeBtns);
  land.appendChild(resumeBox);
  var openInput = el('input', 'fill-file-input');
  openInput.type = 'file';
  openInput.accept = 'application/pdf,image/*,.pdf';
  openInput.hidden = true;
  var openBtn = iconBtn('fill-btn fill-btn-primary fill-open-btn', 'open', 'Open a PDF or photo', function () { openInput.click(); });
  land.appendChild(openBtn);
  land.appendChild(el('p', 'fill-note',
    'PDF up to 60 pages and 25 MB, or a photo up to 25 MB. A half-filled form ' +
    'is kept on this device for 7 days so a reload does not lose it; Discard removes it.'));
  var landDetailsBtn = btn('fill-btn fill-btn-ghost', 'My details', function () { openDetails(); });
  land.appendChild(landDetailsBtn);
  land.appendChild(openInput);

  /* Editor */
  var ed = el('section', 'fill-editor'); ed.hidden = true;
  var topbar = el('div', 'fill-topbar');
  var backBtn = iconBtn('fill-icon-btn', 'back', 'Back', function () {
    endEdit(); select(null); fillPhase('landing');
    ed.hidden = true; land.hidden = false; checkResume();
    window.scrollTo(0, 0);
  });
  var fnameEl = el('span', 'fill-fname', '');
  var undoBtn = iconBtn('fill-icon-btn', 'undo', 'Undo', function () { undo(); });
  var zoomBtn = iconBtn('fill-icon-btn fill-zoom-btn', 'zoom', 'Zoom', function () {
    var zooms = [1, 1.6, 2.4];
    S.zoom = zooms[(zooms.indexOf(S.zoom) + 1) % zooms.length];
    zoomLabel.textContent = S.zoom === 1 ? 'Fit' : S.zoom + 'x';
    layout();
  });
  var zoomLabel = el('span', 'fill-zoom-label', 'Fit');
  zoomBtn.appendChild(zoomLabel);
  var saveBtn = iconBtn('fill-btn fill-btn-primary fill-save-btn', 'save', 'Finish', function () { saveForm(); });
  topbar.appendChild(backBtn); topbar.appendChild(fnameEl);
  topbar.appendChild(undoBtn); topbar.appendChild(zoomBtn); topbar.appendChild(saveBtn);
  ed.appendChild(topbar);

  var acroBanner = el('div', 'fill-banner'); acroBanner.hidden = true;
  ed.appendChild(acroBanner);
  var hintEl = el('div', 'fill-hint', ''); ed.appendChild(hintEl);
  var pagesBox = el('div', 'fill-pages'); ed.appendChild(pagesBox);

  /* Bottom dock: tools + typing bar */
  var dock = el('div', 'fill-dock');
  var toolsBar = el('div', 'fill-tools');
  var TOOLS = [
    ['text', 'type', 'Type'], ['tick', 'tick', 'Tick'], ['cross', 'cross', 'Cross'],
    ['date', 'date', 'Date'], ['sign', 'sign', 'Sign'], ['photo', 'photo', 'Photo']
  ];
  var toolBtns = {};
  TOOLS.forEach(function (t) {
    var b = iconBtn('fill-tool', t[1], t[2], function () { endEdit(); setTool(t[0]); });
    b.dataset.tool = t[0];
    toolBtns[t[0]] = b;
    toolsBar.appendChild(b);
  });
  var inkBtn = iconBtn('fill-tool fill-ink-btn', 'ink', 'Black', function () {
    setInk((S.ink + 1) % INKS.length);
  });
  var inkDot = el('span', 'fill-ink-dot');
  inkBtn.appendChild(inkDot);
  toolsBar.appendChild(inkBtn);
  dock.appendChild(toolsBar);

  var typingBar = el('div', 'fill-typing'); typingBar.hidden = true;
  var chipsBox = el('div', 'fill-chips');
  var warnEl = el('div', 'fill-warn', ''); warnEl.hidden = true;
  var typeRow = el('div', 'fill-type-row');
  var fieldInput = el('input', 'fill-field');
  fieldInput.type = 'text';
  fieldInput.setAttribute('autocomplete', 'off');
  var smallerBtn = btn('fill-icon-btn fill-size-btn', 'A-', function () { resizeText(1 / 1.12); });
  var biggerBtn = btn('fill-icon-btn fill-size-btn', 'A+', function () { resizeText(1.12); });
  var doneBtn = btn('fill-btn fill-btn-primary fill-done-btn', 'Done', function () { endEdit(); select(null); });
  typeRow.appendChild(fieldInput); typeRow.appendChild(smallerBtn);
  typeRow.appendChild(biggerBtn); typeRow.appendChild(doneBtn);
  typingBar.appendChild(chipsBox); typingBar.appendChild(warnEl); typingBar.appendChild(typeRow);
  dock.appendChild(typingBar);
  ed.appendChild(dock);

  /* Selection box */
  var selEl = el('div', 'fill-sel');
  var selDel = iconBtn('fill-sel-del', 'trash', 'Delete', function (e) {
    e.stopPropagation();
    var it = S.sel; if (!it) return;
    snapshot(); endEdit(false); removeItem(it); select(null);
  });
  var selGrow = iconBtn('fill-sel-grow', 'resize', 'Resize', function () { /* drag handles it */ });
  selEl.appendChild(selDel); selEl.appendChild(selGrow);

  /* Sheets (generic builder) */
  function makeSheet(cls, title) {
    var wrap = el('div', 'fill-sheet-wrap ' + cls); wrap.hidden = true;
    var sheet = el('div', 'fill-sheet');
    sheet.setAttribute('role', 'dialog');
    sheet.setAttribute('aria-label', title);
    sheet.appendChild(el('h3', 'fill-sheet-title', title));
    wrap.appendChild(sheet);
    wrap.addEventListener('pointerdown', function (e) {
      if (e.target === wrap && wrap.dataset.dismissible !== '0') wrap.hidden = true;
    });
    root.appendChild(wrap);
    return { wrap: wrap, sheet: sheet };
  }
  function sheetBtns(parent, buttons) {
    var row = el('div', 'fill-sheet-btns');
    buttons.forEach(function (b) { row.appendChild(b); });
    parent.appendChild(row);
    return row;
  }

  root.appendChild(land);
  root.appendChild(ed);
  root.appendChild(toastEl);
  root.appendChild(busyEl);

  /* Password sheet */
  var pwSheet = makeSheet('fill-pw-sheet', 'This PDF has a password');
  pwSheet.wrap.dataset.dismissible = '0';
  var pwSay = el('p', 'fill-sheet-text', '');
  var pwInput = el('input', 'fill-input');
  pwInput.type = 'password';
  pwInput.setAttribute('autocomplete', 'off');
  pwSheet.sheet.appendChild(pwSay);
  pwSheet.sheet.appendChild(pwInput);
  pwSheet.sheet.appendChild(el('p', 'fill-note',
    'The password is only used on this device and is never saved. ' +
    'A password form is saved as page pictures.'));
  var pwResolve = null, pwReject = null;
  sheetBtns(pwSheet.sheet, [
    btn('fill-btn fill-btn-ghost', 'Cancel', function () {
      pwSheet.wrap.hidden = true; pwInput.value = '';
      if (pwReject) pwReject(new Error('cancel'));
    }),
    btn('fill-btn fill-btn-primary', 'Open', function () { pwSubmit(); })
  ]);
  function pwSubmit() {
    var v = pwInput.value;
    pwSheet.wrap.hidden = true; pwInput.value = '';
    if (pwResolve) pwResolve(v);
  }
  pwInput.addEventListener('keydown', function (e) { if (e.key === 'Enter') pwSubmit(); });
  function askPassword(wrong) {
    return new Promise(function (res, rej) {
      pwResolve = res; pwReject = rej;
      pwSay.textContent = wrong ? "That password didn't work. Try again."
        : 'Type its password to open it.';
      pwInput.value = '';
      pwSheet.wrap.hidden = false;
      setTimeout(function () { pwInput.focus(); }, 50);
    });
  }

  /* ---------------------------------------------------------- opening */
  openInput.addEventListener('change', function () {
    var f = openInput.files && openInput.files[0];
    openInput.value = '';
    if (f) openFile(f);
  });
  function openFile(file) {
    if (file.size > MAX_BYTES) {
      toast('That file is ' + fmtBytes(file.size) + '. The limit here is 25 MB.', 4200);
      return Promise.resolve();
    }
    var isPdf = file.type === 'application/pdf' || /\.pdf$/i.test(file.name);
    var isImg = /^image\//.test(file.type) || /\.(jpe?g|png|webp|heic)$/i.test(file.name);
    var work;
    if (isPdf) {
      work = file.arrayBuffer().then(function (buf) {
        return openPdf(new Uint8Array(buf), file.name);
      });
    } else if (isImg) {
      work = fileToImg(file).then(function (img) { return openImage(img, file.name); });
    } else {
      toast("That isn't a PDF or a photo.");
      return Promise.resolve();
    }
    return work.catch(function (e) {
      busy('');
      if (e && e.message !== 'cancel') toast(e.message || "That file can't be opened.", 4200);
    });
  }

  function openPdf(bytes, name, items, images) {
    if (bytes.length > MAX_BYTES) {
      return Promise.reject(new Error('That PDF is ' + fmtBytes(bytes.length) + '. The limit here is 25 MB.'));
    }
    busy('Opening the form');
    return pdfjs().then(function (lib) {
      var task = lib.getDocument({
        data: bytes.slice(), isEvalSupported: false,
        cMapUrl: 'assets/pdfjs/cmaps/', cMapPacked: true,
        standardFontDataUrl: 'assets/pdfjs/standard_fonts/'
      });
      var password = null, cancelled = false;
      task.onPassword = function (give, reason) {
        busy('');
        askPassword(reason === 2).then(function (pw) {
          password = pw; busy('Opening the form'); give(pw);
        }).catch(function () { cancelled = true; task.destroy(); });
      };
      return task.promise.then(function (doc) {
        if (doc.numPages > MAX_PAGES) {
          throw new Error('This PDF has ' + doc.numPages + ' pages. Fill handles up to ' + MAX_PAGES + '.');
        }
        var pages = [], chain = Promise.resolve();
        for (var i = 1; i <= doc.numPages; i++) {
          (function (n) {
            chain = chain.then(function () { return doc.getPage(n); }).then(function (page) {
              var vp = page.getViewport({ scale: 1 });
              pages.push({ i: n - 1, page: page, vp: vp, w: vp.width, h: vp.height });
            });
          })(i);
        }
        return chain.then(function () {
          S.name = name; S.kind = 'pdf'; S.bytes = bytes; S.doc = doc;
          S.password = password; S.imgSrc = null; S.pic = null;
          S.pages = pages; S.items = items || []; S.images = {};
          S.undo = []; S.sel = null; S.editing = null;
          S.acro = null; S.acroChoice = null;
          S.masks.clear();
          return loadImages(images).then(function () {
            busy(''); showEditor();
            return checkAcroForm();
          });
        });
      }).catch(function (e) {
        busy('');
        if (cancelled) throw new Error('cancel');
        if (e && /pages\. Fill handles/.test(e.message)) throw e;
        throw new Error("This PDF can't be opened. It may be damaged.");
      });
    });
  }

  function loadImages(images) {
    var chain = Promise.resolve();
    Object.keys(images || {}).forEach(function (id) {
      chain = chain.then(function () {
        return loadImg(images[id]).then(function (img) {
          S.images[id] = { src: images[id], img: img };
        }).catch(function () { /* missing image: item draws empty */ });
      });
    });
    return chain;
  }

  /* A photo of a paper form: shadows removed, paper lifted to white,
     then it is a one-page form. */
  function openImage(img, name, items, images, clean) {
    busy('Cleaning up the photo');
    var cap = 2200;
    var s = Math.min(1, cap / Math.max(img.naturalWidth, img.naturalHeight));
    var c = document.createElement('canvas');
    c.width = Math.round(img.naturalWidth * s);
    c.height = Math.round(img.naturalHeight * s);
    var g = c.getContext('2d');
    g.fillStyle = '#fff'; g.fillRect(0, 0, c.width, c.height);
    g.drawImage(img, 0, 0, c.width, c.height);
    if (clean !== false) cleanPaper(c);
    var src = c.toDataURL('image/jpeg', 0.9);
    return loadImg(src).then(function (pic) {
      var w = 595.28, h = w * c.height / c.width;
      S.name = name.replace(/\.[^.]+$/, '') + '.pdf';
      S.kind = 'image'; S.bytes = null; S.doc = null; S.password = null;
      S.imgSrc = src; S.pic = pic;
      S.pages = [{ i: 0, w: w, h: h }];
      S.items = items || []; S.images = {};
      S.undo = []; S.sel = null; S.editing = null;
      S.acro = null; S.acroChoice = null;
      S.masks.clear();
      return loadImages(images).then(function () { busy(''); showEditor(); });
    });
  }

  /* Shadow cleanup adapted from Form Filler cleanPaper (MIT, see
     NOTICE.md): divide by the local paper brightness (a max-filtered
     downscale), then lift the paper to white. */
  function cleanPaper(c) {
    var W = c.width, H = c.height;
    var k = Math.max(8, Math.round(Math.max(W, H) / 24));
    var small = document.createElement('canvas');
    small.width = Math.max(1, Math.round(W / k));
    small.height = Math.max(1, Math.round(H / k));
    var sg = small.getContext('2d');
    sg.imageSmoothingQuality = 'high';
    sg.drawImage(c, 0, 0, small.width, small.height);
    var sd = sg.getImageData(0, 0, small.width, small.height);
    var src = sd.data.slice(), sw = small.width, sh = small.height;
    for (var y = 0; y < sh; y++) for (var x = 0; x < sw; x++) {
      var r = 0, gg = 0, b = 0;
      for (var dy = -1; dy <= 1; dy++) for (var dx = -1; dx <= 1; dx++) {
        var yy = clamp(y + dy, 0, sh - 1), xx = clamp(x + dx, 0, sw - 1);
        var i = (yy * sw + xx) * 4;
        r = Math.max(r, src[i]); gg = Math.max(gg, src[i + 1]); b = Math.max(b, src[i + 2]);
      }
      var j = (y * sw + x) * 4;
      sd.data[j] = r; sd.data[j + 1] = gg; sd.data[j + 2] = b;
    }
    sg.putImageData(sd, 0, 0);
    var bgc = document.createElement('canvas');
    bgc.width = W; bgc.height = H;
    var bg = bgc.getContext('2d');
    bg.imageSmoothingQuality = 'high';
    bg.drawImage(small, 0, 0, W, H);
    var g = c.getContext('2d');
    var im = g.getImageData(0, 0, W, H), d = im.data;
    var p = bg.getImageData(0, 0, W, H).data;
    for (var n = 0; n < d.length; n += 4) for (var ch = 0; ch < 3; ch++) {
      var ratio = d[n + ch] / Math.max(24, p[n + ch]);
      d[n + ch] = ratio >= 0.86 ? 255 : Math.max(0, Math.round(255 * Math.pow(ratio / 0.86, 2.2)));
    }
    g.putImageData(im, 0, 0);
  }

  /* -------------------------------------------------------- AcroForm */
  function checkAcroForm() {
    if (S.kind !== 'pdf' || !S.doc) return Promise.resolve();
    var found = [], chain = Promise.resolve();
    S.pages.forEach(function (p) {
      chain = chain.then(function () { return p.page.getAnnotations(); }).then(function (annots) {
        annots.forEach(function (a) {
          if (a.subtype !== 'Widget' || !a.fieldType) return;
          var r = a.rect; /* PDF coords, bottom-left origin */
          var c1 = p.vp.convertToViewportPoint(r[0], r[1]);
          var c2 = p.vp.convertToViewportPoint(r[2], r[3]);
          found.push({
            page: p.i, name: a.fieldName || '', type: a.fieldType,
            value: a.fieldValue == null ? '' : String(a.fieldValue),
            x: Math.min(c1[0], c2[0]), y: Math.min(c1[1], c2[1]),
            w: Math.abs(c2[0] - c1[0]), h: Math.abs(c2[1] - c1[1])
          });
        });
      }).catch(function () { /* no annotations on this page */ });
    });
    return chain.then(function () {
      if (!found.length) return;
      S.acro = found;
      var filled = found.filter(function (f) { return f.value; }).length;
      acroBanner.textContent = '';
      acroBanner.appendChild(el('p', 'fill-banner-text',
        'This PDF has its own form fields (' + found.length + ')' +
        (filled ? ', ' + filled + ' already filled in' : '') +
        '. Use them, or fill over the page instead? Filling over it flattens ' +
        'the form fields when you save, so their values become fixed print.'));
      var row = el('div', 'fill-banner-btns');
      row.appendChild(btn('fill-btn fill-btn-primary', "Use form's own fields", function () {
        useAcroFields();
      }));
      row.appendChild(btn('fill-btn fill-btn-ghost', 'Fill over it', function () {
        S.acroChoice = 'over';
        acroBanner.hidden = true;
        toast('Filling over it. The form fields will be flattened when you save.', 3600);
      }));
      acroBanner.appendChild(row);
      acroBanner.hidden = false;
    });
  }
  function useAcroFields() {
    S.acroChoice = 'fields';
    acroBanner.hidden = true;
    snapshot();
    (S.acro || []).forEach(function (f) {
      if (f.type === 'Btn') {
        if (f.value && f.value !== 'Off') {
          S.items.push({
            id: uid(), type: 'mark', glyph: 'tick', page: f.page,
            x: f.x + f.w * 0.1, y: f.y + f.h * 0.1, w: f.w * 0.8, h: f.h * 0.8,
            ink: INKS[S.ink].c
          });
        }
        return;
      }
      if (f.type !== 'Tx' && f.type !== 'Ch') return;
      var size = clamp(f.h * 0.55, 7, 14);
      S.items.push({
        id: uid(), type: 'text', page: f.page, x: f.x + 3,
        y: f.y + f.h / 2 + size * 0.36, size: size, base: size,
        maxW: Math.max(10, f.w - 6), text: f.value, ink: INKS[S.ink].c,
        field: f.name
      });
    });
    redrawAll(); saveSession();
    toast("The form's fields are ready to tap and edit.", 3200);
  }

  /* ---------------------------------------------------- page drawing */
  var observer = null;
  function showEditor() {
    fillPhase('filling');
    land.hidden = true; ed.hidden = false;
    fnameEl.textContent = S.name;
    acroBanner.hidden = true;
    pagesBox.textContent = '';
    if (observer) observer.disconnect();
    observer = ('IntersectionObserver' in window)
      ? new IntersectionObserver(function (es) {
          es.forEach(function (e) {
            if (e.isIntersecting) renderPage(S.pages[+e.target.dataset.i]);
          });
        }, { rootMargin: '600px 0px' })
      : null;
    S.pages.forEach(function (p) {
      var pageEl = el('div', 'fill-page');
      pageEl.dataset.i = p.i;
      if (S.pages.length > 1) {
        pageEl.appendChild(el('span', 'fill-page-num', 'Page ' + (p.i + 1) + ' of ' + S.pages.length));
      }
      p.cv = el('canvas', 'fill-page-canvas');
      p.inkCv = el('canvas', 'fill-ink-canvas');
      pageEl.appendChild(p.cv); pageEl.appendChild(p.inkCv);
      p.el = pageEl; p.drawn = 0; p.highlighted = false;
      pagesBox.appendChild(pageEl);
      if (observer) observer.observe(pageEl); else renderPage(p);
    });
    layout(); setTool(S.tool); updateUndo(); showHint();
    window.scrollTo(0, 0);
    saveSession();
  }
  function layout() {
    var avail = Math.min(920, document.documentElement.clientWidth - 16);
    S.pages.forEach(function (p) {
      p.css = avail * S.zoom / p.w;
      p.el.style.width = (p.w * p.css) + 'px';
      p.el.style.height = (p.h * p.css) + 'px';
      if (p.drawn) renderPage(p);
    });
    placeSel();
  }
  function renderPage(p) {
    var dpr = Math.min(3, window.devicePixelRatio || 1);
    var scale = Math.min(p.css * dpr, 4096 / p.w, Math.sqrt(16e6 / (p.w * p.h)));
    if (Math.abs((p.drawn || 0) - scale) < 0.01) return Promise.resolve();
    p.drawn = scale;
    var W = Math.round(p.w * scale), H = Math.round(p.h * scale);
    var done = function () {
      p.inkCv.width = W; p.inkCv.height = H; drawInk(p);
      setTimeout(function () { highlightPage(p); }, 250);
    };
    if (S.kind === 'pdf') {
      var off = document.createElement('canvas');
      off.width = W; off.height = H;
      if (p.task) { try { p.task.cancel(); } catch (e) { /* ignore */ } }
      p.task = p.page.render({
        canvasContext: off.getContext('2d'),
        viewport: p.page.getViewport({ scale: scale })
      });
      return p.task.promise.then(function () {
        if (p.drawn !== scale) return;
        p.cv.width = W; p.cv.height = H;
        p.cv.getContext('2d').drawImage(off, 0, 0);
        done();
      }).catch(function () { /* cancelled render */ });
    }
    p.cv.width = W; p.cv.height = H;
    var g = p.cv.getContext('2d');
    g.imageSmoothingQuality = 'high';
    g.drawImage(S.pic, 0, 0, W, H);
    done();
    return Promise.resolve();
  }
  function drawInk(p) {
    if (!p.inkCv || !p.inkCv.width) return;
    var g = p.inkCv.getContext('2d'), k = p.inkCv.width / p.w;
    g.setTransform(1, 0, 0, 1, 0, 0);
    g.clearRect(0, 0, p.inkCv.width, p.inkCv.height);
    g.setTransform(k, 0, 0, k, 0, 0);
    S.items.forEach(function (it) { if (it.page === p.i) drawItem(g, it); });
  }
  function redraw(it) { var p = it && S.pages[it.page]; if (p) drawInk(p); }
  function redrawAll() { S.pages.forEach(drawInk); }

  /* One renderer for screen and page pictures. Units: points from the
     page's top-left. */
  function drawItem(g, it) {
    g.save();
    g.fillStyle = g.strokeStyle = it.ink || INKS[0].c;
    if (it.type === 'text') {
      if (it.text) {
        g.font = it.size + 'px ' + FONT;
        g.textBaseline = 'alphabetic';
        g.fillText(it.text, it.x, it.y);
      }
    } else if (it.type === 'comb') {
      var letters = window.HankoFormDetect
        ? window.HankoFormDetect.combLetters(it.text, it.cells).letters
        : it.text.toUpperCase().split('');
      g.font = it.size + 'px ' + FONT;
      g.textAlign = 'center'; g.textBaseline = 'alphabetic';
      letters.forEach(function (ch, i) {
        if (ch && it.cells[i]) {
          g.fillText(ch, it.cells[i].x + it.cells[i].w / 2, it.y + it.h / 2 + it.size * 0.36);
        }
      });
    } else if (it.type === 'mark') {
      g.lineWidth = Math.max(0.9, it.w * 0.13);
      g.lineCap = 'round'; g.lineJoin = 'round';
      g.beginPath();
      markLines(it).forEach(function (seg) {
        g.moveTo(seg[0][0], seg[0][1]); g.lineTo(seg[1][0], seg[1][1]);
      });
      g.stroke();
    } else if (it.type === 'img') {
      var im = S.images[it.imgId] && S.images[it.imgId].img;
      if (im) { g.imageSmoothingQuality = 'high'; g.drawImage(im, it.x, it.y, it.w, it.h); }
    }
    g.restore();
  }
  function markLines(it) {
    var x = it.x, y = it.y, w = it.w, h = it.h;
    if (it.glyph === 'cross') {
      return [
        [[x + w * 0.2, y + h * 0.2], [x + w * 0.8, y + h * 0.8]],
        [[x + w * 0.8, y + h * 0.2], [x + w * 0.2, y + h * 0.8]]
      ];
    }
    return [
      [[x + w * 0.16, y + h * 0.54], [x + w * 0.4, y + h * 0.78]],
      [[x + w * 0.4, y + h * 0.78], [x + w * 0.86, y + h * 0.2]]
    ];
  }
  var measurer = document.createElement('canvas').getContext('2d');
  function textW(text, size) {
    measurer.font = size + 'px ' + FONT;
    return measurer.measureText(text).width;
  }
  function bbox(it) {
    if (it.type === 'text') {
      var w = Math.max(18, textW(it.text || 'M', it.size));
      return { x: it.x - 2, y: it.y - it.size * 0.92, w: w + 4, h: it.size * 1.22 };
    }
    if (it.type === 'comb') {
      var a = it.cells[0], b = it.cells[it.cells.length - 1];
      return { x: a.x - 1, y: it.y - 1, w: b.x + b.w - a.x + 2, h: it.h + 2 };
    }
    return { x: it.x, y: it.y, w: it.w, h: it.h };
  }

  /* ---------------------------------------------------- items + undo */
  function snapshot() {
    S.undo.push(JSON.stringify(S.items));
    if (S.undo.length > 80) S.undo.shift();
    updateUndo();
  }
  function updateUndo() { undoBtn.disabled = !S.undo.length; }
  function undo() {
    if (!S.undo.length) return;
    endEdit(false); select(null);
    S.items = JSON.parse(S.undo.pop());
    updateUndo(); redrawAll(); saveSession();
  }
  function addItem(it) {
    snapshot();
    it.id = uid();
    if (!it.ink) it.ink = INKS[S.ink].c;
    S.items.push(it);
    redraw(it); saveSession();
    return it;
  }
  function removeItem(it) {
    S.items = S.items.filter(function (x) { return x !== it; });
    redraw(it); saveSession();
  }
  function hitTest(p, x, y) {
    for (var k = S.items.length - 1; k >= 0; k--) {
      var it = S.items[k];
      if (it.page !== p.i) continue;
      var b = bbox(it), pad = it.type === 'comb' ? 0 : 3;
      if (x >= b.x - pad && x <= b.x + b.w + pad && y >= b.y - pad && y <= b.y + b.h + pad) {
        if (it.type === 'comb') {
          var okCell = it.cells.some(function (c) { return x >= c.x - 1 && x <= c.x + c.w + 1; });
          if (!okCell) continue;
        }
        return it;
      }
    }
    return null;
  }

  /* ------------------------------------------- detection masks (LRU) */
  function maskFor(p) {
    if (S.masks.has(p.i)) {
      var m = S.masks.get(p.i);
      S.masks.delete(p.i); S.masks.set(p.i, m); /* LRU touch */
      return m;
    }
    var promise = buildMask(p).catch(function (e) { S.masks.delete(p.i); throw e; });
    S.masks.set(p.i, promise);
    if (S.masks.size > 6) S.masks.delete(S.masks.keys().next().value);
    return promise;
  }
  function buildMask(p) {
    return detectLib().then(function (D) {
      var W = Math.round(p.w * MASK_SCALE), H = Math.round(p.h * MASK_SCALE);
      var c = document.createElement('canvas');
      c.width = W; c.height = H;
      var g = c.getContext('2d', { willReadFrequently: true });
      g.fillStyle = '#fff'; g.fillRect(0, 0, W, H);
      var draw = S.kind === 'pdf'
        ? p.page.render({
            canvasContext: g,
            viewport: p.page.getViewport({ scale: MASK_SCALE }),
            intent: 'print'
          }).promise
        : Promise.resolve(g.drawImage(S.pic, 0, 0, W, H));
      return draw.then(function () { return D.makeMask(g.getImageData(0, 0, W, H)); });
    });
  }
  function detect(p, x, y, frame) {
    return Promise.all([detectLib(), maskFor(p)]).then(function (r) {
      return r[0].detectAt(r[1], MASK_SCALE, x, y, frame);
    }).catch(function () { return { kind: 'free' }; });
  }
  /* Field-detection highlights: once a page's mask is ready, outline
     the lines and boxes found on it so the person can see where to
     tap. Percent positions, so zoom needs no rework; the layer never
     takes taps itself. */
  var highlightsHintShown = false;
  function highlightPage(p) {
    if (!p.el || p.highlighted) return;
    p.highlighted = true;
    Promise.all([detectLib(), maskFor(p)]).then(function (r) {
      var D = r[0];
      if (!D.detectFields || !p.el || p.el.parentNode !== pagesBox) return;
      var found = D.detectFields(r[1], MASK_SCALE);
      if (!found.length) return;
      var layer = el('div', 'fill-detect-layer');
      layer.setAttribute('aria-hidden', 'true');
      found.forEach(function (f) {
        var d = el('div', 'fill-detect fill-detect-' + f.kind);
        if (f.kind === 'box') {
          d.style.left = (f.x / p.w * 100) + '%';
          d.style.top = (f.y / p.h * 100) + '%';
          d.style.width = (f.w / p.w * 100) + '%';
          d.style.height = (f.h / p.h * 100) + '%';
        } else { /* line: shade the writing space just above the rule */
          var hh = Math.min(20, Math.max(12, p.h * 0.02));
          d.style.left = (f.x / p.w * 100) + '%';
          d.style.top = (Math.max(0, f.y - hh) / p.h * 100) + '%';
          d.style.width = ((f.x1 - f.x) / p.w * 100) + '%';
          d.style.height = (hh / p.h * 100) + '%';
        }
        layer.appendChild(d);
      });
      p.el.appendChild(layer);
      if (!highlightsHintShown) {
        highlightsHintShown = true;
        toast('Highlighted lines and boxes are places you can tap to fill.', 3600);
      }
    }).catch(function () { /* no highlights; tapping still detects */ });
  }

  /* --------------------------------------------------- tapping pages */
  pagesBox.addEventListener('click', function (e) {
    var pageEl = e.target.closest ? e.target.closest('.fill-page') : null;
    if (!pageEl || (e.target.closest && e.target.closest('.fill-sel'))) return;
    var p = S.pages[+pageEl.dataset.i];
    var r = pageEl.getBoundingClientRect();
    tapAt(p, (e.clientX - r.left) / p.css, (e.clientY - r.top) / p.css);
  });
  function tapAt(p, x, y) {
    var hit = hitTest(p, x, y);
    if (hit) {
      if (hit.type === 'text' || hit.type === 'comb') { openBar(); startEdit(hit); }
      else { endEdit(); select(hit); }
      return Promise.resolve(hit);
    }
    /* Phones only open the keyboard for a field focused inside the tap
       itself, so show and focus the typing bar synchronously now. */
    var typing = S.tool === 'text' || S.tool === 'date';
    if (typing) { openBar(); fieldInput.value = ''; }
    endEdit(true, typing); select(null);
    return createAt(p, x, y);
  }
  function openBar() {
    toolsBar.hidden = true; typingBar.hidden = false;
    fieldInput.focus();
    placeDock();
  }
  function createAt(p, x, y, tool) {
    tool = tool || S.tool;
    if (tool === 'sign' || tool === 'photo') {
      /* Signatures also look for a plain writing line (solid or
         dotted), not only a framed box, so the signature can sit
         left-aligned on that line. Photos keep frame-only detection. */
      return detect(p, x, y, tool === 'photo').then(function (d) {
        var box = d.kind === 'box' && d.w > 30 && d.h > 20 ? d : null;
        var line = tool === 'sign' && !box && d.kind === 'line' ? d : null;
        return tool === 'sign' ? openSign({ p: p, x: x, y: y, box: box, line: line })
          : openPhoto({ p: p, x: x, y: y, box: box });
      });
    }
    return detect(p, x, y, false).then(function (d) {
      if (tool === 'tick' || tool === 'cross') {
        var b = null;
        if (d.kind === 'comb') {
          var c = d.cells[d.tap];
          b = { x: c.x, y: d.y, w: c.w, h: d.h };
        } else if (d.kind === 'box' && d.w < 40 && d.h < 40) b = d;
        var sz = b ? Math.min(b.w, b.h) * 0.92 : 12;
        var cx = b ? b.x + b.w / 2 : x, cy = b ? b.y + b.h / 2 : y;
        var mark = addItem({
          type: 'mark', glyph: tool, page: p.i,
          x: cx - sz / 2, y: cy - sz / 2, w: sz, h: sz
        });
        select(mark);
        return mark;
      }
      var it;
      if (d.kind === 'comb') {
        var minW = Math.min.apply(null, d.cells.map(function (c) { return c.w; }));
        it = {
          type: 'comb', page: p.i, cells: d.cells, y: d.y, h: d.h,
          size: +Math.min(d.h * 0.64, minW * 0.9).toFixed(2), text: ''
        };
      } else if (d.kind === 'box') {
        var base = clamp(d.h * 0.52, 7, 12), tall = d.h > base * 2.6;
        it = {
          type: 'text', page: p.i, x: d.x + clamp(d.w * 0.04, 2.5, 5),
          y: tall ? d.y + base * 1.35 : d.y + d.h / 2 + base * 0.36,
          size: base, base: base, maxW: d.w - 6, text: ''
        };
      } else if (d.kind === 'line') {
        var len = d.x1 - d.x;
        var start = len > 240 && x - d.x > 180 ? x - 4 : d.x + 2;
        it = {
          type: 'text', page: p.i, x: start, y: d.y - 2.2,
          size: 11, base: 11, maxW: d.x1 - start - 2, text: ''
        };
      } else {
        it = { type: 'text', page: p.i, x: x - 3, y: y + 4, size: 11, base: 11, text: '' };
      }
      if (tool === 'date') { it.text = today(); setTool('text'); }
      addItem(it); select(it); startEdit(it, true);
      return it;
    });
  }

  /* ------------------------------------------- selection move/resize */
  function select(it) { S.sel = it; placeSel(); }
  function placeSel() {
    var it = S.sel;
    if (!it || S.items.indexOf(it) < 0) { S.sel = null; selEl.remove(); return; }
    var p = S.pages[it.page], b = bbox(it), pad = 3;
    if (selEl.parentNode !== p.el) p.el.appendChild(selEl);
    selEl.style.left = (b.x * p.css - pad) + 'px';
    selEl.style.top = (b.y * p.css - pad) + 'px';
    selEl.style.width = (b.w * p.css + pad * 2) + 'px';
    selEl.style.height = (b.h * p.css + pad * 2) + 'px';
    selEl.classList.toggle('fill-sel-editing', S.editing === it);
    selEl.classList.toggle('fill-sel-fixed', it.type === 'comb');
    selGrow.hidden = it.type === 'comb' || S.editing === it;
    selDel.hidden = S.editing === it;
  }
  var drag = null;
  selEl.addEventListener('pointerdown', function (e) {
    if (e.target.closest && e.target.closest('.fill-sel-del')) return;
    var it = S.sel; if (!it) return;
    e.preventDefault();
    try { selEl.setPointerCapture(e.pointerId); } catch (err) { /* ignore */ }
    drag = {
      it: it, grow: !!(e.target.closest && e.target.closest('.fill-sel-grow')),
      sx: e.clientX, sy: e.clientY, moved: false,
      start: JSON.stringify(it), b: bbox(it),
      x: it.x, y: it.y, w: it.w, h: it.h, size: it.size, base: it.base
    };
  });
  selEl.addEventListener('pointermove', function (e) {
    if (!drag) return;
    var p = S.pages[drag.it.page];
    var dx = (e.clientX - drag.sx) / p.css, dy = (e.clientY - drag.sy) / p.css;
    var it = drag.it;
    if (!drag.moved && Math.hypot(e.clientX - drag.sx, e.clientY - drag.sy) < 5) return;
    if (!drag.moved) {
      drag.moved = true;
      S.undo.push(JSON.stringify(S.items.map(function (x) {
        return x === it ? JSON.parse(drag.start) : x;
      })));
      if (S.undo.length > 80) S.undo.shift();
      updateUndo();
    }
    if (it.type === 'comb') return; /* comb geometry is fixed to the boxes */
    if (drag.grow) {
      var f = clamp((drag.b.w + dx) / drag.b.w, 0.2, 8);
      if (it.type === 'text') { it.size = clamp(drag.size * f, 4, 60); it.base = it.size; delete it.maxW; }
      else { it.w = Math.max(6, drag.w * f); it.h = Math.max(6, drag.h * f); }
    } else { it.x = drag.x + dx; it.y = drag.y + dy; }
    redraw(it); placeSel();
  });
  selEl.addEventListener('pointerup', function () {
    if (!drag) return;
    var it = drag.it, moved = drag.moved;
    drag = null;
    if (moved) { saveSession(); return; }
    if (it.type === 'text' || it.type === 'comb') { openBar(); startEdit(it); }
  });

  /* ------------------------------------------------------ typing bar */
  function startEdit(it, fresh) {
    if (S.editing && S.editing !== it) endEdit(true, true);
    if (!fresh && S.editing !== it) snapshot();
    S.editing = it; select(it);
    toolsBar.hidden = true; typingBar.hidden = false;
    if (fresh && fieldInput.value) { it.text = fieldInput.value; redraw(it); }
    fieldInput.value = it.text || '';
    fieldInput.setAttribute('autocapitalize', it.type === 'comb' ? 'characters' : 'sentences');
    buildChips(); fitItem(it); placeDock();
    fieldInput.focus();
    var n = fieldInput.value.length;
    try { fieldInput.setSelectionRange(n, n); } catch (e) { /* ignore */ }
    setTimeout(function () { scrollToItem(it); }, 250);
  }
  function typeInto(it, text) {
    it.text = text;
    fitItem(it); redraw(it); placeSel();
    if (S.editing === it) fieldInput.value = text;
  }
  function fitItem(it) {
    if (it.type === 'text' && it.maxW && it.text) {
      var w = textW(it.text, it.base);
      it.size = w > it.maxW ? Math.max(5, it.base * it.maxW / w) : it.base;
    }
    if (it.type === 'comb' && window.HankoFormDetect) {
      var over = window.HankoFormDetect.combLetters(it.text, it.cells).over;
      warnEl.hidden = !over;
      warnEl.textContent = over
        ? 'Only ' + it.cells.length + ' boxes here. The rest will not show.' : '';
    } else warnEl.hidden = true;
  }
  /* stay: another field is about to be typed in, keep bar + keyboard up */
  function endEdit(keep, stay) {
    if (keep === undefined) keep = true;
    var it = S.editing;
    if (!stay) {
      typingBar.hidden = true; toolsBar.hidden = false;
      fieldInput.blur();
    }
    if (!it) { placeDock(); return; }
    S.editing = null;
    if (!String(it.text || '').trim()) {
      S.items = S.items.filter(function (x) { return x !== it; });
      redraw(it);
      if (S.sel === it) select(null);
    } else if (keep) placeSel();
    placeDock(); saveSession();
  }
  function scrollToItem(it) {
    var p = S.pages[it.page];
    if (!p || !p.el) return;
    var b = bbox(it), r = p.el.getBoundingClientRect();
    var vv = window.visualViewport;
    var top = r.top + b.y * p.css, bottom = r.top + (b.y + b.h) * p.css;
    var visible = (vv ? vv.height : window.innerHeight) - typingBar.offsetHeight - 10;
    if (bottom > visible || top < 70) {
      window.scrollBy({ top: top - Math.min(visible * 0.4, 180), behavior: 'smooth' });
    }
  }
  fieldInput.addEventListener('input', function () {
    var it = S.editing;
    if (it) { it.text = fieldInput.value; fitItem(it); redraw(it); placeSel(); }
  });
  fieldInput.addEventListener('keydown', function (e) {
    if (e.key === 'Enter') { e.preventDefault(); endEdit(); select(null); }
  });
  function resizeText(f) {
    var it = S.editing; if (!it) return;
    it.size = clamp(it.size * f, 4, 60);
    it.base = it.size;
    if (it.type === 'text') delete it.maxW;
    redraw(it); placeSel(); fieldInput.focus();
  }
  /* Keep the typing bar above the phone keyboard. */
  function placeDock() {
    var vv = window.visualViewport;
    if (!vv) return;
    var gap = Math.max(0, window.innerHeight - vv.height - vv.offsetTop);
    dock.style.transform = gap > 40 && S.editing ? 'translateY(' + (-gap) + 'px)' : '';
  }
  if (window.visualViewport) {
    window.visualViewport.addEventListener('resize', placeDock);
    window.visualViewport.addEventListener('scroll', placeDock);
  }

  /* --------------------------------------------------------- details */
  function buildChips() {
    chipsBox.textContent = '';
    function chip(label, value) {
      var b = btn('fill-chip', null, function () {
        if (S.editing) { snapshot(); typeInto(S.editing, value); fieldInput.focus(); }
      });
      b.appendChild(el('strong', 'fill-chip-label', label));
      chipsBox.appendChild(b);
    }
    STARTER.forEach(function (f) {
      var v = details.fields[f[0]];
      if (v) chip(f[0] === 'name' ? v : f[1], v);
    });
    details.custom.forEach(function (c) { chip(c.label, c.value); });
    chip('Today', today());
    var has = Object.keys(details.fields).length || details.custom.length;
    chipsBox.appendChild(btn('fill-chip fill-chip-edit',
      has ? 'Edit my details' : '+ Save my details',
      function () { openDetails(); }));
  }

  var detailsSheet = makeSheet('fill-details-sheet', 'My details');
  var detailsSay = el('p', 'fill-sheet-text', '');
  detailsSheet.sheet.appendChild(detailsSay);
  var detailsFields = el('div', 'fill-details-fields');
  detailsSheet.sheet.appendChild(detailsFields);
  var customBox = el('div', 'fill-custom-fields');
  detailsSheet.sheet.appendChild(customBox);
  var addCustomBtn = btn('fill-btn fill-btn-ghost', '+ Add a custom field', function () {
    addCustomRow('', '');
  });
  detailsSheet.sheet.appendChild(addCustomBtn);
  var syncRow = el('label', 'fill-sync-row');
  var syncToggle = el('input', 'fill-sync-toggle');
  syncToggle.type = 'checkbox';
  syncRow.appendChild(syncToggle);
  syncRow.appendChild(el('span', 'fill-sync-label',
    'Sync my details to my account (encrypted on the server). ' +
    'Off means they stay only in this browser.'));
  detailsSheet.sheet.appendChild(syncRow);
  var clearRow = el('div', 'fill-clear-row');
  var clearLocalBtn = btn('fill-btn fill-btn-danger-ghost', 'Clear details on this device', function () {
    details = { fields: {}, custom: [] }; detailsNameSaved = false;
    try { localStorage.removeItem(DETAILS_KEY); } catch (e) { /* ignore */ }
    openDetails(); buildChips();
    toast('Details cleared on this device.');
  });
  var clearEveryBtn = btn('fill-btn fill-btn-danger-ghost', 'Clear everywhere', function () {
    details = { fields: {}, custom: [] }; detailsNameSaved = false;
    try { localStorage.removeItem(DETAILS_KEY); } catch (e) { /* ignore */ }
    S.sync = false; syncToggle.checked = false;
    postDetails({ clear: true, sync: false }).then(function () {
      toast('Details cleared on this device and your account.');
    });
    openDetails(); buildChips();
  });
  clearRow.appendChild(clearLocalBtn); clearRow.appendChild(clearEveryBtn);
  detailsSheet.sheet.appendChild(clearRow);
  sheetBtns(detailsSheet.sheet, [
    btn('fill-btn fill-btn-ghost', 'Cancel', function () { detailsSheet.wrap.hidden = true; }),
    btn('fill-btn fill-btn-primary', 'Save details', function () { saveDetailsSheet(); })
  ]);
  var detailInputs = {};
  function addCustomRow(label, value) {
    var row = el('div', 'fill-custom-row');
    var l = el('input', 'fill-input fill-custom-label');
    l.type = 'text'; l.placeholder = 'Field name'; l.value = label;
    var v = el('input', 'fill-input fill-custom-value');
    v.type = 'text'; v.placeholder = 'Value'; v.value = value;
    var del = iconBtn('fill-icon-btn fill-custom-del', 'trash', 'Remove field', function () {
      row.remove();
    });
    row.appendChild(l); row.appendChild(v); row.appendChild(del);
    customBox.appendChild(row);
  }
  function openDetails() {
    detailsSay.textContent = S.sync
      ? 'Saved on this device and synced to your account. Tap a chip while typing to fill a field.'
      : 'Saved only in this browser, never uploaded. Tap a chip while typing to fill a field.';
    detailsFields.textContent = '';
    detailInputs = {};
    STARTER.forEach(function (f) {
      var label = el('label', 'fill-detail-field');
      label.appendChild(el('span', 'fill-detail-label', f[1]));
      var input = el('input', 'fill-input');
      input.type = f[0] === 'email' ? 'email' : (f[0] === 'mobile' ? 'tel' : 'text');
      if (f[2]) input.placeholder = f[2];
      if (f[0] === 'pin') input.inputMode = 'numeric';
      input.value = details.fields[f[0]] || '';
      detailInputs[f[0]] = input;
      label.appendChild(input);
      detailsFields.appendChild(label);
    });
    customBox.textContent = '';
    details.custom.forEach(function (c) { addCustomRow(c.label, c.value); });
    syncToggle.checked = S.sync;
    syncToggle.disabled = !cfg.detailsUrl;
    detailsSheet.wrap.hidden = false;
  }
  syncToggle.addEventListener('change', function () {
    S.sync = syncToggle.checked;
    if (S.sync) {
      postDetails({ sync: true, details: details }).then(function (r) {
        toast(r && r.ok === false ? 'Sync could not be turned on.' : 'Details sync is on.');
        openDetails();
      });
    } else {
      postDetails({ sync: false }).then(function () {
        toast('Details sync is off. Details now stay only in this browser.');
        openDetails();
      });
    }
  });
  function saveDetailsSheet() {
    var fields = {};
    STARTER.forEach(function (f) {
      var v = detailInputs[f[0]].value.trim();
      if (v) fields[f[0]] = v.slice(0, 300);
    });
    var custom = [];
    Array.prototype.forEach.call(customBox.querySelectorAll('.fill-custom-row'), function (row) {
      var l = row.querySelector('.fill-custom-label').value.trim();
      var v = row.querySelector('.fill-custom-value').value.trim();
      if (l && v) custom.push({ label: l.slice(0, 60), value: v.slice(0, 300) });
    });
    details = { fields: fields, custom: custom.slice(0, 30) };
    detailsNameSaved = !!details.fields.name;
    detailsSheet.wrap.hidden = true;
    saveDetails().then(function () {
      toast(S.sync ? 'Saved and synced.' : 'Saved on this device.');
    });
    buildChips();
  }

  /* ------------------------------------------------------- signature */
  var signSheet = makeSheet('fill-sign-sheet', 'Your signature');
  var signTabs = el('div', 'fill-tabs');
  var signTabBtns = {};
  [['draw', 'Draw'], ['type', 'Type'], ['upload', 'Upload'], ['paper', 'Paper photo']]
    .forEach(function (t) {
      var b = btn('fill-tab', t[1], function () { signTab(t[0]); });
      b.dataset.tab = t[0];
      signTabBtns[t[0]] = b;
      signTabs.appendChild(b);
    });
  signSheet.sheet.appendChild(signTabs);
  var signPanes = {};
  ['draw', 'type', 'upload', 'paper'].forEach(function (t) {
    var pane = el('div', 'fill-sign-pane');
    pane.hidden = t !== 'draw';
    signPanes[t] = pane;
    signSheet.sheet.appendChild(pane);
  });
  var padCanvas = el('canvas', 'fill-pad');
  signPanes.draw.appendChild(padCanvas);
  var padBtns = el('div', 'fill-pad-btns');
  var padUndoBtn = btn('fill-btn fill-btn-ghost', 'Undo stroke', function () {
    if (sigPad) sigPad.undo();
  });
  var padClearBtn = btn('fill-btn fill-btn-ghost', 'Clear', function () {
    if (sigPad) sigPad.clear();
  });
  padBtns.appendChild(padUndoBtn); padBtns.appendChild(padClearBtn);
  signPanes.draw.appendChild(padBtns);
  var typeSigInput = el('input', 'fill-input fill-type-sig');
  typeSigInput.type = 'text';
  typeSigInput.placeholder = 'Type your name';
  /* My details name first; the account name is only a fallback. */
  function typedSigPrefill() {
    return (detailsNameSaved && details.fields.name) || cfg.userName || '';
  }
  typeSigInput.value = typedSigPrefill();
  var typeSigAuto = typeSigInput.value;
  signPanes.type.appendChild(typeSigInput);
  var typeSigPreview = el('canvas', 'fill-type-sig-preview');
  signPanes.type.appendChild(typeSigPreview);
  typeSigInput.addEventListener('input', function () { paintTypedSig(); signUseState(); });
  function signFilePane(pane, label, handler) {
    var input = el('input', 'fill-file-input');
    input.type = 'file'; input.accept = 'image/*'; input.hidden = true;
    var pick = btn('fill-btn fill-btn-ghost fill-pick-btn', label, function () { input.click(); });
    var prev = el('canvas', 'fill-sign-preview'); prev.hidden = true;
    input.addEventListener('change', function () {
      var f = input.files && input.files[0];
      input.value = '';
      if (f) handler(f, prev, pick);
    });
    pane.appendChild(pick); pane.appendChild(prev); pane.appendChild(input);
    return { input: input, pick: pick, prev: prev };
  }
  var uploadPane = signFilePane(signPanes.upload, 'Choose a signature image', function (f, prev, pick) {
    if (f.size > MAX_BYTES) { toast('That image is over 25 MB.', 4000); return; }
    fileToImg(f).then(function (img) {
      signSnap = trimImage(img);
      showSignPreview(prev, pick);
    }).catch(function (e) { toast(e.message); });
  });
  var paperPane = signFilePane(signPanes.paper, 'Photo of signature on paper', function (f, prev, pick) {
    if (f.size > MAX_BYTES) { toast('That image is over 25 MB.', 4000); return; }
    busy('Cleaning the paper');
    fileToImg(f).then(function (img) {
      signSnap = inkOnly(img, INKS[S.ink].c);
      busy('');
      if (!signSnap) {
        toast("Couldn't find a signature in that photo. Try it on plain white paper.", 4200);
        return;
      }
      showSignPreview(prev, pick);
    }).catch(function (e) { busy(''); toast(e.message); });
  });
  function showSignPreview(prev, pick) {
    if (!signSnap) return;
    prev.hidden = false; pick.hidden = true;
    prev.width = 640; prev.height = 220;
    var g = prev.getContext('2d');
    var s = Math.min(prev.width * 0.92 / signSnap.width, prev.height * 0.85 / signSnap.height);
    g.drawImage(signSnap, (prev.width - signSnap.width * s) / 2,
      (prev.height - signSnap.height * s) / 2, signSnap.width * s, signSnap.height * s);
    signUseState();
  }
  var savedSigBtn = btn('fill-btn fill-btn-ghost fill-saved-sig-btn', 'Use saved signature', function () {
    if (!cfg.savedSigUrl) return;
    busy('Loading your saved signature');
    fetch(cfg.savedSigUrl, { credentials: 'same-origin' })
      .then(function (r) {
        if (!r.ok) throw new Error('Saved signature could not be loaded.');
        return r.blob();
      })
      .then(function (blob) { return loadImg(URL.createObjectURL(blob)); })
      .then(function (img) {
        busy('');
        var c = trimImage(img);
        signSheet.wrap.hidden = true;
        return placeImage(c.toDataURL('image/png'), signTarget, 'sign');
      })
      .catch(function (e) { busy(''); toast(e.message || 'Saved signature could not be loaded.'); });
  });
  savedSigBtn.hidden = !cfg.savedSigUrl;
  signSheet.sheet.appendChild(savedSigBtn);
  var signUseBtn = btn('fill-btn fill-btn-primary', 'Use signature', function () { useSignature(); });
  sheetBtns(signSheet.sheet, [
    btn('fill-btn fill-btn-ghost', 'Cancel', function () { signSheet.wrap.hidden = true; }),
    signUseBtn
  ]);

  var signTarget = null, signSnap = null, sigPad = null, signMode = 'draw';
  function openSign(target) {
    signTarget = target; signSnap = null;
    /* Pick up a My details name saved since the page loaded, unless
       the person typed a different name here by hand. */
    if (!typeSigInput.value || typeSigInput.value === typeSigAuto) {
      typeSigInput.value = typedSigPrefill();
      typeSigAuto = typeSigInput.value;
    }
    uploadPane.prev.hidden = true; uploadPane.pick.hidden = false;
    paperPane.prev.hidden = true; paperPane.pick.hidden = false;
    savedSigBtn.hidden = !cfg.savedSigUrl;
    signSheet.wrap.hidden = false;
    signTab('draw');
    setTimeout(function () {
      if (window.HankoSigPad) {
        if (!sigPad) {
          sigPad = window.HankoSigPad.create(padCanvas, {
            ink: INKS[S.ink].c, onChange: function () { signUseState(); }
          });
        } else { sigPad.clear(); sigPad.redraw(); }
      }
      paintTypedSig();
      signUseState();
    }, 30);
    return Promise.resolve(null);
  }
  function signTab(t) {
    signMode = t;
    Object.keys(signTabBtns).forEach(function (k) {
      signTabBtns[k].classList.toggle('fill-tab-on', k === t);
      signPanes[k].hidden = k !== t;
    });
    if (t === 'type') paintTypedSig();
    signUseState();
  }
  function signUseState() {
    var ok = false;
    if (signMode === 'draw') ok = !!(sigPad && sigPad.isDirty());
    else if (signMode === 'type') ok = !!typeSigInput.value.trim();
    else ok = !!signSnap;
    signUseBtn.disabled = !ok;
  }
  function paintTypedSig() {
    var c = typeSigPreview;
    c.width = 900; c.height = 240;
    var g = c.getContext('2d');
    g.clearRect(0, 0, c.width, c.height);
    var text = typeSigInput.value.trim();
    if (!text) return;
    var size = 110;
    g.fillStyle = INKS[S.ink].c;
    g.textBaseline = 'middle';
    do {
      g.font = 'italic ' + size + 'px "Segoe Script", "Brush Script MT", cursive';
      size -= 6;
    } while (g.measureText(text).width > c.width - 40 && size > 30);
    g.fillText(text, 20, c.height / 2);
  }
  function trimCanvas(c) {
    var g = c.getContext('2d');
    var d = g.getImageData(0, 0, c.width, c.height).data;
    var x0 = c.width, y0 = c.height, x1 = -1, y1 = -1;
    for (var y = 0; y < c.height; y++) for (var x = 0; x < c.width; x++) {
      if (d[(y * c.width + x) * 4 + 3] > 20) {
        if (x < x0) x0 = x; if (x > x1) x1 = x;
        if (y < y0) y0 = y; if (y > y1) y1 = y;
      }
    }
    if (x1 < 0) return c;
    var pad = 6;
    x0 = Math.max(0, x0 - pad); y0 = Math.max(0, y0 - pad);
    x1 = Math.min(c.width - 1, x1 + pad); y1 = Math.min(c.height - 1, y1 + pad);
    var o = document.createElement('canvas');
    o.width = x1 - x0 + 1; o.height = y1 - y0 + 1;
    o.getContext('2d').drawImage(c, x0, y0, o.width, o.height, 0, 0, o.width, o.height);
    return o;
  }
  function trimImage(img) {
    var cap = 1600;
    var s = Math.min(1, cap / Math.max(img.naturalWidth, img.naturalHeight));
    var c = document.createElement('canvas');
    c.width = Math.round(img.naturalWidth * s);
    c.height = Math.round(img.naturalHeight * s);
    c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
    return trimCanvas(c);
  }
  /* Paper signature extraction adapted from Form Filler inkOnly (MIT,
     see NOTICE.md): shadow-clean, luminance to alpha, recolour ink,
     trim to the ink. */
  function inkOnly(img, color) {
    var cap = 1600;
    var s = Math.min(1, cap / Math.max(img.naturalWidth, img.naturalHeight));
    var c = document.createElement('canvas');
    c.width = Math.round(img.naturalWidth * s);
    c.height = Math.round(img.naturalHeight * s);
    var g = c.getContext('2d');
    g.fillStyle = '#fff'; g.fillRect(0, 0, c.width, c.height);
    g.drawImage(img, 0, 0, c.width, c.height);
    cleanPaper(c);
    var im = g.getImageData(0, 0, c.width, c.height), d = im.data;
    var rgb = [1, 3, 5].map(function (i) { return parseInt(color.slice(i, i + 2), 16); });
    var x0 = c.width, y0 = c.height, x1 = -1, y1 = -1;
    for (var y = 0; y < c.height; y++) for (var x = 0; x < c.width; x++) {
      var i = (y * c.width + x) * 4;
      var lum = d[i] * 0.3 + d[i + 1] * 0.59 + d[i + 2] * 0.11;
      var a = clamp((235 - lum) / 150, 0, 1);
      d[i] = rgb[0]; d[i + 1] = rgb[1]; d[i + 2] = rgb[2];
      d[i + 3] = Math.round(a * 255);
      if (a > 0.35) {
        if (x < x0) x0 = x; if (x > x1) x1 = x;
        if (y < y0) y0 = y; if (y > y1) y1 = y;
      }
    }
    if (x1 < 0) return null;
    g.putImageData(im, 0, 0);
    var pad = Math.round(Math.max(x1 - x0, y1 - y0) * 0.04);
    x0 = Math.max(0, x0 - pad); y0 = Math.max(0, y0 - pad);
    x1 = Math.min(c.width - 1, x1 + pad); y1 = Math.min(c.height - 1, y1 + pad);
    var o = document.createElement('canvas');
    o.width = x1 - x0 + 1; o.height = y1 - y0 + 1;
    o.getContext('2d').drawImage(c, x0, y0, o.width, o.height, 0, 0, o.width, o.height);
    return o;
  }
  function useSignature() {
    var src = null;
    if (signMode === 'draw') {
      if (!sigPad || !sigPad.isDirty()) return;
      src = sigPad.toDataURL();
    } else if (signMode === 'type') {
      paintTypedSig();
      src = trimCanvas(typeSigPreview).toDataURL('image/png');
    } else {
      if (!signSnap) return;
      src = signSnap.toDataURL('image/png');
    }
    if (!src) return;
    signSheet.wrap.hidden = true;
    placeImage(src, signTarget, 'sign');
  }
  function placeImage(src, target, kind) {
    var id = uid();
    return loadImg(src).then(function (img) {
      S.images[id] = { src: src, img: img };
      var ar = img.naturalWidth / img.naturalHeight;
      var w, h, X, Y, box = target.box;
      if (box && kind === 'photo') { w = box.w; h = box.h; X = box.x; Y = box.y; }
      else if (box) {
        /* Signature in a box: left-aligned, resting on the bottom
           edge like writing on a line, not centred and floating. */
        var m = 0.06;
        w = Math.min(box.w * (1 - 2 * m), box.h * (1 - 2 * m) * ar);
        h = w / ar; X = box.x + box.w * m; Y = box.y + box.h - h - box.h * m;
      } else if (kind === 'sign' && target.line) {
        /* Signature on a detected line: start at the left end of the
           line and sit on it (bottom edge on the rule). */
        var lineLen = Math.max(30, target.line.x1 - target.line.x);
        w = Math.min(150, lineLen - 4); h = w / ar;
        if (h > 46) { h = 46; w = h * ar; }
        X = target.line.x + 2; Y = target.line.y - h + 1;
      } else {
        w = kind === 'photo' ? 99 : 120; h = w / ar;
        if (kind === 'sign' && h > 50) { h = 50; w = h * ar; }
        if (kind === 'sign') { X = target.x; Y = target.y - h; }
        else { X = target.x - w / 2; Y = target.y - h / 2; }
      }
      var it = addItem({ type: 'img', kind: kind, page: target.p.i, imgId: id, x: X, y: Y, w: w, h: h });
      select(it); setTool('text');
      return it;
    });
  }

  /* ----------------------------------------------------------- photo */
  var photoSheet = makeSheet('fill-photo-sheet', 'Add a photo');
  var photoSay = el('p', 'fill-sheet-text', '');
  photoSheet.sheet.appendChild(photoSay);
  var photoInput = el('input', 'fill-file-input');
  photoInput.type = 'file'; photoInput.accept = 'image/*'; photoInput.hidden = true;
  var photoPick = btn('fill-btn fill-btn-ghost fill-pick-btn', 'Choose a photo', function () {
    photoInput.click();
  });
  photoSheet.sheet.appendChild(photoPick);
  photoSheet.sheet.appendChild(photoInput);
  var cropWrap = el('div', 'fill-crop-wrap'); cropWrap.hidden = true;
  var cropBox = el('div', 'fill-crop');
  var cropImg = el('img', 'fill-crop-img');
  cropImg.alt = '';
  cropBox.appendChild(cropImg);
  cropWrap.appendChild(cropBox);
  var cropZoom = el('input', 'fill-crop-zoom');
  cropZoom.type = 'range'; cropZoom.min = '1'; cropZoom.max = '3'; cropZoom.step = '0.01';
  cropZoom.value = '1';
  cropZoom.setAttribute('aria-label', 'Zoom photo');
  cropWrap.appendChild(cropZoom);
  cropWrap.appendChild(el('p', 'fill-note', 'Drag to position, slide to zoom.'));
  photoSheet.sheet.appendChild(cropWrap);
  var photoUseBtn = btn('fill-btn fill-btn-primary', 'Use photo', function () { usePhoto(); });
  photoUseBtn.disabled = true;
  sheetBtns(photoSheet.sheet, [
    btn('fill-btn fill-btn-ghost', 'Cancel', function () { photoSheet.wrap.hidden = true; }),
    photoUseBtn
  ]);
  var photoTarget = null, crop = null;
  function openPhoto(target) {
    photoTarget = target; crop = null;
    target.ar = target.box ? target.box.w / target.box.h : 35 / 45;
    photoSay.textContent = target.box
      ? "It's cut to fit the photo box on the form."
      : 'No photo box found there, so this is passport size (35 x 45). Tap inside the photo box to fit it exactly.';
    cropWrap.hidden = true; photoPick.hidden = false;
    photoUseBtn.disabled = true;
    photoSheet.wrap.hidden = false;
    return Promise.resolve(null);
  }
  photoInput.addEventListener('change', function () {
    var f = photoInput.files && photoInput.files[0];
    photoInput.value = '';
    if (!f) return;
    if (f.size > MAX_BYTES) { toast('That photo is over 25 MB.', 4000); return; }
    fileToImg(f).then(function (img) {
      var W = Math.min(260, document.documentElement.clientWidth - 64);
      var H = W / photoTarget.ar;
      cropBox.style.width = W + 'px';
      cropBox.style.height = H + 'px';
      cropImg.src = img.src;
      var base = Math.max(W / img.naturalWidth, H / img.naturalHeight);
      crop = {
        img: img, W: W, H: H, base: base, z: 1,
        x: (W - img.naturalWidth * base) / 2,
        y: (H - img.naturalHeight * base) / 2
      };
      cropZoom.value = '1';
      photoPick.hidden = true; cropWrap.hidden = false;
      photoUseBtn.disabled = false;
      paintCrop();
    }).catch(function (e) { toast(e.message); });
  });
  function paintCrop() {
    if (!crop) return;
    var s = crop.base * crop.z;
    var w = crop.img.naturalWidth * s, h = crop.img.naturalHeight * s;
    crop.x = clamp(crop.x, crop.W - w, 0);
    crop.y = clamp(crop.y, crop.H - h, 0);
    cropImg.style.width = crop.img.naturalWidth + 'px';
    cropImg.style.height = crop.img.naturalHeight + 'px';
    cropImg.style.transform = 'translate(' + crop.x + 'px,' + crop.y + 'px) scale(' + s + ')';
  }
  cropZoom.addEventListener('input', function () {
    if (!crop) return;
    var old = crop.base * crop.z, z = +cropZoom.value, s = crop.base * z;
    var cx = crop.W / 2, cy = crop.H / 2;
    crop.x = cx - (cx - crop.x) * s / old;
    crop.y = cy - (cy - crop.y) * s / old;
    crop.z = z;
    paintCrop();
  });
  var pan = null;
  cropBox.addEventListener('pointerdown', function (e) {
    if (!crop) return;
    e.preventDefault();
    try { cropBox.setPointerCapture(e.pointerId); } catch (err) { /* ignore */ }
    pan = { sx: e.clientX, sy: e.clientY, x: crop.x, y: crop.y };
  });
  cropBox.addEventListener('pointermove', function (e) {
    if (!pan || !crop) return;
    crop.x = pan.x + e.clientX - pan.sx;
    crop.y = pan.y + e.clientY - pan.sy;
    paintCrop();
  });
  cropBox.addEventListener('pointerup', function () { pan = null; });
  function usePhoto() {
    if (!crop) return;
    var box = photoTarget.box;
    var wPt = box ? box.w : 99;
    var outW = Math.round(clamp(wPt / 72 * 300, 300, 900)); /* 300 dpi, clamped */
    var outH = Math.round(outW / photoTarget.ar);
    var o = document.createElement('canvas');
    o.width = outW; o.height = outH;
    var g = o.getContext('2d');
    var k = outW / crop.W, s = crop.base * crop.z;
    g.imageSmoothingQuality = 'high';
    g.drawImage(crop.img, crop.x * k, crop.y * k,
      crop.img.naturalWidth * s * k, crop.img.naturalHeight * s * k);
    photoSheet.wrap.hidden = true;
    placeImage(o.toDataURL('image/jpeg', 0.9), photoTarget, 'photo');
  }

  /* --------------------------------------------------- tools and ink */
  var HINTS = {
    text: 'Tap a box or line to type', tick: 'Tap a box to tick it',
    cross: 'Tap a box to cross it', date: "Tap where today's date goes",
    sign: 'Tap the signature box', photo: 'Tap the photo box'
  };
  var hintT = null;
  function showHint() {
    hintEl.textContent = HINTS[S.tool] || '';
    hintEl.classList.add('fill-hint-on');
    clearTimeout(hintT);
    hintT = setTimeout(function () { hintEl.classList.remove('fill-hint-on'); }, 3200);
  }
  function setTool(t) {
    S.tool = t;
    Object.keys(toolBtns).forEach(function (k) {
      toolBtns[k].classList.toggle('fill-tool-on', k === t);
    });
    showHint();
  }
  function setInk(k) {
    S.ink = k;
    inkDot.style.background = INKS[k].c;
    var label = inkBtn.querySelector('.fill-btn-label');
    if (label) label.textContent = INKS[k].name;
    inkBtn.setAttribute('aria-label', 'Ink: ' + INKS[k].name);
    if (S.sel && S.sel.type !== 'img') {
      snapshot();
      S.sel.ink = INKS[k].c;
      redraw(S.sel); saveSession();
    }
  }
  setInk(0);
  var rzT = null;
  window.addEventListener('resize', function () {
    clearTimeout(rzT);
    rzT = setTimeout(function () { if (!ed.hidden) layout(); }, 150);
  });

  /* ---------------------------------------------------------- output */
  function pagePicture(p, scale) {
    var c = document.createElement('canvas');
    c.width = Math.round(p.w * scale);
    c.height = Math.round(p.h * scale);
    var g = c.getContext('2d');
    g.fillStyle = '#fff'; g.fillRect(0, 0, c.width, c.height);
    var draw = S.kind === 'pdf'
      ? p.page.render({
          canvasContext: g,
          viewport: p.page.getViewport({ scale: scale }),
          intent: 'print'
        }).promise
      : Promise.resolve((function () {
          g.imageSmoothingQuality = 'high';
          g.drawImage(S.pic, 0, 0, c.width, c.height);
        })());
    return draw.then(function () {
      g.setTransform(scale, 0, 0, scale, 0, 0);
      S.items.forEach(function (it) { if (it.page === p.i) drawItem(g, it); });
      return c;
    });
  }

  /* Vector write with bundled pdf-lib: items are drawn in the page's
     on-screen frame (points from top-left), mapped back into the PDF's
     own frame via the inverse viewport transform, so rotated pages and
     offset crop boxes come out right. */
  function vectorPdf() {
    return pdfLib().then(function (PDFLib) {
      return PDFLib.PDFDocument.load(S.bytes, { updateMetadata: false }).then(function (pdf) {
        var flattened = false;
        try {
          var form = pdf.getForm();
          if (form.getFields().length) { form.flatten(); flattened = true; }
        } catch (e) { /* no form, or one pdf-lib cannot flatten */ }
        return pdf.embedFont(PDFLib.StandardFonts.Helvetica).then(function (font) {
          var embedded = {}, notes = [];
          if (flattened) notes.push('The form fields were flattened into fixed print.');
          function color(hex) {
            return PDFLib.rgb.apply(null, [1, 3, 5].map(function (i) {
              return parseInt(hex.slice(i, i + 2), 16) / 255;
            }));
          }
          function encodable(t) {
            try { font.encodeText(t); return true; } catch (e) { return false; }
          }
          function mul(m, n) {
            return [
              m[0] * n[0] + m[1] * n[2], m[0] * n[1] + m[1] * n[3],
              m[2] * n[0] + m[3] * n[2], m[2] * n[1] + m[3] * n[3],
              m[4] * n[0] + m[5] * n[2] + n[4], m[4] * n[1] + m[5] * n[3] + n[5]
            ];
          }
          function inv(m) {
            var d = m[0] * m[3] - m[1] * m[2];
            return [m[3] / d, -m[1] / d, -m[2] / d, m[0] / d,
              (m[2] * m[5] - m[3] * m[4]) / d, (m[1] * m[4] - m[0] * m[5]) / d];
          }
          function textPicture(it) {
            var k = 8, w = textW(it.text, it.size) + 2, h = it.size * 1.35;
            var c = document.createElement('canvas');
            c.width = Math.ceil(w * k); c.height = Math.ceil(h * k);
            var g = c.getContext('2d');
            g.scale(k, k);
            g.fillStyle = it.ink || INKS[0].c;
            g.font = it.size + 'px ' + FONT;
            g.textBaseline = 'alphabetic';
            g.fillText(it.text, 1, it.size * 1.05);
            return pdf.embedPng(dataUrlBytes(c.toDataURL('image/png')))
              .then(function (img) { return { img: img, w: w, h: h }; });
          }
          var pages = pdf.getPages();
          var chain = Promise.resolve();
          S.items.forEach(function (it) {
            chain = chain.then(function () {
              var page = pages[it.page];
              var toPdf = inv(S.pages[it.page].vp.transform);
              function at(x, y, fn) {
                page.pushOperators(
                  PDFLib.pushGraphicsState(),
                  PDFLib.concatTransformationMatrix.apply(null,
                    mul([1, 0, 0, -1, x, y], toPdf)));
                fn();
                page.pushOperators(PDFLib.popGraphicsState());
              }
              var ink = color(it.ink || INKS[0].c);
              if (it.type === 'text' && it.text) {
                if (encodable(it.text)) {
                  at(it.x, it.y, function () {
                    page.drawText(it.text, { x: 0, y: 0, size: it.size, font: font, color: ink });
                  });
                  return null;
                }
                notes.push('Some text uses characters the PDF font cannot write, so it is included as a sharp picture of the text (not selectable).');
                return textPicture(it).then(function (pic) {
                  at(it.x, it.y + it.size * 0.3, function () {
                    page.drawImage(pic.img, { x: 0, y: 0, width: pic.w, height: pic.h });
                  });
                });
              }
              if (it.type === 'comb') {
                var letters = window.HankoFormDetect.combLetters(it.text, it.cells).letters;
                var sub = Promise.resolve();
                letters.forEach(function (ch, i) {
                  if (!ch) return;
                  sub = sub.then(function () {
                    var c = it.cells[i];
                    var by = it.y + it.h / 2 + it.size * 0.36;
                    if (encodable(ch)) {
                      var w = font.widthOfTextAtSize(ch, it.size);
                      at(c.x + c.w / 2 - w / 2, by, function () {
                        page.drawText(ch, { x: 0, y: 0, size: it.size, font: font, color: ink });
                      });
                      return null;
                    }
                    return textPicture({ text: ch, size: it.size, ink: it.ink })
                      .then(function (pic) {
                        at(c.x + c.w / 2 - pic.w / 2, by + it.size * 0.3, function () {
                          page.drawImage(pic.img, { x: 0, y: 0, width: pic.w, height: pic.h });
                        });
                      });
                  });
                });
                return sub;
              }
              if (it.type === 'mark') {
                var t = Math.max(0.9, it.w * 0.13);
                at(0, 0, function () {
                  markLines(it).forEach(function (seg) {
                    page.drawLine({
                      start: { x: seg[0][0], y: -seg[0][1] },
                      end: { x: seg[1][0], y: -seg[1][1] },
                      thickness: t, color: ink, lineCap: PDFLib.LineCapStyle.Round
                    });
                  });
                });
                return null;
              }
              if (it.type === 'img') {
                var src = S.images[it.imgId].src;
                var have = embedded[it.imgId]
                  ? Promise.resolve(embedded[it.imgId])
                  : (src.indexOf('data:image/png') === 0
                      ? pdf.embedPng(dataUrlBytes(src))
                      : pdf.embedJpg(dataUrlBytes(src)))
                    .then(function (img) { embedded[it.imgId] = img; return img; });
                return have.then(function (img) {
                  at(it.x, it.y + it.h, function () {
                    page.drawImage(img, { x: 0, y: 0, width: it.w, height: it.h });
                  });
                });
              }
              return null;
            });
          });
          return chain.then(function () { return pdf.save(); }).then(function (bytes) {
            S.outNotes = notes.filter(function (v, i) { return notes.indexOf(v) === i; });
            return new Blob([bytes], { type: 'application/pdf' });
          });
        });
      });
    });
  }

  /* Page pictures into a minimal hand-written PDF (password/photo
     forms, KB fitting). */
  function encodeJpeg(c, q) {
    return new Promise(function (res) { c.toBlob(res, 'image/jpeg', q); });
  }
  function scaledCanvas(c, s) {
    if (s === 1) return c;
    var o = document.createElement('canvas');
    o.width = Math.max(1, Math.round(c.width * s));
    o.height = Math.max(1, Math.round(c.height * s));
    var g = o.getContext('2d');
    g.imageSmoothingQuality = 'high';
    g.drawImage(c, 0, 0, o.width, o.height);
    return o;
  }
  function buildPicturePdf(pages) {
    var te = new TextEncoder(), chunks = [], offs = [], pos = 0;
    function put(x) {
      var u = typeof x === 'string' ? te.encode(x) : x;
      chunks.push(u); pos += u.length;
    }
    function obj(n, body) { offs[n] = pos; put(n + ' 0 obj\n' + body + '\nendobj\n'); }
    put('%PDF-1.4\n%\xE2\xE3\xCF\xD3\n');
    var n = pages.length;
    var kids = pages.map(function (_, i) { return (3 + i * 3) + ' 0 R'; }).join(' ');
    obj(1, '<< /Type /Catalog /Pages 2 0 R >>');
    obj(2, '<< /Type /Pages /Kids [' + kids + '] /Count ' + n + ' >>');
    var chain = Promise.resolve();
    pages.forEach(function (p, i) {
      chain = chain.then(function () {
        return p.jpg.arrayBuffer().then(function (buf) {
          var a = 3 + i * 3;
          var img = new Uint8Array(buf);
          var W = p.ptW.toFixed(2), H = p.ptH.toFixed(2);
          obj(a, '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ' + W + ' ' + H +
            '] /Resources << /XObject << /I ' + (a + 1) + ' 0 R >> >> /Contents ' +
            (a + 2) + ' 0 R >>');
          offs[a + 1] = pos;
          put((a + 1) + ' 0 obj\n<< /Type /XObject /Subtype /Image /Width ' + p.w +
            ' /Height ' + p.h + ' /ColorSpace /DeviceRGB /BitsPerComponent 8 ' +
            '/Filter /DCTDecode /Length ' + img.length + ' >>\nstream\n');
          put(img);
          put('\nendstream\nendobj\n');
          var content = 'q ' + W + ' 0 0 ' + H + ' 0 0 cm /I Do Q';
          obj(a + 2, '<< /Length ' + content.length + ' >>\nstream\n' + content + '\nendstream');
        });
      });
    });
    return chain.then(function () {
      var total = 3 + n * 3, xref = pos;
      var x = 'xref\n0 ' + total + '\n0000000000 65535 f \n';
      for (var i = 1; i < total; i++) {
        x += String(offs[i]).padStart(10, '0') + ' 00000 n \n';
      }
      put(x + 'trailer\n<< /Size ' + total + ' /Root 1 0 R >>\nstartxref\n' + xref + '\n%%EOF\n');
      return new Blob(chunks, { type: 'application/pdf' });
    });
  }
  function pictures() {
    var out = [], chain = Promise.resolve();
    S.pages.forEach(function (p) {
      chain = chain.then(function () {
        busy('Preparing page ' + (p.i + 1) + ' of ' + S.pages.length);
        return pagePicture(p, Math.min(2.2, 1754 / Math.max(p.w, p.h)));
      }).then(function (canvas) {
        out.push({ canvas: canvas, ptW: p.w, ptH: p.h });
      });
    });
    return chain.then(function () { return out; });
  }
  function encodeAll(pics, s, q) {
    var out = [], chain = Promise.resolve();
    pics.forEach(function (p) {
      chain = chain.then(function () {
        var c = scaledCanvas(p.canvas, s);
        return encodeJpeg(c, q).then(function (jpg) {
          out.push({ jpg: jpg, w: c.width, h: c.height, ptW: p.ptW, ptH: p.ptH });
        });
      });
    });
    return chain.then(function () { return out; });
  }
  function picturePdf(q) {
    return pictures().then(function (pics) {
      return encodeAll(pics, 1, q || 0.86);
    }).then(buildPicturePdf);
  }
  function fitPdf(maxBytes) {
    return pictures().then(function (pics) {
      var budget = Math.max(1, maxBytes - (240 + 620 * pics.length));
      var scales = [1, 0.85, 0.72, 0.6, 0.5, 0.42, 0.35, 0.3, 0.25];
      function bytesOf(list) {
        return list.reduce(function (t, p) { return t + p.jpg.size; }, 0);
      }
      function tryScale(idx) {
        if (idx >= scales.length) {
          return encodeAll(pics, 0.25, 0.3).then(function (last) {
            return bytesOf(last) <= budget ? buildPicturePdf(last) : null;
          });
        }
        var s = scales[idx];
        busy('Trying pages at ' + Math.round(s * 100) + '% size');
        return encodeAll(pics, s, 0.6).then(function (mid) {
          if (bytesOf(mid) > budget) return tryScale(idx + 1);
          var lo = 0.6, hi = 0.92, best = mid, steps = 0;
          function refine() {
            if (steps++ >= 5) return buildPicturePdf(best);
            var q = (lo + hi) / 2;
            return encodeAll(pics, s, q).then(function (t) {
              if (bytesOf(t) <= budget) { lo = q; best = t; } else hi = q;
              return refine();
            });
          }
          return refine();
        });
      }
      return tryScale(0);
    });
  }

  /* --------------------------------------------------- result sheet */
  var resultSheet = makeSheet('fill-result-sheet', 'Your filled form');
  var thumbCanvas = el('canvas', 'fill-thumb');
  resultSheet.sheet.appendChild(thumbCanvas);
  var outSizeEl = el('p', 'fill-out-size', '');
  var outInfoEl = el('p', 'fill-sheet-text', '');
  var outNotesEl = el('div', 'fill-out-notes');
  resultSheet.sheet.appendChild(outSizeEl);
  resultSheet.sheet.appendChild(outInfoEl);
  resultSheet.sheet.appendChild(outNotesEl);
  resultSheet.sheet.appendChild(el('p', 'fill-note',
    'Need it under a size limit? Shrinking saves the pages as pictures, ' +
    'so text will not be selectable.'));
  var limitChips = el('div', 'fill-limit-chips');
  resultSheet.sheet.appendChild(limitChips);
  var limitWarn = el('p', 'fill-warn', ''); limitWarn.hidden = true;
  resultSheet.sheet.appendChild(limitWarn);
  var downloadBtn = iconBtn('fill-btn fill-btn-primary fill-download-btn', 'download', 'Download filled form', function () {
    if (!S.outBlob) return;
    var a = document.createElement('a');
    a.href = URL.createObjectURL(S.outBlob);
    a.download = outName();
    document.body.appendChild(a);
    a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 4000);
  });
  var shareBtn = iconBtn('fill-btn fill-btn-ghost fill-share-btn', 'share', 'Share filled form', function () {
    if (!S.outBlob) return;
    var file = new File([S.outBlob], outName(), { type: 'application/pdf' });
    if (navigator.canShare && navigator.canShare({ files: [file] })) {
      navigator.share({ files: [file] }).catch(function () { /* user cancelled */ });
    }
  });
  var saveServerBtn = iconBtn('fill-btn fill-btn-ghost fill-save-server-btn', 'save',
    'Save a copy here', function () { saveToServer(); });
  saveServerBtn.hidden = !cfg.saveUrl;
  var saveServerSay = el('p', 'fill-save-server-say', ''); saveServerSay.hidden = true;
  sheetBtns(resultSheet.sheet, [downloadBtn]);
  resultSheet.sheet.appendChild(el('p', 'fill-note',
    'Saved to your device only. Nothing is uploaded.'));
  sheetBtns(resultSheet.sheet, [shareBtn]);
  var shareNote = el('p', 'fill-note',
    'Send the filled form using another app on this device. Nothing is uploaded.');
  resultSheet.sheet.appendChild(shareNote);
  var saveCopyNote = el('p', 'fill-note',
    'Stored in your account with an audit record, so you can ' +
    'find it later and check it has not changed.');
  saveCopyNote.hidden = !cfg.saveUrl;
  sheetBtns(resultSheet.sheet, [saveServerBtn]);
  resultSheet.sheet.appendChild(saveCopyNote);
  sheetBtns(resultSheet.sheet, [
    btn('fill-btn fill-btn-ghost', 'Keep editing', function () {
      fillPhase('filling');
      resultSheet.wrap.hidden = true;
    })
  ]);
  resultSheet.sheet.appendChild(saveServerSay);

  function outName() {
    var base = S.name.replace(/\.[^.]+$/, '')
      .replace(/[^\w-]+/g, '-').replace(/^-+|-+$/g, '') || 'form';
    return base.slice(0, 40) + '-filled.pdf';
  }
  function outputPdf() {
    endEdit(); select(null);
    if (S.kind === 'pdf' && !S.password) {
      return vectorPdf().then(function (blob) {
        return { blob: blob, how: 'Original PDF, with your writing added' };
      }).catch(function () {
        return picturePdf().then(function (blob) {
          S.outNotes = ['Saved as pictures of the pages.'];
          return { blob: blob, how: 'Saved as pictures of the pages' };
        });
      });
    }
    return picturePdf().then(function (blob) {
      S.outNotes = [];
      return {
        blob: blob,
        how: S.kind === 'image' ? 'Saved from your photo' : 'Saved as pictures of the pages'
      };
    });
  }
  function saveForm() {
    if (S.phase !== 'filling' && S.phase !== 'result' && S.phase !== 'saved') return Promise.resolve(null);
    endEdit(); select(null);
    if (!S.items.length) {
      toast('Nothing written yet. Tap the form to start.');
      return Promise.resolve(null);
    }
    busy('Preparing your filled form');
    return outputPdf().then(function (r) {
      busy('');
      return showResult(r.blob, r.how, null);
    }).catch(function (e) {
      busy('');
      toast("Couldn't save this one. " + (e.message || ''), 4200);
      return null;
    });
  }
  function showResult(blob, how, limit) {
    S.outBlob = blob; S.outHow = how;
    outSizeEl.textContent = fmtBytes(blob.size);
    outInfoEl.textContent = how + ' · ' + S.pages.length +
      ' page' + (S.pages.length > 1 ? 's' : '');
    outNotesEl.textContent = '';
    (S.outNotes || []).forEach(function (n) {
      outNotesEl.appendChild(el('p', 'fill-note', n));
    });
    var canShare = false;
    try {
      canShare = !!(navigator.canShare && navigator.canShare({
        files: [new File([blob], outName(), { type: 'application/pdf' })]
      }));
    } catch (e) { canShare = false; }
    shareBtn.hidden = !canShare;
    shareNote.hidden = !canShare;
    limitChips.textContent = '';
    [100, 200, 300, 500, 1000].forEach(function (kb) {
      var b = btn('fill-limit-chip', kb >= 1000 ? 'Under 1 MB' : 'Under ' + kb + ' KB',
        function () { shrink(kb); });
      b.classList.toggle('fill-limit-chip-on', limit === kb);
      limitChips.appendChild(b);
    });
    limitWarn.hidden = true;
    saveServerSay.hidden = true;
    var p = S.pages[0];
    return pagePicture(p, 260 * 2 / p.w).then(function (thumb) {
      thumbCanvas.width = thumb.width;
      thumbCanvas.height = thumb.height;
      thumbCanvas.getContext('2d').drawImage(thumb, 0, 0);
      fillPhase('result');
      resultSheet.wrap.hidden = false;
      return blob;
    });
  }
  function shrink(kb) {
    if (S.outBlob && S.outBlob.size <= kb * 1000) {
      limitWarn.hidden = false;
      limitWarn.textContent = "It's already under " + (kb >= 1000 ? '1 MB' : kb + ' KB') + '.';
      return Promise.resolve(null);
    }
    busy('Shrinking');
    return fitPdf(kb * 1000).then(function (blob) {
      busy('');
      if (!blob) {
        limitWarn.hidden = false;
        limitWarn.textContent = S.pages.length + ' page' +
          (S.pages.length > 1 ? 's' : '') + " can't fit in " +
          (kb >= 1000 ? '1 MB' : kb + ' KB') + ' and stay readable. Try a bigger limit.';
        return null;
      }
      S.outNotes = ['Shrunk to fit: pages are pictures, so text is not selectable.'];
      return showResult(blob,
        'Fitted under ' + (kb >= 1000 ? '1 MB' : kb + ' KB') + ' as page pictures', kb);
    }).catch(function (e) {
      busy('');
      toast("Couldn't shrink this one. " + (e.message || ''), 4200);
      return null;
    });
  }

  /* --------------------------------------- save a copy in HankoSign */
  function serializeItems() {
    return S.items.map(function (it) {
      var o = {
        type: it.type, page: it.page, ink: it.ink || INKS[0].c
      };
      if (it.type === 'text') {
        o.x = it.x; o.y = it.y; o.size = it.size; o.text = it.text || '';
        if (it.maxW) o.maxW = it.maxW;
        if (it.field) o.field = it.field;
      } else if (it.type === 'comb') {
        o.cells = it.cells; o.y = it.y; o.h = it.h;
        o.size = it.size; o.text = it.text || '';
      } else if (it.type === 'mark') {
        o.glyph = it.glyph; o.x = it.x; o.y = it.y; o.w = it.w; o.h = it.h;
      } else if (it.type === 'img') {
        o.kind = it.kind; o.x = it.x; o.y = it.y; o.w = it.w; o.h = it.h;
        o.dataUrl = S.images[it.imgId] ? S.images[it.imgId].src : '';
      }
      return o;
    });
  }
  function saveToServer() {
    if (!cfg.saveUrl) return Promise.resolve(null);
    if (S.phase !== 'result' && S.phase !== 'saved') return Promise.resolve(null);
    endEdit(); select(null);
    busy('Saving a copy here');
    saveServerBtn.disabled = true;
    var originalReady;
    if (S.kind === 'pdf' && !S.password) {
      originalReady = Promise.resolve(new Blob([S.bytes], { type: 'application/pdf' }));
    } else {
      /* Photo/password forms have no usable original: send a clean
         page-picture PDF of the blank form plus the items. */
      var kept = S.items;
      S.items = [];
      originalReady = picturePdf().then(function (blob) {
        S.items = kept;
        redrawAll();
        return blob;
      }).catch(function (e) { S.items = kept; throw e; });
    }
    return originalReady.then(function (original) {
      var fd = new FormData();
      fd.append('file', original, S.name || 'form.pdf');
      fd.append('items', JSON.stringify(serializeItems()));
      fd.append('name', S.name || 'Filled form');
      fd.append('csrf', cfg.csrf || '');
      return fetch(cfg.saveUrl, {
        method: 'POST', credentials: 'same-origin',
        headers: { 'X-CSRF-Token': cfg.csrf || '' },
        body: fd
      });
    }).then(function (r) {
      return r.json().catch(function () { return null; }).then(function (j) {
        return { status: r.status, json: j };
      });
    }).then(function (r) {
      busy('');
      saveServerBtn.disabled = false;
      saveServerSay.hidden = false;
      if (r.json && r.json.ok) {
        fillPhase('saved');
        saveServerSay.textContent = 'Copy saved here' +
          (r.json.id ? ' (record ' + r.json.id + ')' : '') + '.';
        if (r.json.url) {
          var a = el('a', 'fill-save-server-link', ' Open it');
          a.href = r.json.url; /* same-origin URL from our server */
          saveServerSay.appendChild(a);
        }
        toast('Copy saved here.');
      } else {
        saveServerSay.textContent = 'Save failed' +
          (r.json && r.json.error ? ': ' + r.json.error : ' (HTTP ' + r.status + ')') +
          '. You can still download the filled form.';
      }
      return r.json;
    }).catch(function (e) {
      busy('');
      saveServerBtn.disabled = false;
      saveServerSay.hidden = false;
      saveServerSay.textContent = 'Save failed: ' + (e.message || 'network error') +
        '. You can still download the filled form.';
      return null;
    });
  }

  /* ---------------------------------------------------------- resume */
  function checkResume() {
    return idb.get('session').then(function (s) {
      if (s && s.expires && s.expires < Date.now()) {
        idb.del('session');
        resumeBox.hidden = true;
        return;
      }
      var show = !!(s && s.items && s.items.length);
      resumeBox.hidden = !show;
      if (!show) return;
      resumeName.textContent = s.name;
      var mins = Math.round((Date.now() - s.at) / 60000);
      resumeInfo.textContent = s.items.length + ' thing' +
        (s.items.length > 1 ? 's' : '') + ' filled · ' +
        (mins < 60 ? mins + ' min' : mins < 1440
          ? Math.round(mins / 60) + ' h' : Math.round(mins / 1440) + ' days') + ' ago';
      resumeGo.onclick = function () {
        var work = s.kind === 'pdf'
          ? openPdf(s.bytes, s.name, s.items, s.images)
          : loadImg(s.imgSrc).then(function (img) {
              return openImage(img, s.name, s.items, s.images, false);
            }).then(function () { S.imgSrc = s.imgSrc; });
        work.catch(function (e) {
          busy('');
          if (e && e.message !== 'cancel') toast(e.message);
        });
      };
      resumeDrop.onclick = function () {
        idb.del('session');
        resumeBox.hidden = true;
        toast('Saved form discarded from this device.');
      };
    });
  }

  /* ------------------------------------------------------------ init */
  setTool('text');
  updateUndo();
  checkResume();

  /* Test hooks for the Playwright journey (own session only). */
  window.HankoFill = {
    state: S,
    openBytes: function (bytes, name) {
      var u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
      return openPdf(u8, name || 'form.pdf');
    },
    getItems: function () { return serializeItems(); },
    setTool: function (t) { endEdit(); setTool(t); },
    tapPage: function (page, x, y) { /* page is 0-based, x/y in points */
      var p = S.pages[page];
      if (!p) return Promise.reject(new Error('No page ' + page));
      return tapAt(p, x, y);
    },
    outputPdf: function () {
      return outputPdf().then(function (r) { return r.blob; });
    }
  };
})();
