/* HankoSign field editor (Phase 2). Vanilla JS, no CDN.
   Documenso-style three zones: palette (left), document (centre),
   properties (right). Renders with the bundled PDF.js; the Advanced
   field-lines textarea stays in the DOM as import/export and as the
   no-JS / render-failure fallback.
   Config: window.HANKO_EDITOR = {mode:'prepare'|'new', signers:[{name}],
     fields:[...], docs:[{name,url}], saveUrl, csrf, textareaId}
   In 'new' mode docs come from the file inputs and signers from the
   recipient rows (window.HankoRecipients); fields sync to the textarea. */
(function () {
  'use strict';
  var cfg = window.HANKO_EDITOR;
  var root = document.getElementById('field-editor');
  if (!cfg || !root) return;

  var TYPES = [
    ['signature', 'Signature'], ['initials', 'Initials'], ['date', 'Date signed'],
    ['name', 'Full name'], ['text', 'Text'], ['number', 'Number'],
    ['checkbox', 'Checkbox'], ['dropdown', 'Dropdown'], ['radio', 'Radio'], ['attachment', 'Attachment'], ['formula', 'Formula'], ['comb', 'Letter boxes'], ['photo', 'Photo']
  ];
  var DEFAULT_SIZE = {
    signature: [22, 5], initials: [12, 3.2], date: [18, 2.4], name: [24, 2.4],
    text: [24, 2.4], number: [18, 2.4], checkbox: [24, 2.4], dropdown: [24, 2.4], radio: [24, 4], attachment: [28, 3.2], formula: [18, 2.4], comb: [40, 3.2], photo: [14, 18]
  };
  var LABELS = { signature: 'Signature', initials: 'Initials', date: 'Date', name: 'Full name',
    text: 'Text', number: 'Number', checkbox: 'Checkbox', dropdown: 'Dropdown', radio: 'Radio', attachment: 'Attachment', formula: 'Formula', comb: 'Letter boxes', photo: 'Photo' };

  var uidSeq = 1;
  var fields = (cfg.fields || []).map(normalise);
  var signers = cfg.signers || [];
  var docs = cfg.docs || [];           // [{name, url}] prepare mode
  var activeSigner = 1;                // 1-based
  var activeDoc = 0;
  var armedType = null;                // click-to-place
  var selected = {};                   // uid -> true
  var clipboard = [];
  var history = [], historyIdx = -1;
  var zoom = 1, pages = [], pdfDocs = {}, currentPage = 1;
  var saveTimer = null, lastSavedJson = '';
  var textarea = cfg.textareaId ? document.getElementById(cfg.textareaId) : null;

  function normalise(f) {
    var d = DEFAULT_SIZE[f.type] || [24, 2.4];
    return {
      uid: uidSeq++, signer: Math.max(1, +f.signer || 1), type: f.type,
      label: String(f.label || LABELS[f.type] || f.type), page: Math.max(1, +f.page || 1),
      x: clamp(+f.x || 0, 0, 98), y: clamp(+f.y || 0, 0, 98),
      w: clamp(+f.w || d[0], 2, 100), h: clamp(+f.h || d[1], 1, 60),
      required: f.required !== false && f.required !== 0 && f.required !== '0',
      options: f.options || '', doc: Math.max(0, +f.doc || +f.doc_index || 0),
      def: f.def || f.default || f.default_value || '', formula: f.formula || '', conditional: f.conditional || '',
      font_size: fontSize(f.font_size != null ? f.font_size : f.fontSize)
    };
  }
  function clamp(v, lo, hi) { return Math.max(lo, Math.min(hi, isNaN(v) ? lo : v)); }
  function fontSize(v) { var n = parseFloat(v); return isNaN(n) || n <= 0 ? null : clamp(Math.round(n * 10) / 10, 8, 24); }
  function round2(v) { return Math.round(v * 100) / 100; }
  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  function initials(name) {
    return String(name || '').split(/\s+/).filter(Boolean)
      .map(function (w) { return w[0].toUpperCase(); }).join('').slice(0, 2) || '?';
  }
  var ICONS = {
    signature:'<path d="M4 20c4-1 3-4 6-7l6-6 3 3-6 6c-3 3-6 2-9 4Z"/><path d="M13 6l3 3"/>',
    initials:'<path d="M5 6V4h14v2M12 4v16M9 20h6"/>',
    date:'<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18M8 3v4M16 3v4"/>',
    name:'<circle cx="12" cy="8" r="4"/><path d="M4 21c1-4 4-6 8-6s7 2 8 6"/>',
    text:'<path d="M5 6h14M5 12h14M5 18h8"/>',
    number:'<path d="M9 3L7 21M17 3l-2 18M4 8h17M3 16h17"/>',
    checkbox:'<rect x="4" y="4" width="16" height="16" rx="3"/><path d="m8 12 3 3 5-6"/>',
    dropdown:'<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m8 10 4 4 4-4"/>',
    radio:'<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="3" fill="currentColor" stroke="none"/>',
    attachment:'<path d="m20 12-8 8a5 5 0 0 1-7-7l8-8a3.5 3.5 0 0 1 5 5l-8 8a1.8 1.8 0 0 1-3-3l7-7"/>',
    formula:'<rect x="5" y="3" width="14" height="18" rx="2"/><path d="M8 7h8M8 12h.01M12 12h.01M16 12h.01M8 16h.01M12 16h.01M16 16h.01"/>',
    comb:'<rect x="3" y="7" width="18" height="10" rx="2"/><path d="M8 7v10M13 7v10M18 7v10"/>',
    photo:'<rect x="3" y="5" width="18" height="14" rx="2"/><circle cx="9" cy="10" r="2"/><path d="m5 19 5-5 3 3 3-3 3 3"/>',
    back:'<path d="M19 12H5m6-7-7 7 7 7"/>',
    undo:'<path d="M8 5 4 9l4 4"/><path d="M4 9h9a7 7 0 0 1 0 14h-3"/>',
    redo:'<path d="m16 5 4 4-4 4"/><path d="M20 9h-9a7 7 0 0 0 0 14h3"/>',
    copy:'<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/>',
    trash:'<path d="M4 7h16M9 7V4h6v3m-8 0 1 13h8l1-13"/>',
    sun:'<circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4 12H2m20 0h-2M5 5l1.5 1.5M17.5 17.5 19 19M19 5l-1.5 1.5M6.5 17.5 5 19"/>',
    moon:'<path d="M20 14A8 8 0 1 1 10 4a6.5 6.5 0 0 0 10 10Z"/>',
    expand:'<path d="M8 3H3v5m13-5h5v5M8 21H3v-5m13 5h5v-5"/>',
    close:'<path d="m6 6 12 12M18 6 6 18"/>',
    check:'<path d="m4 12 5 5L20 6"/>',
    'arrow-up':'<path d="M12 19V5m-7 7 7-7 7 7"/>',
    'arrow-down':'<path d="M12 5v14m7-7-7 7-7-7"/>',
    'arrow-left':'<path d="M19 12H5m7 7-7-7 7-7"/>',
    'arrow-right':'<path d="M5 12h14m-7-7 7 7-7 7"/>'
  };
  function icon(name, cls) {
    var n = el('span', 'sd-ed-icon' + (cls ? ' ' + cls : ''));
    n.setAttribute('aria-hidden', 'true');
    n.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">' + (ICONS[name] || '') + '</svg>';
    return n;
  }
  function signerName(i) { return (signers[i - 1] && signers[i - 1].name) || ('Signer ' + i); }
  function selectedFields() { return fields.filter(function (f) { return selected[f.uid]; }); }

  /* ---------- DOM skeleton ---------- */
  root.innerHTML = '';
  root.classList.add('sd-editor');
  var summary = el('div', 'sd-editor-summary');
  var topbar = el('div', 'sd-editor-topbar');
  var toolbar = el('div', 'sd-editor-bar');
  var body = el('div', 'sd-editor-body');
  var palette = el('aside', 'sd-palette');
  palette.setAttribute('aria-label', 'Field palette');
  var canvasWrap = el('div', 'sd-editor-canvas');
  var thumbs = el('aside', 'sd-editor-thumbs');
  thumbs.setAttribute('aria-label', 'Pages');
  var pagesHost = el('div', 'sd-editor-pages');
  pagesHost.tabIndex = 0;
  pagesHost.setAttribute('aria-label', 'Document pages. Press question mark for keyboard shortcuts.');
  var props = el('aside', 'sd-props');
  props.setAttribute('aria-label', 'Field properties');
  canvasWrap.appendChild(thumbs); canvasWrap.appendChild(pagesHost);
  body.appendChild(palette); body.appendChild(canvasWrap); body.appendChild(props);
  root.appendChild(summary);
  root.appendChild(topbar); root.appendChild(toolbar); root.appendChild(body);
  var status = el('p', 'sd-editor-status muted');
  status.setAttribute('role', 'status'); status.setAttribute('aria-live', 'polite');
  root.appendChild(status);
  var helpPanel = el('div', 'sd-shortcuts');
  helpPanel.hidden = true;
  helpPanel.setAttribute('role', 'dialog');
  helpPanel.setAttribute('aria-label', 'Keyboard shortcuts');
  root.appendChild(helpPanel);

  function toolBtn(label, title, fn) {
    var b = el('button', 'btn-secondary btn-sm', label);
    b.type = 'button'; if (title) b.title = title;
    b.addEventListener('click', fn);
    return b;
  }
  var docSelect = el('select'); docSelect.id = 'pdoc';
  docSelect.setAttribute('aria-label', 'Document');
  var signerSelect = el('select'); signerSelect.id = 'psigner';
  signerSelect.setAttribute('aria-label', 'Active recipient');
  var pageLabel = el('span', 'sd-editor-pagelabel', '');
  var zoomLabel = el('span', 'sd-editor-zoom', '100%');
  function iconBtn(iconName, label, title, fn) {
    var b = toolBtn('', title, fn);
    b.appendChild(icon(iconName));
    b.appendChild(el('span', 'sd-ed-btnlabel', label));
    b.setAttribute('aria-label', label);
    return b;
  }
  var undoBtn = iconBtn('undo', 'Undo', 'Undo (Ctrl/Cmd+Z)', undo);
  var redoBtn = iconBtn('redo', 'Redo', 'Redo (Ctrl/Cmd+Shift+Z)', redo);
  var dupBtn = iconBtn('copy', 'Duplicate', 'Duplicate selected (Ctrl/Cmd+D)', function () { duplicateSelected(); });
  var delBtn = iconBtn('trash', 'Delete', 'Delete selected (Delete)', deleteSelected);
  var helpBtn = toolBtn('?', 'Keyboard shortcuts (?)');
  helpBtn.setAttribute('aria-label', 'Keyboard shortcuts');
  helpBtn.addEventListener('click', function () { toggleHelp(); });

  var backBtn = iconBtn('back', 'Back', 'Back to the form', function () { closeEditor(true); });
  backBtn.classList.add('sd-ed-back');
  var titleWrap = el('div', 'sd-ed-titlewrap');
  var titleEl = el('strong', 'sd-ed-title', 'Place fields');
  var subtitleEl = el('span', 'sd-ed-subtitle', '');
  titleWrap.appendChild(titleEl); titleWrap.appendChild(subtitleEl);
  var docWrap = el('label', 'sd-editor-doclabel', 'Document');
  docWrap.appendChild(docSelect);
  var recipWrap = el('span', 'sd-editor-recipient');
  recipWrap.appendChild(el('span', 'sd-editor-recipient-label', 'Placing for'));
  recipWrap.appendChild(signerSelect);
  /* Effective theme: an explicit data-theme wins; with none set, the
     system preference is what is on screen. Reading dataset.theme
     alone made the first click from system-dark a no-op (it set dark
     again), so always resolve through here. */
  function effectiveDark() {
    var t = document.documentElement.dataset.theme;
    if (t === 'dark') return true;
    if (t === 'light') return false;
    return !!(window.matchMedia && matchMedia('(prefers-color-scheme: dark)').matches);
  }
  var themeBtn = iconBtn('moon', 'Theme', 'Toggle dark mode', function () {
    var d = document.documentElement;
    var t = effectiveDark() ? 'light' : 'dark';
    d.dataset.theme = t;
    try { localStorage.setItem('sd-theme', t); } catch (e) {}
    syncThemeBtn();
    var main = document.getElementById('theme-toggle');
    if (main) main.setAttribute('aria-pressed', t === 'dark' ? 'true' : 'false');
  });
  themeBtn.classList.add('sd-ed-theme');
  function syncThemeBtn() {
    var dark = effectiveDark();
    themeBtn.innerHTML = '';
    themeBtn.appendChild(icon(dark ? 'sun' : 'moon'));
    themeBtn.appendChild(el('span', 'sd-ed-btnlabel', dark ? 'Light' : 'Dark'));
  }
  syncThemeBtn();
  var finishBtn = el('button', 'btn sd-ed-finish');
  finishBtn.type = 'button';
  finishBtn.appendChild(icon('check'));
  finishBtn.appendChild(el('span', null, cfg.mode === 'prepare' ? 'Finish' : 'Review & send'));
  finishBtn.addEventListener('click', finishEditor);
  topbar.appendChild(backBtn);
  topbar.appendChild(titleWrap);
  topbar.appendChild(docWrap);
  topbar.appendChild(recipWrap);
  var topSpacer = el('span', 'sd-spacer'); topbar.appendChild(topSpacer);
  topbar.appendChild(themeBtn);
  topbar.appendChild(finishBtn);

  var editorOpen = false;
  /* Fullscreen root lives on <body> while open: ancestors with transform
     (page rise animation) would otherwise trap position:fixed. The node
     returns to its form slot on close; listeners/state are preserved. */
  var rootHome = root.parentNode, rootNext = root.nextSibling;
  function editorTitle() {
    var t = document.querySelector('input[name="title"]');
    if (t && t.value.trim()) return t.value.trim();
    var h = document.querySelector('main h1');
    if (h) return h.textContent.replace(/^Prepare:\s*/, '').trim();
    return 'Place fields';
  }
  function renderSummary() {
    summary.innerHTML = '';
    var left = el('div', 'sd-ed-summary-text');
    left.appendChild(el('strong', null, 'Field editor'));
    var doc = currentDoc();
    left.appendChild(el('span', 'muted', doc && (doc.file || doc.url)
      ? fields.length + ' field(s) placed - ' + (doc.name || 'document')
      : 'Choose a PDF document above, then place fields full screen.'));
    if (window.innerWidth < 768) {
      left.appendChild(el('span', 'muted',
        'On a phone you can view fields and nudge them into place. '
        + 'Placing many fields is easier on a larger screen.'));
    }
    summary.appendChild(left);
    var open = el('button', 'btn btn-sm sd-ed-open');
    open.type = 'button';
    open.appendChild(icon('expand'));
    open.appendChild(el('span', null, 'Open editor'));
    open.disabled = !(doc && (doc.file || doc.url));
    open.addEventListener('click', function () { openEditor(); });
    summary.appendChild(open);
  }
  function openEditor() {
    editorOpen = true;
    if (root.parentNode !== document.body) document.body.appendChild(root);
    root.classList.add('is-fullscreen');
    root.classList.remove('is-collapsed');
    document.body.classList.add('sd-editor-open');
    titleEl.textContent = editorTitle();
    var doc = currentDoc();
    subtitleEl.textContent = doc && doc.name ? doc.name : 'Drag fields onto the document';
    syncThemeBtn();
    if (window.innerWidth < 768) {
      setStatus('Tip: tap a field, then use Nudge into place. '
        + 'Placing many fields is easier on a larger screen; your draft saves as you go.');
    }
    requestAnimationFrame(function () { layoutPages(); pagesHost.focus({ preventScroll: true }); });
  }
  function closeEditor(scroll) {
    editorOpen = false;
    if (rootHome && root.parentNode === document.body) rootHome.insertBefore(root, rootNext);
    root.classList.remove('is-fullscreen');
    root.classList.add('is-collapsed');
    document.body.classList.remove('sd-editor-open');
    renderSummary();
    if (scroll) root.scrollIntoView({ block: 'center', behavior: 'smooth' });
  }
  function finishEditor() {
    if (cfg.mode === 'prepare') {
      var form = root.closest('form') || document.querySelector('form');
      var submit = form ? form.querySelector('button[type="submit"], button:not([type])') : null;
      /* The prepare submit sits outside the editor root in its own form. */
      var all = document.querySelectorAll('form button');
      for (var i = 0; i < all.length; i++) {
        if (/Save fields/i.test(all[i].textContent)) { submit = all[i]; break; }
      }
      if (submit) { submit.click(); return; }
    }
    closeEditor(false);
    var actions = document.querySelector('.sd-actions');
    if (actions) {
      actions.scrollIntoView({ block: 'center', behavior: 'smooth' });
      var btn = actions.querySelector('button');
      if (btn) setTimeout(function () { btn.focus({ preventScroll: true }); }, 350);
    }
  }
  toolbar.appendChild(toolBtn('Previous page', 'Previous page', function () { gotoPage(currentPage - 1); }));
  toolbar.appendChild(pageLabel);
  toolbar.appendChild(toolBtn('Next page', 'Next page', function () { gotoPage(currentPage + 1); }));
  toolbar.appendChild(toolBtn('-', 'Zoom out', function () { setZoom(zoom / 1.2); }));
  toolbar.appendChild(zoomLabel);
  toolbar.appendChild(toolBtn('+', 'Zoom in', function () { setZoom(zoom * 1.2); }));
  toolbar.appendChild(toolBtn('Fit width', 'Fit width', function () { setZoom(1); }));
  toolbar.appendChild(toolBtn('Rotate page', 'Rotate this page view 90 degrees (for upside-down scans). Field positions stay correct in the document.', function () { rotateCurrentPage(); }));
  var spacer = el('span', 'sd-spacer'); toolbar.appendChild(spacer);
  toolbar.appendChild(undoBtn); toolbar.appendChild(redoBtn);
  toolbar.appendChild(dupBtn); toolbar.appendChild(delBtn); toolbar.appendChild(helpBtn);

  /* ---------- palette ---------- */
  var paletteHead = el('div', 'sd-palette-head');
  palette.appendChild(paletteHead);
  palette.appendChild(el('p', 'sd-palette-section', 'Standard fields'));
  var paletteBtns = {};
  TYPES.forEach(function (t) {
    var b = el('button', 'sd-palette-btn');
    b.type = 'button';
    b.appendChild(icon(t[0]));
    b.appendChild(el('span', null, t[1]));
    b.dataset.type = t[0];
    b.title = 'Drag onto the document, or click then click the document. Enter places it on the page.';
    b.addEventListener('click', function () { arm(t[0]); });
    b.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        placeFieldSmart(t[0]);
      }
    });
    b.addEventListener('pointerdown', function (ev) { paletteDragStart(ev, t[0]); });
    palette.appendChild(b);
    paletteBtns[t[0]] = b;
  });
  palette.appendChild(el('p', 'sd-palette-hint muted',
    'Drag a field onto the document, or click a field type then click the document. ' +
    'Pre-placed Signature and Date fields sit on a detected line when one is found; ' +
    'drag any marker to move it onto the right line.'));

  function renderPaletteHead() {
    paletteHead.innerHTML = '';
    var chip = el('span', 'sd-avatar signer-' + (((activeSigner - 1) % 8) + 1), initials(signerName(activeSigner)));
    paletteHead.appendChild(chip);
    var txt = el('span', 'sd-palette-who');
    txt.appendChild(el('strong', null, signerName(activeSigner)));
    txt.appendChild(el('span', 'muted', 'fields you place belong to this recipient'));
    paletteHead.appendChild(txt);
    palette.className = 'sd-palette signer-' + (((activeSigner - 1) % 8) + 1);
    Object.keys(paletteBtns).forEach(function (k) {
      paletteBtns[k].classList.toggle('is-armed', armedType === k);
      paletteBtns[k].setAttribute('aria-pressed', armedType === k ? 'true' : 'false');
    });
  }
  function arm(type) {
    armedType = armedType === type ? null : type;
    renderPaletteHead();
    setStatus(armedType
      ? 'Click the document to place a ' + LABELS[type] + ' field for ' + signerName(activeSigner) + '. Escape cancels.'
      : '');
  }

  /* ---------- signers / docs ---------- */
  function renderSignerSelect() {
    signerSelect.innerHTML = '';
    signers.forEach(function (s, i) {
      var o = el('option', null, (s.name || ('Signer ' + (i + 1))) + (s.kind === 'approver' ? ' (approver)' : ''));
      o.value = String(i + 1);
      signerSelect.appendChild(o);
    });
    if (activeSigner > signers.length) activeSigner = Math.max(1, signers.length);
    signerSelect.value = String(activeSigner);
    renderPaletteHead();
  }
  signerSelect.addEventListener('change', function () {
    activeSigner = +signerSelect.value || 1;
    renderPaletteHead(); renderMarkers();
    setStatus('Now placing fields for ' + signerName(activeSigner) + '.');
  });
  function renderDocSelect() {
    docSelect.innerHTML = '';
    docs.forEach(function (d, i) {
      var o = el('option', null, 'Document ' + (i + 1) + (d.name ? ': ' + d.name : ''));
      o.value = String(i + 1);
      docSelect.appendChild(o);
    });
    if (!docs.length) { var o = el('option', null, 'Document 1'); o.value = '1'; docSelect.appendChild(o); }
    docSelect.value = String(activeDoc + 1);
    docSelect.disabled = docs.length <= 1;
    if (typeof docWrap !== 'undefined') docWrap.style.display = docs.length <= 1 ? 'none' : '';
  }
  docSelect.addEventListener('change', function () {
    activeDoc = Math.max(0, (+docSelect.value || 1) - 1);
    currentPage = 1; selected = {};
    renderPages(); renderProps();
  });

  /* ---------- PDF rendering ---------- */
  function setStatus(msg) { status.textContent = msg || ''; }
  function currentDoc() { return docs[activeDoc] || null; }
  var renderToken = 0;
  function renderPages() {
    var token = ++renderToken;
    pagesHost.innerHTML = ''; thumbs.innerHTML = ''; pages = [];
    var doc = currentDoc();
    if (!doc || (!doc.file && !doc.url)) {
      pagesHost.appendChild(el('p', 'sd-editor-empty muted', cfg.mode === 'new'
        ? 'Choose a PDF document above, then place fields here. Word documents: save as a draft first, then use Prepare fields.'
        : 'Document preview unavailable. Use Advanced: field lines below.'));
      pageLabel.textContent = '';
      return;
    }
    if (!window.pdfjsLib) { fallback('The document viewer could not load. Use Advanced: field lines below to place fields.'); return; }
    try {
      window.pdfjsLib.GlobalWorkerOptions.workerSrc = 'assets/pdfjs/pdf.worker.min.js';
    } catch (e) { /* worker optional */ }
    var loading = pdfDocs[activeDoc];
    if (!loading) {
      var opts = {
        isEvalSupported: false,
        cMapUrl: 'assets/pdfjs/cmaps/', cMapPacked: true,
        standardFontDataUrl: 'assets/pdfjs/standard_fonts/'
      };
      if (doc.file) {
        /* Pass the File bytes directly, mirroring fill.js: blob URLs are
           blocked for the pdf.js worker by some hosts' CSP (connect-src). */
        loading = doc.file.arrayBuffer().then(function (buf) {
          opts.data = new Uint8Array(buf).slice();
          return window.pdfjsLib.getDocument(opts).promise;
        });
      } else {
        opts.url = doc.url;
        loading = window.pdfjsLib.getDocument(opts).promise;
      }
      pdfDocs[activeDoc] = loading;
    }
    loading.then(function (pdf) {
      if (token !== renderToken) return;
      var chain = Promise.resolve();
      for (var p = 1; p <= pdf.numPages; p++) {
        (function (pageNum) {
          chain = chain.then(function () { return pdf.getPage(pageNum); }).then(function (page) {
            if (token !== renderToken) return;
            var vp = page.getViewport({ scale: 1 });
            var wrap = el('div', 'sd-editor-page');
            wrap.dataset.page = String(pageNum);
            var canvas = el('canvas'); canvas.className = 'sd-editor-canvas-el';
            var layer = el('div', 'sd-editor-layer');
            layer.dataset.page = String(pageNum);
            wrap.appendChild(canvas); wrap.appendChild(layer);
            pagesHost.appendChild(wrap);
            var thumbBtn = el('button', 'sd-editor-thumb');
            thumbBtn.type = 'button';
            thumbBtn.setAttribute('aria-label', 'Go to page ' + pageNum);
            var tc = el('canvas');
            thumbBtn.appendChild(tc);
            thumbBtn.appendChild(el('span', null, String(pageNum)));
            thumbBtn.addEventListener('click', function () { gotoPage(pageNum); });
            thumbs.appendChild(thumbBtn);
            var rec = { num: pageNum, page: page, widthPt: vp.width, heightPt: vp.height, baseRot: page.rotate || 0, viewRot: 0,
                        el: wrap, canvas: canvas, layer: layer, thumbCanvas: tc, rendered: 0 };
            pages.push(rec);
            layer.addEventListener('pointerdown', function (ev) { layerPointerDown(ev, rec); });
            layoutPages(); renderMarkers(); renderThumb(rec);
          });
        })(p);
      }
      chain.then(function () {
        if (token !== renderToken) return;
        updatePageLabel(); renderMarkers(); maybePlacePreplaced();
        var fb = document.getElementById('editor-fallback');
        if (fb) fb.hidden = true;
      });
    }).catch(function () {
      if (token === renderToken) fallback('This document could not be rendered here. Use Advanced: field lines below to place fields.');
    });
  }
  function fallback(msg) {
    pagesHost.innerHTML = '';
    pagesHost.appendChild(el('p', 'sd-editor-empty err', msg));
    var fb = document.getElementById('editor-fallback');
    if (fb) fb.hidden = false;
    var adv = document.querySelector('details.sd-advanced');
    if (adv) adv.open = true;
  }
  /* View rotation (15 Dec 2026): scanned pages can arrive upside down.
     Rotate turns the page VIEW in 90-degree steps; stored field
     coordinates always stay in the document's own orientation, so
     stamping/signing coordinates are unchanged. Transforms work in
     percent-of-page units on both axes. */
  function viewRect(rec, f) {
    var r = rec.viewRot || 0;
    if (r === 90) return { x: 100 - (f.y + f.h), y: f.x, w: f.h, h: f.w };
    if (r === 180) return { x: 100 - (f.x + f.w), y: 100 - (f.y + f.h), w: f.w, h: f.h };
    if (r === 270) return { x: f.y, y: 100 - (f.x + f.w), w: f.h, h: f.w };
    return { x: f.x, y: f.y, w: f.w, h: f.h };
  }
  function viewPointToStored(rec, vx, vy) {
    var r = rec.viewRot || 0;
    if (r === 90) return [vy, 100 - vx];
    if (r === 180) return [100 - vx, 100 - vy];
    if (r === 270) return [100 - vy, vx];
    return [vx, vy];
  }
  function viewDeltaToStored(rec, dx, dy) {
    var r = rec.viewRot || 0;
    if (r === 90) return [dy, -dx];
    if (r === 180) return [-dx, -dy];
    if (r === 270) return [-dy, dx];
    return [dx, dy];
  }
  function rotateCurrentPage() {
    var rec = pages[currentPage - 1];
    if (!rec) return;
    rec.viewRot = ((rec.viewRot || 0) + 90) % 360;
    rec.rendered = 0;
    layoutPages(); renderThumb(rec); renderMarkers();
    setStatus('Page ' + rec.num + ' view rotated ' + rec.viewRot + ' degrees. '
      + 'Fields keep their correct document positions; signers see the original orientation.');
  }
  function layoutPages() {
    var containerW = Math.max(280, Math.min(pagesHost.clientWidth - 48, 900));
    pages.forEach(function (pg) {
      var swap = pg.viewRot === 90 || pg.viewRot === 270;
      var dispW = swap ? pg.heightPt : pg.widthPt;
      var dispH = swap ? pg.widthPt : pg.heightPt;
      var fit = containerW / dispW;
      var w = dispW * fit * zoom, h = dispH * fit * zoom;
      pg.el.style.width = w + 'px'; pg.el.style.height = h + 'px';
      var scale = fit * zoom * Math.min(2, window.devicePixelRatio || 1);
      if (Math.abs(pg.rendered - scale) < 0.01) return;
      pg.rendered = scale;
      var vp = pg.page.getViewport({ scale: scale, rotation: (pg.baseRot + (pg.viewRot || 0)) % 360 });
      pg.canvas.width = Math.floor(vp.width); pg.canvas.height = Math.floor(vp.height);
      pg.page.render({ canvasContext: pg.canvas.getContext('2d'), viewport: vp });
    });
    zoomLabel.textContent = Math.round(zoom * 100) + '%';
  }
  function renderThumb(rec) {
    var swap = rec.viewRot === 90 || rec.viewRot === 270;
    var scale = 96 / (swap ? rec.heightPt : rec.widthPt);
    var vp = rec.page.getViewport({ scale: scale, rotation: (rec.baseRot + (rec.viewRot || 0)) % 360 });
    rec.thumbCanvas.width = Math.floor(vp.width); rec.thumbCanvas.height = Math.floor(vp.height);
    rec.page.render({ canvasContext: rec.thumbCanvas.getContext('2d'), viewport: vp });
  }
  function setZoom(z) { zoom = clamp(z, 0.4, 3); layoutPages(); }
  function updatePageLabel() {
    pageLabel.textContent = pages.length ? ('Page ' + currentPage + ' of ' + pages.length) : '';
    Array.prototype.forEach.call(thumbs.children, function (t, i) {
      t.classList.toggle('is-current', i + 1 === currentPage);
    });
  }
  function gotoPage(n) {
    if (!pages.length) return;
    currentPage = clamp(n, 1, pages.length);
    var rec = pages[currentPage - 1];
    if (rec) rec.el.scrollIntoView({ block: 'start', behavior: 'smooth' });
    updatePageLabel();
  }
  pagesHost.addEventListener('scroll', function () {
    var hostTop = pagesHost.getBoundingClientRect().top;
    var best = currentPage, bestDist = 1e9;
    pages.forEach(function (pg) {
      var d = Math.abs(pg.el.getBoundingClientRect().top - hostTop);
      if (d < bestDist) { bestDist = d; best = pg.num; }
    });
    if (best !== currentPage) { currentPage = best; updatePageLabel(); }
  });

  /* ---------- markers ---------- */
  function markerEl(f, rec) {
    var m = el('div', 'sd-field-marker signer-' + (((f.signer - 1) % 8) + 1)
      + (selected[f.uid] ? ' is-selected' : '') + (f.signer === activeSigner ? '' : ' is-other-recipient'));
    m.tabIndex = 0;
    m.setAttribute('role', 'button');
    m.dataset.uid = String(f.uid);
    m.setAttribute('aria-label', f.label + ' field for ' + signerName(f.signer)
      + (f.required ? ', required' : ', optional') + ', page ' + f.page
      + '. Arrow keys move, Alt plus arrows resize, Enter edits properties, Delete removes.');
    var vr = rec ? viewRect(rec, f) : f;
    m.style.left = vr.x + '%'; m.style.top = vr.y + '%';
    m.style.width = vr.w + '%'; m.style.height = vr.h + '%';
    var who = el('span', 'sd-marker-who', initials(signerName(f.signer)));
    who.title = signerName(f.signer);
    m.appendChild(who);
    var markerLabel = el('span', 'sd-marker-label', f.label + (f.required ? ' *' : ''));
    if (f.font_size) markerLabel.style.fontSize = f.font_size + 'pt';
    m.appendChild(markerLabel);
    var handle = el('span', 'sd-marker-resize');
    handle.setAttribute('aria-hidden', 'true');
    m.appendChild(handle);
    m.addEventListener('pointerdown', function (ev) { markerPointerDown(ev, f, handle); });
    m.addEventListener('focus', function () {
      if (!selected[f.uid]) { selected = {}; selected[f.uid] = true; renderMarkers(); renderProps(); }
    });
    return m;
  }
  function renderMarkers() {
    pages.forEach(function (pg) {
      pg.layer.innerHTML = '';
      fields.filter(function (f) { return f.doc === activeDoc && f.page === pg.num; })
        .forEach(function (f) { pg.layer.appendChild(markerEl(f, pg)); });
    });
    updateToolbarState();
  }
  function updateToolbarState() {
    var n = selectedFields().length;
    dupBtn.disabled = !n; delBtn.disabled = !n;
    undoBtn.disabled = historyIdx <= 0;
    redoBtn.disabled = historyIdx >= history.length - 1;
  }
  function focusMarker(uid) {
    var m = pagesHost.querySelector('.sd-field-marker[data-uid="' + uid + '"]');
    if (m) m.focus();
  }

  /* ---------- history / persistence ---------- */
  function snapshot() {
    var selIdx = [];
    fields.forEach(function (f, i) { if (selected[f.uid]) selIdx.push(i); });
    return JSON.stringify({ fields: fields.map(strip), sel: selIdx });
  }
  function strip(f) {
    return { signer: f.signer, type: f.type, label: f.label, page: f.page, x: f.x, y: f.y,
             w: f.w, h: f.h, required: f.required, options: f.options, doc: f.doc, def: f.def, formula: f.formula || '', conditional: f.conditional || '', font_size: f.font_size || null };
  }
  function commit() {
    history = history.slice(0, historyIdx + 1);
    history.push(snapshot());
    if (history.length > 100) history.shift();
    historyIdx = history.length - 1;
    syncTextarea(); scheduleSave(); updateToolbarState();
  }
  function restore(json) {
    var data = JSON.parse(json);
    var list = Array.isArray(data) ? data : data.fields;
    fields = list.map(normalise);
    selected = {};
    (data.sel || []).forEach(function (i) { if (fields[i]) selected[fields[i].uid] = true; });
    renderMarkers(); renderProps(); syncTextarea(); scheduleSave(); updateToolbarState();
  }
  function undo() { if (historyIdx > 0) { historyIdx--; restore(history[historyIdx]); setStatus('Undone.'); } }
  function redo() { if (historyIdx < history.length - 1) { historyIdx++; restore(history[historyIdx]); setStatus('Redone.'); } }

  function fieldLines() {
    function num(v) { return String(round2(v)); }
    return fields.map(function (f) {
      return [f.signer, f.type, f.label.replace(/;/g, ' '), f.page, num(f.x), num(f.y),
        f.required ? 1 : 0, (f.options || '').replace(/;/g, ' '), f.doc + 1,
        num(f.w), num(f.h), (f.def || '').replace(/;/g, ' '), (f.formula || '').replace(/;/g, ' '), (f.conditional || '').replace(/;/g, ' '), f.font_size ? num(f.font_size) : ''].join('; ');
    }).join('\n') + (fields.length ? '\n' : '');
  }
  var syncingTextarea = false;
  function syncTextarea() {
    if (!textarea) return;
    syncingTextarea = true;
    textarea.value = fieldLines();
    syncingTextarea = false;
  }
  if (textarea) {
    var taTimer = null;
    textarea.addEventListener('input', function () {
      if (syncingTextarea) return;
      clearTimeout(taTimer);
      taTimer = setTimeout(function () {
        var parsed = parseLines(textarea.value);
        if (parsed) {
          fields = parsed; selected = {};
          history = history.slice(0, historyIdx + 1);
          history.push(snapshot()); historyIdx = history.length - 1;
          renderMarkers(); renderProps(); scheduleSave();
          setStatus('Fields updated from Advanced lines.');
        }
      }, 600);
    });
  }
  function parseLines(text) {
    var out = [], lines = text.split('\n').map(function (s) { return s.trim(); }).filter(Boolean);
    for (var i = 0; i < lines.length; i++) {
      var p = lines[i].split(';').map(function (s) { return s.trim(); });
      if (p.length < 6 || !DEFAULT_SIZE[p[1]]) return null;
      out.push(normalise({ signer: +p[0], type: p[1], label: p[2], page: +p[3], x: +p[4], y: +p[5],
        required: p[6] !== '0', options: p[7] || '', doc: p[8] ? +p[8] - 1 : 0,
        w: p[9] ? +p[9] : null, h: p[10] ? +p[10] : null, def: p[11] || '', formula: p[12] || '', conditional: p[13] || '', font_size: p[14] || null }));
    }
    return out;
  }
  function scheduleSave() {
    if (cfg.mode !== 'prepare' || !cfg.saveUrl) return;
    clearTimeout(saveTimer);
    setStatus('Saving...');
    saveTimer = setTimeout(saveNow, 700);
  }
  function saveNow() {
    var payload = JSON.stringify({ fields: fields.map(function (f) {
      var o = strip(f); o.doc_index = f.doc; o.default = f.def; return o;
    }) });
    if (payload === lastSavedJson) { setStatus('All changes saved.'); return; }
    fetch(cfg.saveUrl, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': cfg.csrf || '' },
      body: payload
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (!r.ok || !j.ok) throw new Error(j.error || 'Save failed');
        lastSavedJson = payload;
        setStatus('All changes saved.');
      });
    }).catch(function (e) {
      setStatus('Could not auto-save: ' + e.message + ' Use Save fields and review below.');
    });
  }

  /* ---------- placement / editing ---------- */
  function placeField(type, doc, page, x, y) {
    var d = DEFAULT_SIZE[type];
    var f = normalise({ signer: activeSigner, type: type, label: LABELS[type], page: page,
      x: clamp(x, 0, 100 - d[0]), y: clamp(y, 0, 100 - d[1]), w: d[0], h: d[1],
      required: true, options: (type === 'dropdown' || type === 'radio') ? 'Option 1, Option 2' : '',
      doc: doc });
    fields.push(f);
    selected = {}; selected[f.uid] = true;
    currentPage = page;
    renderMarkers(); renderProps(); commit();
    focusMarker(f.uid);
    setStatus(LABELS[type] + ' field placed for ' + signerName(activeSigner) + ' on page ' + page
      + '. Name it in the Label box (for example "Date of birth") so the signer knows what to type.');
    return f;
  }
  /* ---- detected lines for pre-placed Signature/Date fields ----
     The new-envelope defaults land at fixed percentages (Signature
     10/78, Date 60/78), which is blank space on most documents. When
     the first page renders, scan it with formdetect.js and move those
     untouched defaults onto a real signature/date line. Fields the
     person has already moved, and every field in Prepare mode, are
     never touched. No line found: the defaults stay, with a clear
     drag hint in the status line. */
  var detectCache = {}, preplacedKey = '';
  function loadFormDetect(cb) {
    if (window.HankoFormDetect) { cb(window.HankoFormDetect); return; }
    var s = document.createElement('script');
    s.src = 'assets/formdetect.js';
    s.onload = function () { cb(window.HankoFormDetect || null); };
    s.onerror = function () { cb(null); };
    document.head.appendChild(s);
  }
  function detectPageFields(rec, cb) {
    var key = activeDoc + ':' + rec.num;
    if (detectCache[key]) { cb(detectCache[key]); return; }
    loadFormDetect(function (D) {
      if (!D || !D.detectFields) { cb([]); return; }
      var scale = Math.min(2, 1600 / rec.widthPt);
      var c = document.createElement('canvas');
      c.width = Math.round(rec.widthPt * scale);
      c.height = Math.round(rec.heightPt * scale);
      var g = c.getContext('2d', { willReadFrequently: true });
      g.fillStyle = '#fff'; g.fillRect(0, 0, c.width, c.height);
      rec.page.render({
        canvasContext: g,
        viewport: rec.page.getViewport({ scale: scale, rotation: rec.baseRot || 0 }),
        intent: 'print'
      }).promise.then(function () {
        var found = D.detectFields(D.makeMask(g.getImageData(0, 0, c.width, c.height)), scale);
        detectCache[key] = found;
        cb(found);
      }).catch(function () { cb([]); });
    });
  }
  /* Lines and box bottoms that could hold a signature or a date,
     lowest first (signing blocks sit low on the page). */
  function signingLines(found, rec, minLen) {
    return found.map(function (f) {
      return f.kind === 'box'
        ? { x: f.x, x1: f.x + f.w, y: f.y + f.h }
        : { x: f.x, x1: f.x1, y: f.y };
    }).filter(function (l) {
      return l.x1 - l.x >= minLen &&
        l.y > rec.heightPt * 0.3 && l.y < rec.heightPt * 0.96;
    }).sort(function (a, b) { return b.y - a.y || (b.x1 - b.x) - (a.x1 - a.x); });
  }
  function sitOnLine(f, rec, line, xPt) {
    var lineLenPct = (line.x1 - line.x) / rec.widthPt * 100;
    f.w = round2(Math.min(f.w, Math.max(8, lineLenPct)));
    f.x = round2(clamp((xPt != null ? xPt : line.x + 2) / rec.widthPt * 100, 0, 100 - f.w));
    f.y = round2(clamp((line.y - f.h / 100 * rec.heightPt) / rec.heightPt * 100, 0, 100 - f.h));
  }
  function maybePlacePreplaced() {
    if (cfg.mode !== 'new') return;
    var doc = currentDoc();
    var key = activeDoc + ':' + (doc && doc.name || '');
    if (preplacedKey === key) return;
    var sig = fields.filter(function (f) {
      return f.type === 'signature' && f.doc === activeDoc && f.page === 1 &&
        Math.abs(f.x - 10) < 0.01 && Math.abs(f.y - 78) < 0.01;
    })[0];
    var date = fields.filter(function (f) {
      return f.type === 'date' && f.doc === activeDoc && f.page === 1 &&
        Math.abs(f.x - 60) < 0.01 && Math.abs(f.y - 78) < 0.01;
    })[0];
    if (!sig && !date) return;
    var rec = pages[0];
    if (!rec || rec.viewRot || rec.baseRot) return;
    preplacedKey = key;
    detectPageFields(rec, function (found) {
      var lines = signingLines(found, rec, 70);
      if (!lines.length) {
        setStatus('Signature and Date are pre-placed near the bottom of page 1. ' +
          'No signing line was detected, so drag each marker onto the right line.');
        return;
      }
      var sigLine = lines[0], placed = [];
      if (sig) { sitOnLine(sig, rec, sigLine); placed.push('Signature'); }
      if (date) {
        /* Date: a line on the same row to the right first, then the
           next line down/up, then the right end of the signature line. */
        var sameRow = lines.filter(function (l) {
          return l !== sigLine && Math.abs(l.y - sigLine.y) < 16 && l.x > sigLine.x + 40;
        })[0];
        var other = sameRow || lines.filter(function (l) { return l !== sigLine; })[0];
        if (other) sitOnLine(date, rec, other);
        else if (sigLine.x1 - sigLine.x > 260) {
          sitOnLine(date, rec, sigLine, sigLine.x1 - date.w / 100 * rec.widthPt - 2);
        } else sitOnLine(date, rec, sigLine);
        placed.push('Date');
      }
      renderMarkers(); renderProps(); commit();
      setStatus(placed.join(' and ') + ' placed on a detected line on page 1. ' +
        'Drag a marker if it is not on the right line.');
    });
  }
  /* Keyboard placement (Enter on a palette button) for Signature/Date
     also prefers a detected line on the current page. */
  function placeFieldSmart(type) {
    var rec = pages[currentPage - 1];
    var fallback = function () {
      var f = placeField(type, activeDoc, currentPage,
        10 + (fields.length % 5) * 3, 12 + (fields.length % 5) * 4);
      if (type === 'signature' || type === 'date') {
        setStatus(LABELS[type] + ' field placed on page ' + currentPage +
          '. No signing line was detected there, so drag the marker onto the right line.');
      }
      return f;
    };
    if ((type !== 'signature' && type !== 'date') || !rec || rec.viewRot || rec.baseRot) return fallback();
    detectPageFields(rec, function (found) {
      var lines = signingLines(found, rec, 70).filter(function (l) {
        return !fields.some(function (f) {
          return f.doc === activeDoc && f.page === rec.num && f.type === type &&
            Math.abs((f.y + f.h) / 100 * rec.heightPt - l.y) < 12;
        });
      });
      if (!lines.length) { fallback(); return; }
      var f = placeField(type, activeDoc, currentPage, 10, 78);
      sitOnLine(f, rec, lines[0]);
      renderMarkers(); renderProps(); commit(); focusMarker(f.uid);
      setStatus(LABELS[type] + ' field placed on a detected line on page ' +
        currentPage + '. Drag the marker if it is not on the right line.');
    });
  }
  function deleteSelected() {
    var sel = selectedFields();
    if (!sel.length) return;
    fields = fields.filter(function (f) { return !selected[f.uid]; });
    selected = {};
    renderMarkers(); renderProps(); commit();
    setStatus(sel.length + ' field(s) deleted. Ctrl/Cmd+Z undoes.');
  }
  function duplicateSelected(offset) {
    var sel = selectedFields();
    if (!sel.length) return;
    offset = offset == null ? 2 : offset;
    var copies = sel.map(function (f) {
      var c = normalise(strip(f));
      c.x = clamp(f.x + offset, 0, 100 - c.w);
      c.y = clamp(f.y + offset, 0, 100 - c.h);
      return c;
    });
    fields = fields.concat(copies);
    selected = {};
    copies.forEach(function (c) { selected[c.uid] = true; });
    if (copies[0].doc !== activeDoc) { activeDoc = copies[0].doc; renderDocSelect(); renderPages(); }
    renderMarkers(); renderProps(); commit();
    if (copies.length) focusMarker(copies[0].uid);
    setStatus(copies.length + ' field(s) duplicated.');
  }
  function copySelected(cut) {
    var sel = selectedFields();
    if (!sel.length) return;
    clipboard = sel.map(strip);
    if (cut) {
      fields = fields.filter(function (f) { return !selected[f.uid]; });
      selected = {};
      renderMarkers(); renderProps(); commit();
      setStatus(sel.length + ' field(s) cut. Ctrl/Cmd+V pastes.');
    } else setStatus(sel.length + ' field(s) copied. Ctrl/Cmd+V pastes.');
  }
  function pasteClipboard() {
    if (!clipboard.length) { setStatus('Nothing to paste yet. Copy a field first.'); return; }
    var copies = clipboard.map(function (o) {
      var c = normalise(o);
      c.x = clamp(c.x + 2, 0, 100 - c.w);
      c.y = clamp(c.y + 2, 0, 100 - c.h);
      return c;
    });
    fields = fields.concat(copies);
    selected = {};
    copies.forEach(function (c) { selected[c.uid] = true; });
    if (copies[0].doc !== activeDoc) { activeDoc = copies[0].doc; renderDocSelect(); renderPages(); }
    currentPage = copies[0].page;
    renderMarkers(); renderProps(); commit();
    focusMarker(copies[0].uid);
    setStatus(copies.length + ' field(s) pasted.');
  }

  /* snap: align edges/centres to other fields on the page + page guides */
  function snapValue(v, candidates, threshold) {
    var best = null, bestD = threshold;
    candidates.forEach(function (c) {
      var d = Math.abs(v - c);
      if (d < bestD) { bestD = d; best = c; }
    });
    return best;
  }
  function showGuides(pageRec, gx, gy) {
    clearGuides(pageRec);
    var rot = pageRec.viewRot || 0;
    if (rot === 90) { var t1 = gx; gx = gy != null ? 100 - gy : null; gy = t1; }
    else if (rot === 180) { gx = gx != null ? 100 - gx : null; gy = gy != null ? 100 - gy : null; }
    else if (rot === 270) { var t2 = gx; gx = gy; gy = t2 != null ? 100 - t2 : null; }
    if (gx != null) {
      var v = el('div', 'sd-guide sd-guide-v'); v.style.left = gx + '%';
      pageRec.layer.appendChild(v);
    }
    if (gy != null) {
      var h = el('div', 'sd-guide sd-guide-h'); h.style.top = gy + '%';
      pageRec.layer.appendChild(h);
    }
  }
  function clearGuides(pageRec) {
    pageRec.layer.querySelectorAll('.sd-guide').forEach(function (g) { g.remove(); });
  }
  function snapMove(f, nx, ny, ev) {
    if (ev && (ev.ctrlKey || ev.metaKey)) return [nx, ny, null, null];
    var xs = [5, 10, 50, 90, 95], ys = [5, 10, 50, 90, 95];
    fields.forEach(function (o) {
      if (o.uid === f.uid || o.doc !== f.doc || o.page !== f.page || selected[o.uid]) return;
      xs.push(o.x, o.x + o.w, o.x + o.w / 2);
      ys.push(o.y, o.y + o.h, o.y + o.h / 2);
    });
    var gx = null, gy = null, s;
    // left edge, right edge, centre
    if ((s = snapValue(nx, xs, 0.9)) != null) { gx = s; nx = s; }
    else if ((s = snapValue(nx + f.w, xs, 0.9)) != null) { gx = s; nx = s - f.w; }
    else if ((s = snapValue(nx + f.w / 2, xs, 0.9)) != null) { gx = s; nx = s - f.w / 2; }
    if ((s = snapValue(ny, ys, 0.9)) != null) { gy = s; ny = s; }
    else if ((s = snapValue(ny + f.h, ys, 0.9)) != null) { gy = s; ny = s - f.h; }
    else if ((s = snapValue(ny + f.h / 2, ys, 0.9)) != null) { gy = s; ny = s - f.h / 2; }
    return [nx, ny, gx, gy];
  }

  function layerPointerDown(ev, rec) {
    if (ev.target !== rec.layer) return;
    currentPage = rec.num; updatePageLabel();
    if (armedType) {
      var r = rec.layer.getBoundingClientRect();
      var pt = viewPointToStored(rec, (ev.clientX - r.left) / r.width * 100,
        (ev.clientY - r.top) / r.height * 100);
      var d = DEFAULT_SIZE[armedType];
      placeField(armedType, activeDoc, rec.num, pt[0] - d[0] / 2, pt[1] - d[1] / 2);
      if (!ev.shiftKey) { armedType = null; renderPaletteHead(); }
    } else {
      selected = {}; renderMarkers(); renderProps();
    }
  }
  function paletteDragStart(ev, type) {
    if (ev.button !== 0 && ev.pointerType === 'mouse') return;
    var startX = ev.clientX, startY = ev.clientY, ghost = null, moved = false;
    function move(e2) {
      if (!moved && Math.hypot(e2.clientX - startX, e2.clientY - startY) < 6) return;
      moved = true;
      if (!ghost) {
        ghost = el('div', 'sd-drag-ghost signer-' + (((activeSigner - 1) % 8) + 1),
          LABELS[type] + ' - ' + signerName(activeSigner));
        document.body.appendChild(ghost);
      }
      ghost.style.left = e2.clientX + 8 + 'px';
      ghost.style.top = e2.clientY + 8 + 'px';
    }
    function up(e2) {
      document.removeEventListener('pointermove', move);
      document.removeEventListener('pointerup', up);
      if (ghost) ghost.remove();
      if (!moved) return; // plain click arms click-to-place instead
      var rec = pages.filter(function (pg) {
        var r = pg.layer.getBoundingClientRect();
        return e2.clientX >= r.left && e2.clientX <= r.right && e2.clientY >= r.top && e2.clientY <= r.bottom;
      })[0];
      if (rec) {
        var r = rec.layer.getBoundingClientRect();
        var d = DEFAULT_SIZE[type];
        var pt2 = viewPointToStored(rec, (e2.clientX - r.left) / r.width * 100,
          (e2.clientY - r.top) / r.height * 100);
        placeField(type, activeDoc, rec.num, pt2[0] - d[0] / 2, pt2[1] - d[1] / 2);
        armedType = null; renderPaletteHead();
      }
    }
    document.addEventListener('pointermove', move);
    document.addEventListener('pointerup', up);
  }
  function markerPointerDown(ev, f, handle) {
    ev.preventDefault(); ev.stopPropagation();
    var resizing = ev.target === handle;
    if (ev.shiftKey && !resizing) {
      if (selected[f.uid]) delete selected[f.uid]; else selected[f.uid] = true;
      renderMarkers(); renderProps();
      return;
    }
    if (!selected[f.uid]) { selected = {}; selected[f.uid] = true; }
    renderMarkers(); renderProps(); focusMarker(f.uid);
    var rec = pages.filter(function (pg) { return pg.num === f.page; })[0];
    if (!rec) return;
    var r = rec.layer.getBoundingClientRect();
    var startX = ev.clientX, startY = ev.clientY;
    var orig = {};
    selectedFields().forEach(function (o) { orig[o.uid] = { x: o.x, y: o.y, w: o.w, h: o.h }; });
    var changed = false;
    function move(e2) {
      var rawDx = (e2.clientX - startX) / r.width * 100;
      var rawDy = (e2.clientY - startY) / r.height * 100;
      var dd = viewDeltaToStored(rec, rawDx, rawDy);
      var dx = dd[0], dy = dd[1];
      if (resizing && (rec.viewRot === 90 || rec.viewRot === 270)) { dx = rawDy; dy = rawDx; }
      if (resizing && rec.viewRot === 180) { dx = -rawDx; dy = -rawDy; }
      if (Math.abs(dx) + Math.abs(dy) < 0.05) return;
      changed = true;
      if (resizing) {
        var nw = clamp(orig[f.uid].w + dx, 2, 100 - f.x);
        var nh = clamp(orig[f.uid].h + dy, 1, 100 - f.y);
        if (!e2.ctrlKey && !e2.metaKey) {
          var snapped = snapMove({ uid: f.uid, doc: f.doc, page: f.page, w: nw, h: nh },
            f.x, f.y, e2);
          // snap right/bottom edges via the same candidate logic
          var xs = [], ys = [];
          fields.forEach(function (o) {
            if (o.uid === f.uid || o.doc !== f.doc || o.page !== f.page) return;
            xs.push(o.x, o.x + o.w); ys.push(o.y, o.y + o.h);
          });
          var s1 = snapValue(f.x + nw, xs, 0.9), s2 = snapValue(f.y + nh, ys, 0.9);
          if (s1 != null) nw = clamp(s1 - f.x, 2, 100 - f.x);
          if (s2 != null) nh = clamp(s2 - f.y, 1, 100 - f.y);
          f._guide = [s1, s2];
        }
        f.w = round2(nw); f.h = round2(nh);
      } else {
        var nx = clamp(orig[f.uid].x + dx, 0, 100 - f.w);
        var ny = clamp(orig[f.uid].y + dy, 0, 100 - f.h);
        var res = snapMove(f, nx, ny, e2);
        var adx = res[0] - orig[f.uid].x, ady = res[1] - orig[f.uid].y;
        selectedFields().forEach(function (o) {
          o.x = round2(clamp(orig[o.uid].x + adx, 0, 100 - o.w));
          o.y = round2(clamp(orig[o.uid].y + ady, 0, 100 - o.h));
        });
        f._guide = [res[2], res[3]];
      }
      renderMarkers();
      if (f._guide) { showGuides(rec, f._guide[0], f._guide[1]); f._guide = null; }
      focusMarker(f.uid);
    }
    function up() {
      document.removeEventListener('pointermove', move);
      document.removeEventListener('pointerup', up);
      clearGuides(rec);
      if (changed) { commit(); renderProps(); }
      /* Phone: properties appear as a bottom sheet via .has-selection. */
      focusMarker(f.uid);
    }
    document.addEventListener('pointermove', move);
    document.addEventListener('pointerup', up);
  }

  /* Touch nudge: precise moves without dragging a small marker.
     0.5% steps; same commit/auto-save path as drag and arrow keys. */
  function nudgeSelected(dx, dy) {
    var sel = selectedFields();
    if (!sel.length) return;
    sel.forEach(function (f) {
      f.x = round2(clamp(f.x + dx, 0, 100 - f.w));
      f.y = round2(clamp(f.y + dy, 0, 100 - f.h));
    });
    renderMarkers(); commit(); renderProps();
    var f = sel[0];
    setStatus('Moved ' + f.label + ' to ' + round2(f.x) + '%, ' + round2(f.y) + '%.');
  }
  function nudgePad() {
    var wrap = el('div');
    wrap.appendChild(el('p', 'sd-nudge-label', 'Nudge into place'));
    var pad = el('div', 'sd-nudge');
    [['up', 0, -0.5, 'Nudge up'], ['left', -0.5, 0, 'Nudge left'],
     ['right', 0.5, 0, 'Nudge right'], ['down', 0, 0.5, 'Nudge down']]
      .forEach(function (d) {
        var b = el('button', 'btn-secondary sd-nudge-' + d[0]);
        b.type = 'button';
        b.dataset.nudge = d[0];
        b.setAttribute('aria-label', d[3]);
        b.title = d[3];
        b.appendChild(icon('arrow-' + d[0]));
        b.addEventListener('click', function () { nudgeSelected(d[1], d[2]); });
        pad.appendChild(b);
      });
    wrap.appendChild(pad);
    return wrap;
  }

  /* ---------- properties panel ---------- */
  function renderProps() {
    props.innerHTML = '';
    var sel = selectedFields();
    root.classList.toggle('has-selection', sel.length > 0);
    var head = el('div', 'sd-props-head');
    head.appendChild(el('h3', 'sd-props-title', 'Field properties'));
    if (sel.length) {
      var close = iconBtn('close', 'Close', 'Close properties', function () {
        selected = {}; renderMarkers(); renderProps();
      });
      close.classList.add('sd-props-close');
      head.appendChild(close);
    }
    props.appendChild(head);
    if (!sel.length) {
      props.appendChild(el('p', 'muted', 'Select a field on the document to edit its recipient, label and options. Press ? for keyboard shortcuts.'));
      return;
    }
    if (sel.length > 1) {
      props.appendChild(el('p', null, sel.length + ' fields selected. Drag, nudge, copy, duplicate or delete them together.'));
      props.appendChild(nudgePad());
      var del = toolBtn('Delete selected', 'Delete (Delete)', deleteSelected);
      props.appendChild(del);
      return;
    }
    var f = sel[0];
    function row(labelText, control) {
      var l = el('label', 'sd-props-row', labelText);
      l.appendChild(control);
      props.appendChild(l);
      return control;
    }
    var typeLine = el('p', 'sd-props-type', LABELS[f.type] + ' - document ' + (f.doc + 1) + ', page ' + f.page);
    props.appendChild(typeLine);
    props.appendChild(nudgePad());
    var recip = el('select'); recip.id = 'prop-recipient';
    signers.forEach(function (s, i) {
      var o = el('option', null, s.name || ('Signer ' + (i + 1)));
      o.value = String(i + 1); recip.appendChild(o);
    });
    recip.value = String(f.signer);
    recip.addEventListener('change', function () {
      f.signer = +recip.value;
      renderMarkers(); commit();
      setStatus('Field reassigned to ' + signerName(f.signer) + '.');
    });
    row('Recipient', recip);
    var label = el('input'); label.id = 'prop-label'; label.value = f.label; label.maxLength = 255;
    label.placeholder = 'What the signer types, e.g. Date of birth';
    label.addEventListener('change', function () {
      f.label = label.value.trim() || LABELS[f.type];
      label.value = f.label;
      renderMarkers(); commit();
    });
    row('Label', label);
    var reqWrap = el('label', 'check sd-props-check');
    var req = el('input'); req.type = 'checkbox'; req.id = 'prop-required'; req.checked = f.required;
    req.addEventListener('change', function () { f.required = req.checked; renderMarkers(); commit(); });
    reqWrap.appendChild(req);
    reqWrap.appendChild(document.createTextNode(' Required'));
    props.appendChild(reqWrap);
    if (['photo', 'attachment'].indexOf(f.type) < 0) {
      var fs = el('select'); fs.id = 'prop-font-size';
      var autoOpt = el('option', null, 'Auto (fits the box)'); autoOpt.value = ''; fs.appendChild(autoOpt);
      [8, 9, 10, 11, 12, 14, 16, 18, 20, 24].forEach(function (pt) {
        var o = el('option', null, pt + ' pt'); o.value = String(pt); fs.appendChild(o);
      });
      fs.value = f.font_size ? String(f.font_size) : '';
      if (f.font_size && fs.value !== String(f.font_size)) {
        var custom = el('option', null, f.font_size + ' pt'); custom.value = String(f.font_size);
        fs.appendChild(custom); fs.value = String(f.font_size);
      }
      fs.addEventListener('change', function () {
        f.font_size = fontSize(fs.value);
        renderMarkers(); commit();
        setStatus(f.font_size ? 'Font size set to ' + f.font_size + ' pt for ' + f.label + '.' : 'Font size set to Auto for ' + f.label + '.');
      });
      row('Font size', fs);
    }
    if (f.type === 'dropdown' || f.type === 'radio') {
      var opts = el('input'); opts.id = 'prop-options'; opts.value = f.options || '';
      opts.placeholder = 'Option 1, Option 2';
      opts.addEventListener('change', function () { f.options = opts.value; commit(); });
      row('Options (comma separated)', opts);
    }
    if (['text', 'number', 'date', 'name', 'dropdown', 'radio', 'checkbox'].indexOf(f.type) >= 0) {
      var def = el('input'); def.id = 'prop-default'; def.value = f.def || '';
      def.placeholder = f.type === 'checkbox' ? '1 for ticked' : 'Pre-filled value (optional)';
      def.addEventListener('change', function () { f.def = def.value; commit(); });
      row('Default value', def);
    }
    if (f.type === 'formula') {
      var fx = el('input'); fx.id = 'prop-formula'; fx.value = f.formula || '';
      fx.placeholder = '[Qty] * [Price]';
      fx.addEventListener('change', function () { f.formula = fx.value.trim(); commit(); });
      row('Formula (use [Field label] references)', fx);
    }
    // Conditional visibility (Phase 4): show only when another field matches.
    var cond = {};
    try { cond = f.conditional ? JSON.parse(f.conditional) : {}; } catch (e) { cond = {}; }
    var condField = el('select'); condField.id = 'prop-cond-field';
    var noneOpt = el('option', null, 'Always show'); noneOpt.value = ''; condField.appendChild(noneOpt);
    fields.forEach(function (o) {
      if (o.uid === f.uid) return;
      var op2 = el('option', null, 'Show only if ' + o.label); op2.value = o.label; condField.appendChild(op2);
    });
    condField.value = cond.field || '';
    var condOp = el('select'); condOp.id = 'prop-cond-op';
    [['equals','equals'],['not_equals','does not equal'],['contains','contains'],
     ['greater_than','is greater than'],['less_than','is less than'],
     ['is_checked','is ticked'],['is_not_checked','is not ticked'],
     ['is_empty','is empty'],['is_not_empty','is not empty']].forEach(function (pair) {
      var o3 = el('option', null, pair[1]); o3.value = pair[0]; condOp.appendChild(o3);
    });
    condOp.value = cond.op || 'equals';
    var condVal = el('input'); condVal.id = 'prop-cond-value'; condVal.value = cond.value || '';
    condVal.placeholder = 'Value';
    function saveCond() {
      f.conditional = condField.value
        ? JSON.stringify({ field: condField.value, op: condOp.value, value: condVal.value })
        : '';
      commit();
    }
    condField.addEventListener('change', saveCond);
    condOp.addEventListener('change', saveCond);
    condVal.addEventListener('change', saveCond);
    row('Visibility', condField);
    if (cond.field) { row('Condition', condOp); row('Condition value', condVal); }
    var hints = {
      number: 'The signer must enter a number.',
      date: 'The signer picks a date; required date fields pre-fill today.',
      dropdown: 'The signer chooses one of the options.',
      radio: 'The signer chooses one of the options.',
      checkbox: 'Required means the signer must tick it.',
      signature: 'The signer adopts a signature once; it applies to every signature field.',
      initials: 'The signer adopts initials once; they apply to every initials field.',
      attachment: 'The signer uploads a supporting file (PDF, PNG or JPEG, 10 MB max). Stored with the envelope; not virus-scanned.',
      formula: 'Calculated for the signer from other fields, e.g. [Qty] * [Price]. Read-only; the result is stamped and audited.',
      comb: 'One capital letter per box, like printed Indian/onboarding forms. Size the box row to the printed boxes.',
      photo: 'The signer uploads a photo (PNG or JPEG); it is stamped filling this box.'
    };
    if (hints[f.type]) props.appendChild(el('p', 'muted sd-props-hint', hints[f.type]));
    var geom = el('p', 'muted sd-props-geom',
      'Position ' + round2(f.x) + '%, ' + round2(f.y) + '% - size ' + round2(f.w) + '% x ' + round2(f.h) + '%');
    props.appendChild(geom);
    var actions = el('div', 'sd-props-actions');
    actions.appendChild(toolBtn('Duplicate', 'Duplicate (Ctrl/Cmd+D)', function () { duplicateSelected(); }));
    actions.appendChild(toolBtn('Delete', 'Delete (Delete)', deleteSelected));
    props.appendChild(actions);
  }

  /* ---------- shortcuts ---------- */
  var SHORTCUTS = [
    ['Ctrl/Cmd+C', 'Copy selected field(s)'],
    ['Ctrl/Cmd+V', 'Paste (offset slightly)'],
    ['Ctrl/Cmd+X', 'Cut selected field(s)'],
    ['Ctrl/Cmd+Z', 'Undo'],
    ['Ctrl/Cmd+Shift+Z or Ctrl/Cmd+Y', 'Redo'],
    ['Ctrl/Cmd+D', 'Duplicate selected field(s)'],
    ['Ctrl/Cmd+A', 'Select all fields on the current page'],
    ['Delete / Backspace', 'Delete selected field(s)'],
    ['Arrow keys', 'Nudge selected field(s)'],
    ['Shift+Arrow keys', 'Nudge further'],
    ['Alt+Arrow keys', 'Resize selected field'],
    ['Tab / Shift+Tab', 'Move between fields'],
    ['Enter or F2', 'Edit properties of the selected field'],
    ['Shift+click', 'Add or remove a field from the selection'],
    ['Escape', 'Deselect / close this panel / cancel placing'],
    ['?', 'Show or hide this shortcuts panel'],
    ['Hold Ctrl/Cmd while dragging', 'Turn off snap guides']
  ];
  function toggleHelp(force) {
    var show = force != null ? force : helpPanel.hidden;
    helpPanel.hidden = !show;
    if (show) {
      helpPanel.innerHTML = '';
      var head = el('div', 'sd-shortcuts-head');
      head.appendChild(el('h3', null, 'Keyboard shortcuts'));
      var close = toolBtn('Close', 'Close (Escape)', function () { toggleHelp(false); });
      head.appendChild(close);
      helpPanel.appendChild(head);
      var table = el('table', 'sd-shortcuts-table');
      SHORTCUTS.forEach(function (row) {
        var tr = el('tr');
        var k = el('td'); k.appendChild(el('kbd', null, row[0]));
        tr.appendChild(k); tr.appendChild(el('td', null, row[1]));
        table.appendChild(tr);
      });
      helpPanel.appendChild(table);
      close.focus();
    }
  }
  function isTypingTarget(t) {
    if (!t) return false;
    var tag = (t.tagName || '').toLowerCase();
    return tag === 'input' || tag === 'textarea' || tag === 'select' || t.isContentEditable;
  }
  document.addEventListener('keydown', function (ev) {
    if (isTypingTarget(ev.target)) return; // never hijack typing
    var inEditor = root.contains(ev.target) || ev.target === document.body;
    if (!inEditor) return;
    var mod = ev.ctrlKey || ev.metaKey;
    var key = ev.key;
    var lower = key.toLowerCase();
    function done() { ev.preventDefault(); ev.stopPropagation(); }
    if (key === 'Escape') {
      if (!helpPanel.hidden) { toggleHelp(false); done(); return; }
      if (armedType) { armedType = null; renderPaletteHead(); setStatus(''); done(); return; }
      if (selectedFields().length) { selected = {}; renderMarkers(); renderProps(); done(); return; }
      if (editorOpen) { closeEditor(true); done(); }
      return;
    }
    if (key === '?' && !mod) { toggleHelp(); done(); return; }
    if (mod && lower === 'c') { if (selectedFields().length) { copySelected(false); done(); } return; }
    if (mod && lower === 'x') { if (selectedFields().length) { copySelected(true); done(); } return; }
    if (mod && lower === 'v') { pasteClipboard(); done(); return; }
    if (mod && lower === 'z' && !ev.shiftKey) { undo(); done(); return; }
    if ((mod && lower === 'z' && ev.shiftKey) || (mod && lower === 'y')) { redo(); done(); return; }
    if (mod && lower === 'd') { duplicateSelected(); done(); return; }
    if (mod && lower === 'a') {
      selected = {};
      fields.filter(function (f) { return f.doc === activeDoc && f.page === currentPage; })
        .forEach(function (f) { selected[f.uid] = true; });
      renderMarkers(); renderProps();
      setStatus(selectedFields().length + ' field(s) on this page selected.');
      done(); return;
    }
    var sel = selectedFields();
    if ((key === 'Delete' || key === 'Backspace') && sel.length) { deleteSelected(); done(); return; }
    if ((key === 'Enter' || key === 'F2') && sel.length === 1
        && ev.target.classList && ev.target.classList.contains('sd-field-marker')) {
      var inp = document.getElementById('prop-label');
      if (inp) { inp.focus(); inp.select(); }
      done(); return;
    }
    if (key === 'Tab' && ev.target.classList && ev.target.classList.contains('sd-field-marker')) {
      var ordered = fields.filter(function (f) { return f.doc === activeDoc; })
        .sort(function (a, b) { return a.page - b.page || a.y - b.y || a.x - b.x; });
      var idx = ordered.findIndex(function (f) { return selected[f.uid]; });
      var next = ordered[(idx + (ev.shiftKey ? -1 : 1) + ordered.length) % ordered.length];
      if (next) {
        selected = {}; selected[next.uid] = true;
        currentPage = next.page; updatePageLabel();
        renderMarkers(); renderProps(); focusMarker(next.uid);
        var rec = pages.filter(function (pg) { return pg.num === next.page; })[0];
        if (rec) rec.el.scrollIntoView({ block: 'center' });
        focusMarker(next.uid);
      }
      done(); return;
    }
    if (key.indexOf('Arrow') === 0 && sel.length) {
      var step = ev.shiftKey ? 2 : 0.25;
      var dx = key === 'ArrowLeft' ? -step : key === 'ArrowRight' ? step : 0;
      var dy = key === 'ArrowUp' ? -step : key === 'ArrowDown' ? step : 0;
      if (ev.altKey) {
        sel.forEach(function (f) {
          f.w = round2(clamp(f.w + dx * 2, 2, 100 - f.x));
          f.h = round2(clamp(f.h + dy * 2, 1, 100 - f.y));
        });
      } else {
        sel.forEach(function (f) {
          f.x = round2(clamp(f.x + dx, 0, 100 - f.w));
          f.y = round2(clamp(f.y + dy, 0, 100 - f.h));
        });
      }
      renderMarkers(); renderProps();
      if (sel.length) focusMarker(sel[0].uid);
      commit();
      done();
    }
  });

  /* ---------- new-envelope wiring ---------- */
  function refreshFromRecipients() {
    if (window.HankoRecipients) {
      var rows = window.HankoRecipients.get();
      if (rows.length) signers = rows;
    }
    renderSignerSelect(); renderMarkers(); renderProps();
  }
  function refreshFromFiles() {
    var main = document.getElementById('pdf');
    var extra = document.querySelector('input[name="documents[]"]');
    var files = [];
    if (main && main.files[0]) files.push(main.files[0]);
    if (extra) Array.prototype.forEach.call(extra.files, function (f) { files.push(f); });
    docs = files.map(function (f) {
      var isPdf = /\.pdf$/i.test(f.name) || f.type === 'application/pdf';
      return { name: f.name, file: isPdf ? f : null, url: null };
    });
    pdfDocs = {}; activeDoc = 0; currentPage = 1;
    renderDocSelect(); renderPages(); renderSummary();
    if (docs.length && docs[0].file) openEditor();
    if (docs.length && !docs[0].file) {
      setStatus('Word document chosen. Save as a draft, then place fields in Prepare fields.');
    }
  }
  if (cfg.mode === 'new') {
    document.addEventListener('hanko:recipients', refreshFromRecipients);
    var main = document.getElementById('pdf');
    var extra = document.querySelector('input[name="documents[]"]');
    if (main) main.addEventListener('change', refreshFromFiles);
    if (extra) extra.addEventListener('change', refreshFromFiles);
  }
  window.addEventListener('resize', function () { layoutPages(); });

  /* ---------- init ---------- */
  history = [snapshot()]; historyIdx = 0;
  lastSavedJson = cfg.mode === 'prepare' ? JSON.stringify({ fields: fields.map(function (f) {
    var o = strip(f); o.doc_index = f.doc; o.default = f.def; return o;
  }) }) : '';
  if (cfg.mode === 'new') refreshFromRecipients();
  renderSignerSelect();
  renderDocSelect();
  renderPages();
  renderProps();
  syncTextarea();
  updateToolbarState();
  root.hidden = false;
  renderSummary();
  if (cfg.mode === 'prepare') openEditor(); else root.classList.add('is-collapsed');
  var fb = document.getElementById('editor-fallback');
  if (fb && cfg.mode === 'prepare') fb.hidden = true;
})();
