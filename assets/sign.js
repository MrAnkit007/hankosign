/* HankoSign document-rendered signing (Phase 1).
   Renders every envelope document in-page with the bundled PDF.js
   (same-origin assets only, no CDN), overlays the signer's fields at
   their stored x/y% geometry, and guides the signer field to field.
   The server-rendered form is the fallback: with no JS it signs as
   before, and if rendering fails this script reveals it again so a
   signer is never blocked. Field controls are moved into overlays
   (not duplicated), so what the signer completes on the document is
   exactly what the form submits. */
(function () {
  'use strict';
  var cfg = window.HANKO_SIGN;
  if (!cfg) return;
  var form = document.getElementById('signform');
  var approver = !!cfg.approver;
  var readOnly = !!(cfg.preview && cfg.preview.read_only);
  function $(id) { return document.getElementById(id); }
  function $$(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }
  /* Keep Tab inside an aria-modal container (sheets, section mode,
     phone sheet): without this, keyboard focus walks into the
     covered page behind it. */
  function trapTab(container, e) {
    if (!container) return;
    var focusables = $$('button, input, select, textarea, a[href], [tabindex]', container)
      .filter(function (el) {
        return !el.hidden && el.offsetParent !== null && !el.disabled
          && el.tabIndex >= 0;
      });
    if (!focusables.length) return;
    var first = focusables[0], last = focusables[focusables.length - 1];
    if (!container.contains(document.activeElement)) {
      e.preventDefault(); (e.shiftKey ? last : first).focus();
    } else if (e.shiftKey && (document.activeElement === first
        || document.activeElement.tabIndex < 0)) {
      e.preventDefault(); last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault(); first.focus();
    }
  }
  var STYLE_FAMILY = { caveat: 'HankoCaveat', dancing: 'HankoDancing', 'great-vibes': 'HankoGreatVibes', sacramento: 'HankoSacramento' };

  /* ---------- field labels ----------
     Senders often place fields without renaming them, so the stored
     label is just the type name ("Text", "Number"). That tells the
     signer nothing. When the stored label is generic, the real label
     is read from the document text next to the field once the page
     renders (see inferLabelsFromText); until then a humanised type
     name is the fallback. */
  var GENERIC_LABELS = { text: 'Text', number: 'Number', name: 'Full name', date: 'Date',
    checkbox: 'Checkbox', dropdown: 'Dropdown', radio: 'Radio', attachment: 'Attachment',
    formula: 'Formula', comb: 'Letter boxes', photo: 'Photo', signature: 'Signature', initials: 'Initials' };
  function isGenericLabel(f) {
    var l = String(f.label || '').trim().toLowerCase();
    return !l || l === String(f.type).toLowerCase()
      || l === String(GENERIC_LABELS[f.type] || '').toLowerCase();
  }
  cfg.fields.forEach(function (f) {
    f.displayLabel = isGenericLabel(f) ? (GENERIC_LABELS[f.type] || f.type) : String(f.label).trim();
  });

  /* ---------- guided items (signature/initials grouped as one) ---------- */
  var items = [], itemByFieldId = {};
  (function buildItems() {
    var sig = null, init = null;
    cfg.fields.forEach(function (f) {
      if (!f.own) return;
      var item;
      if (f.type === 'signature') {
        if (!sig) { sig = { key: 'signature', type: 'signature', label: 'Signature', required: false, fields: [] }; items.push(sig); }
        sig.fields.push(f); if (f.required) sig.required = true; item = sig;
      } else if (f.type === 'initials') {
        if (!init) { init = { key: 'initials', type: 'initials', label: f.displayLabel || 'Initials', required: false, fields: [] }; items.push(init); }
        init.fields.push(f); if (f.required) init.required = true; item = init;
      } else {
        item = { key: 'field-' + f.id, type: f.type, label: f.displayLabel, required: !!f.required, fields: [f] };
        items.push(item);
      }
      itemByFieldId[f.id] = item;
    });
    /* Guided order: every required field first (document order), then
       the optional ones, so optional fields are offered, not skipped
       silently, and never block the required path. */
    items = items.filter(function (i) { return i.required; })
      .concat(items.filter(function (i) { return !i.required; }));
  })();

  /* ---------- dates: DD/MM/YYYY on screen, YYYY-MM-DD submitted ----
     The server renders a native date input (value YYYY-MM-DD), whose
     on-screen order follows the browser locale and can show US
     MM/DD/YYYY. Convert it to a plain text field showing DD/MM/YYYY,
     and convert back to YYYY-MM-DD at submit time, which is exactly
     what the existing server parser accepts. */
  function isoToAu(v) {
    var m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(v || '').trim());
    return m ? m[3] + '/' + m[2] + '/' + m[1] : String(v || '');
  }
  function auToIso(v) {
    var m = /^(\d{1,2})[/.\-](\d{1,2})[/.\-](\d{4})$/.exec(String(v || '').trim());
    if (!m) return null;
    var d = +m[1], mo = +m[2], y = +m[3];
    var dt = new Date(y, mo - 1, d);
    if (dt.getFullYear() !== y || dt.getMonth() !== mo - 1 || dt.getDate() !== d) return null;
    return y + '-' + String(mo).padStart(2, '0') + '-' + String(d).padStart(2, '0');
  }
  function validDateValue(v) {
    v = String(v || '').trim();
    return !!auToIso(v) || /^\d{4}-\d{2}-\d{2}$/.test(v);
  }
  var dateInputs = form ? $$('input[type="date"], input[data-au-date]', form) : [];
  dateInputs.forEach(function (input) {
    input.type = 'text';
    input.value = isoToAu(input.value);
    input.placeholder = 'DD/MM/YYYY';
    input.setAttribute('inputmode', 'numeric');
    input.setAttribute('autocomplete', 'off');
    input.setAttribute('pattern', '[0-9]{1,2}/[0-9]{1,2}/[0-9]{4}');
    input.title = 'Use DD/MM/YYYY, for example 15/12/2026';
    input.dataset.auDate = '1';
    input.addEventListener('input', function () {
      /* Insert the slashes as the signer types 8 digits. */
      var digits = input.value.replace(/\D/g, '').slice(0, 8);
      if (digits.length > 4) input.value = digits.slice(0, 2) + '/' + digits.slice(2, 4) + '/' + digits.slice(4);
      else if (digits.length > 2) input.value = digits.slice(0, 2) + '/' + digits.slice(2);
      else input.value = digits;
    });
    input.addEventListener('blur', function () {
      var iso = auToIso(input.value);
      if (iso) input.value = isoToAu(iso); /* pad 5/8/2026 to 05/08/2026 */
    });
  });
  function firstInvalidDate() {
    for (var i = 0; i < dateInputs.length; i++) {
      var v = dateInputs[i].value.trim();
      if (v && !validDateValue(v)) return dateInputs[i];
    }
    return null;
  }
  function submitDatesAsIso() {
    dateInputs.forEach(function (input) {
      /* Only true date fields submit ISO (the server normalises them
         back to DD/MM/YYYY). A date typed into a text/number field
         (DOB, licence expiry) is stamped exactly as shown. */
      if (input.dataset.fieldType !== 'date') return;
      var iso = auToIso(input.value);
      if (iso) input.value = iso;
    });
  }

  var started = false, attempted = false, reviewMode = false, currentIdx = -1;
  var adopted = false, initialsAdopted = false, initialsEdited = false;
  var viewerMode = false, viewerFailed = false;

  /* ---------- signature capture (modal + fallback section) ---------- */
  var sourceEl = $('sig_source'), sigText = $('sig_text'), initialsText = $('initials_text');
  var uploadEl = $('sig_upload'), upPrev = $('sig-upload-preview'), uploadReady = false;
  var drawnDirty = false, initialsDrawnDirty = false;

  /* Peer-grade pad (assets/sigpad.js): DPR-crisp, smoothed ink,
     undo, palm rejection, trimmed high-res export. Fallback keeps
     signing possible if the pad script failed to load. */
  function makePad(canvas, onDirty, exportWidth) {
    if (!canvas) return null;
    if (window.HankoSigPad) {
      return window.HankoSigPad.create(canvas, { onChange: onDirty, exportWidth: exportWidth });
    }
    var x = canvas.getContext('2d'), drawing = false;
    x.lineWidth = 2.5; x.lineCap = 'round'; x.strokeStyle = '#141828';
    function pos(e) {
      var r = canvas.getBoundingClientRect();
      return [(e.clientX - r.left) * canvas.width / r.width, (e.clientY - r.top) * canvas.height / r.height];
    }
    canvas.addEventListener('pointerdown', function (e) {
      drawing = true; onDirty(true);
      var pt = pos(e); x.beginPath(); x.moveTo(pt[0], pt[1]);
      if (canvas.setPointerCapture) canvas.setPointerCapture(e.pointerId);
    });
    canvas.addEventListener('pointermove', function (e) {
      if (!drawing) return;
      var pt = pos(e); x.lineTo(pt[0], pt[1]); x.stroke();
    });
    window.addEventListener('pointerup', function () { if (drawing) { drawing = false; updateProgress(); } });
    return {
      clear: function () { x.clearRect(0, 0, canvas.width, canvas.height); onDirty(false); },
      undo: function () { this.clear(); },
      isDirty: function () { return false; },
      toDataURL: function () { return canvas.toDataURL('image/png'); }
    };
  }
  function syncPadPreview(imgId, wrapId, padObj, dirty) {
    var img = $(imgId), wrap = $(wrapId);
    if (!img || !wrap) return;
    if (dirty && padObj) { img.src = padObj.toDataURL(); wrap.hidden = false; }
    else { img.removeAttribute('src'); wrap.hidden = true; }
  }
  function syncPadButtons() {
    [['pad-undo', pad], ['clear', pad], ['initials-undo', initialsPad], ['initials-clear', initialsPad]]
      .forEach(function (pair) {
        var b = $(pair[0]);
        if (b && pair[1]) b.disabled = !pair[1].isDirty();
      });
  }
  var pad = makePad($('pad'), function (dirty) {
    drawnDirty = dirty;
    if (!dirty) $('sig_png').value = '';
    syncPadPreview('pad-preview', 'pad-preview-wrap', pad, dirty);
    syncPadButtons(); updateProgress();
  }, 1400);
  var initialsPad = makePad($('initials-pad'), function (dirty) {
    initialsDrawnDirty = dirty;
    if (!dirty) $('initials_png').value = '';
    syncPadPreview('initials-pad-preview', 'initials-preview-wrap', initialsPad, dirty);
    syncPadButtons();
  }, 700);
  if ($('clear')) $('clear').addEventListener('click', function () { if (pad) pad.clear(); });
  if ($('pad-undo')) $('pad-undo').addEventListener('click', function () { if (pad) pad.undo(); });
  if ($('initials-clear')) $('initials-clear').addEventListener('click', function () { if (initialsPad) initialsPad.clear(); });
  if ($('initials-undo')) $('initials-undo').addEventListener('click', function () { if (initialsPad) initialsPad.undo(); });
  syncPadButtons();
  var initialsDrawToggle = $('initials-draw-toggle');
  if (initialsDrawToggle) initialsDrawToggle.addEventListener('change', function () {
    $('initials-draw-wrap').hidden = !initialsDrawToggle.checked;
    if (initialsDrawToggle.checked && initialsPad) setTimeout(function () { initialsPad.redraw(); }, 30);
  });

  function setTab(name) {
    if (!sourceEl) return;
    sourceEl.value = name;
    $$('[data-sig-tab]').forEach(function (t) {
      t.setAttribute('aria-selected', t.dataset.sigTab === name ? 'true' : 'false');
    });
    ['drawn', 'typed', 'upload', 'saved'].forEach(function (n) {
      var p = $('sig-panel-' + n); if (p) p.hidden = n !== name;
    });
    updateProgress();
  }
  $$('[data-sig-tab]').forEach(function (t) {
    t.addEventListener('click', function () { setTab(t.dataset.sigTab); });
  });
  function currentStyle() {
    var r = form ? form.querySelector('input[name="sig_style"]:checked') : null;
    return r ? r.value : 'caveat';
  }
  function syncPreviews() {
    if (!form) return;
    var v = (sigText.value || '').trim() || cfg.signerName;
    $$('[data-sig-preview]', form).forEach(function (el) { el.textContent = v; });
    var ip = $('initials-preview');
    if (ip) {
      ip.textContent = (initialsText.value || '').trim() || autoInitials();
      ip.style.fontFamily = STYLE_FAMILY[currentStyle()] || '';
    }
    var is = $('initials_style'); if (is) is.value = currentStyle();
  }
  function autoInitials() {
    return cfg.signerName.split(/\s+/).filter(Boolean).map(function (p) {
      return p.charAt(0).toUpperCase() + '.';
    }).join('');
  }
  if (sigText) sigText.addEventListener('input', function () { syncPreviews(); updateProgress(); });
  if (initialsText) initialsText.addEventListener('input', function () {
    initialsEdited = true; syncPreviews(); updateProgress();
  });
  if (form) $$('input[name="sig_style"]', form).forEach(function (r) {
    r.addEventListener('change', syncPreviews);
  });
  if (uploadEl) uploadEl.addEventListener('change', function () {
    var f = uploadEl.files && uploadEl.files[0];
    uploadReady = false;
    if (!f) { upPrev.hidden = true; updateProgress(); return; }
    var rd = new FileReader();
    rd.onload = function () { upPrev.src = rd.result; upPrev.hidden = false; uploadReady = true; updateProgress(); };
    rd.readAsDataURL(f);
  });

  function sigReady() {
    if (!sourceEl) return false;
    var s = sourceEl.value;
    if (s === 'typed') return (sigText.value || '').trim() !== '';
    if (s === 'drawn') return drawnDirty;
    if (s === 'upload') return uploadReady || (uploadEl && uploadEl.files.length > 0);
    if (s === 'saved') return true;
    return false;
  }
  /* Adopted state survives a server-error re-render for typed/saved. */
  if (sourceEl && ((sourceEl.value === 'typed' && (sigText.value || '').trim() !== '') || sourceEl.value === 'saved')) {
    adopted = true; initialsAdopted = true;
  }

  var modal = $('sig-modal'), modalReturnFocus = null;
  function openModal() {
    if (!modal || approver) return;
    var section = $('signature-section');
    $('sig-modal-home').appendChild(section);
    if (sigText && !sigText.value.trim()) sigText.value = cfg.signerName;
    if (initialsText && !initialsText.value.trim()) initialsText.value = autoInitials();
    syncPreviews();
    $('sig-modal-error').hidden = true;
    modal.hidden = false;
    setTimeout(function () { if (pad) pad.redraw(); if (initialsPad) initialsPad.redraw(); }, 30);
    document.body.classList.add('sd-modal-open');
    modalReturnFocus = document.activeElement;
    var coarse = window.matchMedia && window.matchMedia('(pointer:coarse)').matches;
    var focusEl = coarse ? null : (sourceEl.value === 'typed' ? sigText : $('sig-adopt'));
    setTimeout(function () { if (focusEl) focusEl.focus(); }, 30);
  }
  function closeModal() {
    if (!modal || modal.hidden) return;
    $('signature-home').appendChild($('signature-section'));
    modal.hidden = true;
    document.body.classList.remove('sd-modal-open');
    if (sectionOpen) {
      var inBtn = document.querySelector('#section-inplace button, #section-editor button');
      if (inBtn) { inBtn.focus({ preventScroll: true }); return; }
    }
    if (modalReturnFocus && modalReturnFocus.focus) modalReturnFocus.focus();
  }
  if (modal) {
    $$('[data-modal-close]', modal).forEach(function (el) {
      el.addEventListener('click', closeModal);
    });
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && !modal.hidden) closeModal();
      if (e.key === 'Tab' && !modal.hidden) {
        var focusables = $$('button, input, select, [tabindex]', modal).filter(function (el) {
          return !el.hidden && el.offsetParent !== null && !el.disabled;
        });
        if (!focusables.length) return;
        var first = focusables[0], last = focusables[focusables.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
      }
    });
    $('sig-adopt').addEventListener('click', adoptSignature);
  }
  function adoptSignature() {
    var errEl = $('sig-modal-error');
    function fail(msg) { errEl.textContent = msg; errEl.hidden = false; }
    if (sourceEl.value === 'drawn' && drawnDirty && pad && pad.inkSize) {
      var ink = pad.inkSize();
      if (ink.w < 0.05 && ink.h < 0.08) {
        fail('That signature looks too small. Draw it bigger, across the line.');
        return;
      }
    }
    if (!sigReady()) {
      fail(sourceEl.value === 'drawn' ? 'Draw your signature first, or choose Type or Upload.'
        : sourceEl.value === 'upload' ? 'Choose a signature image to upload first.'
        : 'Type your full name first.');
      return;
    }
    /* Empty initials pad falls back to typed initials: never block
       adopting a good signature over optional initials drawing. */
    if (!(initialsText.value || '').trim()) initialsText.value = autoInitials();
    if (sourceEl.value === 'drawn' && drawnDirty) $('sig_png').value = pad.toDataURL();
    if (sourceEl.value === 'upload' && uploadReady && upPrev.src) $('sig_png').value = upPrev.src;
    if (initialsDrawToggle && initialsDrawToggle.checked && initialsDrawnDirty) {
      $('initials_png').value = initialsPad.toDataURL();
    } else {
      $('initials_png').value = '';
    }
    adopted = true; initialsAdopted = true;
    /* Adopt once, apply everywhere: initials inputs take the adopted
       initials; signature overlays show the adopted signature. */
    items.forEach(function (item) {
      if (item.type !== 'initials') return;
      item.fields.forEach(function (f) {
        var c = controlFor(f); if (c) { c.value = initialsText.value.trim(); c.removeAttribute('data-auto-initials'); }
      });
    });
    refreshSignatureOverlays();
    closeModal();
    updateProgress();
    if (sectionOpen) { sectionShow(false); return; }
    if (started && !reviewMode) {
      var next = nextIncompleteAfter(currentIdx);
      /* Adopting from the form stays in the form, even when the
         remembered fill choice is the document. */
      if (next >= 0) { suppressSectionOnce = true; goToItem(next); }
      else if (!missingRequired().length) updateProgress();
    }
  }
  function signaturePreviewNode() {
    var s = sourceEl ? sourceEl.value : 'typed';
    if (s === 'drawn' && drawnDirty) {
      var img = document.createElement('img');
      img.alt = ''; img.src = pad.toDataURL(); img.className = 'sd-overlay-sig-img';
      return img;
    }
    if (s === 'upload' && upPrev && !upPrev.hidden && upPrev.src) {
      var up = document.createElement('img');
      up.alt = ''; up.src = upPrev.src; up.className = 'sd-overlay-sig-img';
      return up;
    }
    if (s === 'saved') {
      var savedImg = $('saved-sig-img');
      if (savedImg) {
        var si = document.createElement('img');
        si.alt = ''; si.src = savedImg.src; si.className = 'sd-overlay-sig-img';
        return si;
      }
      var savedText = $('saved-sig-text');
      if (savedText) {
        var st = document.createElement('span');
        st.className = 'sd-overlay-sig-text'; st.textContent = savedText.textContent;
        st.style.fontFamily = savedText.style.fontFamily;
        return st;
      }
    }
    var span = document.createElement('span');
    span.className = 'sd-overlay-sig-text';
    span.textContent = (sigText.value || '').trim() || cfg.signerName;
    span.style.fontFamily = STYLE_FAMILY[currentStyle()] || '';
    return span;
  }
  function refreshInitialsOverlays() {
    if (!initialsDrawnDirty || !initialsPad) return;
    $$('.sd-overlay-initials .sd-overlay-body').forEach(function (body) {
      var img = document.createElement('img');
      img.alt = ''; img.src = initialsPad.toDataURL(); img.className = 'sd-overlay-sig-img';
      body.innerHTML = ''; body.appendChild(img);
    });
  }
  function refreshSignatureOverlays() {
    if (readOnly) return;
    $$('.sd-overlay-signature .sd-overlay-body-inner').forEach(function (body) {
      body.innerHTML = '';
      if (adopted) body.appendChild(signaturePreviewNode());
      else {
        var hint = document.createElement('span');
        hint.className = 'sd-overlay-hint'; hint.textContent = 'Sign here';
        body.appendChild(hint);
      }
    });
    refreshInitialsOverlays();
  }

  /* ---------- field completion ---------- */
  function controlFor(f) {
    return form ? form.querySelector('[name="field_' + f.id + '"]') : null;
  }
  function itemDone(item) {
    if (item.type === 'signature') return adopted || (!viewerMode && sigReady());
    if (item.type === 'initials') {
      if (initialsAdopted || initialsEdited) {
        return item.fields.every(function (f) { var c = controlFor(f); return c && c.value.trim() !== ''; });
      }
      /* With a signature to adopt, initials are adopted with it;
         without one, the typed/auto initials value counts. */
      if (!items.some(function (i) { return i.type === 'signature'; })) {
        return item.fields.every(function (f) { var c = controlFor(f); return c && c.value.trim() !== ''; });
      }
      return false;
    }
    return item.fields.every(function (f) {
      if (f.type === 'checkbox') { var c = controlFor(f); return !!(c && c.checked); }
      if (f.type === 'radio') return !!(form && form.querySelector('[name="field_' + f.id + '"]:checked'));
      var c2 = controlFor(f);
      if (f.type === 'attachment' || f.type === 'photo') return !!(c2 && c2.files && c2.files.length);
      if (f.type === 'date') return !!(c2 && validDateValue(c2.value));
      if (c2 && c2.type === 'email') return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(c2.value.trim());
      if (c2 && c2.type === 'tel') return c2.value.replace(/\D/g, '').length >= 8;
      return !!(c2 && c2.value.trim() !== '');
    });
  }
  function missingRequired() {
    return items.filter(function (i) { return i.required && !itemDone(i); });
  }
  function nextIncompleteAfter(idx) {
    for (var i = idx + 1; i < items.length; i++) if (!itemDone(items[i])) return i;
    return -1;
  }
  function itemValueText(item) {
    if (item.type === 'signature') {
      return adopted || sigReady()
        ? ((sigText.value || '').trim() || cfg.signerName) + ' (' + (sourceEl ? sourceEl.value : 'typed') + ')'
        : '';
    }
    if (item.type === 'initials') return (initialsText.value || '').trim();
    var f = item.fields[0];
    if (f.type === 'checkbox') { var c = controlFor(f); return c && c.checked ? 'Yes' : 'No'; }
    if (f.type === 'radio') {
      var r = form.querySelector('[name="field_' + f.id + '"]:checked');
      return r ? r.value : '';
    }
    var c2 = controlFor(f);
    if (f.type === 'attachment' || f.type === 'photo') return c2 && c2.files && c2.files.length ? c2.files[0].name : '';
    return c2 ? c2.value.trim() : '';
  }

  /* ---------- progress / guided button state machine ---------- */
  var guidedBtn = $('guided-btn'), guidedLabel = $('guided-label');
  function updateGuidedPrompt() {
    var prompt = $('guided-prompt');
    if (!prompt) return;
    if (reviewMode) { prompt.textContent = 'Check your answers, then sign.'; return; }
    if (!started || currentIdx < 0 || !items[currentIdx]) {
      prompt.textContent = items.length
        ? 'We will take you through ' + items.length + ' field' + (items.length === 1 ? '' : 's') + ', one at a time.'
        : '';
      return;
    }
    var item = items[currentIdx];
    var text = 'Field ' + (currentIdx + 1) + ' of ' + items.length + ': ' + item.label
      + (item.required ? ' (required)' : ' (optional — you can leave it blank)');
    var c = item.fields[0] ? controlFor(item.fields[0]) : null;
    if (c && c.dataset && c.dataset.prefilled) text += '. We filled in your name — check it is correct.';
    else if (c && c.dataset && c.dataset.auDate) text += '. Use DD/MM/YYYY.';
    prompt.textContent = text;
  }
  function updateProgress() {
    if (readOnly) return;
    if (approver || !form) { refreshOverlayStates(); return; }
    var required = items.filter(function (i) { return i.required; });
    var missing = missingRequired();
    var done = required.length - missing.length;
    var txt = $('sign-progress-text');
    if (txt) txt.textContent = required.length === 0 ? 'No required fields'
      : missing.length === 0 ? 'All required fields complete'
      : missing.length + ' required field' + (missing.length === 1 ? '' : 's') + ' left';
    var bar = $('sign-progress-bar');
    if (bar) {
      bar.setAttribute('aria-valuemax', Math.max(1, required.length));
      bar.setAttribute('aria-valuenow', done);
      bar.firstElementChild.style.width = (required.length ? Math.round(100 * done / required.length) : 100) + '%';
    }
    var optionalLeft = items.filter(function (i) { return !i.required && !itemDone(i); });
    var count = $('sign-bar-count');
    if (count) count.textContent = reviewMode ? 'Review, then sign'
      : (phoneMode && phoneView === 'read') ? readCountText()
      : missing.length ? missing.length + ' required left'
      : optionalLeft.length ? 'Required done, ' + optionalLeft.length + ' optional left'
      : 'Ready to review';
    if (guidedLabel) {
      /* Name the field the button will actually go to, so the signer
         knows what is next before tapping. */
      var target = nextGuidedTarget();
      guidedLabel.textContent = phoneMode
        ? (phoneView === 'start' ? 'Read the document'
          : phoneView === 'read' ? 'Continue to fill in'
          : target < 0 ? 'Review'
          : 'Next: ' + items[target].label)
        : (!started ? 'Get Started'
          : target < 0 ? 'Continue to review'
          : (items[target].required ? 'Next required field: ' : 'Next optional field: ')
            + items[target].label);
    }
    var reviewNow = $('review-now-btn');
    if (reviewNow) reviewNow.hidden = !(started && !reviewMode && !missing.length && optionalLeft.length);
    updateGuidedPrompt();
    var bannerHost = $('sign-progress-banner');
    if (bannerHost) {
      bannerHost.innerHTML = '';
      if (attempted && missing.length && !reviewMode) {
        var div = document.createElement('div');
        div.className = 'sd-banner sd-banner-error'; div.setAttribute('role', 'alert');
        var names = missing.map(function (i) { return i.label; });
        var nameList = names.length > 1
          ? names.slice(0, -1).join(', ') + ' and ' + names[names.length - 1]
          : names[0];
        div.textContent = 'You missed ' + missing.length + ' required field'
          + (missing.length === 1 ? '' : 's') + ': ' + nameList
          + '. Please complete ' + (missing.length === 1 ? 'it' : 'them') + ' before you continue. ';
        var a = document.createElement('a');
        a.href = '#'; a.textContent = 'Go to ' + missing[0].label;
        a.addEventListener('click', function (ev) {
          ev.preventDefault(); goToItem(items.indexOf(missing[0]));
        });
        div.appendChild(a); bannerHost.appendChild(div);
      } else if (started && !missing.length && !reviewMode) {
        var ok = document.createElement('div');
        ok.className = 'sd-banner sd-banner-success'; ok.setAttribute('role', 'status');
        ok.textContent = optionalLeft.length
          ? 'All required fields are complete. You can fill in the optional fields, or choose Review now.'
          : 'All fields are complete. Choose Continue to review to check everything before signing.';
        bannerHost.appendChild(ok);
      }
    }
    refreshOverlayStates();
    if (phoneMode) phoneRefresh();
    if (reviewMode) buildReviewSummary();
  }
  function refreshOverlayStates() {
    items.forEach(function (item) {
      var done = itemDone(item);
      var missed = attempted && item.required && !done;
      item.fields.forEach(function (f) {
        var ov = overlayFor(f.id);
        if (ov) {
          ov.classList.toggle('is-done', done);
          ov.classList.toggle('is-missed', missed);
        }
        var c = controlFor(f);
        if (c && c.setAttribute) {
          if (missed) c.setAttribute('aria-invalid', 'true');
          else c.removeAttribute('aria-invalid');
        }
      });
    });
  }
  function overlayFor(fieldId) {
    return document.querySelector('.sd-field-overlay[data-field-id="' + fieldId + '"]');
  }

  function goToItem(idx) {
    if (idx < 0 || idx >= items.length) return;
    if (phoneMode) { phoneGoToItem(idx); return; }
    currentIdx = idx;
    var item = items[idx];
    $$('.sd-field-overlay.is-current').forEach(function (o) {
      o.classList.remove('is-current'); o.style.transform = '';
    });
    item.fields.forEach(function (f) {
      var ov = overlayFor(f.id); if (ov) ov.classList.add('is-current');
    });
    /* The current field grows for editing; if that growth would push
       it off the right edge of the page, shift it back on-page. The
       stored geometry (and PDF stamping) does not change. */
    requestAnimationFrame(function () {
      item.fields.forEach(function (f) { positionCurrent(overlayFor(f.id)); });
    });
    var first = item.fields[0];
    if (viewerMode && first) {
      zoomToField(first);
      var ov = overlayFor(first.id);
      /* inline:'nearest', not 'center': centring panned the page
         sideways and cut off its edges at narrow widths. */
      if (ov) ov.scrollIntoView({ behavior: 'smooth', block: 'center', inline: 'nearest' });
    } else {
      var target = item.type === 'signature' ? $('signature-section')
        : document.getElementById('field-' + first.id);
      if (target) target.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
    setTimeout(function () {
      if ((item.type === 'signature' || (item.type === 'initials' && items.some(function (i) { return i.type === 'signature'; }))) && !adopted) {
        openModal(); return;
      }
      var c = item.type === 'signature' ? null : controlFor(first);
      if (c && c.focus) c.focus({ preventScroll: true });
      else {
        var btn = document.querySelector('.sd-field-overlay[data-field-id="' + first.id + '"] button');
        if (btn) btn.focus({ preventScroll: true });
      }
    }, viewerMode ? 380 : 120);
    updateProgress();
  }
  /* Where the guided button goes next, as an item index, or -1 for
     review. The button label names this field, and the click handler
     goes there, so the two can never disagree. */
  function nextGuidedTarget() {
    if (reviewMode || !items.length) return -1;
    if (!started) {
      /* Show a prefilled first field once so the signer checks it,
         instead of silently skipping past it. */
      var firstControl = items[0].fields[0] ? controlFor(items[0].fields[0]) : null;
      if (firstControl && firstControl.dataset && firstControl.dataset.prefilled) return 0;
      var first = nextIncompleteAfter(-1);
      return first >= 0 ? first : 0;
    }
    var current = items[currentIdx];
    var currentBadDate = current && (function () {
      var c = controlFor(current.fields[0]);
      return !!(c && c.dataset && c.dataset.auDate && c.value.trim() && !validDateValue(c.value));
    })();
    if (currentBadDate) return currentIdx;
    var missing = missingRequired();
    if (!missing.length) {
      /* Required done: offer the optional fields, then review. The
         Review now button is the shortcut past them. */
      var nextOptional = nextIncompleteAfter(currentIdx);
      if (nextOptional >= 0) return nextOptional;
      var firstOptional = nextIncompleteAfter(-1);
      if (firstOptional >= 0 && firstOptional !== currentIdx) return firstOptional;
      return -1;
    }
    /* Never skip past an empty required field: if the field the signer
       is on is required and still empty, stay on it. */
    if (current && current.required && !itemDone(current)) return currentIdx;
    /* A required field behind us is still empty (for example the
       signer tapped a later field): go to the first missed one
       instead of moving on silently. */
    if (items.indexOf(missing[0]) < currentIdx) return items.indexOf(missing[0]);
    var next = nextIncompleteAfter(currentIdx);
    if (next >= 0 && items[next].required) return next;
    return items.indexOf(missing[0]);
  }
  if ($('review-now-btn')) $('review-now-btn').addEventListener('click', function () {
    if (!missingRequired().length) enterReview();
  });
  if (guidedBtn) guidedBtn.addEventListener('click', function () {
    if (reviewMode) return;
    if (phoneMode && phoneView === 'start') { phoneSetView('read'); window.scrollTo({ top: 0 }); return; }
    if (phoneMode && phoneView === 'read') { phoneContinueFromRead(false); return; }
    var wasStarted = started;
    var target = nextGuidedTarget(); /* before started flips: first-field rules */
    started = true;
    if (target < 0) { enterReview(); return; }
    /* Warn when the button has to stay on, or go back to, an empty
       required field instead of moving forward. */
    if (wasStarted && items[target].required && !itemDone(items[target])
        && target <= currentIdx) attempted = true;
    goToItem(target);
  });

  /* ---------- review-then-commit ---------- */
  function buildReviewSummary() {
    var host = $('review-summary');
    if (!host) return;
    host.innerHTML = '';
    var table = document.createElement('div');
    table.className = 'sd-review-list';
    items.forEach(function (item, idx) {
      var row = document.createElement('div');
      row.className = 'sd-review-row';
      var name = document.createElement('span');
      name.className = 'sd-review-label';
      name.textContent = item.label + (item.required ? ' *' : ' (optional)');
      var val = document.createElement('span');
      val.className = 'sd-review-value';
      var v = itemValueText(item);
      val.textContent = v !== '' ? v : '(left blank)';
      if (v === '') val.classList.add('muted');
      var edit = document.createElement('button');
      edit.type = 'button'; edit.className = 'btn-secondary btn-sm sd-review-edit'; edit.textContent = 'Edit';
      edit.addEventListener('click', function () {
        exitReview(); started = true;
        if (phoneMode && fillMode === 'document' && sectionUsable()) openSection(item, 'form');
        else if (item.type === 'signature') { currentIdx = idx; openModal(); }
        else goToItem(idx);
      });
      row.appendChild(name); row.appendChild(val); row.appendChild(edit);
      table.appendChild(row);
    });
    host.appendChild(table);
  }
  /* Read-first steps: 1 Read, 2 Fill in, 3 Review, 4 Sign. Desktop
     shows the document beside the fields, so it sits on Fill in. */
  function setSteps(stage) {
    if (typeof stage === 'boolean') stage = stage ? 2 : 1;
    var steps = $$('#sign-steps li');
    steps.forEach(function (li, i) {
      li.classList.toggle('is-done', i < stage);
      if (i === stage) li.setAttribute('aria-current', 'step');
      else li.removeAttribute('aria-current');
      var n = li.querySelector('.sd-step-n');
      if (n) n.textContent = String(i + 1);
    });
  }
  function syncSteps() {
    if (reviewMode) { setSteps(2); return; }
    if (phoneMode && (phoneView === 'start' || phoneView === 'read')) setSteps(0);
    else setSteps(1);
  }
  function enterReview() {
    reviewMode = true;
    $('review-panel').hidden = false;
    guidedBtn.hidden = true;
    if ($('review-now-btn')) $('review-now-btn').hidden = true;
    $('review-back').hidden = false;
    $('sign-submit').hidden = false;
    setSteps(2);
    if (phoneMode) { phoneMoveReviewDoc(true); phoneSetView('doc'); }
    buildReviewSummary();
    updateProgress();
    $('review-panel').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
  function exitReview() {
    reviewMode = false;
    $('review-panel').hidden = true;
    guidedBtn.hidden = false;
    $('review-back').hidden = true;
    $('sign-submit').hidden = true;
    if (phoneMode) { phoneMoveReviewDoc(false); phoneSetView('form'); }
    syncSteps();
    updateProgress();
  }
  if ($('review-back')) $('review-back').addEventListener('click', exitReview);

  if (form) {
    form.addEventListener('input', updateProgress);
    form.addEventListener('change', updateProgress);
    form.addEventListener('submit', function (ev) {
      if (sourceEl && sourceEl.value === 'drawn' && drawnDirty) $('sig_png').value = pad.toDataURL();
      if (initialsDrawToggle && initialsDrawToggle.checked && initialsDrawnDirty) {
        $('initials_png').value = initialsPad.toDataURL();
      }
      var badDate = firstInvalidDate();
      if (badDate) {
        ev.preventDefault();
        started = true; attempted = true;
        var host2 = $('sign-progress-banner');
        if (host2) host2.innerHTML = '<div class="sd-banner sd-banner-error" role="alert">' +
          'Please enter the date as DD/MM/YYYY, for example 15/12/2026.</div>';
        badDate.scrollIntoView({ behavior: 'smooth', block: 'center' });
        setTimeout(function () { badDate.focus({ preventScroll: true }); }, 350);
        return;
      }
      if (!reviewMode) {
        /* Field completion is not signing: always review first. */
        ev.preventDefault();
        started = true;
        var missing = missingRequired();
        if (missing.length) {
          attempted = true;
          goToItem(items.indexOf(missing[0]));
        } else enterReview();
        return;
      }
      var missing2 = missingRequired();
      if (missing2.length) {
        ev.preventDefault(); attempted = true; exitReview();
        goToItem(items.indexOf(missing2[0]));
        return;
      }
      var consent = form.querySelector('input[name="consent"]');
      if (consent && !consent.checked) {
        ev.preventDefault();
        var host = $('sign-progress-banner');
        host.innerHTML = '<div class="sd-banner sd-banner-error" role="alert">Please tick the consent box to sign.</div>';
        consent.scrollIntoView({ behavior: 'smooth', block: 'center' });
        setTimeout(function () { consent.focus({ preventScroll: true }); }, 350);
        return;
      }
      /* Real submit: DD/MM/YYYY on screen becomes YYYY-MM-DD, which
         is what the server parser accepts. */
      submitDatesAsIso();
      if (draftKey) { try { localStorage.removeItem(draftKey); } catch (e) {} }
      var submitBtn = $('sign-submit');
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.setAttribute('aria-busy', 'true');
        var lbl = $('sign-submit-label');
        if (lbl) lbl.textContent = 'Sending...';
      }
    });
  }

  /* ---------- document viewer (PDF.js) ---------- */
  var pagesHost = $('doc-pages'), thumbsHost = $('doc-thumbs');
  var pages = [], zoom = 1, fitScale = 1, maxPageWidthPt = 595, currentPage = 0;
  var seenPages = {};
  var FIELD_WIDTH = { signature: 26, initials: 14, date: 18, name: 24, text: 24, number: 18, dropdown: 24, radio: 30, checkbox: 30, attachment: 28, comb: 40, photo: 14, formula: 18 };

  function fallbackToForm(message) {
    if (viewerMode) return;
    viewerFailed = true;
    /* Viewer died under an open section: land back on the form,
       answers kept, never a dead full-screen section. */
    if (typeof sectionOpen !== 'undefined' && sectionOpen) closeSection();
    hideDocSkeleton();
    var viewer = $('doc-viewer');
    if (viewer) viewer.hidden = true;
    var fb = $('fallback-panel');
    if (fb) fb.hidden = false;
    var fl = document.querySelector('.sd-p3-field-list'); if (fl) fl.hidden = false;
    var note = $('fallback-note');
    if (note && message) note.textContent = message;
    if (phoneMode) { started = true; phoneSetView('form'); if (phoneEls.toggle) phoneEls.toggle.hidden = true; if (phoneEls.readIntro) phoneEls.readIntro.hidden = true; if (phoneEls.fillBar) phoneEls.fillBar.hidden = true; if (phoneEls.docHint) phoneEls.docHint.hidden = true; }
    updateProgress();
  }
  function overlayEl(f) {
    var ov = document.createElement('div');
    ov.className = 'sd-field-overlay sd-overlay-' + f.type + (f.own ? ' is-own' : ' is-other')
      + (f.required ? ' is-required' : '');
    ov.dataset.fieldId = f.id;
    ov.dataset.fieldH = f.h || 2.4;
    if (f.x > 55) ov.classList.add('tag-flip');
    ov.style.left = f.x + '%';
    ov.style.top = f.y + '%';
    ov.style.width = (f.w || FIELD_WIDTH[f.type] || 24) + '%';
    /* The visual box is exactly the placed rect. It only grows while
       it is the current field (CSS .is-current), so idle fields never
       cover the document rows around them. */
    ov.style.height = (f.h || 2.4) + '%';
    ov.style.maxWidth = 'calc(100% - ' + f.x + '%)';
    var tag = document.createElement('span');
    tag.className = 'sd-overlay-tag';
    tag.textContent = f.own
      ? f.displayLabel + (f.required ? ' *' : ' (optional)')
      : f.signerName + ': ' + f.displayLabel;
    ov.appendChild(tag);
    var body = document.createElement('div');
    body.className = 'sd-overlay-body';
    ov.appendChild(body);
    if (!f.own) {
      ov.title = 'Field for ' + f.signerName;
      if (f.value) {
        var v = document.createElement('span');
        v.className = 'sd-overlay-value';
        if (f.fontSize) v.style.fontSize = f.fontSize + 'pt';
        v.textContent = f.type === 'checkbox' ? (f.value === '1' ? 'Yes' : 'No') : f.value;
        body.appendChild(v);
        ov.classList.add('is-done');
      }
      ov.addEventListener('click', function () {
        var status = $('viewer-status');
        if (status) status.textContent = 'This field is for ' + f.signerName + '. Your fields are highlighted in red.';
      });
    } else if (f.type === 'signature') {
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'sd-overlay-sig-btn';
      btn.setAttribute('aria-label', f.displayLabel + (f.required ? ' (required)' : ' (optional)'));
      body.appendChild(btn);
      /* body content (hint/preview) lives inside the button */
      var inner = document.createElement('span');
      inner.className = 'sd-overlay-body-inner';
      btn.appendChild(inner);
      ov.querySelector('.sd-overlay-body').classList.add('sd-overlay-sig-wrap');
      btn.addEventListener('click', function () {
        currentIdx = items.indexOf(itemByFieldId[f.id]);
        if (phoneMode) openSection(itemByFieldId[f.id], 'doc');
        else if (!adopted) openModal();
        else updateProgress();
      });
    }
    if (readOnly && f.own && f.type !== 'signature' && f.value) {
      var pv = document.createElement('span');
      pv.className = 'sd-overlay-value';
      if (f.fontSize) pv.style.fontSize = f.fontSize + 'pt';
      pv.textContent = f.type === 'checkbox' ? (f.value === '1' ? 'Yes' : 'No') : f.value;
      body.appendChild(pv); ov.classList.add('is-done');
    }
    if (readOnly && f.own && f.type === 'signature' && f.value) {
      var inner2 = ov.querySelector('.sd-overlay-body-inner');
      if (inner2) { var sv = document.createElement('span'); sv.className = 'sd-overlay-sig-text'; sv.textContent = f.value; inner2.appendChild(sv); }
      ov.classList.add('is-done');
    }
    if (f.own && f.type !== 'signature') {
      var pv2 = document.createElement('span');
      pv2.className = 'sd-overlay-value sd-phone-marker-value';
      pv2.textContent = phoneOverlayValue(f);
      body.appendChild(pv2);
      if (phoneMode) { ov.tabIndex = 0; ov.setAttribute('role', 'button'); }
      ov.addEventListener('click', function () {
        if (!phoneMode) return;
        currentIdx = items.indexOf(itemByFieldId[f.id]);
        openSection(itemByFieldId[f.id], 'doc');
      });
      ov.addEventListener('keydown', function (e) {
        if (!phoneMode) return;
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          currentIdx = items.indexOf(itemByFieldId[f.id]);
          openSection(itemByFieldId[f.id], 'doc');
        }
      });
    }
    ov.addEventListener('focusin', function () {
      if (f.own && itemByFieldId[f.id]) {
        currentIdx = items.indexOf(itemByFieldId[f.id]);
        $$('.sd-field-overlay.is-current').forEach(function (o) {
          o.classList.remove('is-current'); o.style.transform = '';
        });
        ov.classList.add('is-current');
        requestAnimationFrame(function () { positionCurrent(ov); });
      }
    });
    /* Idle never stays expanded: once focus leaves the field (tap on
       the document, the guided button, another control), it shrinks
       back to its idle pill. Without this a tapped-then-left field
       stayed a large box overlapping rows (v6.1.4 live). */
    ov.addEventListener('focusout', function (e) {
      if (e.relatedTarget && ov.contains(e.relatedTarget)) return;
      ov.classList.remove('is-current');
      ov.style.transform = '';
    });
    return ov;
  }
  function moveControlsIntoOverlays() {
    if (readOnly) { refreshSignatureOverlays(); return; }
    cfg.fields.forEach(function (f) {
      if (!f.own || f.type === 'signature') return;
      var ov = overlayFor(f.id);
      if (!ov) return;
      var body = ov.querySelector('.sd-overlay-body');
      var row = document.getElementById('field-' + f.id);
      if (!row || !body) return;
      var control = row.querySelector('fieldset, label.check, input, select, textarea');
      if (!control) return;
      if (control.tagName === 'INPUT' || control.tagName === 'SELECT' || control.tagName === 'TEXTAREA') {
        control.setAttribute('aria-label', f.displayLabel + (f.required ? ' (required)' : ' (optional)'));
        if ((control.tagName === 'INPUT' || control.tagName === 'TEXTAREA') && !control.placeholder
            && ['text', 'email', 'tel'].indexOf(control.type) >= 0) {
          control.placeholder = f.displayLabel;
        }
      }
      body.appendChild(control);
      if (f.type === 'initials') {
        control.addEventListener('input', function () {
          initialsEdited = true;
          if (initialsText) initialsText.value = control.value;
          syncPreviews();
        });
      }
    });
    refreshSignatureOverlays();
  }
  /* Idle text must fit the pill: font scales with the effective box
     height (borders reserved), capped readable, floored legible.
     A placed box can be ~13px tall at phone fit width, too short for
     any legible text, so the idle pill grows to a 19px minimum
     centred on the placed rect (CSS transform from these vars).
     Growth is visual only: stored geometry and stamping unchanged.
     Explicit per-field font sizes are inline styles and still win;
     the pill grows enough to show them. The current field overrides
     to 16px in CSS. */
  function fitOverlayText() {
    /* Visual height never exceeds the gap to the nearest field
       above/below in the same column, so dense table rows can
       never overlap (real-iPhone verdict, 27 Dec 2026). */
    var byLayer = {};
    $$('.sd-field-overlay').forEach(function (ov) {
      var layer = ov.parentElement;
      if (!layer) return;
      (byLayer[layer.dataset.pageIdx || ''] = byLayer[layer.dataset.pageIdx || ''] || []).push(ov);
    });
    Object.keys(byLayer).forEach(function (k) {
      var list = byLayer[k];
      list.forEach(function (ov) {
        var top = parseFloat(ov.style.top) || 0, left = parseFloat(ov.style.left) || 0;
        var w = parseFloat(ov.style.width) || 24, h = parseFloat(ov.dataset.fieldH) || 2.4;
        var gap = Infinity;
        list.forEach(function (other) {
          if (other === ov) return;
          var oTop = parseFloat(other.style.top) || 0, oLeft = parseFloat(other.style.left) || 0;
          var oW = parseFloat(other.style.width) || 24, oH = parseFloat(other.dataset.fieldH) || 2.4;
          if (Math.min(left + w, oLeft + oW) - Math.max(left, oLeft) < 4) return;
          if (oTop >= top + h) gap = Math.min(gap, oTop - top);
          else if (top >= oTop + oH) gap = Math.min(gap, top - oTop);
        });
        ov.dataset.gapH = isFinite(gap) ? gap : '';
      });
    });
    $$('.sd-field-overlay').forEach(function (ov) {
      var layer = ov.parentElement;
      if (!layer || !layer.clientHeight) return;
      var boxH = layer.clientHeight * (parseFloat(ov.dataset.fieldH) || 2.4) / 100;
      var gapH = ov.dataset.gapH ? layer.clientHeight * parseFloat(ov.dataset.gapH) / 100 : Infinity;
      var effH = Math.max(boxH, Math.min(19, gapH - 2));
      var control = ov.querySelector('.sd-overlay-body input, .sd-overlay-body select, .sd-overlay-body textarea, .sd-overlay-value');
      var explicitPt = control && control.style && /pt$/.test(control.style.fontSize || '')
        ? parseFloat(control.style.fontSize) : 0;
      if (explicitPt) effH = Math.max(effH, Math.min(44, gapH - 2, explicitPt * 96 / 72 * 1.15 + 10));
      ov.style.setProperty('--placed-h', boxH.toFixed(1) + 'px');
      ov.style.setProperty('--idle-min-h', effH.toFixed(1) + 'px');
      var size = Math.max(7.5, Math.min(15, (effH - 4) * 0.82));
      ov.style.setProperty('--idle-font-size', size.toFixed(1) + 'px');
    });
  }
  /* Growth is visual only: centre it on the placed rect so it covers
     half above/half below instead of swallowing the rows below, and
     clamp inside the page. Solid background + shadow in CSS make the
     overlap read as a deliberate popover. */
  function positionCurrent(ov) {
    if (!ov || !ov.parentElement) return;
    ov.style.transform = '';
    var pageRect = ov.parentElement.getBoundingClientRect();
    var rect = ov.getBoundingClientRect();
    var placedH = pageRect.height * (parseFloat(ov.dataset.fieldH) || 2.4) / 100;
    var dy = -Math.max(0, rect.height - placedH) / 2;
    if (rect.top + dy < pageRect.top + 2) dy = pageRect.top + 2 - rect.top;
    if (rect.bottom + dy > pageRect.bottom - 2) dy = pageRect.bottom - 2 - rect.bottom;
    var dx = 0;
    if (rect.right > pageRect.right - 2) dx = pageRect.right - 2 - rect.right;
    if (rect.left + dx < pageRect.left + 2) dx = pageRect.left + 2 - rect.left;
    if (dx || dy) ov.style.transform = 'translate(' + Math.round(dx) + 'px,' + Math.round(dy) + 'px)';
  }
  function layoutPages() {
    if (!pagesHost) return;
    /* Fit width means fit: subtract the host padding and the page
       border, or the page is wider than its box and a horizontal
       scrollbar appears even at desktop widths. */
    var hostStyle = window.getComputedStyle ? getComputedStyle(pagesHost) : null;
    var padX = hostStyle
      ? (parseFloat(hostStyle.paddingLeft) || 0) + (parseFloat(hostStyle.paddingRight) || 0)
      : 32;
    /* Floor to whole pixels with a couple of px spare: an exact-fit
       fractional width rounds up in layout and the viewer gains a
       horizontal scrollbar. CSS also hides overflow-x unless zoomed. */
    var containerW = Math.floor(pagesHost.clientWidth - padX - 4);
    if (containerW < 200) containerW = 200;
    fitScale = containerW / maxPageWidthPt;
    pagesHost.classList.toggle('is-zoomed', zoom > 1);
    pages.forEach(function (pg) {
      var w = Math.floor(pg.widthPt * fitScale * zoom);
      var h = Math.floor(pg.heightPt * fitScale * zoom);
      pg.el.style.width = w + 'px';
      pg.el.style.height = h + 'px';
      pg.renderedScale = 0; /* re-render crisply at the new scale */
    });
    fitOverlayText();
    var zl = $('zoom-label');
    if (zl) zl.textContent = Math.round(zoom * 100) + '%';
    observePages();
  }
  function renderPage(pg) {
    var scale = fitScale * zoom;
    if (pg.rendering || pg.renderedScale === scale) return;
    pg.rendering = true;
    var dpr = Math.min(2, window.devicePixelRatio || 1);
    var viewport = pg.pdfPage.getViewport({ scale: scale * dpr });
    var canvas = pg.canvas;
    canvas.width = Math.floor(viewport.width);
    canvas.height = Math.floor(viewport.height);
    canvas.style.width = '100%';
    canvas.style.height = '100%';
    pg.pdfPage.render({ canvasContext: canvas.getContext('2d'), viewport: viewport }).promise.then(function () {
      pg.rendering = false;
      pg.renderedScale = scale;
      pg.el.classList.add('is-rendered');
      if (!viewerMode) {
        viewerMode = true;
        hideDocSkeleton();
        if (!phoneMode) {
          moveControlsIntoOverlays();
          var fb = $('fallback-panel');
          if (fb) fb.hidden = true;
        }
        fitOverlayText(); /* controls are in place: explicit sizes count now */
        var status = $('viewer-status');
        if (status) status.textContent = '';
        updateProgress();
      }
    }).catch(function () {
      pg.rendering = false;
      if (!viewerMode) fallbackToForm('The document preview could not be shown here. Complete the fields below; the document is linked above as a PDF.');
    });
  }
  var pageObserver = null, thumbObserver = null;
  function observePages() {
    if (!('IntersectionObserver' in window)) {
      pages.forEach(renderPage);
      return;
    }
    if (pageObserver) pageObserver.disconnect();
    pageObserver = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (en.isIntersecting) renderPage(pages[Number(en.target.dataset.pageIdx)]);
      });
    }, { root: pagesHost, rootMargin: '500px 0px' });
    pages.forEach(function (pg) { pageObserver.observe(pg.el); });
    /* Render the page the signer is looking at straight away. */
    if (pages[currentPage]) renderPage(pages[currentPage]);
  }
  function renderThumb(pg) {
    if (pg.thumbRendered || !pg.thumbCanvas) return;
    pg.thumbRendered = true;
    var scale = 110 / pg.widthPt;
    var viewport = pg.pdfPage.getViewport({ scale: scale });
    pg.thumbCanvas.width = Math.floor(viewport.width);
    pg.thumbCanvas.height = Math.floor(viewport.height);
    pg.pdfPage.render({ canvasContext: pg.thumbCanvas.getContext('2d'), viewport: viewport }).promise.catch(function () {});
  }
  function markSeenPages() {
    pages.forEach(function (pg, i) {
      var r = pg.el.getBoundingClientRect();
      if (r.top < window.innerHeight * 0.8 && r.bottom > window.innerHeight * 0.2) seenPages[i] = true;
    });
    if (pages.length) seenPages[currentPage] = true;
  }
  function updatePageLabel() {
    markSeenPages();
    var label = $('page-label');
    if (label && pages.length) label.textContent = 'Page ' + (currentPage + 1) + ' of ' + pages.length;
    var docLabel = $('doc-label');
    if (docLabel && pages[currentPage]) docLabel.textContent = pages[currentPage].docName;
    $$('.sd-thumb', thumbsHost).forEach(function (t, i) {
      t.classList.toggle('is-current', i === currentPage);
      if (i === currentPage) t.setAttribute('aria-current', 'page'); else t.removeAttribute('aria-current');
    });
  }
  function scrollToPage(idx) {
    if (!pages[idx]) return;
    currentPage = idx;
    pages[idx].el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    renderPage(pages[idx]);
    updatePageLabel();
  }
  function zoomToField(f) {
    if (!pagesHost) return;
    var narrow = window.innerWidth < 760;
    if (!narrow && zoom >= 1) return;
    var frac = (f.w || FIELD_WIDTH[f.type] || 24) / 100;
    var pageW = maxPageWidthPt * fitScale * zoom;
    var overlayW = pageW * frac;
    var target = narrow ? 180 : 170;
    if (overlayW >= target) return;
    var needed = zoom * (target / Math.max(40, overlayW));
    /* Never zoom the page wider than the viewer: at phone fit width
       any zoom past fit cuts off the page edges, and the current
       field already grows to a readable popover at fit width.
       Manual zoom buttons can still go wider if the signer wants. */
    var hostStyle = window.getComputedStyle ? getComputedStyle(pagesHost) : null;
    var padX = hostStyle
      ? (parseFloat(hostStyle.paddingLeft) || 0) + (parseFloat(hostStyle.paddingRight) || 0)
      : 32;
    var fitZoomCap = Math.max(zoom,
      (pagesHost.clientWidth - padX - 4) / Math.max(1, maxPageWidthPt * fitScale));
    var newZoom = Math.min(1.9, fitZoomCap, Math.max(zoom, needed));
    if (newZoom <= zoom) return;
    zoom = newZoom;
    layoutPages();
  }
  /* Read the printed label next to a field from the PDF text layer.
     Only used when the stored label is generic ("Text", "Number"):
     the nearest label-like text on the same row to the left, or
     directly above the field, wins. Scanned PDFs have no text layer,
     so those fields keep the humanised type name. */
  function cleanInferredLabel(s) {
    s = String(s || '').replace(/\s+/g, ' ').trim().replace(/[:*]+$/, '').trim();
    if (s.length < 2 || s.length > 60) return '';
    if (/^[0-9\s\/.\-]+$/.test(s)) return '';
    if (/^(page|section|part)\s+\d+$/i.test(s)) return '';
    return s;
  }
  function inferLabelsFromText(docIndex, pageNum, pdfPage, vp) {
    var targets = cfg.fields.filter(function (f) {
      return f.doc === docIndex && f.page === pageNum && isGenericLabel(f);
    });
    if (!targets.length || !pdfPage.getTextContent) return;
    pdfPage.getTextContent().then(function (tc) {
      var words = [];
      (tc.items || []).forEach(function (it) {
        if (!it.str || !it.transform) return;
        var x = it.transform[4] / vp.width * 100;
        var y = (vp.height - it.transform[5]) / vp.height * 100;
        var w = (it.width || 0) / vp.width * 100;
        var h = Math.max(1, (it.height || 10) / vp.height * 100);
        words.push({ text: it.str, x: x, y: y - h, w: w, h: h, midY: y - h / 2 });
      });
      targets.forEach(function (f) {
        var fh = f.h || 2.4, midY = f.y + fh / 2, best = '', bestScore = Infinity;
        words.forEach(function (word) {
          var label = cleanInferredLabel(word.text);
          if (!label) return;
          var right = word.x + word.w;
          var sameRow = Math.abs(word.midY - midY) < Math.max(1.6, fh * 0.9);
          var score = null;
          if (sameRow && right <= f.x + 1 && f.x - right < 45) {
            score = (f.x - right) + Math.abs(word.midY - midY) * 4;
            if (/:\s*$/.test(word.text)) score -= 6;
          } else if (word.y + word.h <= f.y + 0.5 && f.y - (word.y + word.h) < 4
              && word.x < f.x + (f.w || 24) && right > f.x - 12) {
            score = 20 + (f.y - (word.y + word.h)) * 4 + Math.abs(word.x - f.x) * 0.2;
            if (/:\s*$/.test(word.text)) score -= 6;
          }
          if (score !== null && score < bestScore) { bestScore = score; best = label; }
        });
        if (!best) return;
        f.displayLabel = best;
        var item = itemByFieldId[f.id];
        if (item && item.fields.length === 1) item.label = best;
        var ov = overlayFor(f.id);
        if (ov) {
          var tag = ov.querySelector('.sd-overlay-tag');
          if (tag) tag.textContent = f.own
            ? best + (f.required ? ' *' : ' (optional)')
            : f.signerName + ': ' + best;
        }
        var phoneRow = document.getElementById('field-' + f.id);
        if (phoneRow) {
          var lbl = phoneRow.querySelector('label, legend');
          if (lbl && lbl.firstChild && lbl.firstChild.nodeType === 3) {
            lbl.firstChild.textContent = best + ' ';
          }
        }
        var c = controlFor(f);
        if (c && c.setAttribute) {
          c.setAttribute('aria-label', best + (f.required ? ' (required)' : ' (optional)'));
          if (c.placeholder && GENERIC_LABELS[f.type] === c.placeholder) c.placeholder = best;
        }
      });
      updateProgress();
    }).catch(function () { /* no text layer: generic labels stay */ });
  }
  var viewerStarted = false;
  function showDocSkeleton() {
    var host = $('doc-pages');
    if (!host || host.querySelector('.sd-doc-skeleton')) return;
    var sk = document.createElement('div');
    sk.className = 'sd-doc-skeleton';
    sk.setAttribute('role', 'status');
    sk.innerHTML = '<div class="sd-doc-skeleton-page" aria-hidden="true"></div>'
      + '<p>Loading your document. You can keep filling in the form.</p>';
    host.appendChild(sk);
  }
  function hideDocSkeleton() {
    var sk = document.querySelector('.sd-doc-skeleton');
    if (sk) sk.remove();
  }
  function ensureViewer() {
    if (viewerStarted) return;
    viewerStarted = true;
    initViewer();
  }
  function initViewer() {
    var viewer = $('doc-viewer');
    if (!viewer) return;
    showDocSkeleton();
    if (!window.pdfjsLib) {
      fallbackToForm('The document preview could not be shown here. Complete the fields below; the document is linked above as a PDF.');
      return;
    }
    viewer.hidden = false;
    var status = $('viewer-status');
    if (status) status.textContent = 'Loading document...';
    pdfjsLib.GlobalWorkerOptions.workerSrc = cfg.pdfjs.worker;
    var loadTimeout = setTimeout(function () {
      if (!viewerMode) fallbackToForm('The document preview took too long to load. Complete the fields below; the document is linked above as a PDF.');
    }, 25000);
    var chain = Promise.resolve();
    cfg.docs.forEach(function (doc) {
      chain = chain.then(function () {
        return pdfjsLib.getDocument({
          url: doc.url,
          cMapUrl: cfg.pdfjs.cmaps, cMapPacked: true,
          standardFontDataUrl: cfg.pdfjs.fonts,
          isEvalSupported: false,
          disableRange: true
        }).promise.then(function (pdf) {
          var pageChain = Promise.resolve();
          for (var n = 1; n <= pdf.numPages; n++) {
            (function (pageNum) {
              pageChain = pageChain.then(function () {
                return pdf.getPage(pageNum).then(function (pdfPage) {
                  var vp = pdfPage.getViewport({ scale: 1 });
                  maxPageWidthPt = Math.max(maxPageWidthPt, vp.width);
                  var el = document.createElement('div');
                  el.className = 'sd-page';
                  el.dataset.pageIdx = pages.length;
                  el.setAttribute('aria-label', doc.name + ', page ' + pageNum);
                  var canvas = document.createElement('canvas');
                  canvas.className = 'sd-page-canvas';
                  el.appendChild(canvas);
                  var layer = document.createElement('div');
                  layer.className = 'sd-overlay-layer';
                  el.appendChild(layer);
                  cfg.fields.forEach(function (f) {
                    if (f.doc === doc.index && f.page === pageNum) layer.appendChild(overlayEl(f));
                  });
                  var pageLabel = document.createElement('span');
                  pageLabel.className = 'sd-page-num';
                  pageLabel.textContent = doc.name + ' - page ' + pageNum;
                  el.appendChild(pageLabel);
                  pagesHost.appendChild(el);
                  var thumb = document.createElement('button');
                  thumb.type = 'button';
                  thumb.className = 'sd-thumb';
                  thumb.setAttribute('aria-label', 'Go to ' + doc.name + ' page ' + pageNum);
                  var thumbCanvas = document.createElement('canvas');
                  thumb.appendChild(thumbCanvas);
                  var thumbLabel = document.createElement('span');
                  thumbLabel.textContent = String(pages.length + 1);
                  thumb.appendChild(thumbLabel);
                  thumbsHost.appendChild(thumb);
                  var pg = {
                    docIndex: doc.index, docName: doc.name, pageNum: pageNum,
                    el: el, canvas: canvas, thumbCanvas: thumbCanvas, pdfPage: pdfPage,
                    widthPt: vp.width, heightPt: vp.height,
                    renderedScale: 0, rendering: false, thumbRendered: false
                  };
                  var idx = pages.length;
                  thumb.addEventListener('click', function () { scrollToPage(idx); });
                  pages.push(pg);
                  inferLabelsFromText(doc.index, pageNum, pdfPage, vp);
                });
              });
            })(n);
          }
          return pageChain;
        });
      });
    });
    chain.then(function () {
      clearTimeout(loadTimeout);
      if (!pages.length) {
        fallbackToForm('The document preview could not be shown here. Complete the fields below; the document is linked above as a PDF.');
        return;
      }
      layoutPages();
      updatePageLabel();
      if ('IntersectionObserver' in window && thumbsHost) {
        thumbObserver = new IntersectionObserver(function (entries) {
          entries.forEach(function (en) {
            if (en.isIntersecting) renderThumb(pages[Number(en.target.dataset.pageIdx)]);
          });
        }, { root: thumbsHost, rootMargin: '200px 0px' });
        pages.forEach(function (pg, i) {
          pg.thumbCanvas.parentElement.dataset.pageIdx = i;
          thumbObserver.observe(pg.thumbCanvas.parentElement);
        });
      } else {
        pages.forEach(renderThumb);
      }
    }).catch(function () {
      clearTimeout(loadTimeout);
      fallbackToForm('The document preview could not be shown here. Complete the fields below; the document is linked above as a PDF.');
    });
    if (pagesHost) {
      var ticking = false;
      pagesHost.addEventListener('scroll', function () {
        if (ticking) return;
        ticking = true;
        requestAnimationFrame(function () {
          ticking = false;
          var hostRect = pagesHost.getBoundingClientRect();
          var center = hostRect.top + hostRect.height / 2;
          var best = currentPage, bestDist = Infinity;
          pages.forEach(function (pg, i) {
            var r = pg.el.getBoundingClientRect();
            var d = Math.abs((r.top + r.bottom) / 2 - center);
            if (d < bestDist) { bestDist = d; best = i; }
          });
          if (best !== currentPage) { currentPage = best; updatePageLabel(); }
        });
      });
    }
    window.addEventListener('scroll', function () { markSeenPages(); }, { passive: true });
    if ($('page-prev')) $('page-prev').addEventListener('click', function () { scrollToPage(Math.max(0, currentPage - 1)); });
    if ($('page-next')) $('page-next').addEventListener('click', function () { scrollToPage(Math.min(pages.length - 1, currentPage + 1)); });
    if ($('zoom-in')) $('zoom-in').addEventListener('click', function () { zoom = Math.min(3, zoom * 1.25); layoutPages(); });
    if ($('zoom-out')) $('zoom-out').addEventListener('click', function () { zoom = Math.max(0.5, zoom / 1.25); layoutPages(); });
    if ($('zoom-fit')) $('zoom-fit').addEventListener('click', function () { zoom = 1; layoutPages(); });
    var resizeTimer = null;
    window.addEventListener('resize', function () {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(function () { if (pages.length) layoutPages(); }, 200);
    });
  }

  /* ---------- phone signer flow (<=640px at load) ----------
     Dense A4 forms shrunk to phone width are accurate, not simple
     (real-iPhone verdict, 17 Dec 2026). Phone signers get a start
     card, a grouped form view with large labelled inputs, a
     Form | Document toggle, a bottom-sheet editor from document
     markers, a full-screen signature sheet and a review step.
     Same fields, same form, same submit: controls are MOVED between
     their row and the sheet, never cloned, so names, validation,
     conditional/formula hooks and stamping are unchanged. Desktop
     never enters this code. */
  var phoneMq = window.matchMedia ? window.matchMedia('(max-width: 640px)') : null;
  var phoneMode = !approver && !readOnly && !!form && !!(phoneMq && phoneMq.matches);
  var phoneBuilt = false;
  var phoneView = 'start'; /* start | read | form | doc (preview) */
  var phoneSheetItem = null, phoneSheetNode = null, phoneSheetHome = null;
  var phoneEls = {};

  function phoneSetView(view) {
    if (!phoneMode) return;
    phoneView = view;
    document.body.classList.toggle('sd-phone-start', view === 'start');
    document.body.classList.toggle('sd-phone-read', view === 'read');
    document.body.classList.toggle('sd-phone-form', view === 'form');
    document.body.classList.toggle('sd-phone-doc', view === 'doc');
    var viewer = $('doc-viewer'), fb = $('fallback-panel');
    if (reviewMode) {
      /* Review shows the filled document above the answers. */
      if (viewer && !viewerFailed) viewer.hidden = false;
      if (fb) fb.hidden = true;
    } else {
      if (viewer) viewer.hidden = (view !== 'doc' && view !== 'read') || viewerFailed;
      if (fb) fb.hidden = view !== 'form';
    }
    if (phoneEls.readIntro) phoneEls.readIntro.hidden = view !== 'read' || reviewMode;
    if (phoneEls.docHint) phoneEls.docHint.hidden = view !== 'doc' || reviewMode;
    if (phoneEls.readPrompt && view !== 'read') phoneEls.readPrompt.hidden = true;
    syncSteps();
    if (phoneEls.toggle) {
      phoneEls.toggle.hidden = view === 'start' || reviewMode;
      $$('[data-phone-view]', phoneEls.toggle).forEach(function (b) {
        var on = b.dataset.phoneView === view;
        b.classList.toggle('is-on', on);
        b.setAttribute('aria-pressed', on ? 'true' : 'false');
      });
    }
    if (view === 'doc' || view === 'read' || reviewMode) ensureViewer();
    if ((view === 'doc' || view === 'read' || reviewMode) && pages.length) {
      requestAnimationFrame(function () { layoutPages(); fitOverlayText(); });
    }
  }

  function phoneItemForField(f) { return itemByFieldId[f.id] || null; }

  function phoneGroupLabel(f) {
    var doc = cfg.docs.filter(function (d) { return d.index === f.doc; })[0];
    var name = doc ? doc.name.replace(/\.pdf$/i, '') : 'Document';
    return (cfg.docs.length > 1 ? name + ' — ' : '') + 'Page ' + f.page;
  }

  function phoneBuildForm() {
    var fb = $('fallback-panel');
    if (!fb) return;
    phoneBuildFillBar();
    var note = $('fallback-note');
    if (note) note.textContent = 'Fill in each field. Use Read to check the document, or Preview to see your answers on it.';
    var heading = fb.querySelector('h2');
    if (heading) {
      /* Form view hides the welcome card, so this becomes the h1. */
      var h1 = document.createElement('h1');
      h1.textContent = 'Your details';
      h1.className = 'sd-phone-form-title';
      heading.replaceWith(h1);
    }
    /* Group rows by document page, in document order. Rows keep
       their ids/classes so conditional-field code still finds them. */
    var lastGroup = null;
    cfg.fields.filter(function (f) { return f.own && f.type !== 'signature'; })
      .forEach(function (f) {
        var row = document.getElementById('field-' + f.id);
        if (!row) return;
        var group = phoneGroupLabel(f);
        if (group !== lastGroup) {
          lastGroup = group;
          var h = document.createElement('h2');
          h.className = 'sd-phone-group';
          h.textContent = group;
          row.parentNode.insertBefore(h, row);
        }
        row.classList.add('sd-phone-row');
        var tick = document.createElement('span');
        tick.className = 'sd-done-tick';
        tick.setAttribute('aria-hidden', 'true');
        tick.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"'
          + ' stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">'
          + '<path d="m4.5 12.5 5 5 10-11"/></svg>';
        row.appendChild(tick);
        var err = document.createElement('p');
        err.className = 'sd-phone-error';
        err.id = 'phone-error-' + f.id;
        err.hidden = true;
        row.appendChild(err);
        var c = controlFor(f);
        if (c && c.setAttribute) c.setAttribute('aria-describedby', err.id);
        var onDoc = document.createElement('button');
        onDoc.type = 'button';
        onDoc.className = 'btn-secondary sd-row-ondoc';
        onDoc.textContent = 'On document';
        onDoc.setAttribute('aria-label',
          'Fill ' + (phoneItemForField(f) ? phoneItemForField(f).label : f.displayLabel)
          + ' on the document');
        onDoc.addEventListener('click', function () {
          openSection(phoneItemForField(f), 'form');
        });
        row.insertBefore(onDoc, row.firstChild);
      });
    /* Signature gets its own large row at the end of the form. The
       real signature section stays where it is (modal moves it);
       this row is only the way in and the adopted preview. */
    if (items.some(function (i) { return i.type === 'signature'; })) {
      var sigItem = items.filter(function (i) { return i.type === 'signature'; })[0];
      var card = document.createElement('div');
      card.className = 'sd-phone-row sd-phone-sig-row';
      card.id = 'phone-sig-row';
      var label = document.createElement('span');
      label.className = 'sd-phone-sig-label';
      label.textContent = 'Your signature' + (sigItem.required ? ' *' : ' (optional)');
      var preview = document.createElement('span');
      preview.className = 'sd-phone-sig-preview';
      preview.id = 'phone-sig-preview';
      preview.textContent = 'Not added yet';
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn-secondary sd-phone-sig-btn';
      btn.id = 'phone-sig-btn';
      btn.textContent = 'Add your signature';
      btn.addEventListener('click', function () {
        currentIdx = items.indexOf(sigItem);
        openModal();
      });
      card.appendChild(label);
      card.appendChild(preview);
      card.appendChild(btn);
      var home = $('signature-home');
      if (home && home.parentNode) home.parentNode.insertBefore(card, home);
      else fb.appendChild(card);
    }
    /* Initials typed in the form keep the modal initials in sync
       (the desktop path adds this listener when moving controls). */
    cfg.fields.filter(function (f) { return f.own && f.type === 'initials'; })
      .forEach(function (f) {
        var c = controlFor(f);
        if (c) c.addEventListener('input', function () {
          initialsEdited = true;
          if (initialsText) initialsText.value = c.value;
          syncPreviews();
        });
      });
  }

  function phoneBuildToggle() {
    var bar = document.createElement('div');
    bar.className = 'sd-phone-toggle';
    bar.id = 'phone-toggle';
    bar.setAttribute('role', 'group');
    bar.setAttribute('aria-label', 'Read, form or preview');
    [['read', 'Read'], ['form', 'Form'], ['doc', 'Preview']].forEach(function (pair) {
      var b = document.createElement('button');
      b.type = 'button';
      b.dataset.phoneView = pair[0];
      b.textContent = pair[1];
      b.setAttribute('aria-pressed', pair[0] === 'form' ? 'true' : 'false');
      b.addEventListener('click', function () {
        if (pair[0] !== 'read') started = true;
        phoneSetView(pair[0]);
        window.scrollTo({ top: 0, behavior: 'smooth' });
      });
      bar.appendChild(b);
    });
    var count = document.createElement('span');
    count.className = 'sd-phone-count';
    count.id = 'phone-count';
    count.setAttribute('aria-live', 'polite');
    bar.appendChild(count);
    var viewer = $('doc-viewer');
    if (viewer && viewer.parentNode) viewer.parentNode.insertBefore(bar, viewer);
    phoneEls.toggle = bar;
    phoneEls.count = count;
  }

  function readCountText() {
    var total = pages.length || cfg.pageCount || 0;
    if (!total) return 'Read first';
    var seen = Object.keys(seenPages).filter(function (k) { return seenPages[k]; }).length;
    return 'Page ' + Math.min(seen, total) + ' of ' + total + ' seen';
  }
  function unseenPages() {
    var out = [];
    for (var i = 0; i < pages.length; i++) if (!seenPages[i]) out.push(i);
    return out;
  }
  function phoneContinueFromRead(force) {
    markSeenPages();
    var unseen = unseenPages();
    if (!force && unseen.length && pages.length > 1) {
      var prompt = phoneEls.readPrompt;
      if (prompt) {
        var names = unseen.map(function (i) { return 'page ' + (i + 1); });
        var list = names.length > 1
          ? names.slice(0, -1).join(', ') + ' and ' + names[names.length - 1] : names[0];
        prompt.querySelector('.sd-read-prompt-text').textContent =
          'You have not seen ' + list + ' yet. Read ' + (unseen.length === 1 ? 'it' : 'them')
          + ' first, or continue if you are ready.';
        prompt.querySelector('#read-prompt-read').textContent = 'Read ' + list;
        prompt.dataset.targetPage = unseen[0];
        prompt.hidden = false;
        prompt.scrollIntoView({ behavior: 'smooth', block: 'center' });
        return;
      }
    }
    if (phoneEls.readPrompt) phoneEls.readPrompt.hidden = true;
    started = true;
    phoneSetView('form');
    window.scrollTo({ top: 0 });
    updateProgress();
    if (fillMode === 'document' && sectionUsable()) openSection(null, 'form');
  }
  function phoneBuildRead() {
    var viewer = $('doc-viewer');
    if (!viewer || !viewer.parentNode) return;
    var intro = document.createElement('section');
    intro.className = 'sd-read-intro';
    intro.id = 'read-intro';
    intro.hidden = true;
    var total = cfg.pageCount || 0;
    var mins = Math.max(1, Math.round((total || 1) * 1.5));
    intro.innerHTML = '<h1>Read the document</h1>'
      + (cfg.message ? '<p class="sd-sender-message"></p>' : '')
      + '<p class="muted">'
      + (total ? total + ' page' + (total === 1 ? '' : 's') + ' &middot; about ' + mins
          + ' minute' + (mins === 1 ? '' : 's') + ' to read. ' : '')
      + 'Scroll through every page. When you are ready, continue to fill in your details.</p>'
      + '<label class="check sd-read-hints-toggle"><input type="checkbox" id="read-hints"> '
      + 'Show where you will sign</label>'
      + '<div class="sd-welcome-actions">'
      + '<a class="sd-other-row" href="#comments-panel" data-open-panel="comments-panel">'
      + '<span class="sd-other-row-text"><strong>Ask a question</strong>'
      + '<span>Message the sender about this document</span></span></a>'
      + '<a class="sd-other-row is-danger" href="#decline-panel" data-open-panel="decline-panel">'
      + '<span class="sd-other-row-text"><strong>Decline to sign</strong>'
      + '<span>Tell the sender you will not sign</span></span></a></div>';
    if (cfg.message) intro.querySelector('.sd-sender-message').textContent = cfg.message;
    /* Same icon + chevron as every other entry row (cloned from the
       server-rendered welcome rows, so no second icon set in JS). */
    $$('.sd-other-row', intro).forEach(function (row) {
      var src = document.querySelector(
        '#sign-welcome [data-open-panel="' + row.dataset.openPanel + '"]');
      if (!src) return;
      var icons = $$('svg', src);
      if (icons[0]) row.insertBefore(icons[0].cloneNode(true), row.firstChild);
      if (icons[1]) row.appendChild(icons[1].cloneNode(true));
    });
    viewer.parentNode.insertBefore(intro, viewer);
    phoneEls.readIntro = intro;
    intro.querySelector('#read-hints').addEventListener('change', function (e) {
      document.body.classList.toggle('sd-read-hints', e.target.checked);
    });
    var prompt = document.createElement('div');
    prompt.className = 'sd-read-prompt';
    prompt.id = 'read-prompt';
    prompt.hidden = true;
    prompt.setAttribute('role', 'alertdialog');
    prompt.setAttribute('aria-label', 'Pages not read yet');
    prompt.innerHTML = '<p class="sd-read-prompt-text"></p>'
      + '<div class="sd-read-prompt-actions">'
      + '<button type="button" class="btn-secondary" id="read-prompt-read">Read it</button>'
      + '<button type="button" id="read-prompt-continue">Continue anyway</button></div>';
    var bar = $('sign-bar');
    if (bar && bar.parentNode) bar.parentNode.insertBefore(prompt, bar);
    phoneEls.readPrompt = prompt;
    prompt.querySelector('#read-prompt-read').addEventListener('click', function () {
      var target = parseInt(prompt.dataset.targetPage, 10);
      prompt.hidden = true;
      if (!isNaN(target)) scrollToPage(target);
    });
    prompt.querySelector('#read-prompt-continue').addEventListener('click', function () {
      phoneContinueFromRead(true);
    });
  }
  /* Review order on phone: answers, then filled document, then
     consent. The viewer node moves into the review panel for the
     review step and back out on exit; nothing is cloned. */
  function phoneMoveReviewDoc(into) {
    var viewer = $('doc-viewer'), panel = $('review-panel');
    if (!viewer || !panel) return;
    if (into) {
      var summary = $('review-summary');
      if (summary && summary.parentNode === panel) panel.insertBefore(viewer, summary.nextSibling);
    } else {
      var fb = $('fallback-panel');
      if (fb && fb.parentNode) fb.parentNode.insertBefore(viewer, fb);
    }
  }
  function phoneBuildSheet() {
    var sheet = document.createElement('div');
    sheet.className = 'sd-phone-sheet';
    sheet.id = 'phone-sheet';
    sheet.hidden = true;
    sheet.innerHTML = '<div class="sd-phone-sheet-backdrop" data-phone-sheet-close></div>'
      + '<div class="sd-phone-sheet-panel" role="dialog" aria-modal="true" aria-labelledby="phone-sheet-title">'
      + '<div class="sd-phone-sheet-grab" aria-hidden="true"></div>'
      + '<div class="sd-phone-sheet-head"><h2 id="phone-sheet-title"></h2>'
      + '<button type="button" class="btn-secondary sd-phone-sheet-x" data-phone-sheet-close aria-label="Close">Close</button></div>'
      + '<p class="sd-phone-sheet-where muted" id="phone-sheet-where"></p>'
      + '<div id="phone-sheet-body"></div>'
      + '<p class="sd-phone-error" id="phone-sheet-error" role="alert" hidden></p>'
      + '<button type="button" id="phone-sheet-done">Done</button>'
      + '</div>';
    form.appendChild(sheet);
    phoneEls.sheet = sheet;
    $$('[data-phone-sheet-close]', sheet).forEach(function (el) {
      el.addEventListener('click', function () { phoneCloseSheet(false); });
    });
    $('phone-sheet-done').addEventListener('click', function () { phoneCloseSheet(true); });
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && phoneSheetItem) phoneCloseSheet(false);
      else if (e.key === 'Tab' && phoneSheetItem) trapTab(phoneEls.sheet, e);
    });
  }

  function phoneControlNode(f) {
    var row = document.getElementById('field-' + f.id);
    if (!row) return null;
    return row.querySelector('fieldset, label.check, input, select, textarea');
  }

  function phoneSheetError(msg) {
    var err = $('phone-sheet-error');
    if (!err) return;
    err.textContent = msg || '';
    err.hidden = !msg;
  }

  function phoneOpenSheet(item) {
    if (!item || item.type === 'signature') { openModal(); return; }
    if (item.type === 'initials' && items.some(function (i) { return i.type === 'signature'; }) && !adopted) {
      currentIdx = items.indexOf(item);
      openModal();
      return;
    }
    var f = item.fields[0];
    var node = phoneControlNode(f);
    if (!node || !phoneEls.sheet) { phoneSetView('form'); return; }
    phoneSheetItem = item;
    phoneSheetNode = node;
    phoneSheetHome = { parent: node.parentNode, next: node.nextSibling };
    $('phone-sheet-title').textContent = item.label;
    $('phone-sheet-where').textContent = phoneGroupLabel(f)
      + (item.required ? ' · Required' : ' · Optional — you can leave it blank');
    phoneSheetError('');
    $('phone-sheet-body').appendChild(node);
    phoneEls.sheet.hidden = false;
    document.body.classList.add('sd-phone-sheet-open');
    requestAnimationFrame(function () {
      phoneEls.sheet.classList.add('is-open');
      var c = controlFor(f);
      if (c && c.focus && !window.matchMedia('(pointer:coarse)').matches) c.focus({ preventScroll: true });
      else if (c && c.focus && ['text', 'email', 'tel'].indexOf(c.type) < 0) c.focus({ preventScroll: true });
    });
  }

  function phoneCloseSheet(validate) {
    if (!phoneSheetItem) return;
    var item = phoneSheetItem;
    if (validate) {
      var f = item.fields[0];
      var c = controlFor(f);
      if (c && c.dataset && c.dataset.auDate && c.value.trim() && !validDateValue(c.value)) {
        phoneSheetError('Enter the date as DD/MM/YYYY, for example 15/12/2026.');
        return;
      }
      if (item.required && !itemDone(item)) {
        attempted = true;
        phoneSheetError(item.type === 'checkbox'
          ? 'Please tick this box to continue.'
          : 'Please fill in ' + item.label + ', or close this and come back to it.');
        updateProgress();
        return;
      }
    }
    if (phoneSheetNode && phoneSheetHome) {
      if (phoneSheetHome.next) phoneSheetHome.parent.insertBefore(phoneSheetNode, phoneSheetHome.next);
      else phoneSheetHome.parent.appendChild(phoneSheetNode);
    }
    phoneSheetItem = null;
    phoneSheetNode = null;
    phoneSheetHome = null;
    phoneEls.sheet.classList.remove('is-open');
    phoneEls.sheet.hidden = true;
    document.body.classList.remove('sd-phone-sheet-open');
    updateProgress();
    var ov = overlayFor(item.fields[0].id);
    if (ov) ov.focus({ preventScroll: true });
  }


  /* ---------- Round 5: decline / assign / ask sheets ----------
     Entry points are real bordered button rows everywhere (start card,
     read view, other-options list); each opens the same sheet: bottom
     sheet on phone, centred dialog on desktop. Server-rendered forms
     stay usable with no JS (stacked cards); this lifts them into
     sheets with focus management and inline validation. Decline is
     two-step: reason, then an explicit confirm screen. */
  var openPanelEl = null, panelTrigger = null;
  function panelFieldError(input, msg) {
    var panel = input.closest ? input.closest('[data-action-panel]') : null;
    var err = panel ? panel.querySelector('[data-error-for="' + input.name + '"]') : null;
    if (err) { err.textContent = msg || ''; err.hidden = !msg; }
    if (msg) input.setAttribute('aria-invalid', 'true');
    else input.removeAttribute('aria-invalid');
    return !msg;
  }
  function openActionPanel(id, trigger) {
    var panel = $(id);
    if (!panel) return;
    if (openPanelEl && openPanelEl !== panel) closeActionPanel(false);
    openPanelEl = panel;
    panelTrigger = trigger || document.activeElement;
    panel.classList.add('is-open');
    document.body.classList.add('sd-action-open');
    if (id === 'decline-panel') declineStep('reason');
    var head = panel.querySelector('h2');
    setTimeout(function () { if (head) head.focus({ preventScroll: true }); }, 60);
  }
  function closeActionPanel(returnFocus) {
    if (!openPanelEl) return;
    openPanelEl.classList.remove('is-open');
    document.body.classList.remove('sd-action-open');
    var trigger = panelTrigger;
    openPanelEl = null; panelTrigger = null;
    if (returnFocus !== false && trigger && trigger.focus) trigger.focus({ preventScroll: true });
  }
  function declineStep(step) {
    var reason = $('decline-step-reason'), confirm = $('decline-step-confirm');
    if (!reason || !confirm) return;
    reason.hidden = step !== 'reason';
    confirm.hidden = step !== 'confirm';
    if (step === 'confirm') {
      var choice = document.querySelector('#decline-panel input[name="decline_reason_choice"]:checked');
      var free = document.querySelector('#decline-panel textarea[name="decline_reason"]');
      var parts = [];
      if (choice && choice.value !== 'Other reason') parts.push(choice.value);
      if (free && free.value.trim()) parts.push(free.value.trim());
      var summary = $('decline-summary');
      if (summary) summary.textContent = parts.length
        ? 'Your reason: ' + parts.join(': ')
        : 'You have not given a reason. That is fine — the sender will still be told.';
      /* Never autofocus "Yes, decline": it sits where Continue was,
         so a double-tap or a stray Enter could decline before the
         confirm text is read. Focus Back, and keep Yes disabled
         briefly so the second tap of a double-tap lands harmlessly. */
      var btn = $('decline-confirm-btn'), backBtn = $('decline-back');
      if (btn) {
        btn.disabled = true;
        setTimeout(function () { btn.disabled = false; }, 600);
      }
      if (backBtn) setTimeout(function () { backBtn.focus({ preventScroll: true }); }, 60);
    }
  }
  (function actionSheetsInit() {
    if (!document.querySelector('[data-action-panel]')) return;
    document.body.classList.add('sd-js');
    function setVvh() {
      var h = window.visualViewport ? window.visualViewport.height : window.innerHeight;
      document.documentElement.style.setProperty('--sd-vvh', h + 'px');
    }
    setVvh();
    if (window.visualViewport) window.visualViewport.addEventListener('resize', setVvh);
    document.addEventListener('click', function (e) {
      var opener = e.target.closest ? e.target.closest('[data-open-panel]') : null;
      if (opener) {
        e.preventDefault();
        openActionPanel(opener.dataset.openPanel, opener);
        return;
      }
      var closer = e.target.closest ? e.target.closest('[data-close-panel]') : null;
      if (closer && openPanelEl && openPanelEl.contains(closer)) {
        e.preventDefault();
        closeActionPanel(true);
      }
    });
    document.addEventListener('keydown', function (e) {
      if (!openPanelEl) return;
      if (e.key === 'Escape') { e.preventDefault(); closeActionPanel(true); return; }
      if (e.key === 'Tab') trapTab(openPanelEl, e);
    });
    var cont = $('decline-continue'), back = $('decline-back');
    if (cont) cont.addEventListener('click', function () { declineStep('confirm'); });
    if (back) back.addEventListener('click', function () {
      declineStep('reason');
      var head = document.querySelector('#decline-panel h2');
      if (head) head.focus({ preventScroll: true });
    });
    /* Inline validation: plain words next to the field, focus moves
       to the first problem, nothing is sent until it is fixed. The
       server checks everything again either way. */
    var delegateForm = document.querySelector('#delegate-panel form');
    if (delegateForm) delegateForm.addEventListener('submit', function (e) {
      var name = delegateForm.querySelector('[name="delegate_name"]');
      var email = delegateForm.querySelector('[name="delegate_email"]');
      var okName = panelFieldError(name, name.value.trim() ? ''
        : 'Enter the new signer\'s full name.');
      var emailMsg = '';
      if (!email.value.trim()) emailMsg = 'Enter the new signer\'s email address.';
      else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.value.trim()))
        emailMsg = 'Enter a valid email address, like name@example.com.';
      else if (cfg.signerEmail
          && email.value.trim().toLowerCase() === String(cfg.signerEmail).toLowerCase())
        emailMsg = 'That is your own email address. Enter the new signer\'s email.';
      var okEmail = panelFieldError(email, emailMsg);
      if (!okName || !okEmail) {
        e.preventDefault();
        (okName ? email : name).focus();
        return;
      }
      lockSubmit(delegateForm, 'Assigning…');
    });
    var askForm = document.querySelector('#comments-panel form');
    if (askForm) askForm.addEventListener('submit', function (e) {
      var body = askForm.querySelector('[name="comment_body"]');
      if (!panelFieldError(body, body.value.trim() ? ''
          : 'Write your question first, then send it.')) {
        e.preventDefault(); body.focus(); return;
      }
      lockSubmit(askForm, 'Sending…');
    });
    var declineForm = document.querySelector('#decline-panel form');
    if (declineForm) declineForm.addEventListener('submit', function () {
      lockSubmit(declineForm, 'Declining…');
    });
    function lockSubmit(formEl, label) {
      var btn = formEl.querySelector('.sd-sheet-primary[type="submit"], button.sd-sheet-primary:not([type="button"])');
      if (btn) { btn.disabled = true; btn.textContent = label; }
      formEl.setAttribute('aria-busy', 'true');
    }
    /* A server error re-render (or the ask-question redirect) lands
       back in the same sheet, values kept, error in plain sight. */
    var serverError = document.querySelector('[data-action-panel][data-server-error]');
    if (serverError) openActionPanel(serverError.id, null);
    else if (/^#(comments|delegate|decline)-panel$/.test(location.hash)) {
      openActionPanel(location.hash.slice(1), null);
    }
  })();

  /* ---------- Round 5: fill on the document (section mode) ----------
     The signer asked to see the section and fill on top of it, like a
     live PDF in full screen. Full-screen zoomed page region centred
     on the field, surrounding labels visible. ONE editor only: the
     bottom editor holds the real control; an in-place marker at the
     exact field rect shows where the value lands, live as they type
     (round 5b: dual editors confused signers on dense rows).
     Next/Previous pan section to
     section. Round 6 (signer verdict on 6.1.8): fill on document
     is the DEFAULT for first-time phone signers — they see what
     they have to fill and keep filling on top of it. A remembered
     "Fill as form" choice is still respected; desktop, approver
     and read-first are unchanged. Next field keeps the keyboard
     open: one persistent proxy input is reused across text fields
     (value/type/inputmode swapped, never removed or blurred), nav
     taps act on pointerdown with preventDefault so focus is never
     stolen, and focus moves synchronously inside the tap. */
  var sectionOpen = false, sectionIdx = 0, sectionItems = null;
  var sectionZoom = 1, sectionTx = 0, sectionTy = 0, sectionPageW = 0, sectionPageH = 0;
  var sectionHome = null, sectionNode = null, sectionReturn = null, sectionRenderToken = 0;
  var sectionRenderTask = null, sectionPainted = false;
  var sectionProxy = null, sectionProxyItem = null, sectionSyncMarker = null;
  var fillMode = 'document', suppressSectionOnce = false;
  try {
    if (sessionStorage.getItem('sd-fill-mode') === 'form') fillMode = 'form';
  } catch (e) { /* private mode: document default still works */ }
  /* Section mode needs a placed spot for every field. Anything
     unplaced (or no fields at all) falls back to the grouped form,
     where every question is still reachable. */
  function sectionUsable() {
    if (viewerFailed || !items.length) return false;
    return items.every(function (item) {
      var f = item.fields[0];
      return f && isFinite(f.x) && isFinite(f.y) && f.page >= 1
        && isFinite(f.doc) && f.doc >= 0;
    });
  }
  function setFillMode(mode) {
    fillMode = mode;
    try { sessionStorage.setItem('sd-fill-mode', mode); } catch (e) {}
    if (phoneEls.fillBar) {
      $$('[data-fill-mode]', phoneEls.fillBar).forEach(function (b) {
        var on = b.dataset.fillMode === mode;
        b.classList.toggle('is-on', on);
        b.setAttribute('aria-pressed', on ? 'true' : 'false');
      });
    }
  }
  function buildSectionItems() {
    sectionItems = items.slice().sort(function (a, b) {
      var fa = a.fields[0], fb = b.fields[0];
      return (fa.doc - fb.doc) || (fa.page - fb.page) || (fa.y - fb.y) || (fa.x - fb.x);
    });
    return sectionItems;
  }
  /* Act on pointerdown, not click, for in-section navigation:
     preventDefault stops the tap stealing focus from the editor
     (which is what closed the iOS keyboard on Next), and the field
     change + focus() happen synchronously inside the tap gesture.
     The trailing click is swallowed; a click with no pointerdown
     (keyboard Enter/Space on the button, programmatic) still works. */
  function sectionTap(el, fn) {
    if (!el) return;
    var actedAt = 0;
    el.addEventListener('pointerdown', function (e) {
      if (el.disabled) return;
      e.preventDefault();
      actedAt = Date.now();
      fn();
    });
    el.addEventListener('mousedown', function (e) { e.preventDefault(); });
    el.addEventListener('click', function () {
      if (Date.now() - actedAt < 700) return;
      fn();
    });
  }
  /* Focus the current field's editor synchronously (call only from
     a tap/key handler so iOS keeps/opens the keyboard). Text fields
     reuse the already-focused proxy: focus() is then a no-op and
     the keyboard never cycles. Native controls (select, checkbox,
     radio, file, signature button) take focus instead and the
     keyboard closes, which is right for a picker or signature. */
  function sectionFocusEditor() {
    if (sectionProxyItem && sectionProxy && !sectionProxy.hidden) {
      sectionProxy.focus({ preventScroll: true });
      try {
        var n = sectionProxy.value.length;
        sectionProxy.setSelectionRange(n, n);
      } catch (e) { /* some input types have no selection API */ }
      return;
    }
    var native = $('section-native');
    var target = native ? native.querySelector(
      'select, input, button, textarea') : null;
    if (target && target.focus) target.focus({ preventScroll: true });
  }
  function sectionBuild() {
    if (phoneEls.section) return;
    var el = document.createElement('div');
    el.className = 'sd-section-fill';
    el.id = 'section-fill';
    el.hidden = true;
    el.setAttribute('role', 'dialog');
    el.setAttribute('aria-modal', 'true');
    el.setAttribute('aria-labelledby', 'section-title');
    el.innerHTML =
      '<div class="sd-section-head">'
      + '<button type="button" class="btn-secondary sd-section-close" id="section-close" aria-label="Close document view and go back to the form">Close</button>'
      + '<div class="sd-section-head-text"><h2 id="section-title" tabindex="-1"></h2>'
      + '<p id="section-progress" aria-live="polite"></p></div>'
      + '<div class="sd-section-zoom" role="group" aria-label="Zoom">'
      + '<button type="button" class="btn-secondary" id="section-zoom-out" aria-label="Zoom out">−</button>'
      + '<button type="button" class="btn-secondary" id="section-zoom-fit">Fit</button>'
      + '<button type="button" class="btn-secondary" id="section-zoom-in" aria-label="Zoom in">+</button>'
      + '</div></div>'
      + '<div class="sd-section-stage" id="section-stage">'
      + '<div class="sd-section-page" id="section-page">'
      + '<canvas id="section-canvas" aria-hidden="true"></canvas>'
      + '<div class="sd-section-markers" id="section-markers"></div>'
      + '<div class="sd-section-inplace" id="section-inplace" aria-hidden="true"></div>'
      + '</div>'
      + '<div class="sd-section-pan sd-section-pan-left" id="section-pan-left" aria-hidden="true"><span>‹</span></div>'
      + '<div class="sd-section-pan sd-section-pan-right" id="section-pan-right" aria-hidden="true"><span>›</span></div>'
      + '<div class="sd-section-loading" id="section-loading" role="status">'
      + '<p id="section-loading-text">Loading this section…</p>'
      + '<button type="button" class="btn-secondary" id="section-loading-form" hidden>Fill as form instead</button>'
      + '</div></div>'
      + '<div class="sd-section-editor">'
      + '<p class="sd-section-where muted" id="section-where"></p>'
      + '<div id="section-editor">'
      + '<p class="sd-section-editor-label" id="section-editor-label"></p>'
      + '<input id="section-proxy" type="text" autocomplete="off" enterkeyhint="next" hidden>'
      + '<div id="section-native"></div></div>'
      + '<p class="sd-phone-error" id="section-error" role="alert" hidden></p>'
      + '<div class="sd-section-nav">'
      + '<button type="button" class="btn-secondary" id="section-prev">Previous</button>'
      + '<button type="button" class="btn-secondary" id="section-done" aria-label="Done typing, hide the keyboard">Done</button>'
      + '<button type="button" id="section-next">Next field</button>'
      + '</div></div>';
    /* Inside the form: the real control moves into the section
       editor and must stay findable/submittable. */
    (form || document.body).appendChild(el);
    phoneEls.section = el;
    sectionProxy = $('section-proxy');
    /* Write-through: the proxy is the one persistent text editor;
       the real (named) control stays in its form row and receives
       every keystroke plus a bubbling input event, so date slashes,
       initials sync, conditional fields, draft saving and progress
       all behave exactly as typing in the form. Reformatting by
       those listeners (DD/MM/YYYY slashes) flows back to the proxy. */
    sectionProxy.addEventListener('input', function () {
      if (!sectionProxyItem) return;
      var c = controlFor(sectionProxyItem.fields[0]);
      if (!c) return;
      c.value = sectionProxy.value;
      c.dispatchEvent(new Event('input', { bubbles: true }));
      if (c.value !== sectionProxy.value) sectionProxy.value = c.value;
      if (sectionSyncMarker) sectionSyncMarker();
      sectionSyncNextLabel();
      sectionError(''); /* typing again clears a stale error */
    });
    sectionProxy.addEventListener('change', function () {
      if (!sectionProxyItem) return;
      var c = controlFor(sectionProxyItem.fields[0]);
      if (c) c.dispatchEvent(new Event('change', { bubbles: true }));
    });
    /* Keyboard Go/Enter = next field, same as the Next button.
       On the last field it finishes: Review when complete, else
       straight to the first missing required field. Never the form. */
    sectionProxy.addEventListener('keydown', function (e) {
      if (e.key !== 'Enter') return;
      e.preventDefault();
      if (sectionIdx >= sectionItems.length - 1) sectionFinish();
      else sectionGo(sectionIdx + 1, true);
    });
    $('section-close').addEventListener('click', function () { closeSection(); });
    $('section-done').addEventListener('click', function () { sectionDone(); });
    sectionTap($('section-prev'), function () { sectionGo(sectionIdx - 1, true); });
    sectionTap($('section-next'), function () {
      if (sectionIdx >= sectionItems.length - 1) sectionFinish();
      else sectionGo(sectionIdx + 1, true);
    });
    sectionTap($('section-zoom-in'), function () { sectionSetZoom(sectionZoom * 1.3); });
    sectionTap($('section-zoom-out'), function () { sectionSetZoom(sectionZoom / 1.3); });
    sectionTap($('section-zoom-fit'), function () {
      /* Fit = whole page width on screen. */
      sectionSetZoom(sectionStageSize().w / sectionBaseWidth());
    });
    /* Keyboard opening/closing shrinks the stage: re-centre the
       current field so it stays in view above the editor. */
    if (window.visualViewport) {
      window.visualViewport.addEventListener('resize', function () {
        if (!sectionOpen) return;
        requestAnimationFrame(function () {
          if (sectionOpen) sectionCentreOnField(false);
        });
      });
    }
    $('section-loading-form').addEventListener('click', function () {
      setFillMode('form'); closeSection();
    });
    document.addEventListener('keydown', function (e) {
      if (!sectionOpen) return;
      if (e.key === 'Escape' && (!modal || modal.hidden)) { e.preventDefault(); closeSection(); }
      else if (e.key === 'Tab') {
        /* Signature modal sits above section mode; trap in whichever
           is on top so focus never reaches the covered page. */
        trapTab(modal && !modal.hidden ? modal : el, e);
      }
    });
    /* Pan by dragging the page; pinch to zoom. Buttons do the same,
       so gestures are never the only route. */
    var stage = $('section-stage'), pointers = {}, pinchDist = 0, dragStart = null;
    stage.addEventListener('pointerdown', function (e) {
      if (e.target.closest('input, select, textarea, button, label')) return;
      pointers[e.pointerId] = { x: e.clientX, y: e.clientY };
      if (Object.keys(pointers).length === 2) {
        var pts = Object.values(pointers);
        pinchDist = Math.hypot(pts[0].x - pts[1].x, pts[0].y - pts[1].y);
        dragStart = null;
      } else {
        dragStart = { x: e.clientX, y: e.clientY, tx: sectionTx, ty: sectionTy };
      }
      stage.setPointerCapture(e.pointerId);
    });
    stage.addEventListener('pointermove', function (e) {
      if (!pointers[e.pointerId]) return;
      pointers[e.pointerId] = { x: e.clientX, y: e.clientY };
      var pts = Object.values(pointers);
      if (pts.length === 2 && pinchDist) {
        var d = Math.hypot(pts[0].x - pts[1].x, pts[0].y - pts[1].y);
        sectionSetZoom(sectionZoom * (d / pinchDist), true);
        pinchDist = d;
      } else if (dragStart) {
        sectionTx = dragStart.tx + (e.clientX - dragStart.x);
        sectionTy = dragStart.ty + (e.clientY - dragStart.y);
        sectionApplyTransform(false);
      }
    });
    function endPointer(e) {
      delete pointers[e.pointerId];
      if (!Object.keys(pointers).length) { dragStart = null; pinchDist = 0; }
    }
    stage.addEventListener('pointerup', endPointer);
    stage.addEventListener('pointercancel', endPointer);
  }
  function sectionStageSize() {
    var stage = $('section-stage');
    return { w: stage ? stage.clientWidth : window.innerWidth,
             h: stage ? stage.clientHeight : window.innerHeight * 0.55 };
  }
  function sectionBaseWidth() {
    /* Readable section scale: page about 1.75x stage width, so dense
       9pt labels land near 10-11px with the label column in view;
       pan/pinch/zoom go closer. Narrower documents simply fit. */
    return Math.round(sectionStageSize().w * 1.75);
  }
  function sectionApplyTransform(animate) {
    var page = $('section-page'), stage = sectionStageSize();
    if (!page) return;
    sectionTx = sectionPageW <= stage.w
      ? (stage.w - sectionPageW) / 2
      : Math.min(0, Math.max(stage.w - sectionPageW, sectionTx));
    sectionTy = sectionPageH <= stage.h
      ? (stage.h - sectionPageH) / 2
      : Math.min(0, Math.max(stage.h - sectionPageH, sectionTy));
    page.style.transition = animate
      && !window.matchMedia('(prefers-reduced-motion: reduce)').matches
      ? 'transform 340ms cubic-bezier(.22,1,.36,1)' : 'none';
    page.style.transform = 'translate(' + Math.round(sectionTx) + 'px,'
      + Math.round(sectionTy) + 'px)';
    var pl = $('section-pan-left'), pr = $('section-pan-right');
    if (pl) pl.classList.toggle('is-on', sectionTx < -40);
    if (pr) pr.classList.toggle('is-on',
      sectionPageW + sectionTx > stage.w + 8);
  }
  function sectionCentreOnField(animate) {
    var item = sectionItems[sectionIdx], f = item.fields[0], stage = sectionStageSize();
    var cy = (f.y + (f.h || 2.4) / 2) / 100 * sectionPageH;
    /* Keep the printed label column in view: pan only as far as the
       field start needs, never centring the field and cutting every
       label off the left edge (dense forms). Pan/zoom go further. */
    sectionTx = 4 - Math.max(0, f.x - 36) / 100 * sectionPageW;
    if (sectionPageW <= stage.w) sectionTx = (stage.w - sectionPageW) / 2;
    /* Field a little above centre: keyboard + editor sit below. */
    sectionTy = stage.h * 0.42 - cy;
    sectionApplyTransform(animate);
  }
  function sectionSetZoom(z, keepCentre) {
    sectionZoom = Math.min(3.2, Math.max(0.45, z));
    sectionLayoutPage();
    if (keepCentre) sectionApplyTransform(false);
    else sectionCentreOnField(true);
    sectionRenderCanvas();
  }
  function sectionLayoutPage() {
    var item = sectionItems[sectionIdx], f = item.fields[0];
    var pg = pages.filter(function (p) {
      return p.docIndex === f.doc && p.pageNum === f.page;
    })[0];
    var ratio = pg ? pg.heightPt / pg.widthPt : 842 / 595;
    sectionPageW = Math.round(sectionBaseWidth() * sectionZoom);
    sectionPageH = Math.round(sectionPageW * ratio);
    var page = $('section-page');
    page.style.width = sectionPageW + 'px';
    page.style.height = sectionPageH + 'px';
  }
  function sectionLoadingState(state) {
    var loading = $('section-loading'), text = $('section-loading-text');
    var btn = $('section-loading-form');
    if (!loading || !text) return;
    if (state === 'hide') { loading.hidden = true; return; }
    loading.hidden = false;
    if (state === 'error') {
      text.textContent = 'This section could not be shown. '
        + 'You can still fill everything in as a form.';
      if (btn) btn.hidden = false;
    } else {
      text.textContent = 'Loading this section…';
      if (btn) btn.hidden = true;
    }
  }
  function sectionRenderCanvas() {
    var item = sectionItems[sectionIdx], f = item.fields[0];
    var pg = pages.filter(function (p) {
      return p.docIndex === f.doc && p.pageNum === f.page;
    })[0];
    if (!pg || !pg.pdfPage) { sectionLoadingState('loading'); return; }
    var token = ++sectionRenderToken;
    /* Cancel any in-flight render: PDF.js errors when two renders
       share one canvas, and a stale failure must never paint an
       error banner over a page that rendered fine (round 5b). */
    if (sectionRenderTask && sectionRenderTask.cancel) {
      try { sectionRenderTask.cancel(); } catch (e) {}
    }
    var canvas = $('section-canvas');
    var dpr = Math.min(2, window.devicePixelRatio || 1);
    var scale = sectionPageW / pg.widthPt * dpr;
    var viewport = pg.pdfPage.getViewport({ scale: scale });
    var cap = 2600 / Math.max(viewport.width, viewport.height);
    if (cap < 1) viewport = pg.pdfPage.getViewport({ scale: scale * cap });
    canvas.width = Math.floor(viewport.width);
    canvas.height = Math.floor(viewport.height);
    canvas.style.width = '100%';
    canvas.style.height = '100%';
    sectionRenderTask = pg.pdfPage.render(
      { canvasContext: canvas.getContext('2d'), viewport: viewport });
    sectionRenderTask.promise.then(function () {
      if (token !== sectionRenderToken) return;
      sectionPainted = true;
      sectionLoadingState('hide');
    }).catch(function () {
      if (token !== sectionRenderToken) return; /* stale/cancelled */
      if (!sectionPainted) sectionLoadingState('error');
      else sectionLoadingState('hide');
    });
  }
  function sectionRestoreNode() {
    if (sectionNode && sectionHome) {
      if (sectionHome.next) sectionHome.parent.insertBefore(sectionNode, sectionHome.next);
      else sectionHome.parent.appendChild(sectionNode);
    }
    sectionNode = null; sectionHome = null;
  }
  function sectionError(msg) {
    var err = $('section-error');
    if (err) { err.textContent = msg || ''; err.hidden = !msg; }
  }
  function sectionValidToLeave() {
    var item = sectionItems[sectionIdx];
    if (!item || item.type === 'signature') return true;
    var c = controlFor(item.fields[0]);
    if (c && c.dataset && c.dataset.auDate && c.value.trim() && !validDateValue(c.value)) {
      sectionError('Enter the date as DD/MM/YYYY, for example 15/12/2026.');
      return false;
    }
    sectionError('');
    return true;
  }
  function sectionMarkers(item) {
    var host = $('section-markers');
    host.innerHTML = '';
    var f0 = item.fields[0];
    cfg.fields.filter(function (f) {
      return f.own && f.doc === f0.doc && f.page === f0.page
        && item.fields.indexOf(f) < 0;
    }).forEach(function (f) {
      var m = document.createElement('button');
      m.type = 'button';
      m.className = 'sd-section-marker';
      m.style.left = f.x + '%'; m.style.top = f.y + '%';
      m.style.width = (f.w || 24) + '%'; m.style.height = (f.h || 2.4) + '%';
      m.setAttribute('aria-label', 'Go to ' + f.displayLabel);
      var other = itemByFieldId[f.id];
      var v = other ? itemValueText(other) : '';
      if (f.type === 'signature' && adopted) v = 'Signed';
      m.textContent = v;
      m.classList.toggle('is-done', !!(other && itemDone(other)));
      sectionTap(m, function () {
        var idx = sectionItems.indexOf(other);
        if (idx >= 0) sectionGo(idx, true);
      });
      host.appendChild(m);
    });
  }
  function sectionEditorFor(item) {
    sectionRestoreNode();
    var host = $('section-editor'), inplace = $('section-inplace');
    var native = $('section-native'), label = $('section-editor-label');
    native.innerHTML = ''; inplace.innerHTML = '';
    host.oninput = null; host.onchange = null;
    sectionProxyItem = null;
    var f = item.fields[0];
    /* In-place marker ONLY (not an editor): exact field rect, brand
       outline, live value text so the signer sees where their answer
       lands while typing in the single bottom editor. It never
       covers neighbouring label rows. */
    inplace.style.left = f.x + '%';
    inplace.style.top = f.y + '%';
    inplace.style.width = (f.w || 24) + '%';
    inplace.style.height = (f.h || 2.4) + '%';
    var marker = document.createElement('div');
    marker.className = 'sd-section-current';
    inplace.appendChild(marker);
    function syncMarker() {
      if (item.type === 'signature') {
        marker.innerHTML = '';
        if (adopted) marker.appendChild(signaturePreviewNode());
        else marker.textContent = 'Sign here';
      } else {
        marker.textContent = itemValueText(item);
      }
      marker.classList.toggle('is-empty', !marker.textContent && !adopted);
    }
    sectionSyncMarker = syncMarker;
    label.textContent = item.type === 'signature' ? ''
      : item.label + (item.required ? ' *' : ' (optional)');
    label.hidden = item.type === 'signature';
    if (item.type === 'signature') {
      sectionProxy.hidden = true;
      syncMarker();
      var note = document.createElement('p');
      note.className = 'muted';
      note.textContent = adopted
        ? 'Your signature is on the document, shown in the box above.'
        : 'Add your signature and it will appear in the box on the document.';
      native.appendChild(note);
      var sigBtn = document.createElement('button');
      sigBtn.type = 'button';
      sigBtn.className = 'sd-section-sig-btn';
      sigBtn.textContent = adopted ? 'Change signature' : 'Add signature';
      sigBtn.addEventListener('click', function () {
        currentIdx = items.indexOf(item);
        openModal();
      });
      native.appendChild(sigBtn);
      return;
    }
    var control = controlFor(f);
    /* Text-like fields use the persistent proxy input: the SAME
       element across fields, so moving Next never blurs and the
       keyboard stays open. Only its value/type/inputmode change. */
    var proxyOk = control && control.tagName === 'INPUT' && !control.readOnly
      && ['text', 'email', 'tel'].indexOf(control.type) >= 0;
    if (proxyOk) {
      sectionProxyItem = item;
      sectionProxy.hidden = false;
      sectionProxy.type = control.type;
      ['inputmode', 'autocomplete', 'placeholder', 'maxlength',
       'autocapitalize', 'pattern', 'title'].forEach(function (attr) {
        var v = control.getAttribute(attr);
        if (v === null) sectionProxy.removeAttribute(attr);
        else sectionProxy.setAttribute(attr, v);
      });
      sectionProxy.setAttribute('aria-label',
        item.label + (item.required ? ' (required)' : ' (optional)'));
      sectionProxy.setAttribute('enterkeyhint',
        sectionIdx >= sectionItems.length - 1 ? 'done' : 'next');
      sectionProxy.value = control.value;
      syncMarker();
      if (item.type === 'initials') {
        var draw = document.createElement('button');
        draw.type = 'button';
        draw.className = 'btn-secondary sd-section-draw-initials';
        draw.textContent = 'Draw initials instead';
        draw.addEventListener('click', function () {
          currentIdx = items.indexOf(item);
          openModal();
        });
        native.appendChild(draw);
      }
      return;
    }
    /* Select / checkbox / radio / file / calculated: the real
       native control moves into the bottom editor (one editor,
       native picker/tick behaviour), and moves back after. */
    sectionProxy.hidden = true;
    var node = phoneControlNode(f);
    if (!node) {
      var p = document.createElement('p');
      p.className = 'muted';
      p.textContent = 'Fill this in using Fill as form.';
      native.appendChild(p);
      syncMarker();
      return;
    }
    sectionNode = node;
    sectionHome = { parent: node.parentNode, next: node.nextSibling };
    native.appendChild(node);
    syncMarker();
    /* Assign, never addEventListener: the host survives across
       fields, so listeners would stack one closure per field shown. */
    host.oninput = function () { syncMarker(); sectionError(''); };
    host.onchange = function (e) {
      syncMarker();
      sectionSyncNextLabel();
      /* Choosing from a list (dropdown/radio) completes the field:
         move straight to the next one, focus in the same gesture.
         Checkbox/date/text never auto-advance: the signer may be
         correcting, and Next is one tap. */
      var t = e && e.target;
      if (t && (t.tagName === 'SELECT'
          || (t.type === 'radio' && t.checked)) && t.value) {
        if (sectionIdx >= sectionItems.length - 1) sectionFinish();
        else sectionGo(sectionIdx + 1, true);
      }
    };
  }
  function sectionShow(animate) {
    var item = sectionItems[sectionIdx], f = item.fields[0];
    currentIdx = items.indexOf(item);
    $('section-title').textContent = item.label
      + (item.required ? '' : ' (optional)');
    $('section-progress').textContent = (sectionIdx + 1)
      + ' of ' + sectionItems.length + ' · Page ' + f.page;
    $('section-where').textContent = phoneGroupLabel(f)
      + (item.required ? ' · Required' : ' · Optional — you can leave it blank');
    $('section-prev').disabled = sectionIdx === 0;
    sectionSyncNextLabel();
    sectionError('');
    sectionLayoutPage();
    sectionMarkers(item);
    sectionEditorFor(item);
    sectionCentreOnField(animate);
    sectionRenderCanvas();
    updateProgress();
  }
  function sectionGo(idx, focusEditor) {
    if (idx < 0 || idx >= sectionItems.length) return;
    if (idx !== sectionIdx && !sectionValidToLeave()) {
      /* Staying put (bad date): keep focus/keyboard where they are. */
      if (focusEditor) sectionFocusEditor();
      return;
    }
    sectionIdx = idx;
    sectionShow(true);
    /* Synchronous, inside the tap/key gesture: this is what keeps
       the iOS keyboard open across fields. */
    if (focusEditor) sectionFocusEditor();
  }
  function openSection(item, fromView) {
    if (!phoneMode || approver || readOnly || !sectionUsable()) {
      if (item) phoneOpenSheet(item);
      return false;
    }
    sectionBuild();
    buildSectionItems();
    if (!sectionItems.length) return false;
    started = true;
    setFillMode('document');
    if (!sectionOpen) {
      sectionReturn = { view: fromView || phoneView, scrollY: window.scrollY,
        trigger: document.activeElement };
    }
    var idx = item ? sectionItems.indexOf(item) : -1;
    if (idx < 0) {
      idx = sectionItems.findIndex(function (i) { return i.required && !itemDone(i); });
      if (idx < 0) idx = 0;
    }
    sectionIdx = idx;
    sectionZoom = 1;
    ensureViewer();
    phoneEls.section.hidden = false;
    sectionOpen = true;
    document.body.classList.add('sd-section-open');
    /* Viewer may still be loading (lazy PDF.js): show the editor
       straight away, canvas paints when the page arrives. */
    sectionShow(false);
    var tries = 0;
    (function waitPage() {
      var f = sectionItems[sectionIdx].fields[0];
      var ready = pages.some(function (p) {
        return p.docIndex === f.doc && p.pageNum === f.page && p.pdfPage;
      });
      if (ready) { sectionLayoutPage(); sectionCentreOnField(false); sectionRenderCanvas(); return; }
      if (sectionOpen && ++tries < 60) setTimeout(waitPage, 250);
    })();
    /* Text field: focus the editor synchronously in the opening tap
       so the signer can type straight away (and the keyboard is up
       before the first Next). Signature/list fields keep the old
       title focus: no surprise picker or keyboard. */
    if (sectionProxyItem) sectionFocusEditor();
    else {
      var head = $('section-title');
      if (head) setTimeout(function () { head.focus({ preventScroll: true }); }, 60);
    }
    return true;
  }
  /* Last-field Next label: Review once every required field is
     done; before that it still says Review but tapping routes to
     the first missing field (sectionFinish), so the signer is
     never dumped back to the form list to hunt for gaps. */
  function sectionSyncNextLabel() {
    var next = $('section-next');
    if (!next || !sectionItems.length) return;
    next.disabled = false;
    next.textContent = sectionIdx >= sectionItems.length - 1
      ? 'Review' : 'Next field';
  }
  /* Done = done typing: hide the keyboard, stay on the document,
     same field/page/zoom, answers kept. Close (top) is the exit
     back to the form. Tapping the editor or a field refocuses. */
  function sectionDone() {
    if (!sectionOpen) return;
    var ae = document.activeElement;
    if (ae && ae.blur && phoneEls.section.contains(ae)) ae.blur();
    var head = $('section-title');
    if (head) head.focus({ preventScroll: true });
    requestAnimationFrame(function () {
      if (sectionOpen) sectionCentreOnField(false);
    });
  }
  /* Finish from the last field (Next / keyboard Go / dropdown
     choice): Review when complete, else the first missing
     required field with a plain note. Never the form view. */
  function sectionFinish() {
    if (!sectionOpen) return;
    if (!sectionValidToLeave()) { sectionFocusEditor(); return; }
    var missingIdx = sectionItems.findIndex(function (i) {
      return i.required && !itemDone(i);
    });
    if (missingIdx >= 0) {
      if (missingIdx === sectionIdx) {
        attempted = true;
        sectionError('Please fill in ' + sectionItems[sectionIdx].label
          + ' before you review.');
        sectionFocusEditor();
        updateProgress();
        return;
      }
      sectionGo(missingIdx, true);
      sectionError('Some required fields are still empty. '
        + 'This one needs filling in first.');
      return;
    }
    closeSection(true);
    enterReview();
  }
  function closeSection(skipReturn) {
    if (!sectionOpen) return;
    if (!sectionValidToLeave()) return;
    sectionRestoreNode();
    sectionProxyItem = null;
    if (sectionProxy && document.activeElement === sectionProxy) sectionProxy.blur();
    sectionOpen = false;
    phoneEls.section.hidden = true;
    document.body.classList.remove('sd-section-open');
    updateProgress();
    if (skipReturn) { sectionReturn = null; return; }
    if (sectionReturn) {
      phoneSetView(sectionReturn.view === 'doc' ? 'doc' : 'form');
      window.scrollTo({ top: sectionReturn.scrollY });
      if (sectionReturn.trigger && sectionReturn.trigger.focus) {
        sectionReturn.trigger.focus({ preventScroll: true });
      }
      sectionReturn = null;
    }
  }
  function phoneBuildFillBar() {
    var fb = $('fallback-panel');
    if (!fb || phoneEls.fillBar) return;
    var bar = document.createElement('div');
    bar.className = 'sd-fill-mode-bar';
    bar.id = 'fill-mode-bar';
    bar.innerHTML = '<p class="sd-fill-mode-label">How do you want to fill this in?</p>'
      + '<div class="sd-fill-mode-btns" role="group" aria-label="Fill on the document or as a form">'
      + '<button type="button" data-fill-mode="document" id="fill-on-doc-btn">Fill on document</button>'
      + '<button type="button" data-fill-mode="form">Fill as form</button>'
      + '</div><p class="muted sd-fill-mode-hint">On the document shows each section '
      + 'full screen, so you can read it and fill on top of it. '
      + 'Fill as form shows every question in one list.</p>';
    var note = $('fallback-note');
    if (note && note.parentNode) note.parentNode.insertBefore(bar, note.nextSibling);
    else fb.insertBefore(bar, fb.firstChild);
    phoneEls.fillBar = bar;
    bar.querySelector('[data-fill-mode="form"]').addEventListener('click', function () {
      setFillMode('form');
    });
    bar.querySelector('[data-fill-mode="document"]').addEventListener('click', function () {
      openSection(null, 'form');
    });
    setFillMode(fillMode);
    /* Preview hint: tapping a field there opens the same section. */
    var viewer = $('doc-viewer');
    if (viewer && viewer.parentNode && !phoneEls.docHint) {
      var hint = document.createElement('p');
      hint.className = 'sd-doc-hint muted';
      hint.id = 'doc-hint';
      hint.textContent = 'Tap any field to fill it in on the document, full screen.';
      viewer.parentNode.insertBefore(hint, viewer);
      phoneEls.docHint = hint;
    }
  }

  function phoneOverlayValue(f) {
    var item = phoneItemForField(f);
    if (!item) return '';
    if (f.type === 'signature') return adopted ? 'Signed' : 'Sign here';
    if (f.type === 'initials') return itemDone(item) ? itemValueText(item) : 'Initials';
    var v = itemValueText(item);
    if (v !== '') return v;
    /* Empty fields show no label box on the document: a hairline
       marks the spot, the form view carries the words. */
    return '';
  }

  function phoneRefresh() {
    if (!phoneMode) return;
    var required = items.filter(function (i) { return i.required; });
    var done = required.filter(function (i) { return itemDone(i); }).length;
    if (phoneEls.count) {
      phoneEls.count.textContent = required.length
        ? done + ' of ' + required.length + ' done'
        : 'No required fields';
    }
    /* Document markers show the current answer, so the document
       view reads as filled-in, not as tiny empty pills. */
    items.forEach(function (item) {
      item.fields.forEach(function (f) {
        var ov = overlayFor(f.id);
        if (ov && f.type !== 'signature') {
          var val = ov.querySelector('.sd-overlay-value');
          if (val) val.textContent = phoneOverlayValue(f);
          ov.classList.toggle('is-empty', !itemDone(item));
          ov.classList.toggle('is-optional', !item.required);
          ov.setAttribute('aria-label', item.label
            + (item.required ? ' (required)' : ' (optional)')
            + (itemDone(item) ? ', done' : ', not done yet'));
        }
        var row = document.getElementById('field-' + f.id);
        if (row) {
          row.classList.toggle('is-done', itemDone(item));
          row.classList.toggle('is-missed', attempted && item.required && !itemDone(item));
          var err = document.getElementById('phone-error-' + f.id);
          if (err) {
            var c = controlFor(f);
            var badDate = c && c.dataset && c.dataset.auDate && c.value.trim() && !validDateValue(c.value);
            var show = badDate || (attempted && item.required && !itemDone(item));
            err.hidden = !show;
            err.textContent = badDate
              ? 'Enter the date as DD/MM/YYYY, for example 15/12/2026.'
              : 'Please fill in ' + item.label + '.';
          }
        }
      });
    });
    var sigPreview = $('phone-sig-preview'), sigBtn = $('phone-sig-btn');
    if (sigPreview && sigBtn) {
      var sigItem = items.filter(function (i) { return i.type === 'signature'; })[0];
      if (sigItem && itemDone(sigItem)) {
        sigPreview.innerHTML = '';
        sigPreview.appendChild(signaturePreviewNode());
        sigBtn.textContent = 'Change signature';
      } else {
        sigPreview.textContent = 'Not added yet';
        sigBtn.textContent = 'Add your signature';
      }
    }
  }

  function phoneGoToItem(idx) {
    var item = items[idx];
    if (!item) return;
    currentIdx = idx;
    started = true;
    if (fillMode === 'document' && sectionUsable() && !suppressSectionOnce) {
      openSection(item, 'form'); return;
    }
    suppressSectionOnce = false;
    if (item.type === 'signature'
        || (item.type === 'initials' && items.some(function (i) { return i.type === 'signature'; }) && !adopted)) {
      phoneSetView('form');
      openModal();
      updateProgress();
      return;
    }
    phoneSetView('form');
    var row = document.getElementById('field-' + item.fields[0].id);
    if (row) row.scrollIntoView({ behavior: 'smooth', block: 'center' });
    setTimeout(function () {
      var c = controlFor(item.fields[0]);
      if (c && c.focus) c.focus({ preventScroll: true });
    }, 380);
    updateProgress();
  }

  function restoreControlsToRows() {
    cfg.fields.forEach(function (f) {
      if (!f.own || f.type === 'signature') return;
      var row = document.getElementById('field-' + f.id);
      var c = controlFor(f);
      if (!row || !c || row.contains(c)) return;
      var node = c;
      if (c.closest) {
        var wrap = c.closest('fieldset, label.check');
        if (wrap && !row.contains(wrap)) node = wrap;
      }
      row.appendChild(node);
    });
  }
  function setOverlayMarkerMode(on) {
    $$('.sd-field-overlay').forEach(function (ov) {
      if (!ov.querySelector('.sd-phone-marker-value')) return;
      if (on) { ov.tabIndex = 0; ov.setAttribute('role', 'button'); }
      else { ov.removeAttribute('tabindex'); ov.removeAttribute('role'); }
    });
  }
  function enterPhoneMode() {
    phoneMode = true;
    restoreControlsToRows();
    if (!phoneBuilt) { phoneInit(); if (started && !reviewMode) phoneSetView('form'); return; }
    document.body.classList.add('sd-phone');
    setOverlayMarkerMode(true);
    phoneSetView(reviewMode ? phoneView : (started ? 'form' : 'start'));
    phoneRefresh();
    updateProgress();
  }
  function leavePhoneMode() {
    if (sectionOpen) closeSection();
    if (phoneSheetItem) phoneCloseSheet(false);
    phoneMode = false;
    document.body.classList.remove('sd-phone', 'sd-phone-start',
      'sd-phone-form', 'sd-phone-doc', 'sd-phone-sheet-open');
    setOverlayMarkerMode(false);
    if (phoneEls.toggle) phoneEls.toggle.hidden = true;
    var viewer = $('doc-viewer'), fb = $('fallback-panel');
    ensureViewer();
    if (viewerMode && !viewerFailed) {
      moveControlsIntoOverlays();
      if (fb) fb.hidden = true;
      if (viewer) viewer.hidden = false;
    } else if (fb) {
      fb.hidden = false;
    }
    if (pages.length) requestAnimationFrame(function () { layoutPages(); fitOverlayText(); });
    updateProgress();
  }
  function approverPhoneSync() {
    if (!approver) return;
    var on = !!(phoneMq && phoneMq.matches);
    document.body.classList.toggle('sd-phone-approver', on);
    if (on) ensureViewer();
  }
  function phoneInit() {
    if (!phoneMode) return;
    phoneBuilt = true;
    document.body.classList.add('sd-phone');
    phoneBuildToggle();
    phoneBuildRead();
    phoneBuildForm();
    phoneBuildSheet();
    /* Draw first on a phone: a finger signature is the natural
       action; Type and Upload stay one tap away. A typed signature
       already entered (server re-render) is never overridden. */
    if (sourceEl && sourceEl.value === 'typed' && !adopted
        && !(sigText && sigText.value.trim())) {
      setTab('drawn');
    }
    if (initialsDrawToggle && cfg.fields.some(function (f) {
      return f.own && f.type === 'initials';
    }) && !initialsDrawnDirty) {
      initialsDrawToggle.checked = true;
      var iw = $('initials-draw-wrap');
      if (iw) iw.hidden = false;
    }
    /* Plain words for the two commitment buttons on phone. */
    var adopt = $('sig-adopt');
    if (adopt) adopt.textContent = 'Use this signature';
    var modalTitle = $('sig-modal-title');
    if (modalTitle) modalTitle.textContent = 'Your signature';
    var submitLabel = $('sign-submit-label');
    if (submitLabel) submitLabel.textContent = 'I agree & submit';
    var welcome = $('sign-welcome');
    if (welcome) {
      var hint = document.createElement('p');
      hint.className = 'sd-phone-start-hint';
      hint.textContent = 'One screen at a time. Read the document first, then fill in, review and sign.';
      welcome.appendChild(hint);
    }
    /* A server error re-render or a received phone signature should
       land in the form, not back on the start card. */
    var hasBanner = !!$('sign-banner')
      || !!document.querySelector('.sd-banner-success');
    phoneSetView(hasBanner ? 'form' : 'start');
    if (hasBanner) started = true;
    /* Keep the sheet and sticky bar clear of the on-screen keyboard. */
    function setViewportVar() {
      var h = window.visualViewport ? window.visualViewport.height : window.innerHeight;
      document.documentElement.style.setProperty('--sd-vvh', h + 'px');
    }
    setViewportVar();
    if (window.visualViewport) window.visualViewport.addEventListener('resize', function () {
      setViewportVar();
      var ae = document.activeElement;
      if (ae && /INPUT|SELECT|TEXTAREA/.test(ae.tagName)
          && !ae.closest('#phone-sheet, #sig-modal, #section-fill')) {
        setTimeout(function () {
          ae.scrollIntoView({ block: 'center', behavior: 'smooth' });
        }, 60);
      }
    });
    window.addEventListener('orientationchange', function () {
      setTimeout(function () { setViewportVar(); if (pages.length) layoutPages(); }, 250);
    });
    var reviewCopy = document.querySelector('#review-panel p');
    if (reviewCopy) reviewCopy.innerHTML = 'Check your answers first, then the completed document below. '
      + 'Nothing is signed until you choose <strong>I agree &amp; submit</strong>.';
    phoneRefresh();
  }

  /* ---------- init ---------- */
  if (!approver && form) {
    if (guidedBtn) guidedBtn.hidden = false;
    var submit = $('sign-submit');
    if (submit) submit.hidden = true;
    var review = $('review-panel');
    if (review) review.hidden = true;
    syncPreviews();
  }
  /* Draft answers survive refresh, session timeout and a flat
     battery: field values only (never files, signature images or
     consent), keyed by a hash of the signing link, cleared on
     submit and after 7 days. Same-device resume, DocuSign-style. */
  var draftKey = null;
  (function draftInit() {
    if (!form || approver || readOnly) return;
    try {
      var token = new URLSearchParams(location.search).get('token') || '';
      if (!token) return;
      var h = 0;
      for (var i = 0; i < token.length; i++) h = ((h << 5) - h + token.charCodeAt(i)) | 0;
      draftKey = 'sd-draft-' + (h >>> 0).toString(36);
      var raw = localStorage.getItem(draftKey);
      if (raw) {
        var draft = JSON.parse(raw);
        if (draft && draft.at && Date.now() - draft.at < 7 * 864e5 && draft.values) {
          var restored = 0;
          Object.keys(draft.values).forEach(function (name) {
            var els = form.querySelectorAll('[name="' + name + '"]');
            els.forEach(function (el) {
              if (el.type === 'checkbox' || el.type === 'radio') {
                el.checked = draft.values[name] === el.value
                  || draft.values[name] === true;
              } else if (!el.value) { el.value = draft.values[name]; }
              restored++;
            });
          });
          if (restored) {
            started = true;
            var host = $('sign-progress');
            if (host && host.parentNode) {
              var note = document.createElement('div');
              note.className = 'sd-banner sd-banner-success';
              note.setAttribute('role', 'status');
              note.textContent = 'Welcome back. Your answers from last time are filled in.';
              host.parentNode.insertBefore(note, host);
            }
          }
        } else { localStorage.removeItem(draftKey); }
      }
      var saveTimer = null;
      form.addEventListener('input', function () {
        clearTimeout(saveTimer);
        saveTimer = setTimeout(function () {
          try {
            var values = {};
            $$('#signform [name^="field_"]', form).forEach(function (el) {
              if (el.type === 'file') return;
              if (el.type === 'checkbox') values[el.name] = el.checked ? el.value : '';
              else if (el.type === 'radio') { if (el.checked) values[el.name] = el.value; }
              else if (el.value) values[el.name] = el.value;
            });
            localStorage.setItem(draftKey,
              JSON.stringify({ at: Date.now(), values: values }));
          } catch (e) { /* storage full/blocked: signing still works */ }
        }, 400);
      });
    } catch (e) { draftKey = null; }
  })();
  /* Offline: say so plainly, keep every answer, recover quietly. */
  (function offlineWatch() {
    if (!form || approver) return;
    var bar = document.createElement('div');
    bar.className = 'sd-banner sd-banner-error';
    bar.setAttribute('role', 'alert');
    bar.hidden = true;
    bar.textContent = 'You are offline. Your answers are saved on this device. '
      + 'Reconnect before you submit.';
    var anchor = $('sign-progress');
    if (anchor && anchor.parentNode) anchor.parentNode.insertBefore(bar, anchor);
    function sync() { bar.hidden = navigator.onLine !== false; }
    window.addEventListener('offline', sync);
    window.addEventListener('online', sync);
    sync();
  })();
  phoneInit();
  approverPhoneSync();
  if (phoneMq) {
    var onMqChange = function () {
      approverPhoneSync();
      if (approver || readOnly || !form) return;
      if (phoneMq.matches && !phoneMode) enterPhoneMode();
      else if (!phoneMq.matches && phoneMode) leavePhoneMode();
    };
    if (phoneMq.addEventListener) phoneMq.addEventListener('change', onMqChange);
    else if (phoneMq.addListener) phoneMq.addListener(onMqChange);
  }
  updateProgress();
  /* Phone signers start on the form, so PDF.js (the heaviest asset)
     loads only when they first open Document or Review. Desktop and
     approvers see the document first, so they load it straight away. */
  if (!phoneMode) ensureViewer();
})();
