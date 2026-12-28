/* HankoSign Phase 4 client helpers. Vanilla JS, no CDN.
   - Phone-pad page: draw with HankoSigPad, submit PNG.
   - Sign page: conditional field visibility + formula live preview
     (server re-evaluates both at submit; this is only UX).
   - Sign page: Draw on my phone -> QR/link + poll for completion. */
(function () {
  'use strict';

  /* ---------- phone-pad page ---------- */
  var padCanvas = document.getElementById('phone-pad-canvas');
  if (padCanvas && window.HankoSigPad) {
    var pad = window.HankoSigPad.create(padCanvas, {});
    var clearBtn = document.getElementById('phone-pad-clear');
    var undoBtn = document.getElementById('phone-pad-undo');
    if (clearBtn) clearBtn.addEventListener('click', function () { pad.clear(); });
    if (undoBtn) undoBtn.addEventListener('click', function () { pad.undo(); });
    var form = document.getElementById('phone-pad-sign-form');
    if (form) form.addEventListener('submit', function () {
      document.getElementById('phone-pad-png').value = pad.toDataURL();
    });
  }

  /* ---------- conditional + formula on the sign form ---------- */
  var signForm = document.getElementById('signform');
  function fieldValueByLabel(label) {
    var els = document.querySelectorAll('[data-label]');
    for (var i = 0; i < els.length; i++) {
      if (els[i].getAttribute('data-label') === label) {
        if (els[i].type === 'checkbox') return els[i].checked ? '1' : '0';
        if (els[i].type === 'radio') {
          var checked = document.querySelector('input[name="' + els[i].name + '"]:checked');
          return checked ? checked.value : '';
        }
        return els[i].value || '';
      }
    }
    return '';
  }
  function condVisible(rule) {
    if (!rule || !rule.field) return true;
    var v = fieldValueByLabel(rule.field);
    var want = String(rule.value == null ? '' : rule.value);
    var numV = parseFloat(String(v).replace(/[$,]/g, ''));
    var numW = parseFloat(want.replace(/[$,]/g, ''));
    switch (rule.op) {
      case 'equals': return v === want;
      case 'not_equals': return v !== want;
      case 'contains': return v.toLowerCase().indexOf(want.toLowerCase()) >= 0;
      case 'greater_than': return !isNaN(numV) && !isNaN(numW) && numV > numW;
      case 'less_than': return !isNaN(numV) && !isNaN(numW) && numV < numW;
      case 'is_checked': return v === '1' || v.toLowerCase() === 'yes';
      case 'is_not_checked': return !(v === '1' || v.toLowerCase() === 'yes');
      case 'is_empty': return v.trim() === '';
      case 'is_not_empty': return v.trim() !== '';
      default: return true;
    }
  }
  /* Tiny safe evaluator for live preview only: numbers, [Label] refs,
     + - * / parentheses, SUM/AVG/MIN/MAX/ROUND/ABS. No eval. */
  function evalFormula(expr) {
    var pos = 0;
    function skip() { while (expr[pos] === ' ') pos++; }
    function parseExpr() {
      var v = parseTerm();
      for (;;) { skip(); if (expr[pos] === '+') { pos++; v += parseTerm(); }
        else if (expr[pos] === '-') { pos++; v -= parseTerm(); } else return v; }
    }
    function parseTerm() {
      var v = parseFactor();
      for (;;) { skip(); if (expr[pos] === '*') { pos++; v *= parseFactor(); }
        else if (expr[pos] === '/') { pos++; var d = parseFactor(); if (d === 0) throw new Error('div0'); v /= d; }
        else return v; }
    }
    function parseFactor() {
      skip();
      if (expr[pos] === '-') { pos++; return -parseFactor(); }
      if (expr[pos] === '(') { pos++; var v = parseExpr(); skip();
        if (expr[pos] !== ')') throw new Error('paren'); pos++; return v; }
      if (expr[pos] === '[') {
        var end = expr.indexOf(']', pos); if (end < 0) throw new Error('ref');
        var label = expr.slice(pos + 1, end); pos = end + 1;
        var raw = fieldValueByLabel(label).replace(/[$,%]/g, '').trim();
        if (raw === '' || isNaN(parseFloat(raw))) throw new Error('empty:' + label);
        return parseFloat(raw);
      }
      var m = /^[A-Za-z]+/.exec(expr.slice(pos));
      if (m) {
        var fn = m[0].toUpperCase(); pos += m[0].length; skip();
        if (expr[pos] !== '(') throw new Error('fn');
        pos++; var args = [parseExpr()];
        for (;;) { skip(); if (expr[pos] === ',') { pos++; args.push(parseExpr()); } else break; }
        skip(); if (expr[pos] !== ')') throw new Error('paren'); pos++;
        if (fn === 'SUM') return args.reduce(function (a, b) { return a + b; }, 0);
        if (fn === 'AVG') return args.reduce(function (a, b) { return a + b; }, 0) / args.length;
        if (fn === 'MIN') return Math.min.apply(null, args);
        if (fn === 'MAX') return Math.max.apply(null, args);
        if (fn === 'ABS') return Math.abs(args[0]);
        if (fn === 'ROUND') { var p = Math.pow(10, args[1] || 0); return Math.round(args[0] * p) / p; }
        throw new Error('fn:' + fn);
      }
      var n = /^[0-9]*\.?[0-9]+/.exec(expr.slice(pos));
      if (!n) throw new Error('num');
      pos += n[0].length;
      return parseFloat(n[0]);
    }
    var result = parseExpr();
    skip();
    if (pos < expr.length) throw new Error('trailing');
    return result;
  }
  function refreshPhase4Fields() {
    document.querySelectorAll('[data-conditional]').forEach(function (el) {
      var rule = null;
      try { rule = JSON.parse(el.getAttribute('data-conditional')); } catch (e) { rule = null; }
      var show = condVisible(rule);
      var row = el.closest('.sd-field-row');
      if (row) row.hidden = !show;
      var overlay = document.querySelector('.sd-field-overlay[data-field-id="' +
        (el.name || '').replace('field_', '') + '"]');
      if (overlay) overlay.hidden = !show;
      if (!show) { el.removeAttribute('required'); }
      else if (el.getAttribute('data-required') === '1') { el.setAttribute('required', ''); }
    });
    document.querySelectorAll('[data-formula]').forEach(function (el) {
      try {
        var v = evalFormula(el.getAttribute('data-formula'));
        el.value = String(Math.round(v * 10000) / 10000);
      } catch (e) { el.value = ''; el.placeholder = 'Calculated when inputs are complete'; }
    });
  }
  if (signForm) {
    signForm.addEventListener('input', refreshPhase4Fields);
    signForm.addEventListener('change', refreshPhase4Fields);
    refreshPhase4Fields();
  }

  /* ---------- draw on my phone (sign page) ---------- */
  var phoneForm = document.getElementById('phone-pad-form');
  var phoneBtn = document.getElementById('phone-pad-btn');
  if (phoneForm && phoneBtn) {
    phoneBtn.addEventListener('click', function (ev) {
      ev.preventDefault();
      var result = document.getElementById('phone-pad-result');
      var btn = document.getElementById('phone-pad-btn');
      btn.disabled = true;
      result.textContent = 'Creating your phone link...';
      var data = new FormData();
      data.append('csrf', phoneForm.dataset.csrf || '');
      data.append('action', 'phone_pad_start');
      data.append('ajax', '1');
      fetch(window.location.href, {
        method: 'POST', credentials: 'same-origin',
        headers: { 'X-Requested-With': 'fetch' }, body: data
      }).then(function (r) { return r.json(); }).then(function (j) {
        if (!j.ok) { result.textContent = j.error || 'Could not create the link. Try again.'; btn.disabled = false; return; }
        result.innerHTML = '';
        var p = document.createElement('p');
        p.textContent = 'Scan with your phone camera, draw, and tap Use this signature. Link expires in 15 minutes.';
        result.appendChild(p);
        if (j.qr_svg) {
          var qr = document.createElement('div');
          qr.className = 'sd-qr';
          qr.innerHTML = j.qr_svg; /* server-generated SVG, no user input */
          result.appendChild(qr);
        }
        var link = document.createElement('p');
        var a = document.createElement('a');
        a.href = j.url; a.textContent = j.url; a.rel = 'noopener';
        link.appendChild(a); result.appendChild(link);
        var status = document.createElement('p');
        status.className = 'muted'; status.textContent = 'Waiting for your phone signature...';
        result.appendChild(status);
        var token = new URLSearchParams(window.location.search).get('token') || '';
        var tries = 0;
        var timer = setInterval(function () {
          tries++;
          if (tries > 180) { clearInterval(timer); status.textContent = 'Link expired. Create a new one if you still want to draw on your phone.'; btn.disabled = false; return; }
          fetch('index.php?page=phone_pad_poll&token=' + encodeURIComponent(token),
            { credentials: 'same-origin' })
            .then(function (r) { return r.json(); })
            .then(function (poll) {
              if (poll.status === 'done') {
                clearInterval(timer);
                status.textContent = 'Signature received from your phone. Reloading...';
                window.location.reload();
              }
            }).catch(function () { /* keep polling */ });
        }, 3000);
      }).catch(function () {
        result.textContent = 'Could not create the link. Check your connection and try again.';
        btn.disabled = false;
      });
    });
  }
})();
