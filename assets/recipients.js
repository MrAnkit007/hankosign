/* HankoSign structured recipient rows (Phase 2 item 6).
   Replaces raw "group | Name | email" lines as the default entry.
   Rows sync to a hidden signers_json field (scalar POST); paste-lines
   import stays available. Contacts typeahead is served from the
   sender's own past recipients (page=contacts), no external service.
   Markup: <div id="recipient-rows" data-initial='[...]' data-contacts-url="...">
           <input type="hidden" name="signers_json" id="signers-json"> */
(function () {
  'use strict';
  var host = document.getElementById('recipient-rows');
  var hidden = document.getElementById('signers-json');
  if (!host || !hidden) return;
  var contactsUrl = host.dataset.contactsUrl || 'index.php?page=contacts';
  var rows = [];
  try { rows = JSON.parse(host.dataset.initial || '[]'); } catch (e) { rows = []; }
  if (!rows.length) rows = [{ group: 1, name: '', email: '', role: '', access_code: '', kind: 'signer' }];
  var fixedRoles = host.dataset.fixedRoles === '1'; // template use: group/kind from template

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  function emailOk(v) { return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v); }

  function sync() {
    hidden.value = JSON.stringify(rows);
    document.dispatchEvent(new CustomEvent('hanko:recipients'));
  }
  function get() {
    return rows.filter(function (r) { return r.name.trim() || r.email.trim(); })
      .map(function (r) {
        return { name: r.name.trim() || r.email.trim(), email: r.email.trim(),
                 group: r.group, role: r.role, kind: r.kind };
      });
  }
  window.HankoRecipients = { get: get };

  function validateRow(row, errEl, emailInput) {
    var email = row.email.trim();
    var msg = '';
    if (email && !emailOk(email)) msg = 'That email does not look complete. Check it before sending.';
    else if (email && rows.filter(function (r) {
      return r.email.trim().toLowerCase() === email.toLowerCase();
    }).length > 1) msg = 'This email is already listed. Each recipient needs their own email.';
    else if (email && !row.name.trim()) msg = 'Add the recipient name.';
    errEl.textContent = msg;
    errEl.hidden = !msg;
    emailInput.setAttribute('aria-invalid', msg ? 'true' : 'false');
    emailInput.classList.toggle('is-invalid', !!msg);
    return !msg;
  }

  var list = el('div', 'sd-recipient-list');
  host.appendChild(list);
  var addBtn = el('button', 'btn-secondary', 'Add another recipient');
  addBtn.type = 'button';
  addBtn.addEventListener('click', function () {
    rows.push({ group: rows.length ? rows[rows.length - 1].group : 1,
                name: '', email: '', role: '', access_code: '', kind: 'signer' });
    render(); sync();
    var inputs = list.querySelectorAll('.sd-recipient-name');
    if (inputs.length) inputs[inputs.length - 1].focus();
  });
  if (!fixedRoles) host.appendChild(addBtn);

  var pasteWrap = el('details', 'sd-advanced sd-paste-import');
  var summary = el('summary', null, 'Paste recipients as lines');
  pasteWrap.appendChild(summary);
  var pasteLabel = el('label', null,
    'One per line: group | Name | email | role | access code | kind (signer/approver)');
  var paste = el('textarea'); paste.rows = 4;
  paste.placeholder = '1 | Jane Smith | jane@example.com | Client';
  pasteLabel.appendChild(paste);
  pasteWrap.appendChild(pasteLabel);
  var pasteBtn = el('button', 'btn-secondary btn-sm', 'Use these recipients');
  pasteBtn.type = 'button';
  pasteBtn.addEventListener('click', function () {
    var parsed = parseLines(paste.value);
    if (parsed.length) { rows = parsed; render(); sync(); }
  });
  pasteWrap.appendChild(pasteBtn);
  if (!fixedRoles) host.appendChild(pasteWrap);

  function parseLines(text) {
    var out = [], seq = 0;
    text.split('\n').map(function (s) { return s.trim(); }).filter(Boolean).forEach(function (ln) {
      seq++;
      if (ln.indexOf('|') >= 0) {
        var p = ln.split('|').map(function (s) { return s.trim(); });
        if (p.length >= 3 && /^\d+$/.test(p[0])) {
          out.push({ group: +p[0], name: p[1], email: p[2], role: p[3] || '',
                     access_code: p[4] || '', kind: p[5] === 'approver' ? 'approver' : 'signer' });
        } else if (p.length >= 2) {
          out.push({ group: seq, name: p[0], email: p[1], role: p[2] || '',
                     access_code: p[3] || '', kind: 'signer' });
        }
      } else {
        var c = ln.split(',').map(function (s) { return s.trim(); });
        if (c.length >= 2) out.push({ group: seq, name: c[0], email: c[1], role: '', access_code: '', kind: 'signer' });
      }
    });
    return out;
  }

  var typeaheadTimer = null;
  function attachTypeahead(input, row, nameInput, emailInput, errEl) {
    var box = el('div', 'sd-typeahead');
    box.hidden = true;
    box.setAttribute('role', 'listbox');
    input.parentNode.appendChild(box);
    function hide() { box.hidden = true; box.innerHTML = ''; }
    input.addEventListener('input', function () {
      var q = input.value.trim();
      clearTimeout(typeaheadTimer);
      if (q.length < 2) { hide(); return; }
      typeaheadTimer = setTimeout(function () {
        fetch(contactsUrl + '&q=' + encodeURIComponent(q), { credentials: 'same-origin' })
          .then(function (r) { return r.json(); })
          .then(function (j) {
            var contacts = (j && j.contacts) || [];
            box.innerHTML = '';
            if (!contacts.length) { hide(); return; }
            contacts.forEach(function (c) {
              var item = el('button', 'sd-typeahead-item');
              item.type = 'button';
              item.setAttribute('role', 'option');
              item.appendChild(el('strong', null, c.name));
              item.appendChild(el('span', 'muted', c.email));
              item.addEventListener('click', function () {
                row.name = c.name; row.email = c.email;
                nameInput.value = c.name; emailInput.value = c.email;
                hide(); validateRow(row, errEl, emailInput); sync();
                emailInput.focus();
              });
              box.appendChild(item);
            });
            box.hidden = false;
          }).catch(hide);
      }, 200);
    });
    input.addEventListener('blur', function () { setTimeout(hide, 200); });
  }

  function render() {
    list.innerHTML = '';
    rows.forEach(function (row, i) {
      var wrap = el('div', 'sd-recipient-row');
      wrap.dataset.index = String(i);
      var head = el('div', 'sd-recipient-head');
      var chip = el('span', 'sd-avatar signer-' + ((i % 8) + 1),
        (row.name || '?').split(/\s+/).filter(Boolean)
          .map(function (w) { return w[0].toUpperCase(); }).join('').slice(0, 2) || '?');
      head.appendChild(chip);
      head.appendChild(el('span', 'sd-recipient-title',
        'Recipient ' + (i + 1) + (fixedRoles && row.role ? ' - ' + row.role : '')));
      if (!fixedRoles && rows.length > 1) {
        var remove = el('button', 'btn-ghost btn-sm', 'Remove');
        remove.type = 'button';
        remove.setAttribute('aria-label', 'Remove recipient ' + (i + 1));
        remove.addEventListener('click', function () {
          rows.splice(i, 1); render(); sync();
        });
        head.appendChild(remove);
      }
      wrap.appendChild(head);
      var grid = el('div', 'sd-recipient-grid');
      function field(labelText, input) {
        var l = el('label', null, labelText);
        l.appendChild(input);
        grid.appendChild(l);
        return input;
      }
      var name = el('input', 'sd-recipient-name');
      name.value = row.name; name.autocomplete = 'name'; name.autocapitalize = 'words'; name.placeholder = 'Jane Smith';
      name.setAttribute('aria-label', 'Recipient ' + (i + 1) + ' name');
      var email = el('input', 'sd-recipient-email');
      email.type = 'email'; email.value = row.email; email.autocomplete = 'email'; email.inputMode = 'email'; email.autocapitalize = 'none'; email.spellcheck = false;
      email.placeholder = 'jane@example.com';
      email.setAttribute('aria-label', 'Recipient ' + (i + 1) + ' email');
      field('Name', name);
      field('Email', email);
      var err = el('p', 'sd-recipient-error');
      err.hidden = true; err.setAttribute('role', 'alert');
      name.addEventListener('input', function () {
        row.name = name.value;
        chip.textContent = (row.name || '?').split(/\s+/).filter(Boolean)
          .map(function (w) { return w[0].toUpperCase(); }).join('').slice(0, 2) || '?';
        validateRow(row, err, email); sync();
      });
      email.addEventListener('input', function () {
        row.email = email.value; validateRow(row, err, email); sync();
      });
      email.addEventListener('blur', function () { validateRow(row, err, email); });
      attachTypeahead(name, row, name, email, err);
      attachTypeahead(email, row, name, email, err);
      if (!fixedRoles) {
        var group = el('input'); group.type = 'number'; group.min = '1'; group.max = '20';
        group.value = String(row.group || 1);
        group.title = 'Same group signs in any order. Later groups wait.';
        group.addEventListener('input', function () {
          row.group = Math.max(1, Math.min(20, +group.value || 1)); sync();
        });
        field('Signing order group', group);
        var kind = el('select');
        [['signer', 'Signer'], ['approver', 'Approver']].forEach(function (o) {
          var opt = el('option', null, o[1]); opt.value = o[0]; kind.appendChild(opt);
        });
        kind.value = row.kind || 'signer';
        kind.addEventListener('change', function () { row.kind = kind.value; sync(); });
        field('They will', kind);
        var role = el('input'); role.value = row.role || ''; role.placeholder = 'Client (optional)';
        role.addEventListener('input', function () { row.role = role.value; sync(); });
        field('Role', role);
        var code = el('input'); code.value = row.access_code || '';
        code.placeholder = 'Optional';
        code.title = 'Optional access code the signer must enter';
        code.addEventListener('input', function () { row.access_code = code.value; sync(); });
        field('Access code', code);
      }
      wrap.appendChild(grid);
      wrap.appendChild(err);
      list.appendChild(wrap);
    });
  }
  render();
  sync();

  // Block submit with a clear inline message instead of a server round-trip.
  var form = host.closest('form');
  if (form) {
    form.addEventListener('submit', function (ev) {
      var draftBox = form.querySelector('input[name="draft"]');
      if (draftBox && draftBox.checked) return; // drafts may be incomplete
      var bad = null;
      rows.forEach(function (row, i) {
        var email = row.email.trim();
        if (!email && !row.name.trim()) return;
        if (!emailOk(email) || !row.name.trim()) bad = bad == null ? i : bad;
      });
      var filled = rows.filter(function (r) { return r.email.trim() || r.name.trim(); });
      if (!filled.length || bad != null) {
        ev.preventDefault();
        var wraps = list.querySelectorAll('.sd-recipient-row');
        var target = wraps[bad == null ? 0 : bad];
        if (target) {
          var err = target.querySelector('.sd-recipient-error');
          if (err) {
            err.textContent = !filled.length
              ? 'Add at least one recipient with a name and a valid email.'
              : 'Check this recipient: a name and a valid email are needed before sending.';
            err.hidden = false;
          }
          var emailInput = target.querySelector('.sd-recipient-email');
          if (emailInput) { emailInput.classList.add('is-invalid'); emailInput.focus(); }
          target.scrollIntoView({ block: 'center' });
        }
      }
    });
  }
})();
