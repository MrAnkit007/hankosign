/* Branding live preview (settings). Client-side only: edits update the
   signer start card + email header mock; nothing is saved or sent
   until the admin presses Save settings. Generic product code: org
   name, logo and colours all come from the settings form. */
(function () {
  'use strict';
  var preview = document.getElementById('brand-preview');
  if (!preview) return;
  var form = preview.closest('form');
  if (!form) return;
  function field(name) { return form.querySelector('[name="' + name + '"]'); }
  var org = field('org_name'), sender = field('sender_name'),
      support = field('support_email'),
      brandHex = field('brand_color_hex'), brandPick = field('brand_color'),
      accentHex = field('brand_accent_hex'), accentPick = field('brand_accent'),
      logoFile = field('logo'), wordFile = field('logo_wordmark'),
      noLogo = document.getElementById('preview-no-logo'),
      reset = document.getElementById('brand-reset'),
      hexError = document.getElementById('brand-hex-error'),
      contrastWarn = document.getElementById('brand-contrast-warn');
  var HEX = /^#[0-9a-fA-F]{6}$/;
  var DEFAULT_BRAND = '#c82027';
  var logoUrl = null, wordUrl = null; // object URLs for chosen files

  function luminance(hex) {
    function lin(v) {
      var c = v / 255;
      return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
    }
    return 0.2126 * lin(parseInt(hex.slice(1, 3), 16))
         + 0.7152 * lin(parseInt(hex.slice(3, 5), 16))
         + 0.0722 * lin(parseInt(hex.slice(5, 7), 16));
  }
  function whiteContrast(hex) { return 1.05 / (luminance(hex) + 0.05); }

  function mode() {
    var checked = form.querySelector('[name="header_logo_mode"]:checked');
    return checked && checked.value === 'wordmark' ? 'wordmark' : 'mark';
  }
  function hasLogo() {
    return !!logoUrl || preview.dataset.hasLogo === '1';
  }
  function hasWord() {
    return !!wordUrl || preview.dataset.hasWordmark === '1';
  }

  function render() {
    var orgName = (org.value || '').trim() || 'Your organisation';
    var brand = HEX.test(brandHex.value.trim()) ? brandHex.value.trim() : null;
    var accent = HEX.test(accentHex.value.trim()) ? accentHex.value.trim() : null;
    if (brand) {
      preview.style.setProperty('--pv-brand', brand);
      preview.style.setProperty('--pv-on-brand',
        whiteContrast(brand) >= 4.5 ? '#ffffff' : '#1f1b16');
    }
    preview.style.setProperty('--pv-accent', accent || brand || DEFAULT_BRAND);

    // Hex validation + contrast warning (white button text, AA 4.5:1).
    var badHex = brandHex.value.trim() !== '' && !brand;
    var badAccent = accentHex.value.trim() !== '' && !accent;
    if (badHex || badAccent) {
      hexError.textContent = 'Colours must be hex like #AF4093: a # then 6 letters or numbers.';
      hexError.hidden = false;
    } else {
      hexError.hidden = true;
    }
    brandHex.setAttribute('aria-invalid', badHex ? 'true' : 'false');
    accentHex.setAttribute('aria-invalid', badAccent ? 'true' : 'false');
    if (brand && whiteContrast(brand) < 4.5) {
      contrastWarn.textContent = 'White text on this brand colour would be hard to read '
        + '(contrast ' + whiteContrast(brand).toFixed(1) + ' to 1; 4.5 to 1 is the readable minimum). '
        + 'Button text will switch to dark, or pick a darker colour.';
      contrastWarn.hidden = false;
    } else {
      contrastWarn.hidden = true;
    }

    preview.dataset.headerMode = mode();
    var showWord = mode() === 'wordmark' && hasWord() && !(noLogo && noLogo.checked);
    var showMark = !showWord && hasLogo() && !(noLogo && noLogo.checked);
    preview.querySelectorAll('.sd-preview-wordmark').forEach(function (img) {
      if (wordUrl) img.src = wordUrl;
      img.hidden = !showWord;
    });
    preview.querySelectorAll('.sd-preview-logo').forEach(function (img) {
      if (logoUrl) img.src = logoUrl;
      img.hidden = !showMark;
    });
    preview.querySelectorAll('.sd-preview-initial').forEach(function (el) {
      el.textContent = orgName.charAt(0).toUpperCase() || 'D';
      el.hidden = showWord || showMark;
    });
    // Wordmark carries the name itself; mark mode shows name beside it.
    preview.querySelectorAll('.sd-preview-header .sd-preview-org').forEach(function (el) {
      el.textContent = orgName;
      el.hidden = showWord;
    });
    preview.querySelectorAll('.sd-preview-email-band .sd-preview-org').forEach(function (el) {
      el.textContent = orgName;
      el.hidden = showWord;
    });
    preview.querySelectorAll('.sd-preview-sender').forEach(function (el) {
      el.textContent = (sender.value || '').trim() || orgName;
    });
    preview.querySelectorAll('.sd-preview-support').forEach(function (el) {
      el.textContent = (support.value || '').trim() || 'your support email';
    });
  }

  function syncPair(hex, pick) {
    hex.addEventListener('input', function () {
      if (HEX.test(hex.value.trim())) pick.value = hex.value.trim();
      render();
    });
    pick.addEventListener('input', function () {
      hex.value = pick.value;
      render();
    });
  }
  syncPair(brandHex, brandPick);
  syncPair(accentHex, accentPick);
  [org, sender, support].forEach(function (el) {
    el.addEventListener('input', render);
  });
  form.querySelectorAll('[name="header_logo_mode"]').forEach(function (el) {
    el.addEventListener('change', render);
  });
  if (noLogo) noLogo.addEventListener('change', render);

  function watchFile(input, errorId, label, setUrl) {
    if (!input) return;
    var error = document.getElementById(errorId);
    input.addEventListener('change', function () {
      var file = input.files && input.files[0];
      if (!file) { setUrl(null); render(); return; }
      var okType = ['image/png', 'image/jpeg', 'image/gif', 'image/webp']
        .indexOf(file.type) >= 0;
      if (!okType || file.size >= 2 * 1024 * 1024) {
        error.textContent = label + ' must be a PNG, JPG, GIF or WebP image under 2 MB. '
          + 'That file is ' + (okType ? 'too large' : 'not one of those image types') + '.';
        error.hidden = false;
        input.value = '';
        setUrl(null);
        render();
        return;
      }
      error.hidden = true;
      setUrl(URL.createObjectURL(file));
      render();
    });
  }
  watchFile(logoFile, 'logo-error', 'Logo mark', function (u) { logoUrl = u; });
  watchFile(wordFile, 'logo-wordmark-error', 'Full logo', function (u) { wordUrl = u; });

  if (reset) {
    reset.addEventListener('click', function () {
      brandHex.value = DEFAULT_BRAND;
      brandPick.value = DEFAULT_BRAND;
      accentHex.value = '';
      var mark = form.querySelector('[name="header_logo_mode"][value="mark"]');
      if (mark) mark.checked = true;
      if (noLogo) noLogo.checked = false;
      render();
    });
  }
  render();
})();
