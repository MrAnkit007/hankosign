// Adapted from Form Filler (https://github.com/rajmans123-netizen/form-filler), Copyright (c) 2026 Raj Tries, MIT License. See NOTICE.md.
/* HankoSign form detection: works out what is printed where the user
   tapped on a form, so text lands in the right place by itself.
   It looks at a "dark mask" of the page (1 = ink, 0 = paper) drawn at
   s pixels per point and finds one of:
     comb  a row of letter boxes (one letter per box), maybe in groups
           like DD / MM / YYYY
     box   a box or a table cell
     line  a solid or dotted line to write on
     free  nothing printed nearby
   Everything returned is in points from the page's top-left corner.
   Browser: window.HankoFormDetect {makeMask, detectAt, combLetters,
   detectFields}.
   Node (tests): module.exports = same object. No build step. */
(function (root, factory) {
  'use strict';
  var api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.HankoFormDetect = api;
})(typeof window !== 'undefined' ? window : (typeof globalThis !== 'undefined' ? globalThis : null), function () {
  'use strict';

  function makeMask(img) {
    var data = img.data, W = img.width, H = img.height, m = new Uint8Array(W * H);
    for (var i = 0, j = 0; j < m.length; i += 4, j++) {
      m[j] = data[i] * 0.3 + data[i + 1] * 0.59 + data[i + 2] * 0.11 < 212 ? 1 : 0;
    }
    return { m: m, W: W, H: H };
  }

  function at(M, x, y) {
    return x >= 0 && y >= 0 && x < M.W && y < M.H && M.m[y * M.W + x] === 1;
  }

  /* A solid or dotted rule on row y through column x: long, mostly ink,
     and with paper just above and below it (so text rows are rejected). */
  function lineAt(M, x, y, minLen, s, solid) {
    var g = Math.max(2, Math.round(2.6 * s));
    if (!at(M, x, y)) {
      var f = -1;
      for (var d = 1; d <= g && f < 0; d++) {
        if (at(M, x - d, y)) f = x - d;
        else if (at(M, x + d, y)) f = x + d;
      }
      if (f < 0) return null;
      x = f;
    }
    var a = x, b = x, gap = 0, n = 1, xx;
    for (xx = x - 1; xx >= 0; xx--) { if (at(M, xx, y)) { a = xx; gap = 0; n++; } else if (++gap > g) break; }
    gap = 0;
    for (xx = x + 1; xx < M.W; xx++) { if (at(M, xx, y)) { b = xx; gap = 0; n++; } else if (++gap > g) break; }
    var len = b - a + 1;
    if (len < minLen || n < len * 0.17) return null; /* dotted lines can be under a quarter ink */
    /* Text, not a rule: a rule has paper just above and below it; a row
       through text has letters on one side or both. */
    var offs = [1.5, 2.5];
    for (var oi = 0; oi < offs.length; oi++) {
      var off = Math.max(2, Math.round(offs[oi] * s));
      var above = 0, below = 0;
      for (xx = a; xx <= b; xx++) { if (at(M, xx, y - off)) above++; if (at(M, xx, y + off)) below++; }
      if (Math.max(above, below) > len * 0.25) return null;
    }
    if (solid && n < len * 0.85) return null;
    return [a, b];
  }

  /* The nearest rule above (dir -1) or below (dir +1) the tap, with its
     inner and outer edge rows. */
  function scanLine(M, x, y, dir, maxDist, minLen, s, solid) {
    for (var d = 0; d <= maxDist; d++) {
      var yy = y + dir * d;
      if (yy < 0 || yy >= M.H) return null;
      var r = lineAt(M, x, yy, minLen, s, solid);
      if (r) {
        var y2 = yy;
        while (Math.abs(y2 - yy) < 4 * s && lineAt(M, x, y2 + dir, minLen, s, solid)) y2 += dir;
        return { inner: yy, outer: y2, a: r[0], b: r[1] };
      }
    }
    return null;
  }

  /* Share of the rows between top and bottom that are ink in this column. */
  function cover(M, col, T, B) {
    var n = 0;
    for (var y = T; y <= B; y++) if (at(M, col, y)) n++;
    return n / (B - T + 1);
  }

  /* The first column from x (going dir) whose ink joins the top and
     bottom rules: the side of a box. */
  function scanSide(M, x, T, B, dir, maxDist) {
    for (var d = 0; d <= maxDist; d++) {
      var c = x + dir * d;
      if (c < 0 || c >= M.W) return null;
      if (cover(M, c, T + 1, B - 1) >= 0.85) return c;
    }
    return null;
  }

  /* A row of letter boxes: the tapped cell and the cells of the same size
     to its right (and left, back to the start of its group). A wider gap
     starts a new group (like DD / MM / YYYY); groups further right join
     the row. */
  function combCells(M, L, R, T, B, s) {
    var h = B - T, w = R - L;
    if (h > 40 * s || w < h * 0.45 || w > h * 1.7) return null;
    function full(c) { return cover(M, c, T + 1, B - 1) >= 0.85; }
    function topped(a, b) {
      var n = 0;
      for (var x = a; x <= b; x++) if (at(M, x, T) || at(M, x, T - 1) || at(M, x, T + 1)) n++;
      return n >= (b - a + 1) * 0.6;
    }
    function past(c, dir) { while (c >= 0 && c < M.W && full(c)) c += dir; return c; } /* step over an edge's thickness */
    function nextEdge(from, dir, span) {
      for (var d = 0; d <= span; d++) {
        var c = from + dir * d;
        if (c < 0 || c >= M.W) return -1;
        if (full(c)) return c;
      }
      return -1;
    }
    function near(v) { return Math.abs(v - w) <= Math.max(2, w * 0.25); }
    var cells = [{ a: L, b: R, brk: false }];
    /* rightwards */
    var r = R, k, e, n, gapW, e2, n2;
    for (k = 0; k < 80; k++) {
      e = past(r, 1); n = nextEdge(e, 1, Math.round(w * 5));
      if (n < 0) break;
      gapW = n - e;
      if (near(gapW) && topped(e, n)) { cells.push({ a: e, b: n, brk: false }); r = n; continue; } /* shares an edge */
      if (gapW <= w * 2.2) { /* a gap, then another box */
        e2 = past(n, 1); n2 = nextEdge(e2, 1, Math.round(w * 1.4));
        if (n2 < 0 || !near(n2 - e2) || !topped(e2, n2)) break;
        cells.push({ a: e2, b: n2, brk: gapW > w * 0.45 }); r = n2; continue;
      }
      break;
    }
    /* leftwards, only within the tapped group */
    var l = L;
    for (k = 0; k < 80; k++) {
      e = past(l, -1); n = nextEdge(e, -1, Math.round(w * 1.5));
      if (n < 0) break;
      gapW = e - n;
      if (near(gapW) && topped(n, e)) { cells.unshift({ a: n, b: e, brk: false }); l = n; continue; }
      if (gapW <= w * 0.45) {
        e2 = past(n, -1); n2 = nextEdge(e2, -1, Math.round(w * 1.4));
        if (n2 < 0 || !near(e2 - n2) || !topped(n2, e2)) break;
        cells.unshift({ a: n2, b: e2, brk: false }); l = n2; continue;
      }
      break;
    }
    if (cells.length < 2 && !(w < 24 * s && h < 24 * s)) return null;
    cells[0].brk = false;
    return cells;
  }

  /* frame: true looks only for solid rules (for a photo or signature box,
     where taps often land on printed hints). inner: recursion guard for
     the label-above-letter-boxes case. */
  function detectAt(M, s, xp, yp, frame, inner) {
    frame = !!frame; inner = !!inner;
    var x = Math.round(xp * s), y = Math.round(yp * s);
    function P(v) { return v / s; }
    var minLen = Math.round((frame ? 24 : 9) * s), reach = Math.round((frame ? 260 : 150) * s);
    var up = scanLine(M, x, y, -1, reach, minLen, s, frame);
    var dn = scanLine(M, x, y, 1, reach, minLen, s, frame);
    if (up && dn && dn.inner - up.inner >= 7 * s) {
      var T = up.inner, B = dn.inner;
      var L = scanSide(M, x, T, B, -1, Math.round(420 * s));
      var R = scanSide(M, x, T, B, 1, Math.round(420 * s));
      if (L != null && R != null && R - L >= 6 * s) {
        var cells = combCells(M, L, R, T, B, s);
        if (cells) {
          var out = cells.map(function (c) { return { x: P(c.a + 1), w: P(c.b - c.a - 1), brk: c.brk }; });
          var tap = -1;
          for (var i = 0; i < out.length; i++) {
            if (xp >= out[i].x - 1 && xp <= out[i].x + out[i].w + 1) { tap = i; break; }
          }
          return { kind: 'comb', cells: out, y: P(T + 1), h: P(B - T - 1), tap: Math.max(0, tap) };
        }
        /* A box or table cell: its rules run at least from side to side
           (an underline inside a frame starts after its label). */
        var slack = 3 * s;
        if (up.a <= L + slack && up.b >= R - slack && dn.a <= L + slack && dn.b >= R - slack) {
          return { kind: 'box', x: P(L + 1), y: P(T + 1), w: P(R - L - 1), h: P(B - T - 1) };
        }
      }
    }
    if (dn && dn.inner - y <= 24 * s) {
      /* Tapped a field's label: if letter boxes start right under the
         rule below, fill those instead. */
      if (!frame && !inner) {
        var r = detectAt(M, s, xp, P(dn.outer) + 4, false, true);
        if (r.kind === 'comb') return r;
      }
      return { kind: 'line', x: P(dn.a), x1: P(dn.b), y: P(dn.inner) };
    }
    if (up && y - up.inner <= 5 * s) return { kind: 'line', x: P(up.a), x1: P(up.b), y: P(up.inner) };
    return { kind: 'free' };
  }

  /* Letters for a row of boxes: block capitals, one per box; a space
     leaves a box empty. If the row is in groups and the text has
     separators (15/08/1998), each part starts a new group. Overflow is
     flagged, never silently dropped. */
  function combLetters(text, cells) {
    var t = String(text == null ? '' : text).toUpperCase();
    var out = new Array(cells.length).fill('');
    var groups = cells.some(function (c) { return c.brk; }) && /[/.\-]/.test(t);
    if (!groups && t.length > cells.length) {
      var bare = t.replace(/[/.\-]/g, '');
      if (bare.length <= cells.length) t = bare; /* 15/08/1998 into 8 plain boxes */
    }
    var i = 0;
    for (var idx = 0; idx < t.length; idx++) {
      var ch = t[idx];
      if (groups && /[/.\-]/.test(ch)) { /* jump to the start of the next group */
        var j = Math.max(0, i - 1) + 1;
        while (j < cells.length && !cells[j].brk) j++;
        i = j; continue;
      }
      if (i >= cells.length) return { letters: out, over: true };
      out[i++] = ch === ' ' ? '' : ch;
    }
    return { letters: out, over: false };
  }

  /* Whole-page scan for field highlights / pre-placement: every long
     rule (solid or dotted) and every box whose top and bottom rules
     are joined by sides. Returns points from the top-left:
       {kind:'line', x, x1, y}  and  {kind:'box', x, y, w, h}
     sorted top to bottom. Text rows are rejected by the same paper
     above/below check as detectAt, page-wide header/footer rules and
     full-page borders are dropped, and the list is capped so a busy
     table cannot flood the page with highlights. */
  function detectFields(M, s) {
    if (!M || !M.m || !(s > 0)) return [];
    var minLen = Math.round(30 * s), gapMax = Math.max(2, Math.round(2.6 * s));
    var rules = [], y, x;
    for (y = 0; y < M.H; y++) {
      var runStart = -1, gap = 0, ink = 0, lastInk = -1;
      function finishRun() {
        if (runStart < 0 || lastInk - runStart + 1 < minLen) return;
        if (ink < (lastInk - runStart + 1) * 0.17) return;
        var mid = Math.round((runStart + lastInk) / 2);
        var r = lineAt(M, mid, y, minLen, s, false);
        if (!r || r[1] - r[0] + 1 < minLen) return;
        if (r[1] - r[0] + 1 > M.W * 0.92) return; /* header/footer rule */
        for (var i = 0; i < rules.length; i++) {
          var q = rules[i];
          if (Math.abs(q.y - y) <= 3 * s && Math.abs(q.a - r[0]) <= 4 * s &&
              Math.abs(q.b - r[1]) <= 4 * s) return; /* thick rule, already kept */
        }
        rules.push({ a: r[0], b: r[1], y: y, used: false });
      }
      for (x = 0; x < M.W; x++) {
        if (at(M, x, y)) {
          if (runStart < 0) { runStart = x; ink = 0; }
          ink++; lastInk = x; gap = 0;
        } else if (runStart >= 0 && ++gap > gapMax) {
          finishRun(); runStart = -1; gap = 0; ink = 0; lastInk = -1;
        }
      }
      finishRun();
    }
    function sideCover(col, top, bottom) {
      var best = 0;
      for (var c = col - 2; c <= col + 2; c++) {
        if (c < 0 || c >= M.W) continue;
        var v = cover(M, c, top + 1, bottom - 1);
        if (v > best) best = v;
      }
      return best;
    }
    var out = [];
    /* Boxes first: a top rule paired with the nearest matching bottom
       rule joined by both sides. The two rules are then consumed, so a
       box is highlighted once, not as two lines. Letter-box rows count
       as one box. */
    rules.forEach(function (top) {
      if (top.used) return;
      var best = null;
      rules.forEach(function (bot) {
        if (bot.used || bot === top) return;
        var h = bot.y - top.y;
        if (h < 10 * s || h > 220 * s) return;
        if (Math.abs(bot.a - top.a) > 4 * s || Math.abs(bot.b - top.b) > 4 * s) return;
        if (sideCover(top.a, top.y, bot.y) < 0.8) return;
        if (sideCover(top.b, top.y, bot.y) < 0.8) return;
        if (!best || h < best.y - top.y) best = bot;
      });
      if (best) {
        var w = top.b - top.a, h2 = best.y - top.y;
        if (!(w > M.W * 0.92 && h2 > M.H * 0.8)) { /* not a page border */
          top.used = true; best.used = true;
          out.push({ kind: 'box', x: top.a / s, y: top.y / s, w: w / s, h: h2 / s });
        }
      }
    });
    rules.forEach(function (r) {
      if (!r.used) out.push({ kind: 'line', x: r.a / s, x1: r.b / s, y: r.y / s });
    });
    out.sort(function (p, q) { return (p.y - q.y) || (p.x - q.x); });
    return out.slice(0, 80);
  }

  return { makeMask: makeMask, detectAt: detectAt, combLetters: combLetters,
           detectFields: detectFields };
});
