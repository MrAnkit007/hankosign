/* Node harness for assets/formdetect.js — synthetic ink masks drawn
   programmatically (no PDF rendering needed). Run:
     node tests/formdetect.test.js
   Prints PASS count; exits nonzero on any failure. */
'use strict';
const D = require('../assets/formdetect.js');
const S = 2; /* px per point, as in fill.js */
let pass = 0, fail = 0;
function ok(cond, name, extra) {
  if (cond) { pass++; console.log('  ok  ' + name); }
  else { fail++; console.log('FAIL  ' + name + (extra !== undefined ? '  got ' + JSON.stringify(extra) : '')); }
}
function near(a, b, tol) { return Math.abs(a - b) <= (tol == null ? 1.5 : tol); }

/* ---- mask builder: draw in points, stored at S px/pt ---- */
function mask(wPt, hPt) {
  const W = Math.round(wPt * S), H = Math.round(hPt * S);
  const m = new Uint8Array(W * H);
  const set = (x, y) => { if (x >= 0 && y >= 0 && x < W && y < H) m[y * W + x] = 1; };
  return {
    M: { m, W, H },
    /* filled rect, pt coords */
    fill(x, y, w, h) {
      for (let yy = Math.round(y * S); yy < Math.round((y + h) * S); yy++)
        for (let xx = Math.round(x * S); xx < Math.round((x + w) * S); xx++) set(xx, yy);
    },
    /* outline rect, ~1pt stroke */
    rect(x, y, w, h) {
      this.fill(x, y, w, 1); this.fill(x, y + h - 1, w, 1);
      this.fill(x, y, 1, h); this.fill(x + w - 1, y, 1, h);
    },
    hline(x, y, len) { this.fill(x, y, len, 1); },
    /* dotted rule: 2pt dots, 4pt pitch (~50% ink rows, well over 17%) */
    dotted(x, y, len) { for (let d = 0; d < len; d += 4) this.fill(x + d, y, 2, 1); },
    /* fake printed text: short vertical strokes in a band */
    text(x, y, len) { for (let d = 0; d < len; d += 5) this.fill(x + d, y, 2.5, 8); },
  };
}
/* row of n letter cells, cell w x h pt, starting x,y; gapPt between groups */
function combRow(b, x, y, cellW, cellH, groups, gapPt) {
  let cx = x; const starts = [];
  groups.forEach((n, gi) => {
    if (gi > 0) cx += gapPt;
    for (let i = 0; i < n; i++) { starts.push(cx); b.rect(cx, y, cellW + 1, cellH); cx += cellW; }
  });
  return starts;
}

console.log('formdetect tests');

/* 1. makeMask threshold */
{
  const img = { width: 3, height: 1, data: new Uint8ClampedArray([0,0,0,255, 255,255,255,255, 200,200,200,255]) };
  const m = D.makeMask(img);
  ok(m.m[0] === 1 && m.m[1] === 0 && m.m[2] === 1, 'makeMask luminance threshold', Array.from(m.m));
}

/* 2. plain letter comb */
{
  const b = mask(595, 842);
  combRow(b, 100, 100, 18, 22, [10], 0);
  const r = D.detectAt(b.M, S, 100 + 18 * 3 + 9, 111);
  ok(r.kind === 'comb', 'letter comb kind', r);
  ok(r.cells && r.cells.length === 10, 'letter comb 10 cells', r.cells && r.cells.length);
  ok(r.tap === 3, 'letter comb tap index', r.tap);
  ok(near(r.y, 100) && near(r.h, 21), 'letter comb y/h', r);
  ok(r.cells.every(c => !c.brk), 'plain comb has no group breaks');
}

/* 3. DD/MM/YYYY grouped comb */
{
  const b = mask(595, 842);
  const starts = combRow(b, 100, 100, 18, 22, [2, 2, 4], 14);
  const r = D.detectAt(b.M, S, starts[0] + 9, 111);
  ok(r.kind === 'comb' && r.cells.length === 8, 'date comb 8 cells', r);
  ok(r.cells[2].brk === true && r.cells[4].brk === true && !r.cells[1].brk, 'date comb group breaks', r.cells);
  const L = D.combLetters('15/08/1998', r.cells);
  ok(L.letters.join('') === '15081998' && !L.over, 'combLetters date groups', L);
  /* tapping in the MM group still finds whole row */
  const r2 = D.detectAt(b.M, S, starts[3] + 9, 111);
  ok(r2.kind === 'comb' && r2.cells.length >= 6, 'date comb from MM tap', r2.cells && r2.cells.length);
}

/* 4. box / table cell */
{
  const b = mask(595, 842);
  b.rect(80, 200, 300, 60);
  const r = D.detectAt(b.M, S, 200, 230);
  ok(r.kind === 'box', 'box kind', r);
  ok(near(r.x, 80) && near(r.y, 200) && near(r.w, 299) && near(r.h, 59), 'box geometry', r);
  const f = D.detectAt(b.M, S, 200, 230, true);
  ok(f.kind === 'box', 'frame mode finds signature box', f);
}

/* 5. solid line + dotted line */
{
  const b = mask(595, 842);
  b.text(60, 290, 60);           /* label */
  b.hline(140, 300, 300);
  const r = D.detectAt(b.M, S, 200, 292);
  ok(r.kind === 'line' && near(r.y, 300) && near(r.x, 140), 'solid line', r);
  const b2 = mask(595, 842);
  b2.dotted(140, 300, 300);
  const r2 = D.detectAt(b2.M, S, 200, 292);
  ok(r2.kind === 'line' && near(r2.y, 300), 'dotted line', r2);
  const r3 = D.detectAt(b2.M, S, 200, 292, true);
  ok(r3.kind !== 'line', 'frame mode ignores dotted line', r3);
}

/* 6. tick-size small box */
{
  const b = mask(595, 842);
  b.rect(100, 400, 14, 14);
  b.text(125, 402, 90);
  const r = D.detectAt(b.M, S, 107, 407);
  ok(r.kind === 'comb' || r.kind === 'box', 'tick box detected', r);
  const w = r.kind === 'comb' ? r.cells[0].w : r.w;
  ok(w < 20, 'tick box is small', r);
}

/* 7. label recursion: tap label above letter boxes */
{
  const b = mask(595, 842);
  b.text(100, 470, 80);          /* label text above the boxes */
  combRow(b, 100, 490, 18, 22, [8], 0);
  const r = D.detectAt(b.M, S, 150, 478);
  ok(r.kind === 'comb' && r.cells.length === 8, 'label tap recurses to comb', r);
}

/* 8. faint / empty degradation: no ink, sparse noise -> free, no crash */
{
  const b = mask(595, 842);
  ok(D.detectAt(b.M, S, 300, 400).kind === 'free', 'blank page is free');
  /* faint boxes below mask threshold arrive as empty mask; simulate
     sparse specks instead */
  for (let i = 0; i < 200; i++) b.fill((i * 37) % 580, (i * 91) % 820, 1, 1);
  const r = D.detectAt(b.M, S, 300, 400);
  ok(r.kind === 'free', 'sparse noise degrades to free', r);
  ok(D.detectAt(b.M, S, 0, 0).kind === 'free', 'corner tap no crash');
  ok(D.detectAt(b.M, S, 594, 841).kind === 'free', 'far corner tap no crash');
}

/* 9. text row is not a rule */
{
  const b = mask(595, 842);
  b.text(80, 200, 320);
  b.text(80, 216, 320);
  const r = D.detectAt(b.M, S, 200, 204);
  ok(r.kind === 'free', 'printed text rows rejected as rules', r);
}

/* 10. combLetters grouping / overflow / spaces / capitals */
{
  const plain = Array.from({ length: 8 }, (_, i) => ({ x: i * 18, w: 17, brk: false }));
  let L = D.combLetters('15/08/1998', plain);
  ok(L.letters.join('') === '15081998' && !L.over, 'separators stripped into plain boxes', L);
  L = D.combLetters('ankit pareek', plain);
  ok(L.over === true && L.letters.join('') === 'ANKIT PA'.replace(' ', ''), 'overflow flagged, capitals, space blank', L);
  ok(L.letters[5] === '', 'space leaves box empty', L.letters);
  L = D.combLetters('ab', plain);
  ok(L.letters.join('') === 'AB' && !L.over, 'short text', L);
  const grouped = plain.map((c, i) => ({ ...c, brk: i === 2 || i === 4 }));
  L = D.combLetters('5/8/1998', grouped);
  ok(L.letters[0] === '5' && L.letters[2] === '8' && L.letters[4] === '1', 'short parts jump groups', L.letters);
  L = D.combLetters('15/08/199899', grouped);
  ok(L.over === true, 'grouped overflow flagged', L);
  L = D.combLetters('', plain);
  ok(!L.over && L.letters.every(c => c === ''), 'empty text', L);
}

console.log('\n' + pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);
