/* HankoSign signature pad — peer-grade draw capture for mouse, finger
   and stylus. Stroke-model based: points are stored normalised (0..1)
   so the pad survives resize/rotation, renders crisply at
   devicePixelRatio (supersampled), smooths with quadratic curves and
   velocity-based ink width, supports undo-last-stroke, ignores extra
   touches while drawing (palm rejection), and exports a trimmed,
   transparent, high-resolution PNG exactly as it will stamp.
   No dependencies, no CDN. Global: window.HankoSigPad. */
(function () {
  'use strict';

  function create(canvas, opts) {
    if (!canvas) return null;
    opts = opts || {};
    var onChange = typeof opts.onChange === 'function' ? opts.onChange : function () {};
    var ink = opts.ink || '#141828';
    var exportWidth = opts.exportWidth || 1400;
    var strokes = [];           /* [{points:[{x,y,w}]}] normalised x/y, w = ink width in css px at capture */
    var activeId = null;        /* pointerId currently drawing; others ignored */
    var current = null;
    var captureCss = null; /* pad size at first stroke: export aspect
                              must not change if the phone rotates */
    var lastPoint = null, lastTime = 0, lastWidth = 2.6;

    var lastCss = null; /* last visible size: export must work after
                           the modal closes and the pad is hidden */
    function cssSize() {
      var r = canvas.getBoundingClientRect();
      if (r.width > 10 && r.height > 10) lastCss = { w: r.width, h: r.height };
      if (lastCss) return lastCss;
      return { w: Math.max(1, r.width), h: Math.max(1, r.height) };
    }

    /* Backing store: css size x DPR, supersampled so ink stays crisp
       on retina phones and in the stamped PDF. Capped for memory. */
    function fitBacking() {
      var s = cssSize();
      var dpr = Math.min(3, window.devicePixelRatio || 1);
      var scale = Math.max(dpr, Math.min(3, 1400 / s.w));
      var bw = Math.min(2100, Math.round(s.w * scale));
      var bh = Math.max(1, Math.round(bw * s.h / s.w));
      if (canvas.width !== bw || canvas.height !== bh) {
        canvas.width = bw; canvas.height = bh;
      }
      return { w: bw, h: bh, cssW: s.w, cssH: s.h };
    }

    function drawGuide(ctx, W, H) {
      /* Baseline the signer writes on; guide is display-only and is
         never part of the exported image. */
      var y = H * 0.78;
      ctx.save();
      ctx.strokeStyle = 'rgba(20,24,40,.18)';
      ctx.lineWidth = Math.max(1, H / 160);
      ctx.setLineDash([H / 28, H / 36]);
      ctx.beginPath(); ctx.moveTo(W * 0.04, y); ctx.lineTo(W * 0.96, y); ctx.stroke();
      ctx.setLineDash([]);
      ctx.strokeStyle = 'rgba(20,24,40,.45)';
      ctx.lineWidth = Math.max(1.4, H / 110);
      var x = W * 0.045, r = H * 0.045;
      ctx.beginPath();
      ctx.moveTo(x - r, y - r); ctx.lineTo(x + r, y + r);
      ctx.moveTo(x + r, y - r); ctx.lineTo(x - r, y + r);
      ctx.stroke();
      ctx.restore();
    }

    function renderStroke(ctx, stroke, W, H, cssW) {
      var pts = stroke.points;
      if (!pts.length) return;
      var sx = W, sy = H, wScale = W / cssW;
      ctx.save();
      ctx.strokeStyle = ink; ctx.fillStyle = ink;
      ctx.lineCap = 'round'; ctx.lineJoin = 'round';
      if (pts.length === 1) {
        var p0 = pts[0];
        ctx.beginPath();
        ctx.arc(p0.x * sx, p0.y * sy, Math.max(1, p0.w * wScale / 2), 0, Math.PI * 2);
        ctx.fill(); ctx.restore(); return;
      }
      /* Quadratic smoothing through midpoints, segment width from the
         velocity captured per point — slow = fuller ink, fast = finer. */
      for (var i = 1; i < pts.length; i++) {
        var a = pts[i - 1], b = pts[i];
        var mx = (a.x + b.x) / 2 * sx, my = (a.y + b.y) / 2 * sy;
        ctx.lineWidth = Math.max(0.8, ((a.w + b.w) / 2) * wScale);
        ctx.beginPath();
        if (i === 1) ctx.moveTo(a.x * sx, a.y * sy);
        else {
          var pa = pts[i - 2];
          ctx.moveTo((pa.x + a.x) / 2 * sx, (pa.y + a.y) / 2 * sy);
        }
        ctx.quadraticCurveTo(a.x * sx, a.y * sy, mx, my);
        ctx.stroke();
      }
      var last = pts[pts.length - 1], prev = pts[pts.length - 2];
      ctx.lineWidth = Math.max(0.8, last.w * wScale);
      ctx.beginPath();
      ctx.moveTo((prev.x + last.x) / 2 * sx, (prev.y + last.y) / 2 * sy);
      ctx.lineTo(last.x * sx, last.y * sy);
      ctx.stroke();
      ctx.restore();
    }

    function redraw() {
      var b = fitBacking();
      var ctx = canvas.getContext('2d');
      ctx.clearRect(0, 0, b.w, b.h);
      drawGuide(ctx, b.w, b.h);
      strokes.forEach(function (s) { renderStroke(ctx, s, b.w, b.h, b.cssW); });
      if (current) renderStroke(ctx, current, b.w, b.h, b.cssW);
    }

    function pointFromEvent(e) {
      var r = canvas.getBoundingClientRect();
      var x = (e.clientX - r.left) / r.width;
      var y = (e.clientY - r.top) / r.height;
      x = Math.min(1, Math.max(0, x)); y = Math.min(1, Math.max(0, y));
      var now = e.timeStamp || Date.now();
      var width = lastWidth;
      if (lastPoint) {
        var dx = (x - lastPoint.x) * r.width, dy = (y - lastPoint.y) * r.height;
        var dist = Math.sqrt(dx * dx + dy * dy);
        var dt = Math.max(1, now - lastTime);
        var velocity = dist / dt; /* css px per ms */
        var target = 3.4 - Math.min(1.9, velocity * 1.15);
        if (e.pointerType === 'pen' && e.pressure > 0) {
          target = 1.4 + e.pressure * 2.6;
        }
        width = lastWidth + (target - lastWidth) * 0.45; /* ease, no jumps */
        width = Math.min(3.8, Math.max(1.3, width));
      }
      lastTime = now; lastWidth = width;
      var p = { x: x, y: y, w: width };
      lastPoint = p;
      return p;
    }

    function changed() { onChange(strokes.length > 0 || !!current); }

    canvas.addEventListener('pointerdown', function (e) {
      if (activeId !== null) return;            /* palm / second finger */
      if (e.pointerType === 'mouse' && e.button !== 0) return;
      e.preventDefault();
      activeId = e.pointerId;
      lastPoint = null; lastWidth = 2.6;
      if (!captureCss) captureCss = cssSize();
      current = { points: [pointFromEvent(e)] };
      try { canvas.setPointerCapture(e.pointerId); } catch (err) {}
      redraw(); changed();
    });
    canvas.addEventListener('pointermove', function (e) {
      if (activeId === null || e.pointerId !== activeId || !current) return;
      e.preventDefault();
      var events = (e.getCoalescedEvents && e.getCoalescedEvents()) || [];
      if (!events.length) events = [e];
      for (var i = 0; i < events.length; i++) {
        var p = pointFromEvent(events[i]);
        var prev = current.points[current.points.length - 1];
        var r = canvas.getBoundingClientRect();
        var dx = (p.x - prev.x) * r.width, dy = (p.y - prev.y) * r.height;
        if (dx * dx + dy * dy >= 0.35) current.points.push(p); /* drop jitter */
      }
      redraw();
    });
    function endStroke(e) {
      if (activeId === null || (e && e.pointerId !== activeId)) return;
      if (current && current.points.length) strokes.push(current);
      current = null; activeId = null; lastPoint = null;
      redraw(); changed();
    }
    canvas.addEventListener('pointerup', endStroke);
    canvas.addEventListener('pointercancel', endStroke);
    canvas.addEventListener('contextmenu', function (e) { e.preventDefault(); });

    if (window.ResizeObserver) {
      var ro = new ResizeObserver(function () { redraw(); });
      ro.observe(canvas);
    } else {
      window.addEventListener('resize', redraw);
      window.addEventListener('orientationchange', function () { setTimeout(redraw, 60); });
    }

    function bbox() {
      var minX = 1, minY = 1, maxX = 0, maxY = 0, any = false;
      var s = captureCss || cssSize();
      var all = current ? strokes.concat([current]) : strokes;
      all.forEach(function (stroke) {
        stroke.points.forEach(function (p) {
          any = true;
          var rx = (p.w / 2) / s.w, ry = (p.w / 2) / s.h; /* ink radius */
          if (p.x - rx < minX) minX = p.x - rx;
          if (p.x + rx > maxX) maxX = p.x + rx;
          if (p.y - ry < minY) minY = p.y - ry;
          if (p.y + ry > maxY) maxY = p.y + ry;
        });
      });
      return any ? { minX: minX, minY: minY, maxX: maxX, maxY: maxY } : null;
    }

    /* Trimmed transparent PNG at stamp resolution. Padding keeps ink
       off the edge; minimum height keeps flat signatures valid for
       the server image checks. */
    function toDataURL() {
      var box = bbox();
      if (!box) return '';
      var s = captureCss || cssSize();
      var padX = 0.02, padY = 0.06;
      var x0 = Math.max(0, box.minX - padX), x1 = Math.min(1, box.maxX + padX);
      var y0 = Math.max(0, box.minY - padY), y1 = Math.min(1, box.maxY + padY);
      var aspect = ((x1 - x0) * s.w) / Math.max(1, (y1 - y0) * s.h);
      var outW = exportWidth;
      var outH = Math.round(outW / aspect);
      if (outH < 90) { outH = 90; outW = Math.round(outH * aspect); }
      if (outH > 700) { outH = 700; outW = Math.round(outH * aspect); }
      var off = document.createElement('canvas');
      off.width = outW; off.height = outH;
      var ctx = off.getContext('2d');
      /* Re-render strokes mapped from the trimmed box, ink width
         scaled from capture css px to export px. */
      var scaleX = outW / ((x1 - x0) * s.w);
      (current ? strokes.concat([current]) : strokes).forEach(function (stroke) {
        var mapped = { points: stroke.points.map(function (p) {
          return {
            x: (p.x - x0) / (x1 - x0),
            y: (p.y - y0) / (y1 - y0),
            w: p.w * scaleX
          };
        }) };
        renderStroke(ctx, mapped, outW, outH, outW);
      });
      return off.toDataURL('image/png');
    }

    redraw();
    return {
      clear: function () { strokes = []; current = null; captureCss = null; redraw(); changed(); },
      undo: function () { strokes.pop(); if (!strokes.length) captureCss = null; redraw(); changed(); },
      isDirty: function () { return strokes.length > 0 || !!current; },
      strokeCount: function () { return strokes.length; },
      inkSize: function () {
        var b = bbox();
        return b ? { w: b.maxX - b.minX, h: b.maxY - b.minY } : { w: 0, h: 0 };
      },
      toDataURL: toDataURL,
      redraw: redraw
    };
  }

  window.HankoSigPad = { create: create };
})();
