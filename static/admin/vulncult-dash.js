/* Control dashboards: count-up figures and scroll-in reveals.
   Purely decorative: the server-rendered numbers are already correct, and
   nothing runs when the viewer prefers reduced motion. */
(function () {
  'use strict';
  var root = document.querySelector('.vcd');
  if (!root) return;
  var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  root.classList.add('vcd-js');
  if (reduce) {
    root.classList.add('vcd-static');
    return;
  }

  var NUM = /^(\D*?)(-?\d[\d,]*(?:\.\d+)?)(.*)$/;

  function countUp(el) {
    if (el.children.length) return;
    var text = el.textContent.trim();
    var m = NUM.exec(text);
    if (!m) return;
    var prefix = m[1], raw = m[2], suffix = m[3];
    // Only plain figures ("$1,240", "2.6%", "177 ms"), never prose like "1 day ago".
    if (prefix.length > 2 || suffix.length > 4) return;
    var target = parseFloat(raw.replace(/,/g, ''));
    if (!isFinite(target) || target === 0) return;
    var decimals = (raw.split('.')[1] || '').length;
    var commas = raw.indexOf(',') !== -1 || target >= 1000;
    var start = null, duration = 900;
    el.setAttribute('aria-label', text);
    function fmt(v) {
      var s = v.toFixed(decimals);
      if (commas) {
        var parts = s.split('.');
        parts[0] = parts[0].replace(/\B(?=(\d{3})+(?!\d))/g, ',');
        s = parts.join('.');
      }
      return prefix + s + suffix;
    }
    function step(ts) {
      if (start === null) start = ts;
      var t = Math.min(1, (ts - start) / duration);
      var eased = 1 - Math.pow(1 - t, 3);
      el.textContent = fmt(target * eased);
      if (t < 1) requestAnimationFrame(step);
      else el.textContent = text;
    }
    requestAnimationFrame(step);
  }

  var cards = root.querySelectorAll('.vcd-card, .vcd-kpis');
  function reveal(card) {
    card.classList.add('is-in');
    card.querySelectorAll('[data-count], .vcd-stats dd, .vcd-legend-value, .vcd-bar-count').forEach(countUp);
  }
  if (!('IntersectionObserver' in window)) {
    cards.forEach(reveal);
    return;
  }
  var io = new IntersectionObserver(function (entries) {
    entries.forEach(function (entry) {
      if (entry.isIntersecting) {
        reveal(entry.target);
        io.unobserve(entry.target);
      }
    });
  }, { threshold: 0.12 });
  cards.forEach(function (card) { io.observe(card); });
})();
