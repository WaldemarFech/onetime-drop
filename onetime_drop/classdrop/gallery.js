(function () {
  'use strict';
  var g = document.getElementById('grid');
  if (!g) return;
  var slug = g.dataset.slug, base = '/g/' + slug, feedUrl = base + '/feed';
  var $ = function (id) { return document.getElementById(id); };
  var st = $('live'), cnt = $('count'), tog = $('toggleAll'), favB = $('favOnly'), lb = $('lb');
  var items = [], etag = '', busy = false, firstDone = false, known = {}, open = {}, order = [];
  var favOnly = false, shown = [], cur = null, lastFocus = null, me = { admin: false, open: true };
  var favs = {};
  try { favs = JSON.parse(localStorage.getItem('fav:' + slug) || '{}') || {}; } catch (e) { favs = {}; }

  function saveFavs() { try { localStorage.setItem('fav:' + slug, JSON.stringify(favs)); } catch (e) { /* private mode */ } }
  function el(t, c, x) {
    var e = document.createElement(t);
    if (c) e.className = c;
    if (x !== undefined && x !== null) e.textContent = x;
    return e;
  }
  function p2(n) { return n < 10 ? '0' + n : '' + n; }
  function dayKey(ts) { var d = new Date(ts * 1000); return d.getFullYear() + '-' + p2(d.getMonth() + 1) + '-' + p2(d.getDate()); }
  function timeOf(ts) { return new Date(ts * 1000).toLocaleTimeString('de-DE', { hour: '2-digit', minute: '2-digit' }); }
  function dayLabel(k) {
    var a = k.split('-'), d = new Date(+a[0], +a[1] - 1, +a[2]);
    var t = new Date(), y = new Date(); y.setDate(t.getDate() - 1);
    var s = d.toLocaleDateString('de-DE', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' });
    if (k === dayKey(t.getTime() / 1000)) return 'Heute · ' + s;
    if (k === dayKey(y.getTime() / 1000)) return 'Gestern · ' + s;
    return s;
  }
  function online(ok) {
    if (!st) return;
    st.className = ok ? 'live' : 'live off';
    st.lastChild.nodeValue = ok ? 'live' : 'Verbindung weg – versuche es weiter';
  }

  // ---- moderation: admin (cookie from /admin/klassen) may do all, an uploader only deletes own things --------
  function post(fields) {
    var body = Object.keys(fields).map(function (k) { return encodeURIComponent(k) + '=' + encodeURIComponent(fields[k]); }).join('&');
    return fetch(base + '/m', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-Drop': '1' }, body: body
    }).then(function (r) { if (!r.ok) throw new Error(r.status); etag = ''; busy = false; tick(); });
  }
  function can(it) { return me.admin || it.mine; }
  function delItem(it) {
    if (!confirm('„' + it.filename + '“ löschen? Liegt 7 Tage im Papierkorb (Admin kann wiederherstellen).')) return;
    post({ op: 'delete-item', id: it.id }).catch(function () { alert('Löschen nicht möglich.'); });
  }
  function syncAdmin() {
    var a = $('adm'); if (!a) return;
    a.hidden = !me.admin;
    $('admUp').textContent = me.open ? '⏸ Abgabe schließen' : '▶ Abgabe öffnen';
  }
  if ($('admUp')) $('admUp').addEventListener('click', function () {
    post({ op: 'uploads', open: me.open ? '0' : '1' }).catch(function () { alert('Nicht möglich.'); });
  });
  if ($('admLock')) $('admLock').addEventListener('click', function () {
    if (confirm('Galerie sperren? Niemand kommt mehr hinein, die Dateien bleiben erhalten (Entsperren im Admin).'))
      post({ op: 'lock' }).catch(function () { alert('Nicht möglich.'); });
  });
  if ($('admAll')) $('admAll').addEventListener('click', function () {
    if (confirm('ALLE Dateien dieser Klasse in den Papierkorb legen?') && confirm('Wirklich alle? (7 Tage wiederherstellbar)'))
      post({ op: 'delete-all', confirm: 'ja' }).catch(function () { alert('Nicht möglich.'); });
  });
  if ($('lbdel')) $('lbdel').addEventListener('click', function () {
    var i = idx(); if (i >= 0) delItem(shown[i]);
  });

  // ---- grid with date accordion -------------------------------------------------------------
  function card(it, fresh) {
    var c = el('div', 'it' + (fresh ? ' new' : '')); c.dataset.id = it.id;
    var b = el('button', 'tb'); b.type = 'button'; b.setAttribute('aria-label', it.name + ': ' + it.filename);
    if (it.thumb) { var im = el('img'); im.src = base + '/t/' + it.id; im.alt = ''; im.loading = 'lazy'; b.appendChild(im); }
    else { b.appendChild(el('div', 'ic', it.ext)); }
    b.addEventListener('click', function () { openLb(it.id, b); });
    c.appendChild(b);
    var s = el('button', 'star' + (favs[it.id] ? ' on' : ''), favs[it.id] ? '★' : '☆');
    s.type = 'button'; s.setAttribute('aria-label', 'Favorit');
    s.addEventListener('click', function (ev) { ev.stopPropagation(); toggleFav(it.id); });
    c.appendChild(s);
    if (can(it)) {
      var d = el('button', 'del', '🗑'); d.type = 'button'; d.setAttribute('aria-label', 'Löschen');
      d.addEventListener('click', function (ev) { ev.stopPropagation(); delItem(it); });
      c.appendChild(d);
    }
    var cap = el('div', 'cap');
    cap.appendChild(el('b', 0, it.name));
    cap.appendChild(document.createTextNode(it.filename));
    cap.appendChild(el('br'));
    cap.appendChild(el('span', 'mut', timeOf(it.ts) + (it.notes.length ? ' · 💬 ' + it.notes.length : '')));
    if (it.comment) cap.appendChild(el('p', 'cmt', it.comment));
    c.appendChild(cap);
    return c;
  }

  function syncToggle() {
    if (!tog) return;
    var anyClosed = order.some(function (k) { return !open[k]; });
    tog.textContent = anyClosed ? 'Alle ausklappen' : 'Alle einklappen';
    tog.hidden = order.length < 2;
  }

  function render() {
    var sc = window.scrollY;
    var list = items.filter(function (it) { return !favOnly || favs[it.id]; });
    var groups = {};
    order = [];
    list.forEach(function (it) {
      var k = dayKey(it.ts);
      if (!groups[k]) { groups[k] = []; order.push(k); }
      groups[k].push(it);
    });
    order.sort().reverse();
    shown = [];
    g.textContent = '';
    if (!order.length) {
      g.appendChild(el('p', 'mut', favOnly ? 'Noch keine Favoriten markiert.' : 'Noch nichts hochgeladen – neue Abgaben erscheinen hier automatisch.'));
    }
    order.forEach(function (k, i) {
      if (!(k in open)) open[k] = (i === 0);              // default: only the newest day is open
      var arr = groups[k].sort(function (a, b) { return b.ts - a.ts; });
      var sec = el('section', 'day'), h = el('button', 'dayh'); h.type = 'button';
      h.appendChild(el('span', 'chev', '▸'));
      h.appendChild(el('span', 'dl', dayLabel(k)));
      h.appendChild(el('span', 'dc', arr.length + (arr.length === 1 ? ' Datei' : ' Dateien')));
      h.setAttribute('aria-expanded', open[k] ? 'true' : 'false');
      var body = el('div', 'grid'); body.hidden = !open[k];
      h.addEventListener('click', function () {
        open[k] = !open[k]; body.hidden = !open[k];
        h.setAttribute('aria-expanded', open[k] ? 'true' : 'false'); syncToggle();
      });
      arr.forEach(function (it) { shown.push(it); body.appendChild(card(it, firstDone && !known[it.id])); });
      sec.appendChild(h); sec.appendChild(body); g.appendChild(sec);
    });
    known = {}; items.forEach(function (it) { known[it.id] = 1; });
    firstDone = true;
    var nf = Object.keys(favs).filter(function (id) { return known[id]; }).length;
    if (cnt) cnt.textContent = items.length + (items.length === 1 ? ' Datei' : ' Dateien');
    if (favB) { favB.textContent = (favOnly ? '★' : '☆') + ' Favoriten' + (nf ? ' (' + nf + ')' : ''); favB.setAttribute('aria-pressed', favOnly ? 'true' : 'false'); }
    syncToggle();
    window.scrollTo(0, sc);
  }

  function toggleFav(id) {
    if (favs[id]) delete favs[id]; else favs[id] = 1;
    saveFavs(); render();
    if (cur === id) refreshInfo();
  }

  // ---- lightbox -----------------------------------------------------------------------------
  function idx() { for (var i = 0; i < shown.length; i++) if (shown[i].id === cur) return i; return -1; }
  function openLb(id, from) {
    cur = id; lastFocus = from || null; lb.hidden = false;
    document.body.classList.add('lbopen'); showCur(); $('lbx').focus();
  }
  function closeLb() {
    lb.hidden = true; cur = null; document.body.classList.remove('lbopen');
    if (lastFocus && document.body.contains(lastFocus)) lastFocus.focus();
  }
  function step(d) {
    var i = idx() + d;
    if (i < 0 || i >= shown.length) return;
    cur = shown[i].id; showCur();
  }
  function showCur() {
    var i = idx();
    if (i < 0) { closeLb(); return; }
    var it = shown[i], stg = $('lbstage');
    stg.textContent = '';
    var big = null;
    if (it.inline) { big = el('img'); big.src = base + '/f/' + it.id; }
    else if (it.thumb) { big = el('img'); big.src = base + '/t/' + it.id; }
    if (big) { big.alt = it.filename; stg.appendChild(big); } else { stg.appendChild(el('div', 'bigic', it.ext)); }
    $('lbpos').textContent = (i + 1) + ' / ' + shown.length;
    $('lbprev').hidden = (i === 0); $('lbnext').hidden = (i === shown.length - 1);
    $('lbdl').href = base + '/f/' + it.id;
    var vw = $('lbview'); vw.hidden = !it.pdf; vw.href = base + '/v/' + it.id;
    [shown[i - 1], shown[i + 1]].forEach(function (n) { if (n && n.inline) { var p = new Image(); p.src = base + '/f/' + n.id; } });
    refreshInfo();
  }
  function refreshInfo() {
    var i = idx();
    if (i < 0) return;
    var it = shown[i];
    $('lbfav').textContent = favs[it.id] ? '★' : '☆';
    $('lbdel').hidden = !can(it);
    $('lbfav').className = favs[it.id] ? 'on' : '';
    var meta = $('lbmeta'); meta.textContent = '';
    meta.appendChild(el('b', 'lbname', it.name));
    meta.appendChild(el('div', 'mut', it.filename + ' · ' + dayLabel(dayKey(it.ts)).replace(/ ·.*/, '') + ' ' + timeOf(it.ts)));
    if (it.comment) {
      var box = el('div', 'lbcmt'); box.appendChild(el('p', 'cmt', it.comment));
      if (navigator.clipboard) {
        var cp = el('button', 'cpy', 'Kopieren'); cp.type = 'button';
        cp.addEventListener('click', function () {
          navigator.clipboard.writeText(it.comment).then(function () { cp.textContent = 'Kopiert ✓'; setTimeout(function () { cp.textContent = 'Kopieren'; }, 1500); });
        });
        box.appendChild(cp);
      }
      meta.appendChild(box);
    }
    var nl = $('lbnotes'); nl.textContent = '';
    it.notes.forEach(function (n) {
      var d = el('div', 'note'); d.appendChild(el('b', 0, n.name)); d.appendChild(el('span', 'mut', ' · ' + timeOf(n.ts)));
      d.appendChild(el('div', 0, n.text));
      if (me.admin || n.mine) {
        var nb = el('button', 'cpy', '🗑 löschen'); nb.type = 'button';
        nb.addEventListener('click', function () {
          post({ op: 'delete-note', id: it.id, nid: n.id }).catch(function () { alert('Nicht möglich.'); });
        });
        d.appendChild(nb);
      }
      nl.appendChild(d);
    });
    if (!it.notes.length) nl.appendChild(el('p', 'mut', 'Noch keine Kommentare.'));
  }

  document.addEventListener('keydown', function (e) {
    if (lb.hidden) return;
    var typing = /^(INPUT|TEXTAREA)$/.test((e.target && e.target.tagName) || '');
    if (e.key === 'Escape') { e.preventDefault(); closeLb(); return; }
    if (typing) return;
    if (e.key === 'ArrowRight') { e.preventDefault(); step(1); }
    else if (e.key === 'ArrowLeft') { e.preventDefault(); step(-1); }
    else if (e.key === 'f' || e.key === 's') { toggleFav(cur); }
  });
  $('lbx').addEventListener('click', closeLb);
  $('lbprev').addEventListener('click', function () { step(-1); });
  $('lbnext').addEventListener('click', function () { step(1); });
  $('lbfav').addEventListener('click', function () { if (cur) toggleFav(cur); });
  $('lbstage').addEventListener('click', function (e) { if (e.target === this) closeLb(); });
  var tx = null;
  $('lbstage').addEventListener('touchstart', function (e) { tx = e.touches[0].clientX; }, { passive: true });
  $('lbstage').addEventListener('touchend', function (e) {
    if (tx === null) return;
    var dx = e.changedTouches[0].clientX - tx; tx = null;
    if (Math.abs(dx) > 50) step(dx < 0 ? 1 : -1);
  }, { passive: true });

  var nameIn = $('lbname'), textIn = $('lbtext'), errP = $('lberr');
  try { nameIn.value = localStorage.getItem('nm') || ''; } catch (e) { /* ignore */ }
  $('lbform').addEventListener('submit', function (e) {
    e.preventDefault();
    var it = shown[idx()];
    if (!it) return;
    var n = nameIn.value.trim(), t = textIn.value.trim();
    if (!n || !t) return;
    try { localStorage.setItem('nm', n); } catch (x) { /* ignore */ }
    errP.textContent = '';
    fetch(base + '/c/' + it.id, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-Drop': '1' },
      body: 'name=' + encodeURIComponent(n) + '&text=' + encodeURIComponent(t)
    }).then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); }).then(function (j) {
      it.notes = j.notes; textIn.value = ''; refreshInfo(); render();
    }).catch(function () { errP.textContent = 'Kommentar konnte nicht gesendet werden.'; });
  });

  if (tog) tog.addEventListener('click', function () {
    var anyClosed = order.some(function (k) { return !open[k]; });
    order.forEach(function (k) { open[k] = anyClosed; });
    render();
  });
  if (favB) favB.addEventListener('click', function () { favOnly = !favOnly; render(); });

  // ---- live feed ------------------------------------------------------------------------------
  function tick() {
    if (busy || document.hidden) return;
    busy = true;
    var h = {}; if (etag) h['If-None-Match'] = etag;
    fetch(feedUrl, { credentials: 'same-origin', headers: h, cache: 'no-store' }).then(function (r) {
      if (r.status === 304) return null;
      if (r.status === 401 || r.status === 404) { location.reload(); return null; }
      etag = r.headers.get('ETag') || '';
      return r.json();
    }).then(function (j) {
      if (j) { items = j.items; if (j.me) { me = j.me; syncAdmin(); } render(); if (!lb.hidden) { if (idx() < 0) closeLb(); else refreshInfo(); } }
      online(true);
    }).catch(function () { online(false); }).then(function () { busy = false; });
  }
  setInterval(tick, 6000 + Math.floor(Math.random() * 2000));
  document.addEventListener('visibilitychange', function () { if (!document.hidden) tick(); });
  tick();
})();
