// jarvis-ui Geheimnis-Feld: Augen-Umschalter (anzeigen/verbergen). Owner 24.10.: das Icon MUSS wechseln und das ist ein Kit-Baustein.
// Markup (Server oder Client, ohne Build):
//   <div class="ju-secret">
//     <input type="password" id="pw" autocomplete="new-password">
//     <button type="button" class="ju-eye" data-ju-eye="pw"></button>   <!-- Ziel: id von <input> oder <textarea>/anderem Element -->
//   </div>
// Optionale Attribute am Button: data-label-show="Passwort anzeigen" data-label-hide="Passwort verbergen"
//   data-label-masked="Passwort verborgen" (Ansage) data-semantics="action|state" data-hide-after="30" (Sekunden, 0 = aus).
// Icon-Logik (Default "action", Owner-Wortlaut): Wert verborgen = offenes Auge (Klick zeigt), Wert sichtbar = durchgestrichenes Auge (Klick verbirgt).
//   "state": umgekehrt (Icon zeigt den aktuellen Zustand).
// Sicherheit (Schulterblick): automatisch wieder verbergen bei Tab-Wechsel/pagehide, nach Leerlauf (Default 30 s), beim Absenden.
// Zugaenglichkeit: aria-label wechselt mit der Aktion (kein aria-pressed zusaetzlich), Statusansage (role=status), Trefferflaeche 44 px, Icon aus currentColor.
// Rendert nur per createElementNS (kein innerHTML). Importieren genuegt: initSecrets() laeuft bei DOMContentLoaded, <ju-secret-init> nicht noetig.
const NS = 'http://www.w3.org/2000/svg';
const OUTLINE = 'M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z';

/** Rein: welches Icon, welche Beschriftung, fuer den Zustand `shown`. semantics 'action' (Default) | 'state'. */
export function eyeState(shown, semantics = 'action', labels = {}) {
  const l = { show: 'Anzeigen', hide: 'Verbergen', masked: 'Verborgen', ...labels };
  const open = semantics === 'state' ? !!shown : !shown;
  return { icon: open ? 'eye' : 'eye-off', label: shown ? l.hide : l.show, announce: shown ? '' : l.masked, shown: !!shown };
}

/** SVG-Icon ('eye' | 'eye-off') per createElementNS (stroke = currentColor, siehe .ju-eye svg). */
export function eyeIcon(kind) {
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('focusable', 'false');
  svg.dataset.icon = kind;
  const p = document.createElementNS(NS, 'path'); p.setAttribute('d', OUTLINE); svg.appendChild(p);
  const c = document.createElementNS(NS, 'circle'); c.setAttribute('cx', '12'); c.setAttribute('cy', '12'); c.setAttribute('r', '3'); svg.appendChild(c);
  if (kind === 'eye-off') { const s = document.createElementNS(NS, 'path'); s.setAttribute('d', 'M3 3l18 18'); svg.appendChild(s); }
  return svg;
}

const labelsOf = (b) => ({ show: b.dataset.labelShow, hide: b.dataset.labelHide, masked: b.dataset.labelMasked });
const targetOf = (b) => document.getElementById(b.dataset.juEye);
const isShown = (b) => b.dataset.shown === '1';
let live = null;
const timers = new WeakMap();

function announce(text) {
  if (!text) return;
  if (!live || !live.isConnected) {
    live = document.createElement('div');
    live.className = 'ju-sr'; live.setAttribute('role', 'status'); live.setAttribute('aria-live', 'polite');
    document.body.appendChild(live);
  }
  live.textContent = ''; live.textContent = text;
}

/** Zustand setzen (Ziel + Icon + Beschriftung). Der Cursor bleibt erhalten. */
export function setShown(btn, shown, { silent = false } = {}) {
  const t = targetOf(btn); if (!t) return;
  const st = eyeState(shown, btn.dataset.semantics || 'action', labelsOf(btn));
  if (t.tagName === 'INPUT') {
    const a = t.selectionStart, z = t.selectionEnd;
    t.type = shown ? 'text' : 'password';
    try { if (a != null) t.setSelectionRange(a, z); } catch { /* manche Typen */ }
  } else t.classList.toggle('ju-masked', !shown);
  btn.dataset.shown = shown ? '1' : '0';
  if (shown) btn.setAttribute('data-shown', '1'); else btn.removeAttribute('data-shown');
  btn.setAttribute('aria-label', st.label); btn.title = st.label;
  btn.replaceChildren(eyeIcon(st.icon));
  clearTimeout(timers.get(btn));
  const secs = btn.dataset.hideAfter === undefined ? 30 : Number(btn.dataset.hideAfter);
  if (shown && secs > 0) timers.set(btn, setTimeout(() => setShown(btn, false), secs * 1000));
  if (!shown && !silent) announce(st.announce);
}

/** Alle [data-ju-eye] unter root verdrahten (idempotent). */
export function initSecrets(root = document) {
  for (const b of root.querySelectorAll('[data-ju-eye]')) {
    if (b.dataset.juInit) continue;
    b.dataset.juInit = '1';
    const t = targetOf(b); if (!t) continue;
    if (t.tagName !== 'INPUT') t.classList.add('ju-masked');
    setShown(b, false, { silent: true });
    b.addEventListener('click', () => setShown(b, !isShown(b)));
    t.addEventListener('input', () => { if (isShown(b)) setShown(b, true, { silent: true }); }); // Leerlauf-Timer neu starten
    t.form?.addEventListener('submit', () => setShown(b, false, { silent: true }));
  }
}

/** Alles Sichtbare wieder verbergen (Tab-Wechsel / pagehide). */
export function maskAll(root = document) {
  for (const b of root.querySelectorAll('[data-ju-eye]')) if (isShown(b)) setShown(b, false);
}

if (typeof document !== 'undefined') {
  const boot = () => initSecrets();
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot); else boot();
  document.addEventListener('visibilitychange', () => { if (document.hidden) maskAll(); });
  addEventListener('pagehide', () => maskAll());
}
