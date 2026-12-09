"""Class admin under /admin/klassen (Traefik forwardAuth → Authelia 2FA sets Remote-User).

Only requests from a trusted proxy with a Remote-User in cfg.admin_users are served.
State-changing actions are POST-only, Origin-checked and carry an HMAC CSRF token.
"""
from __future__ import annotations

import hashlib
import hmac
import html
import os
import tempfile
import re
import time
import zipfile
from urllib.parse import parse_qs

from . import pages

BASE = "/admin/klassen"
R_CLASS = re.compile(BASE + r"/([a-z0-9]{3,8})")
R_ZIP = re.compile(BASE + r"/([a-z0-9]{3,8})/export\.zip")
ACTIONS = {"end-sessions", "restore-item", "purge-item", "empty-trash", "uploads", "set-password", "delete-note", "unban", "create", "rotate", "gallery", "gallery-off", "hide", "unhide", "delete-item", "delete-class"}
_E = html.escape


def _user(h) -> str | None:
    if h.client_address[0] not in h.cfg.trusted_proxies:
        return None
    users = h.headers.get_all("Remote-User") or []
    if len(users) != 1 or users[0] not in h.cfg.admin_users:
        return None
    return users[0]


def handle(h, method: str) -> None:
    user = _user(h)
    path = h.path.split("?", 1)[0]
    if user is None or len(path) > 128:
        return h._not_found()
    # remember the owner for the public gallery (moderation icons): signed, HttpOnly, 8 h
    h._xcookie = ("cadm=" + h.store.sign_blob("admin", {"u": user, "ep": h.store.admin_epoch()}, 2 * 3600) +
                  "; Max-Age=7200; Path=/; HttpOnly; Secure; SameSite=Strict")
    if method == "GET":
        if path == BASE:
            return _index(h, user)
        if m := R_ZIP.fullmatch(path):
            return _zip(h, m.group(1))
        if m := R_CLASS.fullmatch(path):
            return _detail(h, user, m.group(1))
        return h._not_found()
    if not h._origin_ok(admin=True):
        return h._not_found()
    form = h._read_form()
    if form is None or not hmac.compare_digest(form.get("csrf", ""), _csrf(h, user)):
        return h._not_found()
    act = path[len(BASE) + 1:]
    if act not in ACTIONS:
        return h._not_found()
    try:
        _do(h, user, act, form)
    except (ValueError, KeyError) as exc:
        h._send(400, _page("Fehler", f"<div class=card><p class=err>{_E(str(exc))}</p>"
                                     f"<p><a href='{BASE}'>zurück</a></p></div>"))


def _csrf(h, user: str) -> str:
    # stable per admin user; bound to the store key (never leaves the admin pages)
    return hmac.new(h.store.subkey("csrf"), b"admin-csrf|" + user.encode(), hashlib.sha256).hexdigest()


def _btn(csrf: str, act: str, label: str, **fields) -> str:
    hidden = "".join(f"<input type=hidden name={k} value='{_E(str(v))}'>" for k, v in fields.items())
    cls = "danger" if act.startswith("delete") or act in ("purge-item", "empty-trash") else ""
    return (f"<form class=in method=post action='{BASE}/{act}'>"
            f"<input type=hidden name=csrf value='{_E(csrf)}'>{hidden}"
            f"<button type=submit class='{cls}'>{_E(label)}</button></form>")


def _page(title: str, body: str) -> bytes:
    return pages.page(title, body)


def _index(h, user: str) -> None:
    csrf = _csrf(h, user)
    now = time.time()
    host = h.cfg.base_url.split("://", 1)[-1]
    q = parse_qs(h.path.split("?", 1)[1]) if "?" in h.path else {}
    flt = (q.get("f") or ["all"])[0][:16]
    flt = flt if flt in ("all", "live", "closed", "expired") else "all"
    needle = (q.get("s") or [""])[0].strip().lower()[:60]

    classes = []
    for c in sorted(h.store.list_classes(), key=lambda c: -c["expires_at"]):
        live = c["expires_at"] > now
        closed = not c.get("uploads_open", True)
        state = "live" if (live and not closed) else "closed" if live else "expired"
        classes.append((c, live, closed, state))
    counts = {k: sum(1 for _, _, _, st in classes if st == k) for k in ("live", "closed", "expired")}

    shown = [c for c in classes
             if (flt == "all" or c[3] == flt)
             and (not needle or needle in c[0]["label"].lower() or needle in c[0]["code"].lower())]

    def chip(key, label, n):
        # the active state is a CSS class affordance; an inline style would be dropped by the
        # page CSP (style-src 'sha256-…', no unsafe-inline)
        cur = " aria-pressed=true" if flt == key else ""
        return f"<a class=chip{cur} href='{BASE}?f={key}'>{_E(label)} ({n if key != 'all' else len(classes)})</a>"
    active = ("Alle" if flt == "all" else {"live": "Aktiv", "closed": "Abgabe geschlossen",
                                           "expired": "Abgelaufen"}[flt])
    raw = (h.path.split("?", 1)[1] if "?" in h.path else "")
    raw_needle = parse_qs(raw).get("s", [""])[0][:60]
    filters = ("<div class=card><div class=filters>"
               + "".join(chip(k, lbl, len(classes) if k == "all" else counts[k])
                         for k, lbl in (("all", "Alle"), ("live", "Aktiv"),
                                        ("closed", "Abgabe geschlossen"), ("expired", "Abgelaufen")))
               + f"</div><form method=get action='{BASE}' class=search>"
               f"<input type=search name=s value='{_E(raw_needle)}' placeholder='Klasse suchen (Name oder Code)' "
               "maxlength=60><button type=submit>Suchen</button>"
               + (f"<a href='{BASE}'>zurücksetzen</a>" if (needle or flt != "all") else "")
               + "</form>"
               + f"<p class=mut>{len(shown)} von {len(classes)} Klassen"
               + (f" · Filter: {active}" if flt != "all" else "")
               + (f" · Suche: „{_E(raw_needle)}“" if needle else "")
               + "</p></div>")
    cards = []
    for c, live, closed, _state in shown:
        code = c["code"]
        its = h.store.list_items(code, include_hidden=True)
        n, mb = len(its), sum(i["size"] for i in its) / 1e6
        hidden = sum(1 for i in its if i.get("hidden"))
        try:
            gal = h.store.gallery_info(code)
        except (KeyError, ValueError):
            gal = None
        gal_link = (f"<b><a href='/g/{_E(gal['slug'])}'>{_E(host)}/g/{_E(gal['slug'])}</a> → Admin-Ansicht (mit Löschfunktion)</b>"
                    if gal else "<span class=mut>deaktiviert</span>")
        exp = time.strftime("%d.%m.%Y", time.localtime(c["expires_at"]))
        last = (time.strftime("%d.%m. %H:%M", time.localtime(max(i["created_at"] for i in its)))
                if its else "–")
        pw_form = (f"<details class=pw><summary>Passwort ändern</summary>"
                   f"<form method=post action='{BASE}/set-password'>"
                   f"<input type=hidden name=csrf value='{_E(csrf)}'>"
                   f"<input type=hidden name=code value='{_E(code)}'>"
                   "<input type=text name=password maxlength=32 placeholder='neues Passwort (leer = generiert)'>"
                   "<button type=submit>Setzen</button></form></details>")
        cards.append(
            f"<div class=card data-state='{_state}'><b>{_E(c['label'])}</b>"
            f"<span class='badge{'' if (live and not closed) else ' off'}'>{'aktiv' if (live and not closed) else ('Abgabe geschlossen' if live else 'abgelaufen')}</span>"
            + f"<div class=kv><span>Abgabe</span><b>{_E(host)}/{code}</b>"
            f"<span>Galerie</span>{gal_link}"
            + (f"<span>Dateien</span><span>{n}{f' ({hidden} versteckt)' if hidden else ''} · {mb:.1f} MB · "
               f"zuletzt {last}</span>" if its else "<span>Dateien</span><span>keine</span>")
            + f"<span>Gültig bis</span><span>{exp}</span></div>"
            + pw_form
            + f"<a href='{BASE}/{code}'>Dateien & ZIP-Export →</a></div>")
    empty = not cards
    if empty:
        hint = ("Noch keine Klasse angelegt." if not classes and not needle and flt == "all"
                else "Keine Klasse für diesen Filter"
                + (f" / die Suche „{_E(raw_needle)}“" if needle else "") + ".")
        cards.append(f"<div class=card><p class=mut>{hint}</p></div>")
    how = ("<div class=card><b>So funktioniert's</b><ol class=steps>"
           "<li>Klasse anlegen → du bekommst Abgabe-Link, Passwort und Galerie-Link.</li>"
           "<li>Link + Passwort an die Klasse geben (Tafel/Chat). Schüler geben Namen an und laden hoch.</li>"
           "<li>Nach der Abgabe sehen sie die Galerie der Klasse (gleiches Passwort).</li>"
           "<li>Nach Ablauf wird die Klasse samt Dateien automatisch gelöscht.</li></ol></div>")
    form = (f"<details class=card{' open' if empty else ''}><summary>+ Neue Klasse anlegen</summary>"
            f"<form method=post action='{BASE}/create' autocomplete=off>"
            f"<input type=hidden name=csrf value='{_E(csrf)}'>"
            "<label>Name der Klasse</label><input type=text name=label maxlength=60 required "
            "placeholder='z.B. 7b Kunst'>"
            f"<label>Kurzlink {host}/… (3–8 Zeichen a–z, 2–9, ohne i l o; leer = zufällig)</label><input type=text name=code maxlength=8>"
            "<label>Passwort (mind. 8 Zeichen, leer = generiert)</label>"
            "<input type=text name=password maxlength=32>"
            "<label>Gültig (Tage)</label><input type=text name=days value=30 maxlength=3>"
            "<label>Galerie-Link /g/… (leer = zufällig, z.B. 7b-kunst)</label>"
            "<input type=text name=gallery maxlength=24>"
            "<button type=submit>Anlegen</button></form></details>")
    sess = (f"<details class=card><summary>Moderations-Sitzungen</summary><p class=mut>Als Admin eingeloggt erscheinen in der "
            "Galerie Lösch-Symbole. Dieser Knopf macht alle solchen Sitzungen sofort ungültig (z. B. nach Benutzung an einem "
            "fremden PC).</p>" + _btn(csrf, "end-sessions", "Alle Moderations-Sitzungen beenden") + "</details>")
    body = _bans_card(h, csrf) + form + filters + "<div class=cols>" + "".join(cards) + "</div>" + sess + how
    h._send(200, pages.page("Klassen-Drop · Admin", body, wide=True))


def _detail(h, user: str, code: str, extra: str = "") -> None:
    cls = h._cls(code) if _exists(h, code) else None
    if cls is None and _exists(h, code):
        cls = {"label": code}
    if cls is None:
        return h._not_found()
    csrf = _csrf(h, user)
    items = []
    for it in h.store.list_items(code, include_hidden=True):
        t = time.strftime("%d.%m. %H:%M", time.localtime(it["created_at"]))
        hid = it.get("hidden")
        items.append(
            f"<div class=card><b>{_E(it['name'])}</b> – {_E(it['filename'])} "
            f"<span class=mut>{t} · {it['size'] / 1e6:.1f} MB{' · versteckt' if hid else ''}</span><br>"
            + (f"<p class=cmt>{_E(it.get('comment', ''))}</p>" if it.get("comment") else "")
            + "".join(f"<div class=note><b>{_E(n['name'])}</b>: {_E(n['text'])} "
                      + _btn(csrf, "delete-note", "🗑", code=code, id=it["id"], nid=n["id"]) + "</div>"
                      for n in it.get("notes", []))
            + _btn(csrf, "unhide" if hid else "hide", "Zeigen" if hid else "Verstecken", code=code, id=it["id"])
            + " " + _btn(csrf, "delete-item", "In den Papierkorb", code=code, id=it["id"]) + "</div>")
    is_open = cls.get("uploads_open", True)
    trash = h.store.trash(code)
    trash_rows = "".join(
        f"<div class=banrow><span>{_E(t['name'])} – {_E(t['filename'])}<br><span class=mut>gelöscht "
        f"{time.strftime('%d.%m. %H:%M', time.localtime(t['deleted_at']))} · wird nach 7 Tagen entfernt</span></span><span>"
        + _btn(csrf, "restore-item", "Wiederherstellen", code=code, id=t["id"])
        + _btn(csrf, "purge-item", "Endgültig löschen", code=code, id=t["id"]) + "</span></div>" for t in trash)
    trash_card = (f"<details class=card{' open' if trash else ''}><summary>Papierkorb ({len(trash)})</summary>"
                  + (trash_rows + _btn(csrf, "empty-trash", "Papierkorb leeren", code=code) if trash
                     else "<p class=mut>Leer. Gelöschte Dateien bleiben hier 7 Tage wiederherstellbar.</p>") + "</details>")
    tools = (f"<div class=card><b>Notbremse &amp; Werkzeuge</b><p>Abgabe: <b>{'offen' if is_open else 'geschlossen'}</b> "
             + _btn(csrf, "uploads", "Abgabe schließen" if is_open else "Abgabe wieder öffnen", code=code,
                    open="0" if is_open else "1")
             + "</p><p class=mut>Geschlossen: niemand kann neue Dateien abgeben, die Galerie bleibt sichtbar.</p>"
             f"<form method=post action='{BASE}/set-password' autocomplete=off>"
             f"<input type=hidden name=csrf value='{_E(csrf)}'><input type=hidden name=code value='{code}'>"
             "<label>Neues Klassen-Passwort (mind. 8 Zeichen) – beendet alle bestehenden Anmeldungen</label>"
             "<input type=text name=password maxlength=64 required><button type=submit>Passwort ändern</button></form></div>")
    danger = (f"<details class=card><summary>Klasse komplett löschen</summary>"
              f"<form method=post action='{BASE}/delete-class' autocomplete=off>"
              f"<input type=hidden name=csrf value='{_E(csrf)}'><input type=hidden name=code value='{code}'>"
              f"<label>Zur Bestätigung das Kürzel <b>{code}</b> eintippen (löscht Klasse und alle Dateien endgültig)</label>"
              "<input type=text name=confirm maxlength=8 required><button type=submit class=danger>Endgültig löschen</button>"
              "</form></details>")
    head = (f"<div class=card>{extra}<p>Abgabe-Link: <b>{h.cfg.base_url}/{code}</b></p>"
            + f"<a href='{BASE}/{code}/export.zip'>ZIP-Export</a> · <a href='{BASE}'>alle Klassen</a></div>"
            + tools + _gallery_card(h, csrf, code) + trash_card + danger)
    h._send(200, _page(f"Klasse {cls['label']}", head + "".join(items)))


def _do(h, user: str, act: str, f: dict) -> None:
    st = h.store
    if act == "end-sessions":  # every moderation cookie dies (also this admin's; the next admin page visit re-issues it)
        st.rotate_admin_epoch()
        return h._redirect(BASE)
    if act == "unban":
        lapi = getattr(h, "lapi", None)
        did = int(f.get("decision_id") or 0)
        if lapi is None or did <= 0 or not lapi.unban(did):
            raise ValueError("Sperre nicht gefunden (schon abgelaufen?)")
        st.event("admin-unban", None, did)
        return h._redirect(BASE)
    if act == "create":
        days = int(f.get("days") or 30)
        if not 1 <= days <= 365:
            raise ValueError("Tage 1–365")
        code, pw = st.create_class(f.get("label", "").strip()[:60] or "Klasse",
                                   code=(f.get("code") or "").strip().lower() or None,
                                   password=(f.get("password") or "").strip() or None, days=days)
        token = st.set_gallery(code, (f.get("gallery") or "").strip().lower() or None)
        st.event("admin-create", code)
        return _detail(h, user, code, _once(h, code, pw, token))
    code = f.get("code", "")
    if not _exists(h, code):
        raise KeyError("Klasse unbekannt")
    if act in ("rotate", "gallery"):
        raw = (f.get("days") or "").strip()
        days = int(raw) if raw else None
        st.set_gallery(code, (f.get("gallery") or "").strip().lower() or None, days)
        return h._redirect(f"{BASE}/{code}")
    if act == "gallery-off":
        st.disable_gallery(code)  # items stay; only the link stops working
        return h._redirect(f"{BASE}/{code}")
    if act == "delete-class":
        if (f.get("confirm") or "").strip().lower() != code:
            raise ValueError("Kürzel stimmt nicht – Klasse nicht gelöscht")
        st.delete_class(code)
        return h._redirect(BASE)
    iid = f.get("id", "")
    if act in ("hide", "unhide"):
        st.set_hidden(code, iid, act == "hide")
    elif act == "delete-item":
        st.soft_delete_item(code, iid)
    elif act == "restore-item":
        st.restore_item(code, iid)
    elif act == "purge-item":
        st.delete_item(code, iid)
    elif act == "empty-trash":
        st.empty_trash(code)
    elif act == "uploads":
        st.set_uploads_open(code, f.get("open") == "1")
    elif act == "set-password":
        pw = (f.get("password") or "").strip()
        st.set_password(code, pw)
        return _detail(h, user, code, f"<p class=ok>Neues Passwort gesetzt (alte Anmeldungen sind beendet): <b>{_E(pw)}</b></p>")
    elif act == "delete-note":
        st.delete_note(code, iid, f.get("nid", ""))
    h._redirect(f"{BASE}/{code}")


def _once(h, code: str, pw: str | None, token: str) -> str:
    pw_line = f"<p>Passwort: <b>{_E(pw)}</b></p>" if pw else "<p>Passwort: unverändert</p>"
    return (f"<p class=ok>Passwort nur jetzt sichtbar – bitte notieren.</p>{pw_line}"
            f"<p>Galerie-Link: <b>{h.cfg.base_url}/g/{_E(token)}</b></p>")


def _gallery_card(h, csrf: str, code: str) -> str:
    info = h.store.gallery_info(code)
    if info:
        until = ("bis Klassenende" if info["expires_at"] is None else
                 "bis " + time.strftime("%d.%m.%Y %H:%M", time.localtime(info["expires_at"])))
        state = (f"<p>Galerie: <b>{h.cfg.base_url}/g/{_E(info['slug'])}</b> "
                 f"<span class=mut>({until}, gleiches Passwort)</span></p>"
                 + _btn(csrf, "gallery-off", "Galerie-Link deaktivieren", code=code)
                 + "<p class=mut>Deaktivieren löscht keine Dateien.</p>")
    else:
        state = "<p>Galerie: <b>deaktiviert</b> <span class=mut>(Dateien bleiben erhalten)</span></p>"
    return (f"<div class=card>{state}"
            f"<form method=post action='{BASE}/gallery' autocomplete=off>"
            f"<input type=hidden name=csrf value='{_E(csrf)}'><input type=hidden name=code value='{code}'>"
            "<label>Neuer Galerie-Link /g/… (leer = zufällig)</label><input type=text name=gallery maxlength=24>"
            "<label>Gültig (Tage, leer = bis Klassenende)</label><input type=text name=days maxlength=4>"
            "<button type=submit>Galerie-Link setzen</button></form></div>")


def _zip(h, code: str) -> None:
    if not _exists(h, code):
        return h._not_found()
    tmpdir = os.path.join(h.store.state_dir, "tmp")
    os.makedirs(tmpdir, mode=0o700, exist_ok=True)
    with tempfile.TemporaryFile(dir=tmpdir) as fh:  # never the whole class in RAM
        notes: list[str] = []
        with zipfile.ZipFile(fh, "w", zipfile.ZIP_STORED) as z:
            for it in h.store.list_items(code, include_hidden=True):
                meta, data = h.store.read_item(code, it["id"])
                stamp = time.strftime("%Y%m%d-%H%M", time.localtime(meta["created_at"]))
                who = re.sub(r"[^A-Za-z0-9_-]+", "_", meta["name"]).strip("_")[:40] or "schueler"
                arc = f"{who}/{stamp}_{meta['id'][:6]}_{meta['filename']}"
                z.writestr(arc, data)
                if meta.get("comment"):
                    body = "\n".join("    " + l for l in meta["comment"].splitlines())
                    notes.append(f"== {arc}\n{body}\n")
                del data
            if notes:
                z.writestr("kommentare.txt", "\n".join(notes))
        size = fh.tell()
        fh.seek(0)
        h.close_connection = True
        h.send_response(200)
        h._headers("application/zip", "default-src 'none'; sandbox")
        h.send_header("Content-Disposition", f'attachment; filename="klasse-{code}.zip"')
        h.send_header("Content-Length", str(size))
        h.end_headers()
        try:
            while chunk := fh.read(1 << 20):
                h.wfile.write(chunk)
        except OSError:
            pass

def _exists(h, code: str) -> bool:
    try:
        h.store.get_class(code)
        return True
    except (KeyError, ValueError):
        return False


def _local(iso: str) -> str:
    import datetime as dt
    try:
        t = dt.datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return "?"
    return t.astimezone().strftime("%d.%m. %H:%M")


def _bans_card(h, csrf: str) -> str:
    lapi = getattr(h, "lapi", None)
    if lapi is None:
        return "<div class=card><p class=mut>CrowdSec-Sperren: nicht verbunden.</p></div>"
    try:
        bans = lapi.bans()
    except Exception:  # noqa: BLE001 - LAPI down must not break the admin
        return "<div class=card><p class=err>CrowdSec nicht erreichbar – Sperren können gerade nicht angezeigt werden.</p></div>"
    active = [b for b in bans if b["active"]]
    past = [b for b in bans if not b["active"]][:10]
    rows = []
    for b in active:
        rows.append(f"<div class=banrow><span><b>{_E(b['ip'])}</b><br><span class=mut>{b['events']} Fehlversuche · "
                    f"gesperrt bis {_local(b['until'])}</span></span>"
                    + _btn(csrf, "unban", "🗑 Aufheben", decision_id=b["decision_id"]) + "</div>")
    if active:
        host = h.cfg.base_url.split("://", 1)[-1]
        head = (f"<div class='card ban'><p class=banbig>⛔ {len(active)} aktive Sperre{'n' if len(active) > 1 else ''}</p>"
                f"<p>Diese IPs kommen gerade nicht auf {host} (z. B. ganze Schule hinter einer IP). "
                "Aufheben gibt sie sofort frei.</p>" + "".join(rows) + "</div>")
    else:
        head = "<div class=card><p class=ok>✓ Keine aktiven Sperren.</p></div>"
    if past:
        lst = "".join(f"<div class=banrow><span>{_E(b['ip'])} <span class=mut>· {b['events']} Fehlversuche · "
                      f"bis {_local(b['until'])}</span></span><span class=mut>beendet</span></div>" for b in past)
        head += f"<details class=card><summary>Letzte Sperren ({len(past)})</summary>{lst}</details>"
    return head
