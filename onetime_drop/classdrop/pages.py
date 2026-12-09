"""HTML for the public class-drop pages (mobile-first, no JS, strict CSP)."""
from __future__ import annotations

import base64
import hashlib
import html
from pathlib import Path
import time

STYLE = (
    ":root{--fg:#1d1d1f;--mut:#6b6b70;--bg:#f6f6f8;--card:#fff;--acc:#2f6fed;--err:#c0262d;--ok:#1a7f37}"
    "@media(prefers-color-scheme:dark){:root{--fg:#ececf0;--mut:#a0a0a8;--bg:#121214;--card:#1e1e22;"
    "--acc:#6f9bff;--err:#ff6b6b;--ok:#4cc26a}}"
    "*{box-sizing:border-box}body{font-family:system-ui,sans-serif;margin:0;padding:1rem;"
    "background:var(--bg);color:var(--fg);line-height:1.45}main{max-width:40rem;margin:0 auto}"
    "h1{font-size:1.4rem;margin:.5rem 0 1rem}.card{background:var(--card);border-radius:14px;"
    "padding:1rem;margin:0 0 1rem;box-shadow:0 1px 3px #0002}label{display:block;font-weight:600;"
    "margin:.6rem 0 .3rem}input[type=text],input[type=password]{width:100%;font-size:1.1rem;"
    "padding:.7rem;border:1px solid #8885;border-radius:10px;background:var(--bg);color:var(--fg)}"
    "input[type=file]{width:100%;font-size:1rem;padding:1.2rem .6rem;border:2px dashed #8887;"
    "border-radius:12px;background:var(--bg);color:var(--fg)}"
    "button{width:100%;font-size:1.1rem;padding:.8rem;margin-top:1rem;border:0;border-radius:10px;"
    "background:var(--acc);color:#fff;font-weight:600}.mut{color:var(--mut);font-size:.9rem}"
    ".err{color:var(--err);font-weight:600}.ok{color:var(--ok);font-weight:600}"
    ".grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(140px,1fr));gap:.6rem}"
    ".it{background:var(--card);border-radius:12px;overflow:hidden;box-shadow:0 1px 3px #0002;"
    "text-decoration:none;color:var(--fg);display:block}.it img{width:100%;aspect-ratio:1;"
    "object-fit:cover;display:block;background:#8882}.ic{aspect-ratio:1;display:flex;"
    "align-items:center;justify-content:center;font-size:2.2rem;font-weight:700;background:#8882}"
    ".cap{padding:.4rem .5rem;font-size:.8rem;overflow-wrap:anywhere}.cap b{display:block}"
    "form.in{display:inline}.in button{width:auto;padding:.45rem .9rem;margin:.5rem .4rem 0 0;"
    "font-size:.9rem}.in button.danger{background:var(--err)}a{color:var(--acc)}.big{font-size:1.25rem;font-weight:700}"
    "textarea{width:100%;font:inherit;font-size:1rem;padding:.7rem;border:1px solid #8885;border-radius:10px;"
    "background:var(--bg);color:var(--fg);resize:vertical}"
    ".cmt{margin:.35rem 0 0;font-size:.85rem;white-space:pre-wrap;overflow-wrap:anywhere;color:var(--fg);"
    "border-left:3px solid var(--acc);padding-left:.5rem}.it.new{animation:pop 2.5s ease-out}"
    "@keyframes pop{0%{box-shadow:0 0 0 3px var(--acc)}100%{box-shadow:0 1px 3px #0002}}"
    ".live{font-size:.8rem;color:var(--mut)}.live i{display:inline-block;width:.55rem;height:.55rem;"
    "border-radius:50%;background:var(--ok);margin-right:.35rem}.live.off i{background:var(--err)}"
    ".fine{font-size:.8rem}.adm{background:#c0262d22;border:1px solid var(--err);border-radius:12px;padding:.5rem .7rem}.adm a{font-size:.9rem}"
    ".bar .dng,.del{color:var(--err)!important}.del{position:absolute;top:.35rem;left:.35rem;width:2.2rem;height:2.2rem;"
    "margin:0;padding:0;border-radius:50%;border:0;background:#fffe;font-size:1rem;line-height:1}"
    "[hidden]{display:none!important}.bar{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;margin:.2rem 0 .8rem}"
    ".bar .sp{flex:1}.bar button,.lbtop button,.lbtop a{width:auto;margin:0;padding:.45rem .8rem;font-size:.95rem;"
    "font-weight:600;background:transparent;color:inherit;border:1px solid #8886;border-radius:10px;text-decoration:none;"
    "cursor:pointer}.day{margin:0 0 .9rem}.dayh{display:flex;align-items:center;gap:.6rem;width:100%;margin:0;"
    "padding:.75rem .9rem;background:var(--card);color:var(--fg);border:0;border-radius:12px;font-size:1rem;"
    "text-align:left;box-shadow:0 1px 3px #0002}.dayh .dl{font-weight:700;flex:1}.dayh .dc{color:var(--mut);"
    "font-size:.85rem;font-weight:400}.chev{display:inline-block;transition:transform .15s}"
    ".dayh[aria-expanded=true] .chev{transform:rotate(90deg)}.day .grid{margin-top:.6rem}"
    ".it{position:relative}.it .tb{display:block;width:100%;margin:0;padding:0;border:0;border-radius:0;background:none}"
    ".star{position:absolute;top:.35rem;right:.35rem;width:2.2rem;height:2.2rem;margin:0;padding:0;border-radius:50%;"
    "border:0;background:#000a;color:#fff;font-size:1.2rem;line-height:1}.star.on,#lbfav.on{color:#ffcc33}"
    "body.lbopen{overflow:hidden}.lb{position:fixed;inset:0;z-index:50;background:#0b0b0d;color:#f2f2f4;display:grid;"
    "grid-template-rows:auto minmax(0,1fr) auto;grid-template-columns:minmax(0,1fr)}"
    ".lbtop{grid-row:1;display:flex;justify-content:space-between;align-items:center;padding:.5rem .8rem;gap:.5rem}"
    ".lbbtns{display:flex;gap:.4rem;align-items:center}.stage{grid-row:2;grid-column:1;position:relative;display:flex;"
    "align-items:center;justify-content:center;min-height:0;min-width:0;padding:0 .5rem}"
    ".stage img{max-width:100%;max-height:100%;object-fit:contain;background:#fff1}.bigic{font-size:3rem;font-weight:800;"
    "padding:2rem 3rem;border-radius:16px;background:#fff2}.nav{grid-row:2;grid-column:1;align-self:center;justify-self:start;margin:0 0 0 .4rem;width:2.8rem;height:2.8rem;padding:0;border-radius:50%;border:0;background:#000b;color:#fff;font-size:1.8rem;line-height:1;z-index:2}.nav.r{justify-self:end;margin:0 .4rem 0 0}.lb .mut{color:#a8a8b2}.lb .cmt,.lb .note,.lb .lbname{color:#f2f2f4}"
    ".info{grid-row:3;grid-column:1;max-height:40vh;overflow:auto;padding:.7rem 1rem;background:#151518;font-size:.95rem}"
    ".info h3{margin:.8rem 0 .3rem;font-size:.95rem;color:#b9b9c0}.info .cmt{border-left-color:#7aa2ff}"
    ".lbname{font-size:1.05rem}.lbcmt{margin:.5rem 0}.cpy{width:auto!important;margin:.3rem 0 0!important;"
    "padding:.25rem .6rem!important;font-size:.8rem!important;background:#fff2!important}"
    ".note{border-top:1px solid #8883;padding:.4rem 0;white-space:pre-wrap;overflow-wrap:anywhere}"
    ".info input,.info textarea{width:100%;margin:.3rem 0;padding:.5rem;font:inherit;font-size:.95rem;color:#f2f2f4;"
    "background:#0b0b0d;border:1px solid #fff3;border-radius:8px}.info form button{margin-top:.3rem;padding:.55rem}"
    "@media(min-width:900px){main.wide{max-width:72rem}.lb{grid-template-columns:minmax(0,1fr) 24rem}"
    ".lbtop{grid-column:1/3}.stage{grid-column:1;grid-row:2}.info{grid-column:2;grid-row:2;max-height:none}}"
    "ol.steps{margin:.2rem 0 0;padding-left:1.3rem}ol.steps li{margin:.35rem 0}"
    ".badge{display:inline-block;font-size:.75rem;font-weight:700;padding:.1rem .5rem;border-radius:99px;"
    "background:#1a7f3722;color:var(--ok);margin-left:.4rem}.badge.off{background:#8883;color:var(--mut)}"
    ".kv{display:grid;grid-template-columns:auto 1fr;gap:.25rem .8rem;margin:.6rem 0;font-size:.95rem}"
    ".kv span:nth-child(odd){color:var(--mut)}.kv b{overflow-wrap:anywhere}"
    "details.card summary{font-weight:700;cursor:pointer;font-size:1.05rem}"
    ".card.ban{border:3px solid var(--err)}.banbig{font-size:1.6rem;font-weight:800;color:var(--err);margin:.2rem 0}"
    ".filters{display:flex;flex-wrap:wrap;gap:.4rem;margin-bottom:.5rem}"
    ".chip{border:1px solid #8884;border-radius:99px;padding:.2rem .7rem;font-size:.9rem;text-decoration:none}"
    ".chip[aria-pressed=true]{background:var(--acc);color:#fff;border-color:var(--acc);font-weight:700}"
    ".search{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center}"
    ".search input{flex:1;min-width:12rem;max-width:22rem;padding:.35rem .6rem;border:1px solid #8884;border-radius:8px;"
    "background:var(--bg);color:var(--fg)}"
    ".search button{flex:0 0 auto;width:auto;background:transparent;color:var(--fg);border:1px solid #8884}"
    "details.pw summary{font-size:.85rem;color:var(--mut);cursor:pointer}"
    "details.pw form{display:flex;gap:.4rem;margin:.3rem 0}"
    "details.pw input{flex:1;min-width:8rem;padding:.3rem .5rem;border:1px solid #8884;border-radius:8px;"
    "background:var(--bg);color:var(--fg)}"
    ".banrow{display:flex;justify-content:space-between;align-items:center;gap:.6rem;padding:.5rem 0;"
    "border-top:1px solid #8883}"
    "@media(min-width:900px){main.wide{max-width:64rem}.cols{display:grid;"
    "grid-template-columns:repeat(2,1fr);gap:0 1rem}}"
)
STYLE_HASH = base64.b64encode(hashlib.sha256(STYLE.encode()).digest()).decode()
CSP = (f"default-src 'none'; style-src 'sha256-{STYLE_HASH}'; img-src 'self'; form-action 'self'; "
       "frame-ancestors 'none'; base-uri 'none'")

T = {
    "nf": "Nicht gefunden.",
    "slow": "Zu viele Versuche. Bitte in ein paar Minuten erneut probieren.",
    "pw": "Klassen-Passwort", "open": "Weiter", "wrong": "Falsches Passwort.",
    "up_title": "Dateien abgeben", "name": "Dein Name",
    "files": "Bilder oder Dokumente (Foto, PDF, Word, PowerPoint)", "send": "Hochladen",
    "done": "Danke! {n} Datei(en) angekommen.", "more": "Weitere Dateien abgeben",
    "gal_title": "Galerie", "empty": "Noch nichts hochgeladen.",
}

_ESC = html.escape


PRIVACY = {"controller": "", "contact": ""}


def set_privacy(controller: str = "", contact: str = "") -> None:
    PRIVACY.update(controller=controller, contact=contact)


def privacy_notice() -> str:
    who = _ESC(PRIVACY["controller"]) or "der private Betreiber dieser Seite (die Person, die dir das Passwort gegeben hat)"
    how = _ESC(PRIVACY["contact"]) or "über die Person, die dir das Passwort gegeben hat"
    return ("<details class=card><summary>Datenschutz – kurz erklärt</summary>"
            "<p><b>Freiwillig.</b> Du musst hier nichts hochladen; du kannst deine Dateien auch auf einem anderen Weg weitergeben.</p>"
            "<p><b>Was gespeichert wird:</b> der Name, den du einträgst (Vorname oder Kürzel reicht), "
            "deine Dateien (verschlüsselt) und der Zeitpunkt. Auch freiwillige Upload-Kommentare, Galeriekommentare "
            "und die dabei eingegebenen Kommentatornamen werden gespeichert. Deine Klasse sieht Namen, Dateien und Kommentare in der Galerie. "
            "Achtung: Fotos können Standort- und Kameradaten enthalten. Bei JPEG-Fotos entfernen wir diese beim Hochladen; bei anderen Formaten (z. B. HEIC/PNG) und in Dokumenten können sie erhalten bleiben – im Zweifel vorher als JPEG speichern.</p>"
            "<p><b>Sicherheit und Cookies:</b> keine Werbung und kein Tracking. "
            "Anmelde-Cookies gelten höchstens 12 Stunden; ein Cookie zur Verwaltung eigener Beiträge gilt bis zu 3 Tage, "
            "ein Administrations-Cookie bis zu 2 Stunden. Bei Sicherheitsereignissen wie falschen Passwörtern oder "
            "Ratenbegrenzung kann die vollständige IP-Adresse im Serverprotokoll stehen. Wenn CrowdSec konfiguriert ist, "
            "werden zur Missbrauchsabwehr IP-Adresse und Ereigniszähler an den konfigurierten CrowdSec-Dienst übermittelt.</p>"
            "<p><b>Löschung:</b> Wenn die Abgabe abläuft, werden alle Dateien und Namen der Klasse automatisch gelöscht. "
            "Einzelne Abgaben kann der Betreiber schon vorher löschen – sag einfach Bescheid.</p>"
            "<p><b>Zweck:</b> Dateien abgeben und in der Gruppe gemeinsam ansehen. Privates, nicht-kommerzielles Angebot. "
            "Die Daten liegen auf einem gemieteten Server in Deutschland.</p>"
            f"<p><b>Verantwortlich:</b> {who}. <b>Kontakt:</b> {how}.</p>"
            "<p><b>Deine Rechte:</b> Auskunft, Berichtigung, Löschung, Widerspruch. Beschwerde ist möglich beim "
            "zuständigen Datenschutzaufsichtsbehörde.</p></details>")


def page(title: str, body: str, wide: bool = False) -> bytes:
    return ("<!doctype html><html lang=de><head><meta charset=utf-8>"
            "<meta name=viewport content='width=device-width,initial-scale=1'>"
            "<meta name=robots content='noindex,nofollow'>"
            f"<title>{_ESC(title)}</title><style>{STYLE}</style></head><body><main{' class=wide' if wide else ''}>"
            f"<h1>{_ESC(title)}</h1>{body}{privacy_notice()}</main></body></html>").encode("utf-8")


def message(text: str, cls: str = "") -> bytes:
    return page("Drop", f"<div class=card><p class='{cls}'>{_ESC(text)}</p></div>")


INTRO = {
    "upload": ("<div class=card><b>So funktioniert die Abgabe</b><ol class=steps>"
               "<li>Passwort eingeben, das du bekommen hast.</li>"
               "<li>Deinen Namen eintragen und Fotos oder Dokumente (PDF, Word, PowerPoint) hochladen.</li>"
               "<li>Danach siehst du den Link zur <b>Galerie deiner Klasse</b> – dort sind alle Abgaben, "
               "mit demselben Passwort.</li></ol></div>"),
    "gallery": ("<div class=card><b>Galerie deiner Klasse</b><p class=mut>Hier siehst du alle Abgaben "
                "deiner Klasse und kannst sie herunterladen. Das Passwort ist dasselbe wie bei der Abgabe.</p></div>"),
}


def password_form(action: str, title: str, error: str = "", intro: str = "") -> bytes:
    err = f"<p class=err>{_ESC(error)}</p>" if error else ""
    return page(title, INTRO.get(intro, "") + (
        f"<form class=card method=post action='{_ESC(action)}' autocomplete=off>{err}"
        f"<label for=p>{T['pw']}</label>"
        "<input id=p type=password name=password maxlength=64 required autofocus "
        "autocapitalize=off autocorrect=off spellcheck=false>"
        f"<button type=submit>{T['open']}</button></form>"))


def upload_form(code: str, label: str, csrf: str, cfg, error: str = "", ok: str = "",
                gal: dict | None = None, closed: bool = False) -> bytes:
    note = (f"<p class=err>{_ESC(error)}</p>" if error else "") + \
           (f"<p class=ok>{_ESC(ok)}</p>" if ok else "")
    if closed:
        return page(f"{T['up_title']} – {label}", "<div class=card><p><b>Die Abgabe ist geschlossen.</b></p>"
                    "<p class=mut>Deine Lehrkraft hat die Abgabe beendet. Die Galerie kannst du weiter ansehen.</p></div>"
                    + note + _gal_box(cfg, gal))
    return page(f"{T['up_title']} – {label}", (
        f"<form class=card method=post action='/{code}/upload' enctype=multipart/form-data "
        f"autocomplete=off>{note}<input type=hidden name=csrf value='{_ESC(csrf)}'>"
        f"<label for=n>{T['name']}</label>"
        "<input id=n type=text name=name maxlength=60 required autocomplete=name>"
        f"<label for=f>{T['files']}</label>"
        "<input id=f type=file name=files multiple required "
        "accept='image/*,.pdf,.docx,.pptx,.xlsx'>"
        f"<p class=mut>Max. {cfg.max_files} Dateien, je {cfg.max_file_mb} MB.</p>"
        "<label for=c>Kommentar (optional) – z. B. der Prompt zum Bild</label>"
        "<textarea id=c name=comment rows=4 maxlength=1000 placeholder='Prompt, Tool, Idee …'></textarea>"
        f"<button type=submit>{T['send']}</button></form>" + _gal_box(cfg, gal)))


def _gal_box(cfg, gal: dict | None) -> str:
    if not gal:
        return ""
    url = f"{cfg.base_url}/g/{gal['slug']}"
    short = url.split("://", 1)[-1]
    return (f"<div class=card><b>Galerie der Klasse</b><p class=mut>Alle Abgaben ansehen – "
            f"gleiches Passwort:</p><p><a class=big href='/g/{_ESC(gal['slug'])}'>{_ESC(short)}</a></p></div>")


def _ago(ts: float) -> str:
    return time.strftime("%d.%m. %H:%M", time.localtime(ts))


GALLERY_JS = (Path(__file__).with_name("gallery.js")).read_text(encoding="utf-8")
GALLERY_JS_HASH = base64.b64encode(hashlib.sha256(GALLERY_JS.encode()).digest()).decode()
GALLERY_CSP = (f"default-src 'none'; style-src 'sha256-{STYLE_HASH}'; script-src 'sha256-{GALLERY_JS_HASH}'; "
               "connect-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
INLINE_MIMES = {"image/jpeg", "image/png", "image/webp", "image/gif"}


def item_view(it: dict, mine_i=frozenset(), mine_n=frozenset()) -> dict:
    """JSON shape of one visible item (feed + noscript render); `mine` = uploaded/written by this browser."""
    fn = it.get("filename", "")
    return {"id": it["id"], "name": it["name"], "filename": fn, "thumb": bool(it.get("thumb_size")),
            "ext": (fn.rsplit(".", 1)[-1] or "?")[:4].upper(), "when": _ago(it["created_at"]),
            "ts": int(it["created_at"]), "inline": it.get("mime") in INLINE_MIMES,
            "pdf": it.get("mime") == "application/pdf", "comment": it.get("comment", ""),
            "mine": it["id"] in mine_i,
            "notes": [{"id": n["id"], "name": n["name"], "text": n["text"], "ts": int(n["ts"]), "mine": (it["id"] + "." + n["id"]) in mine_n}
                      for n in it.get("notes", [])]}


LIGHTBOX = (
    "<div id=lb class=lb hidden role=dialog aria-modal=true aria-label='Bildansicht'>"
    "<div class=lbtop><span id=lbpos class=mut></span><span class=lbbtns>"
    "<button id=lbfav type=button aria-label='Favorit'>☆</button>"
    "<button id=lbdel type=button aria-label='Löschen' hidden>🗑</button>"
    "<a id=lbview target=_blank rel=noopener hidden>PDF öffnen</a>"
    "<a id=lbdl download>Download</a>"
    "<button id=lbx type=button aria-label='Schließen (Esc)'>✕</button></span></div>"
    "<div id=lbstage class=stage></div>"
    "<button id=lbprev class=nav type=button aria-label='Zurück'>‹</button>"
    "<button id=lbnext class='nav r' type=button aria-label='Weiter'>›</button>"
    "<div class=info><div id=lbmeta></div><h3>Kommentare</h3><div id=lbnotes></div>"
    "<form id=lbform autocomplete=off><input id=lbname maxlength=60 placeholder='Dein Name' required>"
    "<textarea id=lbtext rows=2 maxlength=500 placeholder='Kommentar schreiben …' required></textarea>"
    "<button type=submit>Kommentieren</button><p id=lberr class=err></p></form></div></div>")


def gallery(token: str, label: str, items: list[dict]) -> bytes:
    flat = []
    for it in items:
        v = item_view(it)
        pic = (f"<img src='/g/{token}/t/{v['id']}' alt=''>" if v["thumb"] else f"<div class=ic>{_ESC(v['ext'])}</div>")
        cmt = f"<p class=cmt>{_ESC(v['comment'])}</p>" if v["comment"] else ""
        flat.append(f"<div class=it><a href='/g/{token}/f/{v['id']}'>{pic}</a><div class=cap><b>{_ESC(v['name'])}</b>"
                    f"{_ESC(v['filename'])}<br><span class=mut>{v['when']}</span>{cmt}</div></div>")
    body = ("<div id=adm class='bar adm' hidden><b>🛡 Admin</b><span class=sp></span>"
            "<button id=admUp type=button>⏸ Abgabe schließen</button>"
            "<button id=admLock type=button>🔒 Galerie sperren</button>"
            "<button id=admAll type=button class=dng>🗑 Alle löschen</button>"
            "<a href='/admin/klassen'>Admin-Seite</a></div>"
            f"<div class=bar><span id=count class=mut>{len(items)} Dateien</span>"
            "<span id=live class=live><i></i>live</span><span class=sp></span>"
            "<button id=favOnly type=button aria-pressed=false>☆ Favoriten</button>"
            "<button id=toggleAll type=button hidden>Alle ausklappen</button></div>"
            f"<div id=grid data-slug='{_ESC(token)}' data-feed='/g/{_ESC(token)}/feed'></div>"
            f"<noscript><div class=grid>{''.join(flat)}</div></noscript>"
            + LIGHTBOX + f"<script>{GALLERY_JS}</script>")
    return page(f"{T['gal_title']} – {label}", body, wide=True)
