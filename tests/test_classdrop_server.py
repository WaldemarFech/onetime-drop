"""End-to-end tests for the class-drop listener (real socket, stdlib client)."""
import http.client
import re
import struct
import time
import threading
import zlib

import pytest

from onetime_drop.classdrop.config import ClassDropConfig
from onetime_drop.classdrop.server import make_server
from onetime_drop.classdrop.store import ClassStore

ORIGIN = "https://drop.test"


def _png() -> bytes:
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    raw = b"\x00\xff\x00\x00" * 1
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


@pytest.fixture()
def srv(tmp_path):
    cfg = ClassDropConfig(state_dir=str(tmp_path / "s"), key_file=str(tmp_path / "key"), base_url=ORIGIN,
                          trusted_proxies={"127.0.0.1"}, admin_users={"adminuser"},
                          admin_origins=["https://drop.wg.test"])
    store = ClassStore(cfg)
    s = make_server(cfg, store, host="127.0.0.1", port=0)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s, store
    s.shutdown()


def req(s, method, path, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", s.server_address[1], timeout=10)
    h = {"X-Forwarded-For": "203.0.113.7"}
    h.update(headers or {})
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    data = r.read()
    c.close()
    return r, data


def form(s, path, data, cookie=""):
    from urllib.parse import urlencode
    h = {"Content-Type": "application/x-www-form-urlencoded", "Origin": ORIGIN}
    if cookie:
        h["Cookie"] = cookie
    return req(s, "POST", path, urlencode(data).encode(), h)


def cookie_of(r):
    return r.getheader("Set-Cookie").split(";", 1)[0]


def multipart_body(fields, files):
    b = "----x7Kq"
    out = b""
    for k, v in fields.items():
        out += f"--{b}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode()
    for name, data in files:
        out += (f"--{b}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"{name}\"\r\n"
                "Content-Type: application/octet-stream\r\n\r\n").encode() + data + b"\r\n"
    return out + f"--{b}--\r\n".encode(), f"multipart/form-data; boundary={b}"


def test_long_class_code_admin_and_zip(srv):
    s, store = srv
    code, _ = store.create_class("Kunst", code="7bkunst", password="password123")
    headers = {"Remote-User": "adminuser"}
    assert req(s, "GET", f"/admin/klassen/{code}", headers=headers)[0].status == 200
    assert req(s, "GET", f"/admin/klassen/{code}/export.zip", headers=headers)[0].status == 200


def test_close_prevents_late_store_commit(srv):
    _, store = srv
    code, _ = store.create_class("Kunst", code="7bkunst", password="password123")
    assert store.get_class(code)["uploads_open"]
    store.set_uploads_open(code, False)
    with pytest.raises(ValueError, match="closed"):
        store.add_item(code, "Mia", "a.png", "image/png", _png())
    assert store.list_items(code) == []


def test_inflight_upload_cannot_commit_after_closure(srv, monkeypatch):
    _, store = srv
    code, _ = store.create_class("Kunst", code="7bkunst", password="password123")
    ready, resume = threading.Event(), threading.Event()
    original = store._check_file_args
    def paused(*args):
        original(*args)
        ready.set()
        assert resume.wait(5)
    monkeypatch.setattr(store, "_check_file_args", paused)
    errors = []
    def upload():
        try:
            store.add_item(code, "Mia", "a.png", "image/png", _png())
        except Exception as exc:
            errors.append(exc)
    thread = threading.Thread(target=upload)
    thread.start()
    assert ready.wait(5)
    store.set_uploads_open(code, False)
    resume.set()
    thread.join(5)
    assert not thread.is_alive()
    assert len(errors) == 1 and str(errors[0]) == "uploads closed"
    assert store.list_items(code) == []


@pytest.mark.parametrize("saved_before_close", [0, 1])
def test_http_upload_closure_shows_partial_result_and_no_form(srv, monkeypatch, saved_before_close):
    s, store = srv
    code, _ = store.create_class("Kunst", code="7bkunst", password="password123")
    r, _ = form(s, f"/{code}/unlock", {"password": "password123"})
    cookie = cookie_of(r)
    _, body = req(s, "GET", f"/{code}", headers={"Cookie": cookie})
    csrf = re.search(rb"name=csrf value='([0-9a-f]{32,80})'", body).group(1).decode()
    payload, ctype = multipart_body({"csrf": csrf, "name": "Mia"}, [("a.png", _png()), ("b.png", _png())])
    reached, resume = threading.Event(), threading.Event()
    original = store.add_item
    count = 0
    def gated(*args, **kwargs):
        nonlocal count
        count += 1
        if count == saved_before_close + 1:
            reached.set()
            assert resume.wait(5)
        return original(*args, **kwargs)
    monkeypatch.setattr(store, "add_item", gated)
    results = []
    thread = threading.Thread(target=lambda: results.append(req(s, "POST", f"/{code}/upload", payload,
                              {"Content-Type": ctype, "Cookie": cookie, "Origin": ORIGIN})))
    thread.start()
    assert reached.wait(5)
    store.set_uploads_open(code, False)
    resume.set()
    thread.join(5)
    assert not thread.is_alive() and len(results) == 1
    response, body = results[0]
    assert response.status == (403 if saved_before_close == 0 else 200)
    assert b"Abgabe ist geschlossen" in body and b"name=files" not in body
    assert "während des Uploads geschlossen" in body.decode()
    items = store.list_items(code)
    assert len(items) == saved_before_close
    cookies = response.headers.get_all("Set-Cookie") or []
    mine = [value for value in cookies if value.startswith("cm_")]
    if saved_before_close:
        assert b"1 Datei(en) angekommen" in body and len(mine) == 1
        value = mine[0].split(";", 1)[0].split("=", 1)[1]
        assert items[0]["id"] in store.read_blob("mine", value)["i"]
    else:
        assert not mine


def test_privacy_notice_describes_security_logging_and_cookies():
    from onetime_drop.classdrop.pages import privacy_notice
    text = privacy_notice()
    assert "vollständige IP-Adresse" in text
    assert "CrowdSec" in text
    assert "3 Tage" in text
    assert "2 Stunden" in text
    assert "nur ein gekürzter" not in text
    assert "Upload-Kommentare" in text
    assert "Galeriekommentare" in text
    assert "Kommentatornamen" in text


def test_full_flow(srv):
    s, store = srv
    code, pw = store.create_class("7b Kunst", password="fta2-kunst", days=5)
    token = store.new_gallery_token(code)

    r, body = req(s, "GET", f"/{code}")
    assert r.status == 200 and b"type=password" in body
    r, _ = form(s, f"/{code}/unlock", {"password": "nope"})
    assert r.status == 403
    r, _ = form(s, f"/{code}/unlock", {"password": "fta2-kunst"})
    assert r.status == 303
    ck = cookie_of(r)
    r, body = req(s, "GET", f"/{code}", headers={"Cookie": ck})
    csrf = re.search(rb"name=csrf value='([0-9a-f]{32,80})'", body).group(1).decode()

    mb, ctype = multipart_body({"csrf": csrf, "name": "Mia <b>"},
                               [("bild.png", _png()), ("virus.jpg", b"MZ\x90\x00evil")])
    r, body = req(s, "POST", f"/{code}/upload", mb,
                  {"Content-Type": ctype, "Cookie": ck, "Origin": ORIGIN})
    assert r.status == 200 and b"1 Datei" in body and b"virus.jpg" in body

    # bad csrf / no cookie / foreign origin
    mb2, _ = multipart_body({"csrf": "0" * 32, "name": "X"}, [("a.png", _png())])
    assert req(s, "POST", f"/{code}/upload", mb2, {"Content-Type": ctype, "Cookie": ck,
                                                  "Origin": ORIGIN})[0].status == 404
    assert req(s, "POST", f"/{code}/upload", mb, {"Content-Type": ctype, "Origin": ORIGIN})[0].status == 404
    assert form(s, f"/{code}/unlock", {"password": "fta2-kunst"}) [0].status == 303
    r, _ = req(s, "POST", f"/{code}/unlock", b"password=fta2",
               {"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://evil.test"})
    assert r.status == 404

    # gallery: upload cookie is not a gallery cookie
    assert req(s, "GET", f"/g/{token}", headers={"Cookie": ck})[1].count(b"name=password") == 1
    r, _ = form(s, f"/g/{token}/unlock", {"password": "fta2-kunst"})
    gk = cookie_of(r)
    r, body = req(s, "GET", f"/g/{token}", headers={"Cookie": gk})
    assert r.status == 200 and b"Mia &lt;b&gt;" in body and b"<b>Mia <b>" not in body
    iid = re.search(rb"/f/([0-9a-f]{16})", body).group(1).decode()
    r, data = req(s, "GET", f"/g/{token}/f/{iid}", headers={"Cookie": gk})
    assert r.status == 200 and data == _png()
    assert req(s, "GET", f"/g/{token}/f/{iid}")[0].status == 404


def test_unknown_and_admin(srv):
    s, store = srv
    r, body = req(s, "GET", "/zzz")  # unknown code looks like a real one (no enumeration)
    assert r.status == 200 and b"name=password" in body
    assert form(s, "/zzz/unlock", {"password": "whatever1"})[0].status == 403
    assert req(s, "GET", "/g/" + "A" * 43)[0].status == 404
    assert req(s, "GET", "/etc/passwd")[0].status == 404
    assert req(s, "GET", "/admin/klassen")[0].status == 404
    assert req(s, "GET", "/admin/klassen", headers={"Remote-User": "mallory"})[0].status == 404
    r, body = req(s, "GET", "/admin/klassen", headers={"Remote-User": "adminuser"})
    assert r.status == 200 and b"Neue Klasse" in body
    csrf = re.search(rb"name=csrf value='([^']+)'", body).group(1).decode()
    r, body = form(s, "/admin/klassen/create", {"csrf": csrf, "label": "9a", "days": "3"})
    assert r.status == 404  # no Remote-User on the POST
    from urllib.parse import urlencode
    r, body = req(s, "POST", "/admin/klassen/create",
                  urlencode({"csrf": csrf, "label": "9a", "code": "", "password": "", "days": "3"}).encode(),
                  {"Content-Type": "application/x-www-form-urlencoded", "Origin": ORIGIN,
                   "Remote-User": "adminuser"})
    assert r.status == 200 and b"/g/" in body and len(store.list_classes()) == 1


def test_weak_password_rejected_and_rotate_revokes(srv):
    s, store = srv
    with pytest.raises(ValueError):
        store.create_class("x", password="1234")
    code, pw = store.create_class("Kl")
    assert len(pw) >= 8
    tok = store.new_gallery_token(code)
    r, _ = form(s, f"/g/{tok}/unlock", {"password": pw})
    gk = cookie_of(r)
    assert b"name=password" not in req(s, "GET", f"/g/{tok}", headers={"Cookie": gk})[1]
    tok2 = store.set_gallery(code, "neu-link")
    assert b"name=password" in req(s, "GET", f"/g/{tok}")[1]  # old link: same page as unknown
    assert b"name=password" in req(s, "GET", f"/g/{tok2}", headers={"Cookie": gk})[1]


def test_upload_unlock_also_opens_short_gallery(srv):
    s, store = srv
    code, pw = store.create_class("8c", password="acht-zeichen")
    slug = store.set_gallery(code, "8c-bio")
    r, _ = form(s, f"/{code}/unlock", {"password": pw})
    cookies = [c.split(";", 1)[0] for c in r.headers.get_all("Set-Cookie")]
    assert len(cookies) == 2
    r, body = req(s, "GET", f"/{code}", headers={"Cookie": cookies[0]})
    assert b"/g/8c-bio" in body
    r, body = req(s, "GET", f"/g/{slug}", headers={"Cookie": cookies[1]})
    assert r.status == 200 and b"name=password" not in body
    assert form(s, "/g/gibts-nicht/unlock", {"password": pw})[0].status == 403
    store.disable_gallery(code)
    assert b"name=password" in req(s, "GET", f"/g/{slug}", headers={"Cookie": cookies[1]})[1]


def test_multipart_many_lines_is_fast():
    import time as _t
    from onetime_drop.classdrop import multipart
    head = b'--b\r\nContent-Disposition: form-data; name="files"; filename="a"\r\n\r\n'
    body = head + b"\n" * (20 << 20) + b"\r\n--b--\r\n"
    t = _t.monotonic()
    _, files = multipart.parse("multipart/form-data; boundary=b", body, 5, 30 << 20)
    assert len(files) == 1 and _t.monotonic() - t < 2


def test_privacy_notice_on_public_pages(srv):
    s, store = srv
    for path in ("/abc", "/g/xyz-1"):
        r, body = req(s, "GET", path)
        t = body.decode()
        assert r.status == 200 and "Datenschutz – kurz erklärt" in t
        assert "Freiwillig" in t and "automatisch gelöscht" in t
        assert "der private Betreiber dieser Seite" in t  # placeholder contact
        assert r.getheader("Set-Cookie") is None  # no cookie before the password
        assert "http" not in t.split("<body>", 1)[-1].replace(ORIGIN, "")  # no third-party URLs


def test_privacy_contact_from_config(tmp_path):
    from onetime_drop.classdrop import pages
    cfg = ClassDropConfig(state_dir=str(tmp_path / "s"), key_file=str(tmp_path / "key"), base_url=ORIGIN,
                          trusted_proxies=["127.0.0.1"], privacy_controller="Max Muster (privat)", privacy_contact="dil@example.org")
    make_server(cfg, ClassStore(cfg), host="127.0.0.1", port=0).server_close()
    try:
        assert "Max Muster (privat)" in pages.privacy_notice() and "dil@example.org" in pages.privacy_notice()
    finally:
        pages.set_privacy()
    with pytest.raises(ValueError):
        ClassDropConfig(privacy_contact="<script>").validate()
def test_comment_roundtrip_feed_and_escaping(srv):
    s, store = srv
    code, pw = store.create_class("Kommentar", password="kommentar-1")
    slug = store.set_gallery(code, "kommentar")
    r, _ = form(s, f"/{code}/unlock", {"password": pw})
    ups = [c.split(";", 1)[0] for c in r.headers.get_all("Set-Cookie")]
    uk, gk = ups[0], ups[1]
    r, body = req(s, "GET", f"/{code}", headers={"Cookie": uk})
    assert b"name=comment" in body
    csrf = re.search(rb"name=csrf value='([0-9a-f]{32,80})'", body).group(1).decode()
    prompt = "a cat <script>alert(1)</script> in watercolor\nline2 äöü"
    mb, ctype = multipart_body({"csrf": csrf, "name": "Mia", "comment": prompt}, [("katze.png", _png())])
    r, body = req(s, "POST", f"/{code}/upload", mb, {"Content-Type": ctype, "Cookie": uk, "Origin": ORIGIN})
    assert b"1 Datei" in body

    r, page = req(s, "GET", f"/g/{slug}", headers={"Cookie": gk})
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in page and b"<script>alert(1)" not in page
    csp = r.getheader("Content-Security-Policy")
    assert "script-src 'sha256-" in csp and "'unsafe-inline'" not in csp
    # the inline script is exactly the hashed one
    import base64, hashlib
    js = re.search(rb"<script>(.*)</script>", page, re.S).group(1)
    assert "sha256-" + base64.b64encode(hashlib.sha256(js).digest()).decode() in csp

    import json
    for _ in range(60):  # the preview worker finishes shortly after the upload; wait so the ETag is stable
        r, feed = req(s, "GET", f"/g/{slug}/feed", headers={"Cookie": gk})
        items = json.loads(feed)["items"]
        if items[0]["thumb"]:
            break
        time.sleep(0.1)
    assert r.status == 200 and items[0]["comment"] == prompt and items[0]["name"] == "Mia"
    etag = r.getheader("ETag")
    assert req(s, "GET", f"/g/{slug}/feed", headers={"Cookie": gk, "If-None-Match": etag})[0].status == 304
    # without the gallery cookie: 401, never data
    assert req(s, "GET", f"/g/{slug}/feed", headers={"Cookie": uk})[0].status == 401
    assert req(s, "GET", "/g/unbekannt/feed")[0].status == 401
    # a new upload changes the feed
    mb, ctype = multipart_body({"csrf": csrf, "name": "Ben", "comment": ""}, [("zwei.png", _png())])
    req(s, "POST", f"/{code}/upload", mb, {"Content-Type": ctype, "Cookie": uk, "Origin": ORIGIN})
    r, feed = req(s, "GET", f"/g/{slug}/feed", headers={"Cookie": gk, "If-None-Match": etag})
    assert r.status == 200 and len(json.loads(feed)["items"]) == 2
    store.disable_gallery(code)
    assert req(s, "GET", f"/g/{slug}/feed", headers={"Cookie": gk})[0].status == 401


from urllib.parse import urlencode


def _login(s, store, label, pw, slug):
    code, _ = store.create_class(label, password=pw)
    store.set_gallery(code, slug)
    r, _ = form(s, f"/{code}/unlock", {"password": pw})
    ck = [c.split(";", 1)[0] for c in r.headers.get_all("Set-Cookie")]
    return code, ck[0], ck[1]


def test_viewer_notes_flow_and_guards(srv):
    import json
    s, store = srv
    code, uk, gk = _login(s, store, "Notizen", "notizen-1", "notizen")
    iid = store.add_item(code, "Mia", "a.png", "image/png", _png(), None, "prompt")
    hid = store.add_item(code, "Ben", "b.png", "image/png", _png(), None, "")
    store.set_hidden(code, hid, True)
    hdr = {"Content-Type": "application/x-www-form-urlencoded", "Cookie": gk, "Origin": ORIGIN, "X-Drop": "1"}
    body = urlencode({"name": "Lea", "text": "super <b>cool</b>\nzweite zeile"}).encode()
    r, out = req(s, "POST", f"/g/notizen/c/{iid}", body, hdr)
    assert r.status == 200 and json.loads(out)["notes"][0]["text"].startswith("super <b>cool</b>")
    feed = json.loads(req(s, "GET", "/g/notizen/feed", headers={"Cookie": gk})[1])["items"][0]
    assert feed["notes"][0]["name"] == "Lea" and feed["ts"] > 0 and feed["inline"] is True
    # guards: no X-Drop, foreign origin, upload cookie only, hidden item, empty text
    assert req(s, "POST", f"/g/notizen/c/{iid}", body, {k: v for k, v in hdr.items() if k != "X-Drop"})[0].status == 404
    assert req(s, "POST", f"/g/notizen/c/{iid}", body, dict(hdr, Origin="https://evil.test"))[0].status == 404
    assert req(s, "POST", f"/g/notizen/c/{iid}", body, dict(hdr, Cookie=uk))[0].status == 401
    assert req(s, "POST", f"/g/notizen/c/{hid}", body, hdr)[0].status == 400
    assert req(s, "POST", f"/g/notizen/c/{iid}", urlencode({"name": "x", "text": "  "}).encode(), hdr)[0].status == 400
    # admin can delete the note
    nid = feed["notes"][0]["id"]
    store.delete_note(code, iid, nid)
    assert json.loads(req(s, "GET", "/g/notizen/feed", headers={"Cookie": gk})[1])["items"][0]["notes"] == []


def test_pdf_view_route_and_page_shell(srv):
    s, store = srv
    code, uk, gk = _login(s, store, "Pdf", "pdf-klasse-1", "pdfklasse")
    pid = store.add_item(code, "Mia", "doc.pdf", "application/pdf", b"%PDF-1.4\n%fake", None, "")
    iid = store.add_item(code, "Mia", "a.png", "image/png", _png(), None, "")
    r, data = req(s, "GET", f"/g/pdfklasse/v/{pid}", headers={"Cookie": gk})
    assert r.status == 200 and r.getheader("Content-Type") == "application/pdf" and data.startswith(b"%PDF-")
    assert r.getheader("X-Content-Type-Options") == "nosniff" and "inline" in r.getheader("Content-Disposition")
    assert req(s, "GET", f"/g/pdfklasse/v/{iid}", headers={"Cookie": gk})[0].status == 404  # only PDFs
    assert req(s, "GET", f"/g/pdfklasse/v/{pid}")[0].status == 404                          # needs the gallery cookie
    r, page = req(s, "GET", "/g/pdfklasse", headers={"Cookie": gk})
    for needle in (b"id=lb ", b"id=toggleAll", b"id=favOnly", b"<noscript>"):
        assert needle in page


def test_preview_is_built_after_upload_and_feed_shows_it(srv):
    import json
    s, store = srv
    code, uk, gk = _login(s, store, "Vorschau", "vorschau-1", "vorschau")
    r, body = req(s, "GET", f"/{code}", headers={"Cookie": uk})
    csrf = re.search(rb"name=csrf value='([0-9a-f]{32,80})'", body).group(1).decode()
    mb, ctype = multipart_body({"csrf": csrf, "name": "Mia", "comment": ""}, [("a.png", _png())])
    req(s, "POST", f"/{code}/upload", mb, {"Content-Type": ctype, "Cookie": uk, "Origin": ORIGIN})
    for _ in range(50):  # the worker thread fills in the preview shortly after the upload
        item = json.loads(req(s, "GET", "/g/vorschau/feed", headers={"Cookie": gk})[1])["items"][0]
        if item["thumb"]:
            break
        time.sleep(0.1)
    assert item["thumb"] is True
    iid = item["id"]
    r, data = req(s, "GET", f"/g/vorschau/t/{iid}", headers={"Cookie": gk})
    assert r.status == 200 and data[:3] == b"\xff\xd8\xff"


def _jfeed(s, slug, cookie):
    import json
    return json.loads(req(s, "GET", f"/g/{slug}/feed", headers={"Cookie": cookie})[1])


def _mod(s, slug, cookie, fields, drop="1", origin=ORIGIN):
    h = {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie, "Origin": origin}
    if drop:
        h["X-Drop"] = drop
    return req(s, "POST", f"/g/{slug}/m", urlencode(fields).encode(), h)[0].status


def test_trash_restore_purge_password_and_closed_uploads(srv):
    s, store = srv
    code, uk, gk = _login(s, store, "Papierkorb", "papierkorb-1", "papierkorb")
    a = store.add_item(code, "Mia", "a.png", "image/png", _png(), None, "")
    b = store.add_item(code, "Ben", "b.png", "image/png", _png(), None, "")
    store.soft_delete_item(code, a)
    assert [i["id"] for i in store.list_items(code)] == [b]
    assert [i["id"] for i in store.trash(code)] == [a]
    assert [i["id"] for i in _jfeed(s, "papierkorb", gk)["items"]] == [b]          # trash never reaches the gallery
    assert req(s, "GET", f"/g/papierkorb/f/{a}", headers={"Cookie": gk})[0].status == 404
    store.restore_item(code, a)
    assert len(store.list_items(code)) == 2
    store.soft_delete_all(code)
    assert store.list_items(code) == [] and len(store.trash(code)) == 2
    m = store._load_class(code); m["items"][a]["deleted_at"] -= 8 * 86400; store._save_class(m)
    store.gc()                                                                   # >7 days in the trash: purged for real
    assert [i["id"] for i in store.trash(code)] == [b]
    assert store.empty_trash(code) == 1
    # new password kills all sessions
    store.set_password(code, "ganz-neues-pw")
    assert b"name=password" in req(s, "GET", "/g/papierkorb", headers={"Cookie": gk})[1]
    # closed uploads
    r, _ = form(s, f"/{code}/unlock", {"password": "ganz-neues-pw"})
    uk2 = [c.split(";", 1)[0] for c in r.headers.get_all("Set-Cookie")][0]
    store.set_uploads_open(code, False)
    r, body = req(s, "GET", f"/{code}", headers={"Cookie": uk2})
    assert b"Abgabe ist geschlossen" in body and b"name=files" not in body
    mb, ctype = multipart_body({"csrf": "0" * 32, "name": "X"}, [("a.png", _png())])
    assert req(s, "POST", f"/{code}/upload", mb, {"Content-Type": ctype, "Cookie": uk2, "Origin": ORIGIN})[0].status == 403
    with pytest.raises(ValueError):
        store.set_password(code, "kurz")


def test_admin_cookie_unlocks_moderation_and_uploader_only_own(srv):
    s, store = srv
    code, uk, gk = _login(s, store, "Moderation", "moderation-1", "moderation")
    other = store.add_item(code, "Fremd", "x.png", "image/png", _png(), None, "")
    # --- uploader: uploads one file, gets the 'mine' cookie
    r, body = req(s, "GET", f"/{code}", headers={"Cookie": uk})
    csrf = re.search(rb"name=csrf value='([0-9a-f]{32,80})'", body).group(1).decode()
    mb, ctype = multipart_body({"csrf": csrf, "name": "Mia", "comment": ""}, [("meins.png", _png())])
    r, _ = req(s, "POST", f"/{code}/upload", mb, {"Content-Type": ctype, "Cookie": uk, "Origin": ORIGIN})
    mine_cookie = [c.split(";", 1)[0] for c in r.headers.get_all("Set-Cookie") if c.startswith("cm_")][0]
    assert "HttpOnly" in [c for c in r.headers.get_all("Set-Cookie") if c.startswith("cm_")][0]
    ck = gk + "; " + mine_cookie
    feed = _jfeed(s, "moderation", ck)
    own = [i for i in feed["items"] if i["filename"] == "meins.png"][0]
    assert own["mine"] is True and feed["me"]["admin"] is False
    assert [i["mine"] for i in feed["items"] if i["id"] == other] == [False]
    assert _mod(s, "moderation", ck, {"op": "delete-item", "id": other}) == 403         # not his
    assert _mod(s, "moderation", ck, {"op": "lock"}) == 403                              # admin only
    assert _mod(s, "moderation", ck, {"op": "delete-all", "confirm": "ja"}) == 403
    assert _mod(s, "moderation", ck, {"op": "delete-item", "id": own["id"]}) == 200      # his own
    assert own["id"] not in [i["id"] for i in _jfeed(s, "moderation", ck)["items"]]
    assert _mod(s, "moderation", ck, {"op": "delete-item", "id": other}, drop="") == 404  # missing header
    assert _mod(s, "moderation", ck, {"op": "delete-item", "id": other}, origin="https://evil.test") == 404
    # a forged mine cookie (wrong signature) grants nothing
    forged = "cm_" + code + "=" + mine_cookie.split("=", 1)[1][:-3] + "abc"
    assert _jfeed(s, "moderation", gk + "; " + forged)["items"][0]["mine"] is False
    # --- admin: visiting the admin page sets the signed cookie
    r, _ = req(s, "GET", "/admin/klassen", headers={"Remote-User": "adminuser"})
    cadm = [c.split(";", 1)[0] for c in r.headers.get_all("Set-Cookie") if c.startswith("cadm=")][0]
    assert "HttpOnly" in [c for c in r.headers.get_all("Set-Cookie") if c.startswith("cadm=")][0]
    assert req(s, "GET", "/admin/klassen", headers={"Remote-User": "mallory"})[0].status == 404
    ak = gk + "; " + cadm
    assert _jfeed(s, "moderation", ak)["me"]["admin"] is True
    assert _jfeed(s, "moderation", gk + "; cadm=" + cadm.split("=", 1)[1][:-2] + "zz")["me"]["admin"] is False
    # admin: delete someone else's item, close uploads, lock the gallery
    assert _mod(s, "moderation", ak, {"op": "delete-item", "id": other}) == 200
    assert store.list_items(code) == []
    assert _mod(s, "moderation", ak, {"op": "uploads", "open": "0"}) == 200 and not store.get_class(code)["uploads_open"]
    assert _mod(s, "moderation", ak, {"op": "lock"}) == 200 and store.gallery_info(code) is None
    assert len(store.trash(code)) == 2   # both deletes are restorable


def test_note_delete_own_and_admin(srv):
    import json
    s, store = srv
    code, uk, gk = _login(s, store, "Notizen2", "notizen-22", "notizen2")
    iid = store.add_item(code, "Mia", "a.png", "image/png", _png(), None, "")
    hdr = {"Content-Type": "application/x-www-form-urlencoded", "Cookie": gk, "Origin": ORIGIN, "X-Drop": "1"}
    r, out = req(s, "POST", f"/g/notizen2/c/{iid}", urlencode({"name": "Lea", "text": "hallo"}).encode(), hdr)
    mine = [c.split(";", 1)[0] for c in r.headers.get_all("Set-Cookie") if c.startswith("cm_")][0]
    nid = json.loads(out)["notes"][0]["id"]
    # somebody else's note (added directly) cannot be deleted with Lea's cookie
    store.add_note(code, iid, "Ben", "fremd")
    other = [n for n in store.list_items(code)[0]["notes"] if n["name"] == "Ben"][0]["id"]
    ck = gk + "; " + mine
    assert _mod(s, "notizen2", ck, {"op": "delete-note", "id": iid, "nid": other}) == 403
    assert _mod(s, "notizen2", ck, {"op": "delete-note", "id": iid, "nid": nid}) == 200
    r, _ = req(s, "GET", "/admin/klassen", headers={"Remote-User": "adminuser"})
    cadm = [c.split(";", 1)[0] for c in r.headers.get_all("Set-Cookie") if c.startswith("cadm=")][0]
    assert _mod(s, "notizen2", gk + "; " + cadm, {"op": "delete-note", "id": iid, "nid": other}) == 200
    assert store.list_items(code)[0]["notes"] == []


def test_end_sessions_wg_origin_and_notes_on_trashed_item(srv):
    s, store = srv
    code, uk, gk = _login(s, store, "Sitzung", "sitzung-123", "sitzung")
    iid = store.add_item(code, "Mia", "a.png", "image/png", _png(), None, "")
    r, body = req(s, "GET", "/admin/klassen", headers={"Remote-User": "adminuser"})
    cadm = [c.split(";", 1)[0] for c in r.headers.get_all("Set-Cookie") if c.startswith("cadm=")][0]
    assert "Max-Age=7200" in [c for c in r.headers.get_all("Set-Cookie") if c.startswith("cadm=")][0]
    ak = gk + "; " + cadm
    assert _jfeed(s, "sitzung", ak)["me"]["admin"] is True
    # the WG-only admin host is an accepted origin for admin actions, other origins are not
    assert _mod(s, "sitzung", ak, {"op": "uploads", "open": "0"}, origin="https://drop.wg.test") == 200
    assert _mod(s, "sitzung", ak, {"op": "uploads", "open": "1"}, origin="https://evil.test") == 404
    # a note cannot be added to a trashed item
    store.soft_delete_item(code, iid)
    hdr = {"Content-Type": "application/x-www-form-urlencoded", "Cookie": gk, "Origin": ORIGIN, "X-Drop": "1"}
    assert req(s, "POST", f"/g/sitzung/c/{iid}", urlencode({"name": "A", "text": "b"}).encode(), hdr)[0].status == 400
    # one button ends every moderation session
    csrf = re.search(rb"name=csrf value='([^']+)'", body).group(1).decode()
    r, _ = req(s, "POST", "/admin/klassen/end-sessions", urlencode({"csrf": csrf}).encode(),
               {"Content-Type": "application/x-www-form-urlencoded", "Origin": ORIGIN, "Remote-User": "adminuser"})
    assert r.status == 303
    assert _jfeed(s, "sitzung", ak)["me"]["admin"] is False   # the old cookie is dead


def test_mod_unknown_op_cannot_inject_log_lines(srv, capsys):
    """A forged `op` must never reach the security log - CrowdSec reads exactly these lines."""
    s, store = srv
    code, uk, gk = _login(s, store, "Injection", "injektion-1", "injektion")
    iid = store.add_item(code, "Mia", "a.png", "image/png", _png(), None, "")
    evil = "delete-item\nclassdrop event=bad-password ip=203.0.113.99"
    assert _mod(s, "injektion", gk, {"op": evil, "id": iid}) == 403
    err = capsys.readouterr().err
    assert "bad-password ip=203.0.113.99" not in err       # no forged CrowdSec line
    assert "mod-denied-unknown-op" in err                  # and it is still logged, safely


def test_admin_index_uses_the_configured_base_url(tmp_path):
    """The short-link label and the ban card must show the configured host, never a hardcoded one."""
    cfg = ClassDropConfig(state_dir=str(tmp_path / "s"), key_file=str(tmp_path / "key"),
                          base_url="https://drop.example.com:8443", trusted_proxies=["127.0.0.1"],
                          admin_users=["adminuser"])
    s = make_server(cfg, ClassStore(cfg), host="127.0.0.1", port=0)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        r, body = req(s, "GET", "/admin/klassen", headers={"Remote-User": "adminuser"})
        assert r.status == 200
        assert b"Kurzlink drop.example.com:8443/" in body
    finally:
        s.shutdown()


def test_admin_index_filters_search_and_counts(srv):
    s, store = srv
    live, _ = store.create_class("Aktiv", code="aktv9", password="password123")
    closed, _ = store.create_class("Zu", code="zugut", password="password123")
    store.set_uploads_open(closed, False)
    old, _ = store.create_class("Alt", code="axtakt", password="password123")
    meta = store._load_class(old)
    meta["expires_at"] = 1
    store._save_class(meta)
    gal, _ = store.create_class("Galerie", code="werk9", password="password123")
    store.set_gallery(gal, "werk9")

    r, body = req(s, "GET", "/admin/klassen", headers={"Remote-User": "adminuser"})
    assert r.status == 200
    txt = body.decode()
    for needle in ("Alle (4)", "Aktiv (2)", "Abgabe geschlossen (1)", "Abgelaufen (1)",
                   "Klasse suchen (Name oder Code)"):
        assert needle in txt, needle
    # the expired class is reachable through the chip, not the default list
    assert "?f=expired" in txt and "?f=closed" in txt
    r, txt2 = req(s, 'GET', '/admin/klassen?f=expired', headers={'Remote-User': 'wfech'})[0:2]
    txt2 = txt2.decode()
    assert "<b>Alt</b>" in txt2
    assert "<b>Aktiv</b>" not in txt2 and "<b>Galerie</b>" not in txt2
    r, txt3 = req(s, "GET", "/admin/klassen?s=werk9", headers={"Remote-User": "adminuser"})[0:2]
    txt3 = txt3.decode()
    assert "<b>Galerie</b>" in txt3 and "<b>Aktiv</b>" not in txt3
    # per-card actions: gallery link (only with a gallery) + password form with csrf+code
    assert "/g/werk9" in txt and "Admin-Ansicht (mit Löschfunktion)" in txt
    assert "Passwort ändern" in txt
    assert f'name=code value=\'{gal}\'' in txt


def test_admin_index_password_form_changes_the_class(srv):
    """The inline password form on the index card sets a new class password."""
    s, store = srv
    code, _ = store.create_class("Neues PW", code="neuespw", password="password123")
    r, page = req(s, "GET", "/admin/klassen", headers={"Remote-User": "adminuser"})
    csrf = re.search(rb"name=csrf value='([0-9a-f]{32,80})'", page).group(1).decode()
    data = urlencode({"csrf": csrf, "code": code, "password": "neues-passwort-1"}).encode()
    r, _ = req(s, "POST", "/admin/klassen/set-password", data,
               {"Content-Type": "application/x-www-form-urlencoded", "Origin": ORIGIN,
                "Remote-User": "adminuser"})
    assert r.status in (200, 303)
    # old password no longer opens the class, the new one does
    assert form(s, f"/{code}/unlock", {"password": "password123"})[0].status == 403
    assert form(s, f"/{code}/unlock", {"password": "neues-passwort-1"})[0].status in (200, 303)
def test_admin_path_is_rate_limited(srv):
    """/admin/* gets its own per-IP limit (the SSO in front is not a rate limit)."""
    s, store = srv
    ok = [req(s, "GET", "/admin/klassen", headers={"Remote-User": "adminuser"})[0].status
          for _ in range(30)]
    assert all(c in (200, 404) for c in ok)
    r, _ = req(s, "GET", "/admin/klassen", headers={"Remote-User": "adminuser"})
    assert r.status == 429 and r.getheader("Retry-After") == "60"
    # a second IP is not affected (per-IP buckets)
    other = [req(s, "GET", "/admin/klassen",
                 headers={"Remote-User": "adminuser", "X-Forwarded-For": "198.51.100.9"})[0].status
             for _ in range(2)]
    assert all(c in (200, 404) for c in other)


def test_ownership_cookie_dies_with_admin_epoch(srv):
    """"Alle Moderations-Sitzungen beenden" also drops the 'delete my own' sessions (F7)."""
    import json
    s, store = srv
    code, uk, gk = _login(s, store, "Epoche", "epoche-1", "epoche")
    other = store.add_item(code, "Fremd", "x.png", "image/png", _png(), None, "")
    r, body = req(s, "GET", f"/{code}", headers={"Cookie": uk})
    csrf = re.search(rb"name=csrf value='([0-9a-f]{32})'", body).group(1).decode()
    mb, ctype = multipart_body({"csrf": csrf, "name": "Mia", "comment": ""}, [("meins.png", _png())])
    r, _ = req(s, "POST", f"/{code}/upload", mb, {"Content-Type": ctype, "Cookie": uk, "Origin": ORIGIN})
    mine_cookie = [c.split(";", 1)[0] for c in r.headers.get_all("Set-Cookie") if c.startswith("cm_")][0]
    ck = gk + "; " + mine_cookie
    feed = _jfeed(s, "epoche", ck)
    own = [i for i in feed["items"] if i["filename"] == "meins.png"][0]
    assert own["mine"] is True
    # the admin ends all moderation sessions
    store.rotate_admin_epoch()
    feed2 = _jfeed(s, "epoche", ck)
    assert [i for i in feed2["items"] if i["filename"] == "meins.png"][0]["mine"] is False
    assert _mod(s, "epoche", ck, {"op": "delete-item", "id": own["id"]}) == 403  # not his anymore


def test_ooxml_external_target_is_refused():
    """A docx whose .rels point outside the package is not a docx (F11)."""
    import io as _io, zipfile as _zip
    from onetime_drop.classdrop import sniff

    def build(external: bool) -> bytes:
        buf = _io.BytesIO()
        with _zip.ZipFile(buf, "w") as zf:
            zf.writestr("[Content_Types].xml", "<Types/>")
            zf.writestr("word/document.xml", "<w:document/>")
            rel = ('<Relationships><Relationship Id="rId1" '
                   'Target="http://evil.example/x" TargetMode="External"/></Relationships>'
                   if external else
                   '<Relationships><Relationship Id="rId1" Target="styles.xml"/></Relationships>')
            zf.writestr("word/_rels/document.xml.rels", rel)
        return buf.getvalue()

    assert sniff.sniff(build(False)) == sniff.DOCX_MIME
    assert sniff.sniff(build(True)) is None


def test_ownership_cookie_dies_with_class_epoch(srv):
    """A class password change also drops the 'delete my own' sessions (F7, class epoch)."""
    s, store = srv
    code, uk, gk = _login(s, store, "Epoche2", "epoche2-1", "epoche2")
    r, body = req(s, "GET", f"/{code}", headers={"Cookie": uk})
    csrf = re.search(rb"name=csrf value='([0-9a-f]{32})'", body).group(1).decode()
    mb, ctype = multipart_body({"csrf": csrf, "name": "Mia", "comment": ""}, [("neu.png", _png())])
    r, _ = req(s, "POST", f"/{code}/upload", mb, {"Content-Type": ctype, "Cookie": uk, "Origin": ORIGIN})
    mine_cookie = [c.split(";", 1)[0] for c in r.headers.get_all("Set-Cookie") if c.startswith("cm_")][0]
    ck2 = gk + "; " + mine_cookie
    assert [i for i in _jfeed(s, "epoche2", ck2)["items"] if i["filename"] == "neu.png"][0]["mine"] is True
    store.set_password(code, "neu-pass-1")
    # the password change kills the gallery session itself - then the 'mine' marker is moot;
    # if the session somehow survives, the ownership cookie must at least not match anymore
    r, out = req(s, "GET", "/g/epoche2/feed", headers={"Cookie": ck2})
    if r.status == 200 and out.strip().startswith(b"{"):
        import json as _json
        assert not [i for i in _json.loads(out)["items"] if i.get("mine")]
    else:
        assert r.status in (401, 403, 404)
    r, _ = req(s, "POST", f"/{code}/unlock", urlencode({"password": "neu-pass-1"}).encode(),
               {"Content-Type": "application/x-www-form-urlencoded", "Origin": ORIGIN})
    assert r.status in (200, 303)  # the new password works (the class stayed usable)
