"""Public class-drop listener (stdlib) behind Traefik on a private address.

Public: /<code>, /<code>/unlock, /<code>/upload, /g/<token>[/unlock|/f/<id>|/t/<id>].
Admin:  /admin/klassen[...] (only with Remote-User from the trusted proxy; see admin.py).
Everything else gets one identical 404. Paths, tokens, names, file names are never logged.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import ipaddress
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs

from ..dil.server import DilServer, RateLimiter
from . import multipart, pages, sniff
from .config import ClassDropConfig, load
from .lapi import BanTrigger, Lapi
from .store import ClassStore, Locked, UploadsClosed

R_CODE = re.compile(r"/([a-z0-9]{3,8})")
R_UNLOCK = re.compile(r"/([a-z0-9]{3,8})/unlock")
R_UPLOAD = re.compile(r"/([a-z0-9]{3,8})/upload")
R_GAL = re.compile(r"/g/([a-z0-9-]{3,24})")
R_GUNLOCK = re.compile(r"/g/([a-z0-9-]{3,24})/unlock")
R_GMOD = re.compile(r"/g/([a-z0-9-]{3,24})/m")
R_GNOTE = re.compile(r"/g/([a-z0-9-]{3,24})/c/([0-9a-f]{16})")
R_GVIEW = re.compile(r"/g/([a-z0-9-]{3,24})/v/([0-9a-f]{16})")
R_GFEED = re.compile(r"/g/([a-z0-9-]{3,24})/feed")
R_GFILE = re.compile(r"/g/([a-z0-9-]{3,24})/([ft])/([0-9a-f]{16})")
MAX_FORM = 2048
MAX_COOKIE_HDR = 8192
INLINE = {"image/jpeg", "image/png", "image/webp", "image/gif"}
# Gallery ops that may appear in the security log. `op` is raw form input, so only these
# literals are ever logged (an unknown op is logged as mod-denied-unknown-op, never echoed).
MOD_OPS = frozenset({"delete-item", "delete-note", "lock", "uploads", "delete-all"})


class ClassHandler(BaseHTTPRequestHandler):
    server_version = "drop"
    sys_version = ""
    timeout = 30
    cfg: ClassDropConfig
    store: ClassStore
    limiter: RateLimiter
    uploads: threading.BoundedSemaphore

    # --- plumbing -------------------------------------------------------
    def version_string(self):
        return "-"

    def log_message(self, fmt, *args):
        pass

    def log_error(self, fmt, *args):
        pass

    def send_error(self, code, message=None, explain=None):
        self.close_connection = True
        self._not_found()

    def _headers(self, ctype="text/html; charset=utf-8", csp=pages.CSP):
        for k, v in (("Content-Type", ctype), ("Cache-Control", "no-store, max-age=0"),
                     ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
                     ("Referrer-Policy", "same-origin"),
                     ("X-Robots-Tag", "noindex, nofollow, noarchive"),
                     ("Cross-Origin-Opener-Policy", "same-origin"),
                     ("Cross-Origin-Resource-Policy", "same-origin"),
                     ("Content-Security-Policy", csp), ("Connection", "close")):
            self.send_header(k, v)

    def _send(self, status, body: bytes, extra=(), ctype="text/html; charset=utf-8",
              csp=pages.CSP):
        self.close_connection = True
        self.send_response(status)
        self._headers(ctype, csp)
        for k, v in extra:
            self.send_header(k, v)
        if getattr(self, "_xcookie", None):
            self.send_header("Set-Cookie", self._xcookie)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def _not_found(self):
        self._send(404, pages.message(pages.T["nf"]))

    def _redirect(self, where: str, cookie: str | None = None):
        extra = [("Location", where)] + ([("Set-Cookie", cookie)] if cookie else [])
        self._send(303, b"", extra)

    def _client_ip(self) -> str | None:
        peer = self.client_address[0]
        if peer not in self.cfg.trusted_proxies:
            return None
        xff = ",".join(self.headers.get_all("X-Forwarded-For") or [])
        last = xff.split(",")[-1].strip() if xff else ""
        try:
            return str(ipaddress.ip_address(last))
        except ValueError:
            return peer

    def _cookie(self, name: str) -> list[str]:
        raw = ";".join(self.headers.get_all("Cookie") or [])[:MAX_COOKIE_HDR]
        out = []
        for part in raw.split(";"):
            k, _, v = part.strip().partition("=")
            if k == name and v:
                out.append(v.strip())
        return out

    def _gate(self):
        feed = bool(R_GFEED.fullmatch(self.path))
        ip = self._client_ip()
        if ip is None:
            self._log("denied-peer")
            self._not_found()
            return None
        parts = self.requestline.split(" ")
        if len(parts) != 3 or parts[1] != self.path or "?" in self.path or len(self.path) > 128:
            self._not_found()
            return None
        if not (self.feed_limiter if feed else self.limiter).allow(ip):
            self._log("rate-limited", ip)
            self._send(429, pages.message(pages.T["slow"], "err"), [("Retry-After", "60")])
            return None
        return ip, self.path

    def _origin_strict(self) -> bool:
        """POST from our own page: Origin present and ours (or the WG-only admin host)."""
        return self.headers.get("Origin") in ({self.cfg.base_url} | set(self.cfg.admin_origins))

    def _origin_ok(self, admin: bool = False) -> bool:
        origin = self.headers.get("Origin")
        allowed = {self.cfg.base_url} | set(self.cfg.admin_origins)
        if origin is not None and origin not in allowed:
            return False
        return self.headers.get("Sec-Fetch-Site") in (None, "same-origin", "none")

    def _content_length(self, limit: int) -> int | None:
        if self.headers.get("Transfer-Encoding"):
            return None
        lens = self.headers.get_all("Content-Length") or []
        if len(lens) != 1 or not lens[0].strip().isdigit():
            return None
        n = int(lens[0])
        return n if 0 < n <= limit else None

    def _read_body(self, length: int, seconds: float, min_rate: int = 0) -> bytes | None:
        start = time.monotonic()
        deadline = start + seconds
        chunks, got = [], 0
        try:
            while got < length:
                now = time.monotonic()
                left = deadline - now
                if left <= 0:
                    return None
                if min_rate and now - start > 15 and got < min_rate * (now - start):
                    return None  # slow-drip upload
                self.connection.settimeout(min(left, self.timeout))
                c = self.rfile.read1(min(length - got, 1 << 20))
                if not c:
                    return None
                chunks.append(c)
                got += len(c)
        except OSError:
            return None
        return b"".join(chunks)

    def _read_form(self, limit: int = MAX_FORM) -> dict | None:
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        n = self._content_length(limit)
        if n is None or ctype != "application/x-www-form-urlencoded":
            return None
        body = self._read_body(n, 10)
        if body is None:
            return None
        try:
            raw = parse_qs(body.decode("utf-8"), keep_blank_values=True, max_num_fields=8)
        except (ValueError, UnicodeDecodeError):
            return None
        return {k: v[0] for k, v in raw.items()}

    def _cls(self, code: str):
        try:
            c = self.store.get_class(code)
        except (KeyError, ValueError):
            return None
        return c if c["expires_at"] > time.time() else None

    def _gal(self, token: str):
        try:
            c = self.store.class_by_gallery_token(token)
        except (KeyError, ValueError):
            return None
        return c if c is not None and c["expires_at"] > time.time() else None

    MINE_TTL = 3 * 86400  # shared school PCs: short-lived

    def _admin_ok(self) -> bool:
        """Owner recognised: signed cookie set by /admin/klassen (which sits behind Authelia 2FA)."""
        for v in self._cookie("cadm"):
            p = self.store.read_blob("admin", v)
            if (isinstance(p, dict) and p.get("u") in self.cfg.admin_users
                    and p.get("ep") == self.store.admin_epoch()):
                return True
        return False

    def _mine(self, code: str) -> dict:
        """Item/note ids created by THIS browser in this class (signed cookie), for 'delete my own'.

        The payload carries the admin epoch AND the class epoch, so 'Alle Moderations-Sitzungen
        beenden' and a class password change both drop every ownership session, not only the
        admin cookies."""
        epoch = self.store.admin_epoch()
        cepoch = self.store.class_epoch(code)
        for v in self._cookie("cm_" + code):
            p = self.store.read_blob("mine", v)
            if (isinstance(p, dict) and p.get("c") == code
                    and p.get("ep") == epoch and p.get("ce") == cepoch):
                return {"i": [x for x in p.get("i", []) if isinstance(x, str)][-60:],
                        "n": [x for x in p.get("n", []) if isinstance(x, str)][-60:]}
        return {"i": [], "n": []}

    def _mine_cookie(self, code: str, add_i=(), add_n=()) -> str:
        m = self._mine(code)
        i, n = (m["i"] + list(add_i))[-40:], (m["n"] + list(add_n))[-40:]
        val = self.store.sign_blob("mine", {"c": code, "i": i, "n": n,
                                            "ep": self.store.admin_epoch(),
                                            "ce": self.store.class_epoch(code)}, self.MINE_TTL)
        return f"cm_{code}={val}; Max-Age={self.MINE_TTL}; Path=/; HttpOnly; Secure; SameSite=Strict"

    def _gallery_info(self, code: str):
        try:
            return self.store.gallery_info(code)
        except (KeyError, ValueError):
            return None

    def _log(self, kind: str, ip: str = "") -> None:
        if kind == "bad-password" and self.bans.bad_password(ip):
            kind = "ban-pushed"
        # one line per security event for CrowdSec (journald); no paths, names or tokens
        sys.stderr.write(f"classdrop event={kind} ip={ip or '-'}\n")

    def _session(self, scope: str, key: str) -> bool:
        for v in self._cookie(f"c{scope}"):
            try:
                if self.store.verify_cookie(scope, key, None, v):
                    return True
            except ValueError:
                pass
        return False

    def _set_cookie(self, scope: str, key: str, path: str) -> str:
        max_age = 12 * 3600
        value = self.store.make_cookie(scope, key, int(time.time()) + max_age)
        return f"c{scope}={value}; Max-Age={max_age}; Path={path}; HttpOnly; Secure; SameSite=Strict"

    def _csrf(self, code: str) -> str:
        vals = self._cookie("cu")
        base = vals[0] if vals else ""
        return hashlib.sha256(b"csrf|" + base.encode()).hexdigest()[:32]

    # --- GET ------------------------------------------------------------
    def do_GET(self):
        if self.path.startswith("/admin/klassen"):
            return self._admin("GET")
        g = self._gate()
        if g is None:
            return
        ip, path = g
        if m := R_CODE.fullmatch(path):
            code = m.group(1)
            cls = self._cls(code)
            if cls is not None and self._session("u", code):
                return self._send(200, pages.upload_form(code, cls["label"], self._csrf(code), self.cfg, gal=self._gallery_info(code),
                                                         closed=not cls["uploads_open"]))
            # same page for unknown codes: no class enumeration
            return self._send(200, pages.password_form(f"/{code}/unlock", "Abgabe", intro="upload"))
        if m := R_GAL.fullmatch(path):
            token = m.group(1)
            cls = self._gal(token)
            if cls is not None and self._session("g", cls["code"]):
                return self._send(200, pages.gallery(token, cls["label"],
                                                     self.store.list_items(cls["code"])),
                                  csp=pages.GALLERY_CSP)
            return self._send(200, pages.password_form(f"/g/{token}/unlock", "Galerie", intro="gallery"))
        if m := R_GFEED.fullmatch(path):
            return self._feed(m.group(1))
        if m := R_GVIEW.fullmatch(path):
            return self._view(*m.groups())
        if m := R_GFILE.fullmatch(path):
            return self._file(*m.groups())
        return self._not_found()

    def _feed(self, token: str):
        cls = self._gal(token)
        if cls is None or not self._session("g", cls["code"]):
            ip = self._client_ip()
            if ip is not None and not self.limiter.allow(ip):  # no big feed budget without a valid session
                return self._send(429, b"{}", [("Retry-After", "60")], ctype="application/json")
            return self._send(401, b"{}", ctype="application/json")
        mine = self._mine(cls["code"])
        mi, mn = set(mine["i"]), set(mine["n"])
        body = json.dumps({"me": {"admin": self._admin_ok(), "open": cls["uploads_open"]},
                           "items": [pages.item_view(it, mi, mn) for it in self.store.list_items(cls["code"])]},
                          ensure_ascii=False, separators=(",", ":")).encode()
        etag = '"' + hashlib.sha256(body).hexdigest()[:16] + '"'
        if self.headers.get("If-None-Match") == etag:
            return self._send(304, b"", [("ETag", etag)], ctype="application/json")
        self._send(200, body, [("ETag", etag)], ctype="application/json", csp="default-src 'none'")

    def _view(self, token: str, iid: str):
        """PDF opened in the browser's own viewer (new tab). Only real PDFs, nosniff, no script surface of ours."""
        cls = self._gal(token)
        if cls is None or not self._session("g", cls["code"]):
            return self._not_found()
        code = cls["code"]
        if iid not in {it["id"] for it in self.store.list_items(code)}:
            return self._not_found()
        try:
            meta, data = self.store.read_item(code, iid)
        except Exception:  # noqa: BLE001
            return self._not_found()
        if meta["mime"] != "application/pdf" or not data.startswith(b"%PDF-"):
            return self._not_found()
        fname = meta["filename"].replace('"', "")
        self.close_connection = True
        self.send_response(200)
        for k, v in (("Content-Type", "application/pdf"), ("Content-Disposition", f'inline; filename="{fname}"'),
                     ("X-Frame-Options", "DENY"), ("Content-Security-Policy", "frame-ancestors 'none'"),
                     ("Cache-Control", "no-store, max-age=0"), ("X-Content-Type-Options", "nosniff"),
                     ("Referrer-Policy", "no-referrer"), ("X-Robots-Tag", "noindex, nofollow, noarchive"),
                     ("Cross-Origin-Resource-Policy", "same-origin"), ("Content-Length", str(len(data))),
                     ("Connection", "close")):
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(data)
        except OSError:
            pass

    def _mod(self, ip: str, token: str):
        """Gallery actions: admin (cookie from /admin/klassen) may do everything; the uploader only deletes own stuff."""
        cls = self._gal(token)
        if cls is None or not self._session("g", cls["code"]):
            return self._send(401, b"{}", ctype="application/json")
        if not self._origin_strict() or self.headers.get("X-Drop") != "1":
            return self._not_found()
        if not self.mod_limiter.allow(ip):
            return self._send(429, b"{}", [("Retry-After", "60")], ctype="application/json")
        form = self._read_form(2048)
        if form is None:
            return self._not_found()
        code, op = cls["code"], form.get("op", "")
        admin = self._admin_ok()
        mine = self._mine(code)
        ok = False
        try:
            if op == "delete-item" and (admin or form.get("id", "") in mine["i"]):
                self.store.soft_delete_item(code, form.get("id", "")); ok = True
            elif op == "delete-note" and (admin or (form.get("id", "") + "." + form.get("nid", "")) in mine["n"]):
                self.store.delete_note(code, form.get("id", ""), form.get("nid", "")); ok = True
            elif admin and op == "lock":
                self.store.disable_gallery(code); ok = True
            elif admin and op == "uploads":
                self.store.set_uploads_open(code, form.get("open") == "1"); ok = True
            elif admin and op == "delete-all" and form.get("confirm") == "ja":
                self.store.soft_delete_all(code); ok = True
        except (KeyError, ValueError):
            ok = False
        if op in MOD_OPS:
            self._log("mod-" + op if ok else "mod-denied")
        else:
            self._log("mod-denied-unknown-op")  # raw op is user input: never into the security log
        self._send(200 if ok else 403, b"{}", ctype="application/json", csp="default-src 'none'")

    def _note(self, ip: str, token: str, iid: str):
        cls = self._gal(token)
        if cls is None or not self._session("g", cls["code"]):
            return self._send(401, b"{}", ctype="application/json")
        if not self._origin_strict() or self.headers.get("X-Drop") != "1":
            return self._not_found()  # fetch() from our own page always sends both
        if not self.note_limiter.allow(ip):
            return self._send(429, b"{}", [("Retry-After", "60")], ctype="application/json")
        form = self._read_form(8192)
        if form is None:
            return self._not_found()
        try:
            notes = self.store.add_note(cls["code"], iid, form.get("name", ""), form.get("text", ""))
        except (KeyError, ValueError):
            return self._send(400, b"{}", ctype="application/json")
        mn = set(self._mine(cls["code"])["n"]) | {iid + "." + notes[-1]["id"]}
        out = [{"id": n["id"], "name": n["name"], "text": n["text"], "ts": int(n["ts"]), "mine": (iid + "." + n["id"]) in mn}
               for n in notes]
        self._send(200, json.dumps({"notes": out}, ensure_ascii=False).encode(), ctype="application/json",
                   csp="default-src 'none'", extra=[("Set-Cookie", self._mine_cookie(cls["code"], add_n=[iid + "." + notes[-1]["id"]]))])

    def _file(self, token: str, kind: str, iid: str):
        cls = self._gal(token)
        if cls is None or not self._session("g", cls["code"]):
            return self._not_found()
        code = cls["code"]
        visible = {it["id"]: it for it in self.store.list_items(code)}
        if iid not in visible:
            return self._not_found()
        try:
            if kind == "t":
                data = self.store.read_thumb(code, iid)
                return self._send(200, data, ctype="image/jpeg", csp="default-src 'none'; sandbox")
            meta, data = self.store.read_item(code, iid)
        except Exception:  # noqa: BLE001 - missing/corrupt blob -> 404
            return self._not_found()
        mime = meta["mime"]
        disp = "inline" if mime in INLINE else "attachment"
        fname = meta["filename"].replace('"', "")
        self._send(200, data, [("Content-Disposition", f'{disp}; filename="{fname}"')],
                   ctype=mime if mime in INLINE else "application/octet-stream",
                   csp="default-src 'none'; sandbox")

    # --- POST -----------------------------------------------------------
    def do_POST(self):
        if self.path.startswith("/admin/klassen"):
            return self._admin("POST")
        g = self._gate()
        if g is None:
            return
        ip, path = g
        if not self._origin_ok():
            return self._not_found()
        if m := R_UNLOCK.fullmatch(path):
            code = m.group(1)
            cls = self._cls(code)
            if cls is None:
                if self._read_form() is None:
                    return self._not_found()
                self.store.dummy_password_check()
                self._log("bad-password", ip)
                return self._send(403, pages.password_form(f"/{code}/unlock", "Abgabe", pages.T["wrong"], intro="upload"))
            return self._unlock(ip, cls, code, "u", f"/{code}", "Abgabe")
        if m := R_GNOTE.fullmatch(path):
            return self._note(ip, *m.groups())
        if m := R_GMOD.fullmatch(path):
            return self._mod(ip, m.group(1))
        if m := R_GUNLOCK.fullmatch(path):
            token = m.group(1)
            cls = self._gal(token)
            if cls is None:
                if self._read_form() is None:
                    return self._not_found()
                self.store.dummy_password_check()
                self._log("bad-password", ip)
                return self._send(403, pages.password_form(f"/g/{token}/unlock", "Galerie", pages.T["wrong"], intro="gallery"))
            return self._unlock(ip, cls, cls["code"], "g", f"/g/{token}", "Galerie")
        if m := R_UPLOAD.fullmatch(path):
            return self._upload(ip, m.group(1))
        return self._not_found()

    def _unlock(self, ip, cls, code, scope, home, title):
        if cls is None:
            return self._not_found()
        form = self._read_form()
        if form is None:
            return self._not_found()
        try:
            ok = self.store.check_password(code, form.get("password", "")[:64], ip)
        except Locked:
            self._log("locked", ip)
            return self._send(429, pages.message(pages.T["slow"], "err"), [("Retry-After", "300")])
        if not ok:
            self._log("bad-password", ip)
            return self._send(403, pages.password_form(f"{home}/unlock", title, pages.T["wrong"], intro="upload" if scope == "u" else "gallery"))
        cookies = [self._set_cookie(scope, code, home)]
        gal = self._gallery_info(code) if scope == "u" else None
        if gal:  # same password unlocks the class gallery too
            cookies.append(self._set_cookie("g", code, f"/g/{gal['slug']}"))
        self._send(303, b"", [("Location", home)] + [("Set-Cookie", c) for c in cookies])

    def _upload(self, ip: str, code: str):
        cls = self._cls(code)
        if cls is None or not self._session("u", code):
            return self._not_found()
        if not cls["uploads_open"]:
            return self._send(403, pages.upload_form(code, cls["label"], "", self.cfg, gal=self._gallery_info(code), closed=True))
        ctype = self.headers.get("Content-Type") or ""
        n = self._content_length(self.cfg.max_request_mb << 20)
        if n is None or not ctype.lower().startswith("multipart/form-data"):
            return self._send(413, pages.upload_form(code, cls["label"], self._csrf(code), self.cfg, gal=self._gallery_info(code),
                                                     error="Upload zu groß oder ungültig."))
        with self.inflight_lock:  # school NAT: several students share one IP
            busy = self.inflight.get(ip, 0) >= 3
            if not busy:
                self.inflight[ip] = self.inflight.get(ip, 0) + 1
        if busy or not self.uploads.acquire(timeout=60):
            if not busy:
                self._release_ip(ip)
            return self._send(429, pages.message(pages.T["slow"], "err"), [("Retry-After", "30")])
        try:
            body = self._read_body(n, 900, min_rate=32 * 1024)
            if body is None:
                return self._not_found()
            try:
                fields, files = multipart.parse(ctype, body, self.cfg.max_files,
                                                self.cfg.max_file_mb << 20)
            except ValueError:
                return self._send(400, pages.upload_form(code, cls["label"], self._csrf(code), self.cfg, gal=self._gallery_info(code),
                                                         error="Upload ungültig (zu viele/zu große Dateien?)."))
            del body
            if not hmac.compare_digest(fields.get("csrf", ""), self._csrf(code)):
                return self._not_found()
            name = " ".join(fields.get("name", "").split())[:60]
            comment = "\n".join(l.rstrip() for l in fields.get("comment", "").replace("\r", "").split("\n"))
            comment = "\n".join(comment.split("\n")[:30]).strip()[:1000]
            if not name or not files:
                return self._send(400, pages.upload_form(code, cls["label"], self._csrf(code), self.cfg, gal=self._gallery_info(code),
                                                         error="Bitte Name und mindestens eine Datei angeben."))
            saved, rejected, new_ids, closed = 0, [], [], False
            for filename, data in files:
                if not data:
                    continue
                mime = sniff.sniff(data)
                if mime == "image/jpeg":
                    data = sniff.strip_jpeg_metadata(data)
                safe = sniff.safe_filename(filename)
                if mime is None:
                    rejected.append(safe)
                    continue
                try:
                    iid = self.store.add_item(code, name, safe, mime, data, None, comment)
                    new_ids.append(iid)
                    self.previews.enqueue(code, iid)  # preview is built after the upload finished (live feed shows it)
                except UploadsClosed:
                    closed = True
                    break
                except ValueError:
                    rejected.append(safe)
                    continue
                saved += 1
            self.store.event("upload", code, {"n": saved, "rejected": len(rejected)})
        finally:
            self.uploads.release()
            self._release_ip(ip)
        err = ("Nicht angenommen (Dateityp/Speicher): " + ", ".join(rejected)) if rejected else ""
        if closed:
            err = "Die Abgabe wurde während des Uploads geschlossen. Weitere Dateien wurden nicht gespeichert."
        self._send(403 if closed and not saved else 200, pages.upload_form(code, cls["label"], self._csrf(code), self.cfg, gal=self._gallery_info(code), error=err,
                                          ok=pages.T["done"].format(n=saved) if saved else "", closed=closed),
                   extra=[("Set-Cookie", self._mine_cookie(code, add_i=new_ids))] if new_ids else ())

    def _release_ip(self, ip: str) -> None:
        with self.inflight_lock:
            n = self.inflight.get(ip, 1) - 1
            if n > 0:
                self.inflight[ip] = n
            else:
                self.inflight.pop(ip, None)

    def _admin(self, method: str):
        from . import admin  # local import keeps the public path small
        ip = self._client_ip()
        if ip is None:
            self._log("denied-peer")
            return self._not_found()
        if not self.admin_limiter.allow(ip):
            self._log("admin-rate-limited", ip)
            return self._send(429, pages.message(pages.T["slow"], "err"), [("Retry-After", "60")])
        admin.handle(self, method)


def make_server(cfg: ClassDropConfig, store: ClassStore | None = None, host=None, port=None,
                lapi: Lapi | None = None):
    store = store or ClassStore(cfg)
    pages.set_privacy(cfg.privacy_controller, cfg.privacy_contact)
    previews = PreviewQueue(store)
    if lapi is None and cfg.lapi_file and os.path.exists(cfg.lapi_file):
        lapi = Lapi(cfg.lapi_file)
    handler = type("BoundClassHandler", (ClassHandler,), {
        "cfg": cfg, "store": store,
        "limiter": RateLimiter(cfg.per_ip_per_min, cfg.global_per_min),
        "feed_limiter": RateLimiter(cfg.per_ip_per_min * 20, cfg.global_per_min * 20),
        "note_limiter": RateLimiter(30, 300), "mod_limiter": RateLimiter(120, 600),
        "admin_limiter": RateLimiter(30, 600), "previews": previews,
        "bans": BanTrigger(lapi), "lapi": lapi,
        "uploads": threading.BoundedSemaphore(4),
        "inflight": {}, "inflight_lock": threading.Lock()})
    return DilServer((host or cfg.bind, cfg.port if port is None else port), handler,
                     cfg.max_connections)


def _gc_loop(store: ClassStore, interval: int = 300) -> None:
    while True:
        try:
            store.gc()
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write(f"classdrop gc error: {type(exc).__name__}\n")
        time.sleep(interval)


class PreviewQueue:
    """One worker builds previews (images, PDF, Office) after the upload is stored; failures are remembered."""

    def __init__(self, store: ClassStore):
        import queue
        self.store, self.q = store, queue.Queue(maxsize=1000)
        threading.Thread(target=self._run, daemon=True).start()

    def enqueue(self, code: str, iid: str) -> bool:
        try:
            self.q.put_nowait((code, iid))
            return True
        except Exception:  # queue full: the startup backfill picks the item up later
            return False

    def _run(self) -> None:
        while True:
            code, iid = self.q.get()
            try:
                meta, data = self.store.read_item(code, iid)
                if meta.get("thumb_size"):
                    continue
                prev = sniff.make_preview(data, meta["mime"])
                if prev:
                    self.store.set_thumb(code, iid, prev)
                else:
                    self.store.mark_preview_failed(code, iid, sniff.PREVIEW_VERSION)
            except Exception:  # noqa: BLE001 - item deleted meanwhile or unreadable: skip
                continue


def _backfill_previews(store: ClassStore, queue_: PreviewQueue) -> None:
    """Older uploads (before PDF/Office previews) get their preview once, in the background."""
    time.sleep(5)
    for c in store.list_classes():
        try:
            items = store.list_items(c["code"], include_hidden=True)
        except (KeyError, ValueError):
            continue
        for it in items:
            if it.get("thumb_size") or it.get("prev_failed") == sniff.PREVIEW_VERSION or it["mime"] in ("image/heic", "image/heif"):
                continue
            queue_.enqueue(c["code"], it["id"])


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="onetime-class")
    ap.add_argument("--config", default=None)
    a = ap.parse_args(argv)
    cfg = load(a.config)
    store = ClassStore(cfg)
    threading.Thread(target=_gc_loop, args=(store,), daemon=True).start()
    sniff.set_tmp_dir(os.path.join(cfg.state_dir, "tmp"))
    srv = make_server(cfg, store)
    threading.Thread(target=_backfill_previews, args=(store, srv.RequestHandlerClass.previews), daemon=True).start()
    sys.stderr.write(f"onetime-class listening on {cfg.bind}:{cfg.port}\n")
    srv.serve_forever()


if __name__ == "__main__":
    main()
