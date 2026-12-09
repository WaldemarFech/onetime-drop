#!/usr/bin/env python3
"""Render the classdrop ADMIN page against a throw-away instance with dummy data.

Needed for the UI/UX change process (BEFORE/AFTER evidence). The browser gets the
Remote-User header the forward-auth proxy would add; nothing real is involved.

  python tools/shots_admin.py --out DIR [--width 1280] [--theme dark]
"""
from __future__ import annotations

import argparse
import os
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from playwright.sync_api import sync_playwright  # noqa: E402

from onetime_drop.classdrop.config import ClassDropConfig  # noqa: E402
from onetime_drop.classdrop.server import make_server  # noqa: E402
from onetime_drop.classdrop.store import ClassStore  # noqa: E402

ADMIN_USER = "adminuser"


def seed(store: ClassStore) -> None:
    _, _ = store.create_class("7b Kunst", code="7bkunst", password="password123")
    code, _pw = store.create_class("xc Bio", code="xcbeu", password="password123")
    store.add_item(code, "Mia", "zelle.png", "image/png", b"\x89PNG\r\n\x1a\nfake", None, "")
    closed, _ = store.create_class("9a Erde", code="9aerde", password="password123")
    store.set_gallery(closed, "9a-erde")
    store.set_uploads_open(closed, False)
    old, _ = store.create_class("8b Axt", code="8baxt", password="password123")
    # make it expired deterministically (a fixed past date, not epoch-0)
    meta = store._load_class(old)
    meta["expires_at"] = 1_700_000_000
    store._save_class(meta)
    gal, _ = store.create_class("xd Werk", code="xdwerk", password="password123")
    store.set_gallery(gal, "xd-werk")
    store.rotate_admin_epoch(quiet=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--width", type=int, default=1280)
    ap.add_argument("--theme", default="dark")
    a = ap.parse_args()

    tmp = Path(tempfile.mkdtemp(prefix="classdrop-admin-shots-"))
    (tmp / "key").write_bytes(os.urandom(32))
    cfg = ClassDropConfig(state_dir=tmp / "state", key_file=tmp / "key",
                          base_url="http://127.0.0.1:8899", trusted_proxies=["127.0.0.1"],
                          admin_users=[ADMIN_USER])
    store = ClassStore(cfg)
    seed(store)
    s = make_server(cfg, store, host="127.0.0.1", port=8899)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    try:
        with sync_playwright() as p:
            b = p.chromium.launch()
            ctx = b.new_context(viewport={"width": a.width, "height": 1400},
                                color_scheme=a.theme)
            ctx.set_extra_http_headers({"Remote-User": ADMIN_USER})
            page = ctx.new_page()
            page.goto("http://127.0.0.1:8899/admin/klassen", wait_until="networkidle")
            page.wait_for_timeout(400)
            page.screenshot(path=str(out / f"admin-{a.theme}.png"), full_page=True)
            # second shot: filtered to 'expired'
            page.goto("http://127.0.0.1:8899/admin/klassen?f=expired", wait_until="networkidle")
            page.wait_for_timeout(300)
            page.screenshot(path=str(out / f"admin-expired-{a.theme}.png"), full_page=True)
            b.close()
    finally:
        s.shutdown()
    print("shots in", out)
    return 0


if __name__ == "__main__":
    sys.exit(main())