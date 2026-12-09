"""CrowdSec ban trigger + admin ban management (fake LAPI, real socket)."""
import re
import threading
import time
from urllib.parse import urlencode

import pytest

from onetime_drop.classdrop.config import ClassDropConfig
from onetime_drop.classdrop.lapi import BanTrigger
from onetime_drop.classdrop.server import make_server
from onetime_drop.classdrop.store import ClassStore
from test_classdrop_server import ORIGIN, req


class FakeLapi:
    def __init__(self):
        self.pushed, self.deleted = [], []
        self.items = [{"decision_id": 7, "ip": "198.51.100.7", "until": "2999-01-01T00:00:00Z",
                       "active": True, "events": 41, "created": "2026-10-14T08:00:00Z"},
                      {"decision_id": 5, "ip": "203.0.113.9", "until": "2020-01-01T00:00:00Z",
                       "active": False, "events": 44, "created": "2026-10-13T08:00:00Z"}]

    def ban(self, ip, count, duration="4h", reason=""):
        self.pushed.append((ip, count))

    def bans(self, hours=72, limit=50):
        return [dict(b) for b in self.items if b["decision_id"] not in self.deleted]

    def unban(self, did):
        if did not in [b["decision_id"] for b in self.bans()]:
            return False
        self.deleted.append(did)
        return True


def test_trigger_threshold_cooldown_and_private_exempt():
    fake = FakeLapi()
    t = BanTrigger(fake)
    for _ in range(BanTrigger.THRESHOLD - 1):
        assert t.bad_password("198.51.100.7") is False
    assert t.bad_password("198.51.100.7") is True
    assert t.bad_password("198.51.100.7") is False  # cooldown: one ban per hour
    for _ in range(100):
        assert t.bad_password("10.0.0.10") is False  # WG/LAN never banned
    time.sleep(0.2)
    assert fake.pushed == [("198.51.100.7", BanTrigger.THRESHOLD)]
    assert BanTrigger(None).bad_password("198.51.100.8") is False


@pytest.fixture()
def srv(tmp_path):
    cfg = ClassDropConfig(state_dir=str(tmp_path / "s"), key_file=str(tmp_path / "key"), base_url=ORIGIN,
                          trusted_proxies=["127.0.0.1"], admin_users=["adminuser"],
                          admin_origins=["https://drop.wg.test"])
    fake = FakeLapi()
    s = make_server(cfg, ClassStore(cfg), host="127.0.0.1", port=0, lapi=fake)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s, fake
    s.shutdown()


def test_admin_shows_ban_and_unbans_from_wg_origin(srv):
    s, fake = srv
    r, body = req(s, "GET", "/admin/klassen", headers={"Remote-User": "adminuser"})
    assert r.status == 200 and "1 aktive Sperre".encode() in body and b"198.51.100.7" in body
    assert b"Letzte Sperren" in body
    csrf = re.search(rb"name=csrf value='([^']+)'", body).group(1).decode()
    data = urlencode({"csrf": csrf, "decision_id": "7"}).encode()
    hdr = {"Content-Type": "application/x-www-form-urlencoded", "Remote-User": "adminuser"}
    r, _ = req(s, "POST", "/admin/klassen/unban", data, dict(hdr, Origin="https://evil.test"))
    assert r.status == 404 and fake.deleted == []
    r, _ = req(s, "POST", "/admin/klassen/unban", data, dict(hdr, Origin="https://drop.wg.test"))
    assert r.status == 303 and fake.deleted == [7]
    r, body = req(s, "GET", "/admin/klassen", headers={"Remote-User": "adminuser"})
    assert "Keine aktiven Sperren".encode() in body
    # expired/foreign decision cannot be deleted
    data = urlencode({"csrf": csrf, "decision_id": "999"}).encode()
    assert req(s, "POST", "/admin/klassen/unban", data, dict(hdr, Origin=ORIGIN))[0].status == 400


def test_private_mapped_and_loopback_ips_are_never_banned():
    t = BanTrigger(FakeLapi())
    for ip in ("10.1.2.3", "10.0.0.10", "127.0.0.1", "::1", "::ffff:10.1.2.3", "::ffff:a01:203"):
        for _ in range(5):  # repeat: a counting bug would trip the threshold and push a ban
            assert t.bad_password(ip) is False
