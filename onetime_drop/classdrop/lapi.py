"""Minimal CrowdSec LAPI client (machine/watcher auth) for class-drop bans.

The app detects password brute force itself and pushes one alert with a ban decision; Traefik's
CrowdSec bouncer enforces it. The admin lists and removes only bans of SCENARIO.
Credentials: JSON file {url, machine_id, password}, readable by the service user only.
"""
from __future__ import annotations

import datetime as _dt
import ipaddress
import json
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlencode

SCENARIO = "onetime-drop/classdrop-bruteforce"


def _iso(ts: float) -> str:
    return _dt.datetime.fromtimestamp(ts, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Lapi:
    def __init__(self, cred_path: str, timeout: float = 8.0):
        with open(cred_path, encoding="utf-8") as fh:
            c = json.load(fh)
        self.url = str(c["url"]).rstrip("/")
        self._mid, self._pw = str(c["machine_id"]), str(c["password"])
        self.timeout = timeout
        self._tok, self._exp = "", 0.0
        self._lock = threading.Lock()

    def _req(self, method: str, path: str, body=None, auth: bool = True):
        data = None if body is None else json.dumps(body).encode()
        headers = {"Content-Type": "application/json", "User-Agent": "classdrop/1.0"}  # LAPI: UA must be name/version
        if auth:
            headers["Authorization"] = "Bearer " + self._token()
        r = urllib.request.Request(self.url + path, data=data, method=method, headers=headers)
        with urllib.request.urlopen(r, timeout=self.timeout) as resp:
            raw = resp.read()
        return json.loads(raw) if raw else None

    def _token(self) -> str:
        with self._lock:
            if self._tok and time.time() < self._exp - 60:
                return self._tok
            out = self._req("POST", "/v1/watchers/login",
                            {"machine_id": self._mid, "password": self._pw, "scenarios": [SCENARIO]},
                            auth=False)
            self._tok = out["token"]
            self._exp = time.time() + 1800  # LAPI JWTs live longer; refresh early
            return self._tok

    def ban(self, ip: str, count: int, duration: str = "4h", reason: str = "") -> None:
        ip = str(ipaddress.ip_address(ip))
        now = time.time()
        msg = f"classdrop: {count} falsche Passwoerter von {ip}" + (f" ({reason})" if reason else "")
        alert = {
            "scenario": SCENARIO, "scenario_hash": "", "scenario_version": "1", "message": msg,
            "events_count": int(count), "start_at": _iso(now - 600), "stop_at": _iso(now),
            "capacity": 0, "leakspeed": "0", "simulated": False, "remediation": True, "events": [],
            "source": {"scope": "Ip", "value": ip, "ip": ip},
            "decisions": [{"origin": "crowdsec", "type": "ban", "scope": "Ip", "value": ip,
                           "duration": duration, "scenario": SCENARIO}],
        }
        self._req("POST", "/v1/alerts", [alert])

    def bans(self, hours: int = 72, limit: int = 50) -> list[dict]:
        """Recent class-drop bans, newest first: {decision_id, ip, until, active, events, created}."""
        q = urlencode({"scenario": SCENARIO, "since": f"{int(hours)}h", "limit": int(limit),
                       "include_capi": "false"})
        alerts = self._req("GET", "/v1/alerts?" + q) or []
        out = []
        for a in alerts:
            for d in a.get("decisions") or []:
                if d.get("scenario") != SCENARIO or d.get("type") != "ban":
                    continue
                left = _go_duration(d.get("duration") or "")
                until = d.get("until") or (_iso(time.time() + left) if left is not None else "")
                active = left > 0 if left is not None else _active(until)
                out.append({"decision_id": int(d["id"]), "ip": d.get("value", ""),
                            "until": until, "active": active,
                            "events": a.get("events_count", 0), "created": a.get("created_at", "")})
        out.sort(key=lambda b: b["created"], reverse=True)
        return out

    def unban(self, decision_id: int) -> bool:
        """Delete one decision, but only if it belongs to SCENARIO."""
        if not any(b["decision_id"] == int(decision_id) for b in self.bans(hours=24 * 7, limit=200)):
            return False
        self._req("DELETE", f"/v1/decisions/{int(decision_id)}")
        return True


def _go_duration(text: str) -> float | None:
    """Go duration as LAPI reports the remaining ban time: '3h59m58.1s', '-1h2m3s'."""
    import re
    m = re.fullmatch(r"(-?)(?:(\d+)h)?(?:(\d+)m)?(?:([\d.]+)s)?(?:[\d.]+(?:ms|us|ns))?", text.strip())
    if not text or not m:
        return None
    sec = int(m.group(2) or 0) * 3600 + int(m.group(3) or 0) * 60 + float(m.group(4) or 0)
    return -sec if m.group(1) else sec


def _active(until: str) -> bool:
    if not until:
        return False
    try:
        t = _dt.datetime.fromisoformat(until.replace("Z", "+00:00"))
    except ValueError:
        return False
    return t > _dt.datetime.now(_dt.timezone.utc)


class BanTrigger:
    """Counts wrong passwords per IP; pushes one ban when THRESHOLD is reached within WINDOW.

    Tuned for a whole class behind one school NAT: honest typos never get near 40 in 10 minutes
    (the app lockout of 30/15 min per IP+class bites first for one class)."""
    THRESHOLD, WINDOW, COOLDOWN = 40, 600.0, 3600.0

    def __init__(self, lapi: Lapi | None, exempt=("10.", "192.168.", "127.")):
        self.lapi, self.exempt = lapi, exempt
        self.hits: dict[str, list[float]] = {}
        self.sent: dict[str, float] = {}
        self.lock = threading.Lock()

    def bad_password(self, ip: str) -> bool:
        if self.lapi is None or not ip:
            return False
        # Normalize IPv4-mapped IPv6 (both the dotted and the canonical hex form, ::ffff:a01:203)
        # and v6 loopback, so they cannot slip past the prefix exempt.
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            a = None
        if a is not None and a.version == 6 and a.ipv4_mapped is not None:
            ip = str(a.ipv4_mapped)
        if ip.startswith(self.exempt) or ip == "::1":
            return False
        now = time.time()
        with self.lock:
            if len(self.hits) > 20000:
                self.hits = {k: v for k, v in self.hits.items() if v and now - v[-1] < self.WINDOW}
            h = [t for t in self.hits.get(ip, []) if now - t < self.WINDOW] + [now]
            self.hits[ip] = h
            if len(h) < self.THRESHOLD or now - self.sent.get(ip, 0) < self.COOLDOWN:
                return False
            self.sent[ip] = now
            count = len(h)
        threading.Thread(target=self._push, args=(ip, count), daemon=True).start()
        return True

    def _push(self, ip: str, count: int) -> None:
        try:
            self.lapi.ban(ip, count)
        except (urllib.error.URLError, OSError, ValueError, KeyError):
            import sys
            sys.stderr.write("classdrop event=ban-push-failed\n")
