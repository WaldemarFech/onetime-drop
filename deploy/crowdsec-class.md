# CrowdSec for onetime-class.service (the class container) -> Traefik bouncer (the Traefik container)

Config + rollout notes.

## Context

- `onetime-class.service` runs in the class container (Debian 13).
- It writes one line per security event to stderr/journald:
  `classdrop event=<bad-password|locked|rate-limited|denied-peer> ip=<client ip>`
- CrowdSec LAPI + Traefik bouncer run in the Traefik container (Traefik host).
- Goal: brute-force / credential-stuffing protection at the Traefik entry point.
- Config files in this repo:
  - `deploy/crowdsec-class-acquis.yaml` — journald acquisition.
  - `deploy/crowdsec-class-bad-password.yaml` — leaky scenario.
  - `deploy/crowdsec-class-parse.yaml` — s01 parser, matches `classdrop event=` lines,
    sets `Meta.log_type=classdrop` and extracts `ip=` into `evt.Meta.source_ip`.
  - Whitelist below (inline) — WireGuard `192.0.2.0/24`.
- **Edge enforcement behind a tunnel/Cloudflare:** a firewall bouncer on the app or Traefik
  host only sees the tunnel's local peer (`cloudflared`), not the real client. Use a
  Traefik-native CrowdSec bouncer (middleware/plugin) that checks `X-Forwarded-For`; see
  [`crowdsec-traefik-bouncer.md`](crowdsec-traefik-bouncer.md).

## Option (a) — CrowdSec agent in the class container, journald acquisition, registered to LAPI in the Traefik container [RECOMMENDED]

Install `crowdsec` (agent-only, no local LAPI) in the class container:

1. Point it at the Traefik container LAPI (`/etc/crowdsec/config.yaml`: `url: http://<traefik-ip>:8080/`, `login/password` from `cscli machines add` on the Traefik container).
2. Install `deploy/crowdsec-class-acquis.yaml` as e.g. `/etc/crowdsec/acquis.d/classdrop.yaml`.
3. Install `deploy/crowdsec-class-parse.yaml` as e.g. `/etc/crowdsec/parsers/s01-parse/classdrop-parse.yaml`.
4. Install `deploy/crowdsec-class-bad-password.yaml` as e.g. `/etc/crowdsec/scenarios/class-bad-password.yaml`.
5. Install the whitelist below.
6. `systemctl restart crowdsec`; verify with `cscli explain --log "classdrop event=bad-password ip=1.2.3.4" --type classdrop`, `cscli explain --log "Dec 15 17:09:27 host python3[123]: classdrop event=bad-password ip=1.2.3.4" --type syslog` and `cscli lapi status`.
7. Decisions (ban 10m on 20 hits / 30s leak) are created in the Traefik container LAPI, where the Traefik bouncer is already subscribed, so the attacker IP is blocked at the edge.

Pros:

- Decision is made where logs exist, enforced where traffic enters (Traefik in the Traefik container). This is the only option that reaches the Traefik bouncer without log forwarding.
- Native journald tail (`journalctl_filter: _SYSTEMD_UNIT=onetime-class.service`); no syslog/file plumbing, no dropped stderr.
- Scales: the class container stays a lightweight log processor; all decisions, CAPI, and bouncer API stay in the Traefik container.
- Scenario/parser updates are standard `cscli` / hub-style files.

Cons:

- Requires LAPI registration (machine token) and egress 8080 from the class container to the Traefik container.
- Clock skew between CTs can affect leakspeed; keep NTP/Chrony in sync.

## Option (b) — Local firewall bouncer in the class container [NOT RECOMMENDED]

Install `crowdsec-firewall-bouncer` (nftables/iptables) in the class container alongside a local agent+LAPI, or pointed at the same logs.

Pros:

- Blocks at the app host itself; works even if the Traefik container is unreachable.
- Simple single-host setup.

Cons:

- **Decision never reaches Traefik (the Traefik container).** Attacker traffic still hits Traefik, still consumes connections/TLS, still reaches the backend; only dropped late at the class container.
- Duplicates LAPI/bouncer state; two places to manage decisions, whitelists, and upgrades.
- Firewall bouncer on an app CT risks lockout (SSH, WireGuard) on false positives and complicates the CT firewall.
- Does not protect any other backend behind Traefik.

## Comparison

|                       | (a) agent in the class container -> LAPI/bouncer in the Traefik container | (b) local firewall bouncer in the class container |
|-----------------------|---------------------------------------------|--------------------------------------|
| Enforced at Traefik   | yes (LAPI decision, bouncer pulls it)       | no (local nftables only)             |
| Log source            | journald `onetime-class.service` in place   | same, but decision stays local       |
| Blast radius          | edge block, app CT untouched                | firewall churn on app CT             |
| Ops                   | one LAPI, one bouncer set                   | two LAPIs/bouncers to maintain       |
| Recommendation        | **use (a)**                                 | reject                               |

**Recommendation: (a).** The security requirement is to stop brute force at the Traefik edge. Only (a) puts the decision in the LAPI that the Traefik bouncer queries.

## Files provided

`deploy/crowdsec-class-acquis.yaml`:

```yaml
source: journalctl
journalctl_filter:
  - "_SYSTEMD_UNIT=onetime-class.service"
labels:
  type: classdrop
```

`deploy/crowdsec-class-bad-password.yaml` (leaky, capacity 20, leakspeed 30s, blackhole 10m):

```yaml
type: leaky
name: custom/class-bad-password
description: "onetime-class classdrop: bad-password / locked brute force"
filter: "evt.Meta.log_type == 'classdrop' && (evt.Line.Raw contains 'classdrop event=bad-password' || evt.Line.Raw contains 'event=locked')"
groupby: evt.Meta.source_ip
capacity: 20
leakspeed: "30s"
blackhole: "10m"
labels:
  service: onetime-class
  type: bruteforce
  confidence: 2
  spoofable: 0
```

Only `bad-password` and `locked` trigger this scenario. `rate-limited` / `denied-peer` are logged but intentionally not counted (avoid double-counting app-level throttles).

## s01-parse parser (`deploy/crowdsec-class-parse.yaml`)

CrowdSec 1.8 notes:
- At `s01-parse`, `evt.Meta.log_type` is not populated yet (acquisition `labels` land in
  `evt.Line.Labels`); filtering on it in the parser silently drops every line. The parser
  filters on `evt.Line.Raw` instead, which works for both the syslog-prefixed lines emitted
  by `journalctl --follow` and the message-only line used by `cscli explain`.
- `statics` sets `Meta.log_type = classdrop` so the scenario above can select the stream,
  and extracts `Meta.source_ip` from the ` ip=` field without needing a grok node.

Install as `parsers/s01-parse/classdrop-parse.yaml`:

```yaml
filter: "evt.Line.Raw contains 'classdrop event='"
name: s01-parse/classdrop-parse
description: "Parse onetime-class classdrop lines: classdrop event=<ev> ip=<ip>"
onsuccess: next_stage
statics:
  - meta: log_type
    value: classdrop
  - meta: source_ip
    expression: "evt.Line.Raw contains ' ip=' ? TrimSpace(Split(evt.Line.Raw, ' ip=')[1]) : ''"
```

Result: `evt.Meta.log_type = classdrop`, `evt.Meta.source_ip` = client IP, and the raw line
keeps `event=<name>` for the scenario filter above.

## Whitelist: WireGuard 192.0.2.0/24

Do not ban internal WG clients. Install as e.g. `/etc/crowdsec/parsers/s02-enrich/classdrop-whitelist.yaml`:

```yaml
name: s02-enrich/classdrop-whitelist
description: "Whitelist WireGuard management network"
whitelist:
  reason: "WireGuard internal network"
  ip:
    - "192.0.2.0/24"
```

Alternatively via `cscli decisions` / LAPI whitelist for `custom/class-bad-password`. Verify WG SSH/admin traffic with `cscli explain` still parses as `whitelisted`.

## Validation

```bash
python -c "import yaml,glob; [yaml.safe_load(open(f)) for f in glob.glob('deploy/crowdsec-class-*.yaml')]; print('YAML OK')"
crowdsec -t -c /etc/crowdsec/config.yaml
cscli explain --log "classdrop event=bad-password ip=203.0.113.7" --type classdrop
cscli explain --log "Dec 15 17:09:27 host python3[123]: classdrop event=bad-password ip=203.0.113.7" --type syslog
cscli scenarios list
curl -s http://127.0.0.1:8080/v1/decisions -H "Authorization: Bearer <bouncer-key>" | head
journalctl -u onetime-class.service -o cat | head
```

Expected: both log shapes parse with `Meta.source_ip=203.0.113.7` and `Meta.log_type=classdrop`; 20 such lines in a 30s leak window yields a 10m ban visible in the Traefik bouncer; `192.0.2.x` never banned.

## Rollout checklist (for operator, not executed here)

1. On the Traefik container: `cscli machines add classdrop-example --auto` (save token).
2. On the class container: install `crowdsec` agent-only, register to the Traefik container LAPI, copy `crowdsec-class-acquis.yaml`, `crowdsec-class-parse.yaml`, `crowdsec-class-bad-password.yaml`, and the whitelist above.
3. `systemctl enable --now crowdsec; cscli lapi status`.
4. In a lab, trigger the class-drop threshold (e.g. 20 wrong passphrases in 30s via a test class), confirm `cscli decisions list`, and remove the test decision afterwards. Do not install `systemd-cat` test lines into production.
5. Confirm the Traefik bouncer blocks the test IP, then delete the test decision.
