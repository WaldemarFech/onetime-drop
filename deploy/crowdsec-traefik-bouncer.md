# CrowdSec enforcement at the Traefik edge (also behind Cloudflare Tunnel)

## Why a host firewall bouncer is not enough through a tunnel

`cloudflared` runs on the same host (or Docker network) and opens a **new local TCP connection**
to Traefik (`http://<traefik>:80`). The original client IP is only inside HTTP headers
(`X-Forwarded-For` / `CF-Connecting-IP`), never in the TCP packet source address.

Consequences:

- A `crowdsec-firewall-bouncer` in the host's `INPUT` chain only blocks local peers such as
  `cloudflared`; banning a real client IP there has no effect on requests arriving via the tunnel.
- Traefik must be configured to trust the tunnel peer for `X-Forwarded-For` and must not append
  the local tunnel peer to that header, otherwise backends and log parsers see the tunnel IP
  instead of the client IP.

Use an HTTP-aware bouncer inside Traefik. The example below uses the official
`crowdsec-bouncer-traefik-plugin` and the same LAPI as the CrowdSec agent/parser for
`onetime-class.service` and DIL access logs.

## 1. Static Traefik config

```yaml
experimental:
  plugins:
    crowdsec-bouncer-traefik-plugin:
      moduleName: github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin
      version: v1.8.4

entryPoints:
  web:
    address: ":80"
    forwardedHeaders:
      trustedIPs:
        - "192.0.2.10"              # cloudflared host/peer address (replace with yours)
      notAppendXForwardedFor: true  # keep real client IP as the last X-Forwarded-For hop
  websecure:
    address: ":443"
    forwardedHeaders:
      trustedIPs:
        - "192.0.2.10"
```

`notAppendXForwardedFor: true` is important for the backend `trusted_proxies` model used by
DIL/class-drop (they read the **last** `X-Forwarded-For` hop): without it, Traefik appends the
local tunnel peer (`10.10.10.1` in a typical setup) and every client looks like one IP. Only set
it on entrypoints that receive traffic from a trusted header-writing proxy; direct `websecure`
clients keep Traefik's normal behavior.

## 2. Dynamic middleware

Generate a bouncer API key on the LAPI host (do not commit it):

```sh
cscli bouncers add traefik-edge
```

Add the plugin middleware and put `crowdsec` first in every router's middleware list (including
core, DIL, class-drop and any other public routers):

```yaml
http:
  middlewares:
    crowdsec:
      plugin:
        crowdsec-bouncer-traefik-plugin:
          enabled: true
          logLevel: INFO
          crowdsecMode: stream
          updateIntervalSeconds: 30
          streamStartupBlock: true
          crowdsecLapiScheme: http
          crowdsecLapiHost: "192.0.2.10:8080"   # LAPI host:port
          crowdsecLapiKey: "<bouncer-api-key>"  # or use crowdsecLapiKeyFile with a mounted secret file
          forwardedHeadersTrustedIps:
            - "192.0.2.10/32"                   # peer allowed to supply X-Forwarded-For
          clientTrustedIps:                     # never ban internal/LAN/WireGuard management sources
            - "192.168.0.0/16"
            - "10.0.0.0/8"
            - "127.0.0.1/32"
            - "::1/128"
  routers:
    example:
      rule: "Host(`drop.example.com`)"
      entryPoints: [web, websecure]
      middlewares: [crowdsec]
      service: example
```

The plugin reads `X-Forwarded-For` from the trusted tunnel peer (`forwardedHeadersTrustedIps`),
queries LAPI for decisions every 30s in `stream` mode, and answers blocked requests with `403`
before forward-auth or the backend is reached.

## 3. Verify end-to-end

```sh
# temporary test ban (use a TEST-NET address, not a real user)
cscli decisions add --ip 203.0.113.7 -d 2m
# run from the cloudflared host (its address must be in forwardedHeadersTrustedIps)
curl -s -o /dev/null -w '%{http_code}\n' \
  -H 'Host: drop.example.com' -H 'X-Forwarded-For: 203.0.113.7' \
  http://<traefik-host>/abc                         # -> 403 after next stream poll (<= 30s)

curl -s -o /dev/null -w '%{http_code}\n' https://drop.example.com/abc
# add a decision for your own public IP to prove the Cloudflare Tunnel path too -> 403,
# then remove it and wait one poll -> 200 again

cscli decisions remove --ip 203.0.113.7
cscli decisions list                                 # no active decisions
```

CrowdSec must still parse the client-facing logs with the real IP. Check the parser for the app
(`deploy/crowdsec-class-parse.yaml`) and the Traefik access-log parser/abuse scenario
(`deploy/crowdsec-dil-abuse.yaml`) after enabling the trusted forwarded headers.
