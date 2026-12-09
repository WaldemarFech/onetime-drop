# Class-Drop (classdrop) – design

Students upload images and documents to a class drop. Each class also has its own gallery.
The package is `onetime_drop/classdrop/` and runs as a separate listener, `onetime-class.service`
(127.0.0.1:8082, user `onetime-class`), on the same host as onetime-drop (public host of your
choice, e.g. `drop.example.com`).
It uses the Python 3.11+ stdlib plus `cryptography`. `Pillow` is optional and used only for thumbnails.
The style follows `onetime_drop/dil/`: stdlib http.server, one identical 404, no path logging,
strict security headers/CSP, and the same RateLimiter and IP handling.

## Routes (the reverse proxy maps the public host -> :8082 for exactly these)
| Route | Access | Purpose |
|---|---|---|
| `GET /<code>` | public | Upload page. `code` = `[a-z0-9]{3,8}`; the step-1 password form, or the upload form if the cookie is valid |
| `POST /<code>/unlock` | public | password → class cookie `cd_<code>` (HMAC, 12h, HttpOnly, Secure, SameSite=Strict, Path=/<code>) |
| `POST /<code>/upload` | public | multipart: `name` (1–60 chars), `csrf`, `files` (1..max_files). Needs the cookie |
| `GET /g/<link>` | public | Gallery. `link` = short `[a-z0-9-]{3,24}` (random 4 chars or set by admin, with validity); password form or the grid. Upload unlock also sets the gallery cookie |
| `POST /g/<token>/unlock` | public | same password as the class → cookie `cg` (Path=/g/<token>) |
| `GET /g/<token>/f/<id>` / `GET /g/<token>/t/<id>` | public | file download (Content-Disposition attachment, except images inline) / thumbnail |
| `GET /admin/klassen` + `POST /admin/klassen/*` | Authelia 2FA (Traefik forwardAuth, `Remote-User`) | admin |

`/admin` itself remains onetime-drop's admin. Class admin lives under `/admin/klassen` and is linked from there.

## Data model (state_dir, default /var/lib/onetime-class, dirs 0700, files 0600)
- `classes/<code>.json`: `{code, label, pw_salt, pw_hash (scrypt n=2^15,r=8,p=1), created, expires, gallery_key (sha256 of the gallery token), gallery_enabled, max_bytes, used_bytes}`
- `items/<code>/<id>.json`: `{id (16 hex), name (student), filename (sanitized), mime, size, ts, hidden, has_thumb}`
- `items/<code>/<id>.bin` + `<id>.thumb`: AES-256-GCM (key from `key_file`, 32 bytes), nonce(12) || ct, AAD = `code/id`
- `events.jsonl`: event, class code and item id - never passwords, tokens, names or file names.
  The *security* log (stderr/journald, the CrowdSec source) can contain the full client IP; the
  privacy notice on the public pages says so
- Expiry: class `expires` passed → GC deletes the class + items (purge after `expires + grace_days`, default 0)

## Upload rules
- Allowed (sniffed by magic bytes, not by name): jpeg, png, heic/heif, webp, gif, pdf, docx, pptx, xlsx (OOXML = zip with `[Content_Types].xml` + `word/`/`ppt/`/`xl/`, no `vbaProject.bin`), txt is not allowed
- Limits: `max_file_mb` (25), `max_files` per upload (20), `max_request_mb` (100), per-class `max_bytes` (default 2 GB)
- Thumbnail: Pillow for jpeg/png/webp/gif (max 480px, re-encoded as jpeg, EXIF dropped). Without Pillow there is no thumbnail and the gallery shows an icon
- Password check: 30 failures / 15 min per IP+class -> `Locked` (429); there is no burn (classes stay usable)

## Admin (`/admin/klassen`)
Classes table (code, label, expiry, item count, MB) with filter chips (Alle/Aktiv/Geschlossen/Abgelaufen) and a search field; each class card links to its gallery (admin symbols included) and offers an inline password change. Form "Neue Klasse": label, code (3-8 chars, empty = random without ambiguous ones `0o1il`), password (empty = generated, e.g. `fta2`), expiry in days.
Per class: "Galerie-Link neu erzeugen" shows the link once, revokes the old token; items with hide/unhide/delete; ZIP export (streamed, decrypted); delete the class.
CSRF: an HMAC token per Remote-User + Origin check. POST only.
Rate limits: the admin path has its own per-IP limit (30/min, 600/min global; the SSO in front is
an identity gate, not a rate limit) plus the Traefik middleware `class-admin-ratelimit` in the
deploy example. Admin events log only a literal event name and the derived client IP.

## CrowdSec bans (2026-10-14)
- The app counts wrong passwords per client IP (`lapi.BanTrigger`): >= 40 within 10 min -> one alert with a 4h ban
  (scenario `onetime-drop/classdrop-bruteforce`) pushed to the CrowdSec LAPI of your CrowdSec host (the LAPI URL und
  the machine credentials live in `lapi_file`, a JSON file readable by the service user only; the machine is created
  with `cscli machines add <name> --auto`). Traefik's CrowdSec bouncer enforces it.
  Private/WG sources (10.*, 192.168.*, 127.*, v6 loopback, IPv4-mapped IPv6) are never banned. The app lockout
  (30 failures / 15 min per IP+class) stays the first line.
- `/admin/klassen` shows active bans in a big red card with "Aufheben" (deletes the decision; only decisions of this scenario)
  and a collapsible list of recent bans.
- Optional WG-only admin path for when the owner's public IP is banned: a second, WireGuard-only hostname (DNS-only A
  record to the reverse proxy, `ipAllowList` for the WireGuard subnet -> Authelia 2FA, `admin_origins` in class.toml).
- Rollback: remove `lapi_file` from class.toml + restart; remove the extra router file and the DNS record;
  `cscli machines delete <name>`.

## Gallery v2 (2026-10-14)
- **Front end** (`classdrop/gallery.js`, hashed into the page CSP): date accordion (newest day open, toggle-all), lightbox (arrows, Esc,
  swipe, preload), personal favourites (localStorage), viewer comments per item, live feed polling `GET /g/<slug>/feed` (ETag/304, own
  rate limiter; Traefik router `class-feed` with its own limit because a class shares one school IP).
- **Previews** built by a single worker AFTER the upload (`PreviewQueue`): images via Pillow (EXIF orientation, transparency flattened),
  PDF first page via `pdftoppm` under `prlimit` (512 MB / 15 s CPU), Office via the embedded `docProps/thumbnail`. Failures are remembered
  with `sniff.PREVIEW_VERSION`; a startup backfill fills old items. `GET /g/<slug>/v/<id>` opens a PDF in the browser's own viewer.
- **Comments**: upload comment (e.g. the AI prompt, <= 1000 chars) + viewer notes (`POST /g/<slug>/c/<id>`, <= 500 chars, 100/item, 400/class).
- **Moderation**: the admin handler sets a signed `cadm` cookie (2 h, bound to an admin epoch; "Alle Moderations-Sitzungen beenden" rotates it).
  With it the public gallery shows delete icons + an admin bar (lock gallery, close/open uploads, delete all). Uploaders get a signed `cm_<code>`
  cookie (3 d) and may delete only their own items/notes. All via `POST /g/<slug>/m` (gallery cookie + exact Origin + `X-Drop` header).
  Deleting = trash (7 days, restore/purge in the admin class page). Tools: close uploads, change class password (kills all sessions),
  delete class needs the typed code. Only strictly necessary cookies -> no consent banner; info line on the pages.
