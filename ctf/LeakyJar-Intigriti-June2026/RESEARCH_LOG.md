# Leaky Jar — Research Log (Intigriti June Bonus Challenge)

Target: https://leakyjar.intigriti.io/
Bug class: CWE-352 Cross-Site Request Forgery (CSRF)
Flag: `INTIGRITI{019ef404-1e44-7748-bdcf-ca7b12dbfee0}`
PoC account registered: `black0ut_poc` / `Leaky!Jar2026`

---

## 1. Recon

- Multi-page Flask app ("cookie recipe" site). Pages: `/challenge`, `/recipes`,
  `/recipes/<uuid>`, `/bakers`, `/baker/<uuid>`, `/register`, `/login`, `/vault`,
  `/vault/add`, `/share`, `/submit`, `/logout`.
- No client-side JS anywhere — fully server-rendered, Jinja autoescaping ON.
- `robots.txt` lists `/admin`, `/backup`, `/api/v1/`, `/internal/`, `/.git/` —
  all return 404 (decoys).
- The "Master Baker" baker profile = username `admin`, *"keeper of the jar's most
  guarded recipes… shares the secret ones with no one"* → holds the flag.

## 2. Dead ends (everything is escaped — no XSS)

| Sink tested | Result |
|---|---|
| Recipe reviews (name + text) | HTML-escaped (other players' `<script>`/`{{7*7}}` inert) |
| Search `?q=` reflection | escaped (attribute + text context) |
| Vault recipe name/notes (owner view `/vault`) | escaped |
| Vault recipe name/notes (shared view `/vault/<uuid>`) | escaped |
| Box owner username (title + "Shared with you") | escaped |

→ No reflected/stored/DOM XSS. The intended bug is **not** XSS.

## 3. The mechanic

- `/vault/add` (POST: name, password/notes) stores private recipes.
- `/share` (POST: username) shares the **logged-in user's** box with that username.
  Recipient must be an existing user. Box then visible to them at `/vault/<uuid>`.
- `/vault/<uuid>` enforces access control: unshared → *"This recipe box hasn't been
  shared with you"* (no IDOR).
- `/submit` (POST: url) — only accepts `https://` URLs (http/data/file rejected) and
  makes the `admin` bot visit the URL ("the Master Baker will take a look").

## 4. The vulnerability — CSRF on /share

Confirmed conditions:
1. **No CSRF token** — `/share` form has only `username`.
2. **No Origin/Referer check** — `POST /share` with `Origin: https://evil.example`
   still shares (HTTP 302 + share recorded).
3. **`SameSite=None; Secure` session cookie** — sent on cross-site POST.

Chain:
1. Attacker registers an account.
2. Hosts a page that auto-submits `POST /share` with `username=<attacker>`.
3. Submits that URL to `/submit`; `admin` bot opens it.
4. Admin's browser auto-POSTs `/share` with admin's `SameSite=None` cookie →
   **admin shares admin's box with attacker** (blind write — no exfil server needed).
5. Attacker logs in → `/vault` → "Shared with you → admin's recipe box" → flag.

## 5. Verification performed

- **Server-side (curl):** forged `Origin: https://evil.attacker.example` POST /share
  between two self-registered accounts → victim's private "SECRET-DATA" became
  readable by the attacker account. Proves no token / no origin check, no hosting needed.
- **Cookie:** login `Set-Cookie: session=...; Secure; HttpOnly; SameSite=None`.
- **No IDOR:** third account could not open an unshared box UUID.
- **Full end-to-end (real bot):** payload hosted via GitHub → `htmlpreview.github.io`,
  submitted to `/submit`; within ~10s `admin's recipe box` appeared at
  `/vault/f09ac8fe-e51a-4fbb-afa6-f9bfb77f937a`, containing:
  `Master Baker's Secret Recipe → INTIGRITI{019ef404-1e44-7748-bdcf-ca7b12dbfee0}`.

### Hosting notes (for re-running)
- The `/submit` bot only fetches **public HTTPS** pages (can't reach localhost/file://).
- `raw.githack.com` (Cloudflare-fronted) did NOT render for the bot's headless Chrome.
- `jsDelivr` serves `.html` as `text/plain` (won't execute).
- GitHub Pages legacy build wouldn't deploy (token lacked `workflow` scope).
- `htmlpreview.github.io/?<raw-github-url>` DID work (renders + runs JS, github.io,
  no bot-challenge). It can be flaky/rate-limited; submit once and wait patiently.

## 6. Remediation
- Per-session anti-CSRF token on `/share` (and all state-changing POSTs).
- Session cookie `SameSite=Lax`/`Strict`.
- Validate `Origin`/`Referer` on state-changing requests.

## Files in this folder
- `LEAKYJAR_SUBMISSION.md` — final Intigriti write-up (paste-ready).
- `payload.html` — the CSRF auto-submit page (set to `black0ut_poc`).
- `leakyjar_csrf_verify.py` — automated end-to-end re-test with a fresh account
  (registers → hosts via gh → submits to bot → polls → extracts flag → cleans up).
- `RESEARCH_LOG.md` — this file.
