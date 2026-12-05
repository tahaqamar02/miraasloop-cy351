# MiraasLoop — Phase 2 Findings Log (Vulnerable Version)

**Target:** `vulnerable` branch, run locally at `http://localhost:5173` (dev: `http://localhost:3001`).
**Data:** synthetic seed accounts, all with password `MiraasLoop-demo-2026`:
`lender@`, `organiser@`, `organiser-b@`, `conservator@`, `officer@` `miraasloop.test`.
**Automated reproduction:** `BASE=http://localhost:3001 node tests/exploits.mjs`
(see `evidence/vulnerable-exploit-run.txt` — **12/12 attacks succeed**).

Every weakness is intentional, marked `VULN Vxx` in `backend/src/server.js`, and
traced to the Phase 0 plan in `docs/vulnerability-plan.md`. Line numbers below
refer to the vulnerable `backend/src/server.js`.

| ID | Category (OWASP) | Endpoint | Status |
|----|------------------|----------|--------|
| V01 | Broken auth / session mgmt (A07) | `POST /auth/logout` | Exploited |
| V02 | BOLA (API1:2023) | `GET /loans/:id`, `GET /loans/:id/handover-token` | Exploited |
| V03 | Broken access control, vertical (A01) / BFLA (API5:2023) | `POST /admin/staff` | Exploited |
| V04 | Injection (A03) | `GET /artifacts?q=` | Exploited |
| V05 | Stored XSS (A03) | `POST /artifacts` + catalog render | Exploited |
| V06 | CSRF | `POST /loans/:id/approve` | Exploited |
| V07 | CORS misconfiguration (A05) | all `/api/*` | Exploited |
| V08 | Unrestricted file upload (A04/A05) | `POST /artifacts/:id/attachments`, `GET /attachments/:id` | Exploited |
| V09 | Missing rate limiting (API4:2023) | `POST /handovers/confirm` | Exploited |
| V10 | Business-logic / workflow bypass (API6/A04) | `POST /handovers/confirm` | Exploited |
| V11 | Mass assignment / object-property auth (API3:2023) | `PATCH /loans/:id` | Exploited |

---

## V01 — Session survives logout (no server-side destroy)
- **Location:** `backend/src/server.js:179` (`POST /auth/logout`).
- **Root cause:** the handler calls `res.clearCookie()` but never
  `req.session.destroy()`. The session row in the `sessions` table stays valid,
  so the session id is still accepted after "logout".
- **Reproduction:**
  1. Log in as `organiser@`; capture the `miraasloop.sid` cookie value.
  2. `POST /auth/logout`.
  3. Replay the captured cookie against `GET /me`.
- **Observed:** `GET /me` returns `200` with the organiser identity after logout.
- **Expected (secure):** replayed session rejected `401`.
- **Impact:** a session id captured on a shared machine, via proxy logs, or via
  the stored-XSS finding (V05) remains usable indefinitely even after the victim
  logs out. Logout provides a false sense of safety.
- **Design rationale:** classic client-only logout. Realistic because the UI
  *looks* correct; only server inspection reveals the live session.

## V02 — BOLA: read any loan and its one-time handover token by id
- **Location:** `backend/src/server.js:322` (`GET /loans/:id`) and `:445`
  (`GET /loans/:id/handover-token`). Both use only `requireAccount`.
- **Root cause:** object fetched by id with no check that the caller is a
  participant (owning organiser, artifact lender, assigned reviewer/officer).
- **Reproduction:** as `organiser-b@`, request `GET /loans/1/handover-token`
  for a loan owned by `organiser@`.
- **Observed:** `200 {"loanId":1,"pickupCode":"9094","status":"APPROVED"}` — the
  one-time pickup code of someone else's loan is disclosed.
- **Expected (secure):** `403/404` for non-participants.
- **Impact:** confidentiality break on every loan record and, critically, the
  handover secret — the first link of the exploit chain below.
- **Design rationale:** the API is the trust boundary; the UI never offers this
  cross-user link, so the flaw is invisible from the browser but trivial over HTTP.

## V03 — Broken vertical access control / BFLA on staff provisioning
- **Location:** `backend/src/server.js:523` (`POST /admin/staff`), guarded only
  by `requireAccount` (any signed-in user) instead of `requireRole('officer')`.
- **Root cause:** privileged function missing its function-level authorization check.
- **Reproduction:** as `organiser@`, `POST /admin/staff`
  `{email, displayName, password, role:"officer"}`, then log in with it.
- **Observed:** `201` officer account created; login as that officer succeeds and
  `GET /me` reports `role: officer`.
- **Expected (secure):** `403` — only officers may provision staff.
- **Impact:** full vertical privilege escalation. Any public (organiser) account
  mints an archive-officer account and gains every privileged capability
  (approvals, closures, audit, more staff).
- **Design rationale:** a very common real bug — the UI simply never shows the
  button to non-officers, so the server-side guard was "forgotten".

## V04 — SQL injection in catalog search (UNION exfiltration)
- **Location:** `backend/src/server.js:209` (`GET /artifacts`). The `q`
  parameter is concatenated into `... LIKE lower('%<q>%')`.
- **Root cause:** string-built SQL instead of a parameterised query.
- **Reproduction:** as any user,
  `GET /artifacts?q=%') UNION SELECT id, email, password_hash, '' FROM users -- `
  (URL-encoded).
- **Observed:** `200` with 8 rows where `title` = each user's email and
  `description` = their scrypt password hash (see `evidence/vulnerable-exploit-run.txt`).
- **Expected (secure):** term treated as data; no cross-table read.
- **Impact:** full read of the `users` table (and any table), including password
  hashes for offline cracking. Also enables blind/error-based enumeration.
- **Design rationale:** the Phase-1 skeleton used a safe `strpos` parameter; the
  vulnerable branch deliberately "optimised" it into a concatenated `LIKE`.

## V05 — Stored XSS via artifact provenance story
- **Location:** stored at `backend/src/server.js:223` (`POST /artifacts`,
  `story` saved verbatim); rendered at `frontend/src/main.jsx` `Catalog` via
  `dangerouslySetInnerHTML`. CSP is disabled (`server.js:47`).
- **Root cause:** untrusted lender input stored and rendered as raw HTML, no
  output encoding, no CSP.
- **Reproduction:** as `lender@`, `POST /artifacts` with
  `story:"<img src=x onerror=alert(1)>"`; open the catalog as any role.
- **Observed:** the markup is persisted verbatim and returned to every viewer;
  in the browser the `onerror` handler runs in the app origin.
- **Expected (secure):** story encoded/sanitised; CSP blocks inline scripts.
- **Impact:** script execution in any viewer's session (including the officer),
  enabling session-cookie theft that compounds with V01, action forgery, etc.
- **Design rationale:** a "rich" provenance story is a believable product
  feature; rendering it as HTML is the believable mistake.

## V06 — CSRF on officer approval
- **Location:** `backend/src/server.js:424` (`POST /loans/:id/approve`). The
  vulnerable branch removed the skeleton's Origin/content-type checks
  (`server.js:71`) and parses urlencoded bodies.
- **Root cause:** cookie-authenticated, state-changing POST with no anti-CSRF
  token and no Origin enforcement; accepts a "simple" form content type.
- **Reproduction:** cross-origin (Origin `https://attacker.example`) urlencoded
  `POST /loans/:id/approve` on the officer's authenticated session.
- **Observed:** loan transitions to `APPROVED`; request accepted despite the
  foreign Origin.
- **Expected (secure):** rejected (`403` Origin / `415` content type / missing token).
- **Impact:** an attacker page visited by a logged-in officer silently approves
  (or, via the same pattern, closes) loans.
- **Design rationale:** realistic regression — a developer "relaxed CORS for the
  mobile client" and broke the CSRF posture.

## V07 — CORS reflects arbitrary Origin with credentials
- **Location:** `backend/src/server.js:52` (global `/api` middleware).
- **Root cause:** `Access-Control-Allow-Origin` is set to the reflected request
  Origin and `Access-Control-Allow-Credentials: true`, with no allowlist.
- **Reproduction:** `GET /me` with `Origin: https://attacker.example`.
- **Observed:** response carries `ACAO: https://attacker.example` and
  `ACAC: true` (see evidence transcript).
- **Expected (secure):** ACAO only for the exact app origin; never reflect.
- **Impact:** any site the victim visits can read their authenticated JSON
  (profile, loans) from the browser with cookies attached.
- **Design rationale:** the single most common CORS mistake — reflect-and-allow.

## V08 — Unrestricted upload served inline
- **Location:** `backend/src/server.js:249` (`POST /artifacts/:id/attachments`)
  and `:275` (`GET /attachments/:id`).
- **Root cause:** stored content type is the client-supplied header; no MIME
  sniffing / extension allowlist / ownership check; download sets
  `Content-Disposition: inline` with the attacker-chosen type.
- **Reproduction:** upload body `<script>…</script>` with
  `Content-Type: text/html`; fetch `GET /attachments/:id`.
- **Observed:** `201`; the download returns `Content-Type: text/html` and
  `Content-Disposition: inline`, so the HTML/JS renders in the app origin. Any
  signed-in user can fetch any attachment id.
- **Expected (secure):** validate real content, store opaquely, force
  `attachment` download with `X-Content-Type-Options: nosniff`, authorize access.
- **Impact:** stored XSS / HTML injection via upload, plus cross-user file read.
- **Design rationale:** "we just stream back what was uploaded" — a frequent file
  handler shortcut.

## V09 — No rate limiting on handover confirmation
- **Location:** `backend/src/server.js:458` (`POST /handovers/confirm`). The
  pickup code is a 4-digit number (`server.js:431`).
- **Root cause:** unlimited guesses; `pickup_attempts` is incremented but never
  enforced; no lockout, no expiry.
- **Reproduction:** submit many wrong `{loanId, code}` guesses.
- **Observed:** 30 wrong guesses all answered `401` with no throttle/lock; the
  4-digit space (10⁴) is exhaustively guessable in seconds.
- **Expected (secure):** per-loan attempt cap with lockout; large, expiring code.
- **Impact:** the one-time handover secret is brute-forceable, defeating the
  pickup control even without V02.
- **Design rationale:** short human-readable codes are realistic; the missing
  throttle is the flaw.

## V10 — Workflow bypass: non-officer confirms handover
- **Location:** `backend/src/server.js:458` (`POST /handovers/confirm`).
- **Root cause:** the handler checks only that the code matches. It does **not**
  require the caller to be an officer, does **not** require the loan to be in
  `APPROVED` state, and does **not** consume the code atomically before acting.
- **Reproduction:** as `organiser-b@` (not an officer), submit the correct code
  for someone else's loan.
- **Observed:** loan flips to `CHECKED_OUT`, recorded as performed by a
  non-officer. The documented invariant "no checkout before officer approval,
  by the officer" is violated.
- **Expected (secure):** officer role + `APPROVED` state + single-use code,
  enforced in one transaction.
- **Impact:** fabricated handover — an artifact can be "checked out" by the wrong
  actor, corrupting the custody chain and audit trail.
- **Design rationale:** scanners cannot find this; it needs understanding of the
  state machine. This is one of the application-specific (CP5) findings.

## V11 — Mass assignment via generic PATCH
- **Location:** `backend/src/server.js:336` (`PATCH /loans/:id`). Every body key
  in `patchableColumns` is written, including `status`, `lenderConsented`,
  `reviewerId`, `approverId`, `organiserId`.
- **Root cause:** no per-field authorization / no state guard / caller not even
  required to own the loan.
- **Reproduction:** as `organiser@`, create a draft, then
  `PATCH /loans/:id {"status":"APPROVED","lenderConsented":true,"approverId":1}`.
- **Observed:** the draft jumps straight to `APPROVED` with
  `lenderConsented:true` — bypassing lender consent, condition clearance and
  officer approval. `organiserId` can also be reassigned to hijack ownership.
- **Expected (secure):** strict allowlist (`exhibition`, dates), owner-only,
  `DRAFT`-only.
- **Impact:** complete workflow and authorization bypass through one generic
  endpoint; the second application-specific (CP5) finding.
- **Design rationale:** a "flexible" PATCH that spreads the request body is a
  textbook API3 mass-assignment bug.

---

## Chained exploit — handover takeover (V02 → V09 → V10)

A single public **organiser-b** account, with no privileges over another
organiser's loan, takes over its physical handover:

1. **V02 (BOLA):** `organiser-b` reads `GET /loans/1/handover-token` and learns
   the one-time pickup code of `organiser`'s approved loan.
   *(If they could not read it, V09 shows the 4-digit code is brute-forceable
   anyway — two independent paths to the same secret.)*
2. **V09 (no rate limit):** confirmed that the confirmation endpoint never
   throttles, so the code could also be guessed outright.
3. **V10 (workflow bypass):** `organiser-b` calls `POST /handovers/confirm`
   with that code. Although they are not an officer, the loan transitions to
   `CHECKED_OUT`.

**Why it matters:** fixing only the UI (e.g. hiding the token link) fixes
nothing — the authorization and state decisions live in the API. The hardened
branch blocks step 1 (participant/staff-only token), step 2 (rate limit + large
expiring code) and step 3 (officer + `APPROVED` + single-use), so the whole
chain fails. Verified end-to-end by `tests/exploits.mjs`
(see `evidence/vulnerable-exploit-run.txt`, line `CHAIN`).
