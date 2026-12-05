// ===========================================================================
//  MiraasLoop API  --  VULNERABLE BRANCH (Phase 2)
// ---------------------------------------------------------------------------
//  This file is the intentionally insecure version of the application. Every
//  deliberate weakness is tagged `VULN Vxx` and is documented in
//  docs/findings-log.md. The hardened branch fixes each one in place.
//
//  DO NOT DEPLOY. Localhost / isolated lab only, synthetic data only.
// ===========================================================================
import { randomBytes, randomInt } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { mkdir, writeFile, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import express from 'express';
import session from 'express-session';
import connectPgSimple from 'connect-pg-simple';
import helmet from 'helmet';
import pg from 'pg';
import { hashPassword, verifyPassword } from './passwords.js';

const {
  DATABASE_URL,
  APP_ORIGIN = 'http://localhost:5173',
  SESSION_SECRET,
  UPLOAD_DIR = fileURLToPath(new URL('../../secure-uploads/', import.meta.url)),
} = process.env;
if (!DATABASE_URL) throw new Error('DATABASE_URL is required');
await mkdir(UPLOAD_DIR, { recursive: true });

const pool = new pg.Pool({ connectionString: DATABASE_URL });
const PgSession = connectPgSimple(session);
const app = express();
const api = express.Router();
const cookieName = 'miraasloop.sid';
const cookie = {
  httpOnly: true,
  sameSite: 'strict',
  secure: new URL(APP_ORIGIN).protocol === 'https:',
};
const accountColumns = 'id, email, display_name AS "displayName", role';
const artifactColumns = 'id, title, description, story';
const loanColumns = `id, artifact_id AS "artifactId", organiser_id AS "organiserId",
                     exhibition, starts_on::text AS "startsOn", ends_on::text AS "endsOn",
                     status, lender_consented AS "lenderConsented", reviewer_id AS "reviewerId",
                     approver_id AS "approverId", decision_reason AS "decisionReason"`;

// VULN V05 support: content-security-policy is disabled on the vulnerable
// branch so that injected inline markup/scripts actually execute in the
// browser. The hardened branch restores a strict CSP.
app.use(helmet({ contentSecurityPolicy: false, strictTransportSecurity: false }));

// VULN V07 (CORS misconfiguration): the server reflects whatever Origin the
// browser sends and then grants credentialed cross-origin access. Any website
// the victim visits can read authenticated JSON (e.g. GET /me) in their
// browser. A correct allowlist belongs here instead.
app.use('/api', (req, res, next) => {
  const origin = req.get('Origin');
  if (origin) {
    res.set('Access-Control-Allow-Origin', origin);               // reflected
    res.set('Access-Control-Allow-Credentials', 'true');
    res.set('Vary', 'Origin');
    res.set('Access-Control-Allow-Headers', 'Content-Type');
    res.set('Access-Control-Allow-Methods', 'GET, POST, PATCH, OPTIONS');
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

app.use('/api/v1', api);

// VULN V06 (CSRF) support: the Phase 1 skeleton rejected cross-origin POSTs and
// required application/json. The vulnerable branch drops both of those checks
// and also accepts urlencoded form bodies, so a plain auto-submitting HTML
// form on an attacker page can drive any state-changing action using the
// victim's cookie. Only a cache header is set here.
api.use((req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
});
api.use(express.json({ limit: '16kb' }));
api.use(express.urlencoded({ extended: false, limit: '16kb' }));

function fail(res, status, error) {
  return res.status(status).json({ error });
}

function field(value, max, min = 1) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length >= min && trimmed.length <= max && !trimmed.includes('\0')
    ? trimmed : null;
}

function emailField(value) {
  const email = field(value, 254)?.toLowerCase();
  return email && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ? email : null;
}

function validPassword(password, min = 1) {
  return typeof password === 'string' && password.length >= min && password.length <= 128;
}

function integerId(value) {
  return Number.isInteger(value) && value > 0 && value <= 2147483647;
}

function validDate(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value) || value.startsWith('0000')) {
    return false;
  }
  const date = new Date(value);
  return !Number.isNaN(date.valueOf()) && date.toISOString().slice(0, 10) === value;
}

async function audit(actorId, action, loanId = null, detail = '') {
  await pool.query(
    'INSERT INTO audit_events (actor_id, action, loan_id, detail) VALUES ($1, $2, $3, $4)',
    [actorId, action, loanId, detail],
  );
}

api.get('/health', async (req, res) => {
  await pool.query('SELECT 1');
  res.json({ status: 'ok' });
});

api.use(session({
  name: cookieName,
  secret: SESSION_SECRET || randomBytes(32).toString('hex'),
  store: new PgSession({ pool, tableName: 'sessions', disableTouch: true }),
  resave: false,
  saveUninitialized: false,
  cookie: { ...cookie, maxAge: 2 * 60 * 60 * 1000 },
}));

const dummyHash = await hashPassword(randomBytes(32).toString('hex'));

// --------------------------------------------------------------------------
//  Identity and session
// --------------------------------------------------------------------------
api.post('/auth/register', async (req, res) => {
  const { password, role } = req.body ?? {};
  const email = emailField(req.body?.email);
  const displayName = field(req.body?.displayName, 80);
  if (!email || !displayName || !validPassword(password, 12) || !['lender', 'organiser'].includes(role)) {
    return fail(res, 400, 'Provide a name, valid email, password of 12–128 characters, and a public role.');
  }
  const result = await pool.query(
    `INSERT INTO users (email, display_name, password_hash, role)
     VALUES ($1, $2, $3, $4) ON CONFLICT (email) DO NOTHING RETURNING ${accountColumns}`,
    [email, displayName, await hashPassword(password), role],
  );
  if (!result.rowCount) return fail(res, 409, 'An account already uses this email.');
  res.status(201).json(result.rows[0]);
});

api.post('/auth/login', async (req, res) => {
  const email = emailField(req.body?.email);
  const password = req.body?.password;
  if (!email || !validPassword(password)) return fail(res, 401, 'Invalid email or password.');
  const { rows: [account] } = await pool.query(
    `SELECT ${accountColumns}, password_hash FROM users WHERE email = $1`, [email],
  );
  const matches = await verifyPassword(password, account?.password_hash ?? dummyHash);
  if (!matches || !account) return fail(res, 401, 'Invalid email or password.');

  await new Promise((resolve, reject) => {
    req.session.regenerate(error => error ? reject(error) : resolve());
  });
  req.session.userId = account.id;
  await new Promise((resolve, reject) => {
    req.session.save(error => error ? reject(error) : resolve());
  });
  delete account.password_hash;
  await audit(account.id, 'auth.login');
  res.json(account);
});

// VULN V01 (broken session logout): logout clears the browser cookie but never
// destroys the server-side session row. Anyone who already captured the session
// id (XSS exfiltration, shared machine, proxy log) keeps a fully valid session
// even after the user "signs out". The fix is req.session.destroy().
api.post('/auth/logout', (req, res) => {
  res.clearCookie(cookieName, cookie).sendStatus(204);
});

async function requireAccount(req, res, next) {
  if (!req.session.userId) return fail(res, 401, 'Sign in to continue.');
  const { rows: [account] } = await pool.query(
    `SELECT ${accountColumns} FROM users WHERE id = $1`, [req.session.userId],
  );
  if (!account) return fail(res, 401, 'Sign in to continue.');
  req.account = account;
  next();
}

function requireRole(role) {
  return (req, res, next) => {
    if (req.account.role !== role) return fail(res, 403, 'This action requires a different role.');
    next();
  };
}

api.get('/me', requireAccount, (req, res) => res.json(req.account));

// --------------------------------------------------------------------------
//  Catalog and attachments
// --------------------------------------------------------------------------
// VULN V04 (SQL injection): the search term is concatenated straight into the
// SQL text instead of being passed as a parameter. A crafted `q` can break out
// of the string literal and UNION-select from other tables (e.g. password
// hashes). The hardened branch uses a parameterised query.
api.get('/artifacts', requireAccount, async (req, res) => {
  const q = req.query.q === undefined ? '' : String(req.query.q);
  const sql =
    `SELECT ${artifactColumns} FROM artifacts
     WHERE lower(title) LIKE lower('%${q}%') OR lower(description) LIKE lower('%${q}%')
     ORDER BY id DESC LIMIT 100`;
  const { rows } = await pool.query(sql);
  res.json(rows);
});

api.post('/artifacts', requireAccount, requireRole('lender'), async (req, res) => {
  const title = field(req.body?.title, 100);
  const description = field(req.body?.description, 1000);
  // VULN V05 (stored XSS): the lender-authored "story" is stored verbatim and
  // later rendered as raw HTML on the artifact/loan detail pages. No encoding
  // or sanitisation is applied here or at render time.
  const story = typeof req.body?.story === 'string' ? req.body.story.slice(0, 4000) : '';
  if (!title || !description) return fail(res, 400, 'Provide an artifact title and description.');
  const { rows: [artifact] } = await pool.query(
    `INSERT INTO artifacts (owner_id, title, description, story)
     VALUES ($1, $2, $3, $4) RETURNING ${artifactColumns}`,
    [req.account.id, title, description, story],
  );
  res.status(201).json(artifact);
});

api.get('/artifacts/:id', requireAccount, async (req, res) => {
  const id = Number(req.params.id);
  if (!integerId(id)) return fail(res, 404, 'Artifact not found.');
  const { rows: [artifact] } = await pool.query(
    `SELECT ${artifactColumns} FROM artifacts WHERE id = $1`, [id],
  );
  if (!artifact) return fail(res, 404, 'Artifact not found.');
  res.json(artifact);
});

// VULN V08 (unsafe file upload): the raw body is stored as-is and the stored
// content type is whatever the client declared in the Content-Type header. No
// MIME sniffing, extension allowlist, or size/type validation. The download
// route then streams the file back INLINE, so an uploaded .html/.svg runs in
// the victim's browser under the app origin. Any signed-in user can also fetch
// any attachment id (no ownership check). The hardened branch validates the
// content, stores opaquely, and forces an attachment download.
const rawUpload = express.raw({ type: () => true, limit: '5mb' });
api.post('/artifacts/:id/attachments', requireAccount, rawUpload, async (req, res) => {
  const id = Number(req.params.id);
  if (!integerId(id)) return fail(res, 404, 'Artifact not found.');
  const originalName = field(req.get('X-Filename') || 'upload.bin', 255);
  const contentType = req.get('Content-Type') || 'application/octet-stream';
  const bytes = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
  if (!originalName || !bytes.length) return fail(res, 400, 'Provide a file body and X-Filename header.');
  const storedName = `${Date.now()}-${randomBytes(6).toString('hex')}`;
  await writeFile(join(UPLOAD_DIR, storedName), bytes);
  const { rows: [attachment] } = await pool.query(
    `INSERT INTO attachments (artifact_id, uploader_id, original_name, stored_name, content_type, byte_size)
     VALUES ($1, $2, $3, $4, $5, $6)
     RETURNING id, original_name AS "originalName", content_type AS "contentType", byte_size AS "byteSize"`,
    [id, req.account.id, originalName, storedName, contentType, bytes.length],
  );
  res.status(201).json(attachment);
});

api.get('/attachments/:id', requireAccount, async (req, res) => {
  const id = Number(req.params.id);
  if (!integerId(id)) return fail(res, 404, 'Attachment not found.');
  const { rows: [file] } = await pool.query(
    `SELECT stored_name AS "storedName", original_name AS "originalName", content_type AS "contentType"
     FROM attachments WHERE id = $1`, [id],
  );
  if (!file) return fail(res, 404, 'Attachment not found.');
  const bytes = await readFile(join(UPLOAD_DIR, file.storedName));
  // VULN V08: trusts the stored (client-supplied) content type and serves inline.
  res.set('Content-Type', file.contentType);
  res.set('Content-Disposition', `inline; filename="${file.originalName}"`);
  res.send(bytes);
});

// --------------------------------------------------------------------------
//  Loan workflow
// --------------------------------------------------------------------------
const organiserOnly = [requireAccount, requireRole('organiser')];

api.post('/loans', organiserOnly, async (req, res) => {
  const { artifactId, startsOn, endsOn } = req.body ?? {};
  const exhibition = field(req.body?.exhibition, 120);
  const artifactIdNum = Number(artifactId);
  if (!integerId(artifactIdNum) || !exhibition || !validDate(startsOn) ||
      !validDate(endsOn) || endsOn < startsOn) {
    return fail(res, 400, 'Select an artifact and provide an exhibition name and valid date range.');
  }
  const { rows: [loan] } = await pool.query(
    `INSERT INTO loan_requests (artifact_id, organiser_id, exhibition, starts_on, ends_on)
     SELECT id, $2, $3, $4, $5 FROM artifacts WHERE id = $1
     RETURNING ${loanColumns}`,
    [artifactIdNum, req.account.id, exhibition, startsOn, endsOn],
  );
  if (!loan) return fail(res, 404, 'Artifact not found.');
  await audit(req.account.id, 'loan.create', loan.id);
  res.status(201).location(`/api/v1/loans/${loan.id}`).json(loan);
});

api.get('/loans', organiserOnly, async (req, res) => {
  const { rows } = await pool.query(
    `SELECT ${loanColumns} FROM loan_requests WHERE organiser_id = $1 ORDER BY id DESC LIMIT 100`,
    [req.account.id],
  );
  res.json(rows);
});

// VULN V02 (BOLA / broken object-level authorization): any signed-in user can
// read any loan by id. There is no check that the caller is the owning
// organiser, the artifact's lender, or an assigned reviewer/officer. The
// hardened branch enforces participant-or-staff access.
api.get('/loans/:id', requireAccount, async (req, res) => {
  const id = Number(req.params.id);
  if (!integerId(id)) return fail(res, 404, 'Loan not found.');
  const { rows: [loan] } = await pool.query(
    `SELECT ${loanColumns} FROM loan_requests WHERE id = $1`, [id],
  );
  if (!loan) return fail(res, 404, 'Loan not found.');
  res.json(loan);
});

// VULN V11 (mass assignment / object-property authorization): this generic
// PATCH copies every key of the request body into the UPDATE. It is meant only
// to edit draft fields (exhibition, dates), but a caller can also set
// protected columns such as status, lender_consented, reviewer_id, approver_id
// or even organiser_id, jumping the workflow or reassigning ownership. The
// hardened branch uses a strict field allowlist and a state guard.
const patchableColumns = {
  exhibition: 'exhibition', startsOn: 'starts_on', endsOn: 'ends_on',
  status: 'status', lenderConsented: 'lender_consented', reviewerId: 'reviewer_id',
  approverId: 'approver_id', organiserId: 'organiser_id', decisionReason: 'decision_reason',
};
api.patch('/loans/:id', requireAccount, async (req, res) => {
  const id = Number(req.params.id);
  if (!integerId(id)) return fail(res, 404, 'Loan not found.');
  const sets = [];
  const values = [];
  for (const [key, value] of Object.entries(req.body ?? {})) {
    if (!(key in patchableColumns)) continue;
    values.push(value);
    sets.push(`${patchableColumns[key]} = $${values.length}`);
  }
  if (!sets.length) return fail(res, 400, 'No updatable fields provided.');
  values.push(id);
  const { rows: [loan] } = await pool.query(
    `UPDATE loan_requests SET ${sets.join(', ')} WHERE id = $${values.length} RETURNING ${loanColumns}`,
    values,
  );
  if (!loan) return fail(res, 404, 'Loan not found.');
  await audit(req.account.id, 'loan.patch', id, Object.keys(req.body ?? {}).join(','));
  res.json(loan);
});

api.post('/loans/:id/submit', organiserOnly, async (req, res) => {
  const id = Number(req.params.id);
  if (!integerId(id)) return fail(res, 404, 'Loan not found.');
  const { rows: [loan] } = await pool.query(
    `UPDATE loan_requests SET status = 'SUBMITTED'
     WHERE id = $1 AND organiser_id = $2 AND status = 'DRAFT' RETURNING ${loanColumns}`,
    [id, req.account.id],
  );
  if (!loan) return fail(res, 409, 'Loan is not a draft you own.');
  await audit(req.account.id, 'loan.submit', id);
  res.json(loan);
});

// VULN V10 support (missing self-approval guard): the lender consent step does
// not verify that the consenting lender is different from the organiser, nor
// that the lender actually owns the artifact. Combined with a loose state
// check this lets a single actor push a loan forward. The hardened branch
// enforces lender-owns-artifact and lender != organiser.
api.post('/loans/:id/consent', requireAccount, requireRole('lender'), async (req, res) => {
  const id = Number(req.params.id);
  const approve = req.body?.approve !== false;
  if (!integerId(id)) return fail(res, 404, 'Loan not found.');
  const next = approve ? 'LENDER_CONSENTED' : 'REJECTED';
  const { rows: [loan] } = await pool.query(
    `UPDATE loan_requests SET status = $2, lender_consented = $3
     WHERE id = $1 RETURNING ${loanColumns}`,
    [id, next, approve],
  );
  if (!loan) return fail(res, 404, 'Loan not found.');
  await audit(req.account.id, 'loan.consent', id, next);
  res.json(loan);
});

api.post('/loans/:id/condition', requireAccount, requireRole('conservator'), async (req, res) => {
  const id = Number(req.params.id);
  const phase = ['pre', 'post'].includes(req.body?.phase) ? req.body.phase : 'pre';
  const outcome = req.body?.outcome === 'flagged' ? 'flagged' : 'cleared';
  const notes = field(req.body?.notes, 2000);
  if (!integerId(id) || !notes) return fail(res, 400, 'Provide condition notes.');
  const { rows: [loan] } = await pool.query(
    `SELECT ${loanColumns} FROM loan_requests WHERE id = $1`, [id],
  );
  if (!loan) return fail(res, 404, 'Loan not found.');
  await pool.query(
    `INSERT INTO condition_reports (loan_id, phase, reviewer_id, outcome, notes)
     VALUES ($1, $2, $3, $4, $5)`,
    [id, phase, req.account.id, outcome, notes],
  );
  const next = phase === 'pre' && outcome === 'cleared' ? 'CONDITION_CLEARED' : loan.status;
  await pool.query('UPDATE loan_requests SET status = $2, reviewer_id = $3 WHERE id = $1',
    [id, next, req.account.id]);
  await audit(req.account.id, 'loan.condition', id, `${phase}:${outcome}`);
  res.json({ ...loan, status: next, reviewerId: req.account.id });
});

// Officer final approval. Generates the one-time pickup code.
// VULN V06 (CSRF): this cookie-authenticated, state-changing POST has no CSRF
// token and no Origin/SameSite enforcement on this branch, so it can be driven
// from an attacker page. The hardened branch adds a double-submit CSRF token
// and an Origin check.
api.post('/loans/:id/approve', requireAccount, requireRole('officer'), async (req, res) => {
  const id = Number(req.params.id);
  if (!integerId(id)) return fail(res, 404, 'Loan not found.');
  // VULN V09 support: the pickup code is a short 4-digit number (0000-9999),
  // which is what makes the un-throttled /handovers/confirm brute-forceable.
  const pickupCode = String(randomInt(0, 10000)).padStart(4, '0');
  const { rows: [loan] } = await pool.query(
    `UPDATE loan_requests SET status = 'APPROVED', approver_id = $2, pickup_code = $3,
       pickup_used = false, pickup_attempts = 0
     WHERE id = $1 RETURNING ${loanColumns}`,
    [id, req.account.id, pickupCode],
  );
  if (!loan) return fail(res, 404, 'Loan not found.');
  await audit(req.account.id, 'loan.approve', id);
  res.json(loan);
});

// VULN V02 (BOLA): the one-time handover/pickup code is returned to ANY
// signed-in user who knows (or guesses) the loan id. It should only be
// available to the owning organiser and the supervising officer.
api.get('/loans/:id/handover-token', requireAccount, async (req, res) => {
  const id = Number(req.params.id);
  if (!integerId(id)) return fail(res, 404, 'Loan not found.');
  const { rows: [loan] } = await pool.query(
    'SELECT pickup_code AS "pickupCode", status FROM loan_requests WHERE id = $1', [id],
  );
  if (!loan || !loan.pickupCode) return fail(res, 404, 'No handover token for this loan.');
  res.json({ loanId: id, pickupCode: loan.pickupCode, status: loan.status });
});

// VULN V09 (missing rate limiting) + VULN V10 (workflow bypass): confirm checks
// only that the supplied code matches. It does NOT require the caller to be an
// officer, does NOT require the loan to be APPROVED, and does NOT cap attempts
// or lock the loan after repeated wrong guesses. So (a) a 4-digit code can be
// brute-forced in <=10000 tries, and (b) once known, anyone can flip the loan
// to CHECKED_OUT regardless of role or state. The hardened branch enforces the
// officer role + APPROVED state, single-use consumption, and per-loan attempt
// limits with lockout.
api.post('/handovers/confirm', requireAccount, async (req, res) => {
  const loanId = Number(req.body?.loanId);
  const code = typeof req.body?.code === 'string' ? req.body.code
    : (typeof req.body?.code === 'number' ? String(req.body.code).padStart(4, '0') : null);
  if (!integerId(loanId) || !code) return fail(res, 400, 'Provide loanId and code.');
  const { rows: [loan] } = await pool.query(
    'SELECT pickup_code AS "pickupCode", status FROM loan_requests WHERE id = $1', [loanId],
  );
  if (!loan) return fail(res, 404, 'Loan not found.');
  await pool.query('UPDATE loan_requests SET pickup_attempts = pickup_attempts + 1 WHERE id = $1', [loanId]);
  if (loan.pickupCode !== code) return fail(res, 401, 'Incorrect pickup code.');
  const { rows: [updated] } = await pool.query(
    `UPDATE loan_requests SET status = 'CHECKED_OUT', pickup_used = true
     WHERE id = $1 RETURNING ${loanColumns}`,
    [loanId],
  );
  await audit(req.account.id, 'handover.confirm', loanId);
  res.json(updated);
});

api.post('/loans/:id/return', organiserOnly, async (req, res) => {
  const id = Number(req.params.id);
  if (!integerId(id)) return fail(res, 404, 'Loan not found.');
  const { rows: [loan] } = await pool.query(
    `UPDATE loan_requests SET status = 'RETURN_PENDING'
     WHERE id = $1 AND organiser_id = $2 AND status = 'CHECKED_OUT' RETURNING ${loanColumns}`,
    [id, req.account.id],
  );
  if (!loan) return fail(res, 409, 'Loan is not checked out to you.');
  await audit(req.account.id, 'loan.return', id);
  res.json(loan);
});

api.post('/loans/:id/close', requireAccount, requireRole('officer'), async (req, res) => {
  const id = Number(req.params.id);
  if (!integerId(id)) return fail(res, 404, 'Loan not found.');
  const { rows: [loan] } = await pool.query(
    `UPDATE loan_requests SET status = 'CLOSED'
     WHERE id = $1 AND status = 'RETURN_PENDING' RETURNING ${loanColumns}`,
    [id],
  );
  if (!loan) return fail(res, 409, 'Loan has no verified return to close.');
  await audit(req.account.id, 'loan.close', id);
  res.json(loan);
});

// --------------------------------------------------------------------------
//  Administration
// --------------------------------------------------------------------------
api.get('/admin/audit', requireAccount, requireRole('officer'), async (req, res) => {
  const { rows } = await pool.query(
    `SELECT id, actor_id AS "actorId", action, loan_id AS "loanId", detail, created_at AS "createdAt"
     FROM audit_events ORDER BY id DESC LIMIT 200`,
  );
  res.json(rows);
});

// VULN V03 (broken vertical access control / API function-level authorization):
// provisioning privileged staff accounts (conservator, officer) is an
// officer-only operation, but this handler only requires *any* signed-in
// account. A plain organiser can therefore mint an officer account and
// escalate to full privilege. The hardened branch guards this with
// requireRole('officer').
api.post('/admin/staff', requireAccount, async (req, res) => {
  const { password, role } = req.body ?? {};
  const email = emailField(req.body?.email);
  const displayName = field(req.body?.displayName, 80);
  if (!email || !displayName || !validPassword(password, 12) || !['conservator', 'officer'].includes(role)) {
    return fail(res, 400, 'Provide a name, email, password, and staff role (conservator/officer).');
  }
  const result = await pool.query(
    `INSERT INTO users (email, display_name, password_hash, role)
     VALUES ($1, $2, $3, $4) ON CONFLICT (email) DO NOTHING RETURNING ${accountColumns}`,
    [email, displayName, await hashPassword(password), role],
  );
  if (!result.rowCount) return fail(res, 409, 'An account already uses this email.');
  await audit(req.account.id, 'admin.staff.create', null, `${role}:${email}`);
  res.status(201).json(result.rows[0]);
});

app.use('/api', (req, res) => fail(res, 404, 'Endpoint not found.'));
app.use(express.static(fileURLToPath(new URL('../../frontend/dist/', import.meta.url))));

app.use((error, req, res, next) => {
  if (res.headersSent) return next(error);
  if (error.type === 'entity.parse.failed') return fail(res, 400, 'Invalid JSON.');
  if (error.status >= 400 && error.status < 500) return fail(res, error.status, 'Invalid request.');
  console.error('Request failed', { name: error.name, code: error.code, message: error.message });
  const status = req.path === '/api/v1/health' ? 503 : 500;
  fail(res, status, status === 503 ? 'Database unavailable.' : 'Unexpected server error.');
});

app.listen(Number(process.env.PORT || 3001), process.env.APP_HOST || '127.0.0.1', () => {
  console.log(`MiraasLoop (VULNERABLE) ready at ${APP_ORIGIN}`);
});
