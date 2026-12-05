// ===========================================================================
//  MiraasLoop API  --  HARDENED BRANCH (Phase 3)
// ---------------------------------------------------------------------------
//  Same business functionality as the vulnerable branch, with every finding
//  from docs/findings-log.md fixed. Each fix is tagged `FIX Vxx` next to the
//  code it protects; diff against the vulnerable branch to see the change:
//      git diff vulnerable..hardened -- backend/src/server.js
// ===========================================================================
import { randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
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
// FIX V04-adjacent: the API never projects the password_hash column, so even a
// query mistake cannot stream hashes to clients.
const artifactColumns = 'id, title, description, story';
const loanColumns = `id, artifact_id AS "artifactId", organiser_id AS "organiserId",
                     exhibition, starts_on::text AS "startsOn", ends_on::text AS "endsOn",
                     status, lender_consented AS "lenderConsented", reviewer_id AS "reviewerId",
                     approver_id AS "approverId", decision_reason AS "decisionReason"`;

// FIX V05: restore a strict Content-Security-Policy. Even if encoded output
// were bypassed, inline script execution is blocked. Scripts/objects are
// locked to same-origin; no 'unsafe-inline' for scripts.
app.use(helmet({
  strictTransportSecurity: false,
  contentSecurityPolicy: {
    useDefaults: true,
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", 'data:'],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      frameAncestors: ["'none'"],
      upgradeInsecureRequests: null,
    },
  },
}));

// FIX V07: strict CORS. Only the exact app origin may make credentialed
// cross-origin requests; arbitrary origins are never reflected.
app.use('/api', (req, res, next) => {
  const origin = req.get('Origin');
  if (origin && origin === APP_ORIGIN) {
    res.set('Access-Control-Allow-Origin', APP_ORIGIN);
    res.set('Access-Control-Allow-Credentials', 'true');
    res.set('Vary', 'Origin');
    res.set('Access-Control-Allow-Headers', 'Content-Type');
    res.set('Access-Control-Allow-Methods', 'GET, POST, PATCH, OPTIONS');
  }
  if (req.method === 'OPTIONS') return res.sendStatus(origin === APP_ORIGIN ? 204 : 403);
  next();
});

app.use('/api/v1', api);

// FIX V06: CSRF defence for every state-changing request — reject a missing or
// foreign Origin and require a JSON content type. Combined with the
// SameSite=strict session cookie this blocks cross-site form and fetch POSTs.
const isUpload = req => req.method === 'POST' && req.path.endsWith('/attachments');
api.use((req, res, next) => {
  res.set('Cache-Control', 'no-store');
  if (['POST', 'PATCH', 'PUT', 'DELETE'].includes(req.method)) {
    const origin = req.get('Origin');
    if (!origin || origin !== APP_ORIGIN) return fail(res, 403, 'Origin is not allowed.');
    if (!isUpload(req) && !req.is('application/json')) return fail(res, 415, 'Send application/json.');
  }
  next();
});
api.use((req, res, next) => {
  // Uploads carry raw binary bodies; everything else is JSON only (no urlencoded
  // parser, so "simple" cross-site form posts cannot reach the handlers).
  if (isUpload(req)) return next();
  express.json({ limit: '16kb' })(req, res, next);
});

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

// FIX V05: encode untrusted rich text on the way in; the client also renders it
// as text. Either control alone stops the stored XSS; both are applied.
function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, ch => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]
  ));
}

function constantTimeEquals(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return timingSafeEqual(ba, bb);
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
//  Simple in-memory throttles (defence in depth). A persistent store would be
//  used in production; for a single-process lab target this is sufficient and
//  demonstrates the control.
// --------------------------------------------------------------------------
const attempts = new Map();   // key -> { count, until }
function throttle(key, limit, windowMs) {
  const now = Date.now();
  const rec = attempts.get(key);
  if (rec && rec.until > now && rec.count >= limit) return false;
  if (!rec || rec.until <= now) attempts.set(key, { count: 1, until: now + windowMs });
  else rec.count += 1;
  return true;
}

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
  if (!throttle(`login:${email}`, 30, 15 * 60 * 1000)) {
    return fail(res, 429, 'Too many attempts. Try again later.');
  }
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

// FIX V01: destroy the server-side session row on logout, so a captured session
// id is useless afterwards.
api.post('/auth/logout', async (req, res) => {
  await new Promise((resolve, reject) => {
    req.session.destroy(error => error ? reject(error) : resolve());
  });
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

function requireRole(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.account.role)) return fail(res, 403, 'This action requires a different role.');
    next();
  };
}

api.get('/me', requireAccount, (req, res) => res.json(req.account));

// --------------------------------------------------------------------------
//  Catalog and attachments
// --------------------------------------------------------------------------
// FIX V04: the search term is a bound parameter, never concatenated into SQL.
api.get('/artifacts', requireAccount, async (req, res) => {
  const q = req.query.q === undefined ? '' : field(req.query.q, 100, 0);
  if (q === null) return fail(res, 400, 'Search must be text of up to 100 characters.');
  const { rows } = await pool.query(
    `SELECT ${artifactColumns} FROM artifacts
     WHERE strpos(lower(title), lower($1)) > 0 OR strpos(lower(description), lower($1)) > 0
     ORDER BY id DESC LIMIT 100`,
    [q],
  );
  res.json(rows);
});

api.post('/artifacts', requireAccount, requireRole('lender'), async (req, res) => {
  const title = field(req.body?.title, 100);
  const description = field(req.body?.description, 1000);
  // FIX V05: encode the lender-authored story before storing it.
  const story = typeof req.body?.story === 'string' ? escapeHtml(req.body.story.slice(0, 4000)) : '';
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

// FIX V08: validate the real content (magic bytes) against an image allowlist,
// ignore the client-declared type, store under an opaque name, and only let the
// artifact owner or staff upload.
const ALLOWED_UPLOADS = {
  'image/png': bytes => bytes.length > 8 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47,
  'image/jpeg': bytes => bytes.length > 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff,
  'image/gif': bytes => bytes.length > 6 && bytes.slice(0, 6).toString('latin1').startsWith('GIF8'),
  'image/webp': bytes => bytes.length > 12 && bytes.slice(0, 4).toString('latin1') === 'RIFF' && bytes.slice(8, 12).toString('latin1') === 'WEBP',
};
function detectType(bytes) {
  for (const [type, test] of Object.entries(ALLOWED_UPLOADS)) if (test(bytes)) return type;
  return null;
}
const rawUpload = express.raw({ type: () => true, limit: '5mb' });
api.post('/artifacts/:id/attachments', requireAccount, rawUpload, async (req, res) => {
  const id = Number(req.params.id);
  if (!integerId(id)) return fail(res, 404, 'Artifact not found.');
  const { rows: [artifact] } = await pool.query('SELECT owner_id FROM artifacts WHERE id = $1', [id]);
  if (!artifact) return fail(res, 404, 'Artifact not found.');
  if (artifact.owner_id !== req.account.id && !['officer', 'conservator'].includes(req.account.role)) {
    return fail(res, 403, 'You cannot attach files to this artifact.');
  }
  const bytes = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
  if (!bytes.length) return fail(res, 400, 'Provide a file body.');
  const detected = detectType(bytes);
  if (!detected) return fail(res, 415, 'Only PNG, JPEG, GIF or WEBP images are accepted.');
  const storedName = `${randomBytes(16).toString('hex')}`;         // opaque, no caller-controlled name/ext
  await writeFile(join(UPLOAD_DIR, storedName), bytes);
  const originalName = field(req.get('X-Filename') || 'image', 255) || 'image';
  const { rows: [attachment] } = await pool.query(
    `INSERT INTO attachments (artifact_id, uploader_id, original_name, stored_name, content_type, byte_size)
     VALUES ($1, $2, $3, $4, $5, $6)
     RETURNING id, original_name AS "originalName", content_type AS "contentType", byte_size AS "byteSize"`,
    [id, req.account.id, originalName, storedName, detected, bytes.length],
  );
  res.status(201).json(attachment);
});

api.get('/attachments/:id', requireAccount, async (req, res) => {
  const id = Number(req.params.id);
  if (!integerId(id)) return fail(res, 404, 'Attachment not found.');
  const { rows: [file] } = await pool.query(
    `SELECT a.stored_name AS "storedName", a.content_type AS "contentType", a.uploader_id AS "uploaderId",
            art.owner_id AS "ownerId"
     FROM attachments a JOIN artifacts art ON art.id = a.artifact_id WHERE a.id = $1`, [id],
  );
  if (!file) return fail(res, 404, 'Attachment not found.');
  // FIX V08: only the uploader, the artifact owner, or staff may download.
  if (file.uploaderId !== req.account.id && file.ownerId !== req.account.id &&
      !['officer', 'conservator'].includes(req.account.role)) {
    return fail(res, 403, 'You cannot access this file.');
  }
  const bytes = await readFile(join(UPLOAD_DIR, file.storedName));
  // Serve only the validated image type, never inline-executable, with nosniff
  // and a forced download.
  res.set('Content-Type', file.contentType);
  res.set('X-Content-Type-Options', 'nosniff');
  res.set('Content-Disposition', 'attachment');
  res.send(bytes);
});

// --------------------------------------------------------------------------
//  Loan workflow
// --------------------------------------------------------------------------
const organiserOnly = [requireAccount, requireRole('organiser')];

// Load a loan and confirm the caller is a legitimate participant or staff.
async function authorizedLoan(req, id) {
  const { rows: [loan] } = await pool.query(
    `SELECT lr.*, art.owner_id AS artifact_owner FROM loan_requests lr
     JOIN artifacts art ON art.id = lr.artifact_id WHERE lr.id = $1`, [id],
  );
  if (!loan) return { loan: null };
  const a = req.account;
  const participant = a.role === 'officer' || a.role === 'conservator' ||
    loan.organiser_id === a.id || loan.artifact_owner === a.id;
  return { loan, participant };
}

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

// FIX V02: only participants (owning organiser, artifact lender) or staff may
// read a loan record.
api.get('/loans/:id', requireAccount, async (req, res) => {
  const id = Number(req.params.id);
  if (!integerId(id)) return fail(res, 404, 'Loan not found.');
  const { loan, participant } = await authorizedLoan(req, id);
  if (!loan || !participant) return fail(res, 404, 'Loan not found.');
  const { rows: [projected] } = await pool.query(`SELECT ${loanColumns} FROM loan_requests WHERE id = $1`, [id]);
  res.json(projected);
});

// FIX V11: strict field allowlist, owner-only, DRAFT-only. Protected columns
// (status, consent, reviewer, approver, ownership) can never be set here.
const patchableColumns = { exhibition: 'exhibition', startsOn: 'starts_on', endsOn: 'ends_on' };
api.patch('/loans/:id', organiserOnly, async (req, res) => {
  const id = Number(req.params.id);
  if (!integerId(id)) return fail(res, 404, 'Loan not found.');
  const sets = [];
  const values = [];
  for (const [key, raw] of Object.entries(req.body ?? {})) {
    if (!(key in patchableColumns)) return fail(res, 400, `Field "${key}" cannot be edited.`);
    if ((key === 'startsOn' || key === 'endsOn') && !validDate(raw)) return fail(res, 400, 'Invalid date.');
    if (key === 'exhibition' && !field(raw, 120)) return fail(res, 400, 'Invalid exhibition.');
    values.push(raw);
    sets.push(`${patchableColumns[key]} = $${values.length}`);
  }
  if (!sets.length) return fail(res, 400, 'No updatable fields provided.');
  values.push(id, req.account.id);
  const { rows: [loan] } = await pool.query(
    `UPDATE loan_requests SET ${sets.join(', ')}
     WHERE id = $${values.length - 1} AND organiser_id = $${values.length} AND status = 'DRAFT'
     RETURNING ${loanColumns}`,
    values,
  );
  if (!loan) return fail(res, 409, 'Only your own draft loan can be edited.');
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

// FIX V10 (self-approval): the consenting lender must own the artifact and must
// not be the organiser, and the loan must be SUBMITTED.
api.post('/loans/:id/consent', requireAccount, requireRole('lender'), async (req, res) => {
  const id = Number(req.params.id);
  const approve = req.body?.approve !== false;
  if (!integerId(id)) return fail(res, 404, 'Loan not found.');
  const next = approve ? 'LENDER_CONSENTED' : 'REJECTED';
  // Verify the lender owns the artifact, is not the organiser, and the loan is
  // SUBMITTED — then transition by id (no ambiguous multi-table RETURNING).
  const { rows: [guard] } = await pool.query(
    `SELECT lr.id FROM loan_requests lr JOIN artifacts art ON art.id = lr.artifact_id
     WHERE lr.id = $1 AND art.owner_id = $2 AND lr.organiser_id <> $2 AND lr.status = 'SUBMITTED'`,
    [id, req.account.id],
  );
  if (!guard) return fail(res, 409, 'You can only consent to a submitted loan for an artifact you own.');
  const { rows: [loan] } = await pool.query(
    `UPDATE loan_requests SET status = $2, lender_consented = $3 WHERE id = $1 RETURNING ${loanColumns}`,
    [id, next, approve],
  );
  await audit(req.account.id, 'loan.consent', id, next);
  res.json(loan);
});

api.post('/loans/:id/condition', requireAccount, requireRole('conservator'), async (req, res) => {
  const id = Number(req.params.id);
  const phase = ['pre', 'post'].includes(req.body?.phase) ? req.body.phase : 'pre';
  const outcome = req.body?.outcome === 'flagged' ? 'flagged' : 'cleared';
  const notes = field(req.body?.notes, 2000);
  if (!integerId(id) || !notes) return fail(res, 400, 'Provide condition notes.');
  const requiredState = phase === 'pre' ? 'LENDER_CONSENTED' : 'RETURN_PENDING';
  const { rows: [loan] } = await pool.query(
    `SELECT ${loanColumns} FROM loan_requests WHERE id = $1 AND status = $2`, [id, requiredState],
  );
  if (!loan) return fail(res, 409, `Loan is not in ${requiredState} for a ${phase}-loan check.`);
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

// Officer final approval. FIX V06 is enforced by the global Origin/JSON guard.
// FIX V09: the pickup code is a large random token, not a 4-digit number.
api.post('/loans/:id/approve', requireAccount, requireRole('officer'), async (req, res) => {
  const id = Number(req.params.id);
  if (!integerId(id)) return fail(res, 404, 'Loan not found.');
  const pickupCode = randomBytes(16).toString('base64url');   // ~128-bit, not guessable
  const { rows: [loan] } = await pool.query(
    `UPDATE loan_requests SET status = 'APPROVED', approver_id = $2, pickup_code = $3,
       pickup_used = false, pickup_attempts = 0
     WHERE id = $1 AND status = 'CONDITION_CLEARED' RETURNING ${loanColumns}`,
    [id, req.account.id, pickupCode],
  );
  if (!loan) return fail(res, 409, 'Loan must be condition-cleared before approval.');
  await audit(req.account.id, 'loan.approve', id);
  res.json(loan);
});

// FIX V02: the handover token is only disclosed to the owning organiser or
// supervising staff.
api.get('/loans/:id/handover-token', requireAccount, async (req, res) => {
  const id = Number(req.params.id);
  if (!integerId(id)) return fail(res, 404, 'Loan not found.');
  const { loan, participant } = await authorizedLoan(req, id);
  const privileged = loan && (req.account.role === 'officer' || loan.organiser_id === req.account.id);
  if (!loan || !participant || !privileged || !loan.pickup_code) {
    return fail(res, 404, 'No handover token for this loan.');
  }
  res.json({ loanId: id, pickupCode: loan.pickup_code, status: loan.status });
});

// FIX V09 + V10: officer-only, loan must be APPROVED, code compared in constant
// time, single-use consumption is atomic, and attempts are capped with lockout.
api.post('/handovers/confirm', requireAccount, requireRole('officer'), async (req, res) => {
  const loanId = Number(req.body?.loanId);
  const code = typeof req.body?.code === 'string' ? req.body.code : null;
  if (!integerId(loanId) || !code) return fail(res, 400, 'Provide loanId and code.');
  const { rows: [loan] } = await pool.query(
    `UPDATE loan_requests SET pickup_attempts = pickup_attempts + 1
     WHERE id = $1 AND status = 'APPROVED' AND pickup_used = false
     RETURNING pickup_code AS "pickupCode", pickup_attempts AS "attempts"`,
    [loanId],
  );
  if (!loan) return fail(res, 409, 'Loan is not awaiting handover.');
  if (loan.attempts > 5) {
    await pool.query("UPDATE loan_requests SET status = 'ON_HOLD' WHERE id = $1", [loanId]);
    await audit(req.account.id, 'handover.locked', loanId);
    return fail(res, 429, 'Too many attempts; loan placed on hold.');
  }
  if (!constantTimeEquals(loan.pickupCode, code)) return fail(res, 401, 'Incorrect pickup code.');
  const { rows: [updated] } = await pool.query(
    `UPDATE loan_requests SET status = 'CHECKED_OUT', pickup_used = true
     WHERE id = $1 AND pickup_used = false AND status = 'APPROVED' RETURNING ${loanColumns}`,
    [loanId],
  );
  if (!updated) return fail(res, 409, 'Handover already completed.');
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

// FIX: closing requires a signed-off POST-return condition report to exist.
api.post('/loans/:id/close', requireAccount, requireRole('officer'), async (req, res) => {
  const id = Number(req.params.id);
  if (!integerId(id)) return fail(res, 404, 'Loan not found.');
  const { rows: [check] } = await pool.query(
    "SELECT 1 FROM condition_reports WHERE loan_id = $1 AND phase = 'post'", [id],
  );
  if (!check) return fail(res, 409, 'A post-return condition report is required before closing.');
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

// FIX V03: provisioning privileged staff is restricted to officers.
api.post('/admin/staff', requireAccount, requireRole('officer'), async (req, res) => {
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
  console.error('Request failed', { name: error.name, code: error.code });
  const status = req.path === '/api/v1/health' ? 503 : 500;
  fail(res, status, status === 503 ? 'Database unavailable.' : 'Unexpected server error.');
});

app.listen(Number(process.env.PORT || 3001), process.env.APP_HOST || '127.0.0.1', () => {
  console.log(`MiraasLoop (HARDENED) ready at ${APP_ORIGIN}`);
});
