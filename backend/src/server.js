import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import express from 'express';
import session from 'express-session';
import connectPgSimple from 'connect-pg-simple';
import helmet from 'helmet';
import pg from 'pg';
import { hashPassword, verifyPassword } from './passwords.js';

const { DATABASE_URL, APP_ORIGIN = 'http://localhost:5173', SESSION_SECRET } = process.env;
if (!DATABASE_URL) throw new Error('DATABASE_URL is required');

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
const artifactColumns = 'id, title, description';
const loanColumns = `id, artifact_id AS "artifactId", exhibition, starts_on::text AS "startsOn",
                     ends_on::text AS "endsOn", status`;

app.use(helmet({ strictTransportSecurity: false, contentSecurityPolicy: {
  directives: { upgradeInsecureRequests: null },
} }));
app.use('/api/v1', api);

api.use((req, res, next) => {
  res.set('Cache-Control', 'no-store');
  if (req.method === 'POST') {
    const origin = req.get('Origin');
    if (origin && origin !== APP_ORIGIN) return fail(res, 403, 'Origin is not allowed.');
    if (!req.is('application/json')) return fail(res, 415, 'Send application/json.');
  }
  next();
});
api.use(express.json({ limit: '16kb' }));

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

const dummyHash = await hashPassword(randomBytes(32).toString('hex'));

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
  res.json(account);
});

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

function requireRole(role) {
  return (req, res, next) => {
    if (req.account.role !== role) return fail(res, 403, 'This action requires a different role.');
    next();
  };
}

api.get('/me', requireAccount, (req, res) => res.json(req.account));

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
  if (!title || !description) return fail(res, 400, 'Provide an artifact title and description.');

  const { rows: [artifact] } = await pool.query(
    `INSERT INTO artifacts (owner_id, title, description)
     VALUES ($1, $2, $3) RETURNING ${artifactColumns}`,
    [req.account.id, title, description],
  );
  res.status(201).json(artifact);
});

const organiserOnly = [requireAccount, requireRole('organiser')];

api.post('/loans', organiserOnly, async (req, res) => {
  const { artifactId, startsOn, endsOn } = req.body ?? {};
  const exhibition = field(req.body?.exhibition, 120);
  if (!integerId(artifactId) || !exhibition || !validDate(startsOn) ||
      !validDate(endsOn) || endsOn < startsOn) {
    return fail(res, 400, 'Select an artifact and provide an exhibition name and valid date range.');
  }

  const { rows: [loan] } = await pool.query(
    `INSERT INTO loan_requests (artifact_id, organiser_id, exhibition, starts_on, ends_on)
     SELECT id, $2, $3, $4, $5 FROM artifacts WHERE id = $1
     RETURNING ${loanColumns}`,
    [artifactId, req.account.id, exhibition, startsOn, endsOn],
  );
  if (!loan) return fail(res, 404, 'Artifact not found.');
  res.status(201).location(`/api/v1/loans/${loan.id}`).json(loan);
});

api.get('/loans', organiserOnly, async (req, res) => {
  const { rows } = await pool.query(
    `SELECT ${loanColumns} FROM loan_requests WHERE organiser_id = $1 ORDER BY id DESC LIMIT 100`,
    [req.account.id],
  );
  res.json(rows);
});

api.get('/loans/:id', organiserOnly, async (req, res) => {
  const id = Number(req.params.id);
  if (!/^\d+$/.test(req.params.id) || !integerId(id)) return fail(res, 404, 'Loan not found.');
  const { rows: [loan] } = await pool.query(
    `SELECT ${loanColumns} FROM loan_requests WHERE id = $1 AND organiser_id = $2`,
    [id, req.account.id],
  );
  if (!loan) return fail(res, 404, 'Loan not found.');
  res.json(loan);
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
  console.log(`MiraasLoop ready at ${APP_ORIGIN}`);
});
