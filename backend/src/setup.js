import { readFile } from 'node:fs/promises';
import pg from 'pg';
import { seed } from '../../db/seed.js';

if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is required');

// Ordered list of migrations. Each is applied at most once and recorded in
// schema_migrations. Seeding runs after the first migration that creates the
// base tables so repeated `db:setup` runs stay idempotent.
const migrations = ['001_phase1', '002_phase2'];

const client = new pg.Client({ connectionString: process.env.DATABASE_URL });
await client.connect();
try {
  await client.query('BEGIN');
  await client.query('SELECT pg_advisory_xact_lock(35101)');
  await client.query(
    'CREATE TABLE IF NOT EXISTS schema_migrations (version text PRIMARY KEY)',
  );
  let freshInstall = false;
  for (const version of migrations) {
    const applied = await client.query('SELECT 1 FROM schema_migrations WHERE version = $1', [version]);
    if (applied.rowCount) continue;
    const file = new URL(`../../db/migrations/${version}.sql`, import.meta.url);
    await client.query(await readFile(file, 'utf8'));
    await client.query('INSERT INTO schema_migrations (version) VALUES ($1)', [version]);
    if (version === '001_phase1') freshInstall = true;
  }
  // Seed once, after every migration has run, so synthetic rows can use the
  // columns added by later migrations (e.g. the artifact "story").
  if (freshInstall) await seed(client);
  await client.query('COMMIT');
} catch (error) {
  await client.query('ROLLBACK');
  throw error;
} finally {
  await client.end();
}
