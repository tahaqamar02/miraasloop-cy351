import { hashPassword } from '../backend/src/passwords.js';

// Synthetic demo data only. Every account shares one well-known password so
// the graders and the exploit scripts can sign in as any role. This is lab
// data for an isolated localhost target, never real credentials.
const password = 'MiraasLoop-demo-2026';
const accounts = [
  ['lender', 'Noor Studio', 'lender'],
  ['organiser', 'Amina Exhibitions', 'organiser'],
  ['organiser-b', 'Bilal Exhibitions', 'organiser'],
  ['conservator', 'Samira Conservation', 'conservator'],
  ['officer', 'Idris Archive', 'officer'],
];

// Each artifact carries a short lender-authored "provenance story". These are
// plain, harmless strings; the stored-XSS finding (V05) is demonstrated at
// runtime by a lender saving a story that contains markup.
const artifacts = [
  ['pottery', 'Indigo pottery replica', 'A glazed clay replica inspired by regional pottery.',
    'Thrown by a student studio in 2021 as a teaching replica.'],
  ['photo', 'Courtyard photograph', 'A fictional archival print of a courtyard after rain.',
    'Printed for a fictional 2019 community exhibition.'],
  ['panel', 'Calligraphy study panel', 'A practice panel with black ink on cream paper.',
    'A practice piece donated to the teaching collection.'],
];

export async function seed(client) {
  for (const [name, displayName, role] of accounts) {
    const email = `${name}@miraasloop.test`;
    await client.query(
      `INSERT INTO users (email, display_name, password_hash, role)
       VALUES ($1, $2, $3, $4) ON CONFLICT (email) DO NOTHING`,
      [email, displayName, await hashPassword(password), role],
    );
  }

  for (const artifact of artifacts) {
    await client.query(
      `INSERT INTO artifacts (owner_id, seed_key, title, description, story)
       SELECT id, $1, $2, $3, $4 FROM users WHERE email = 'lender@miraasloop.test'
       ON CONFLICT (seed_key) DO NOTHING`,
      artifact,
    );
  }

  for (const [request, email, exhibition, artifact] of [
    ['spring-study', 'organiser@miraasloop.test', 'Spring pottery study', 'pottery'],
    ['courtyard-study', 'organiser-b@miraasloop.test', 'Courtyard photography study', 'photo'],
  ]) {
    await client.query(
      `INSERT INTO loan_requests (artifact_id, organiser_id, exhibition, starts_on, ends_on, seed_key)
       SELECT artifacts.id, users.id, $3, DATE '2027-03-10', DATE '2027-03-14', $1
       FROM artifacts CROSS JOIN users WHERE artifacts.seed_key = $4 AND users.email = $2
       ON CONFLICT (seed_key) DO NOTHING`,
      [request, email, exhibition, artifact],
    );
  }
}
