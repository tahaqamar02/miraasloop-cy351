# MiraasLoop

**CY-351 Web Application Security | Fall 2026**  
**Working title:** Heritage Artifact Loan and Condition Verification System

MiraasLoop is a local web application for lending small heritage-display objects (or replicas) to temporary community and student exhibitions. It follows a loan from an owner's offer through consent, condition check, archive approval, handover, return and final closure. The interesting part is not catalog CRUD: each step belongs to a different role, and earlier approvals should not be editable by the next actor.

> **Branch status (Phase 3):** this `hardened` branch is the **mitigated
> version**. It keeps the full business functionality of the `vulnerable`
> branch while fixing every finding (V01–V11) and the chain. Each fix is tagged
> `FIX Vxx` in `backend/src/server.js`. The identical exploit suite now reports
> **0/12 EXPLOITED** (`evidence/hardened-exploit-run.txt`). See
> **[docs/findings-log.md](docs/findings-log.md)** for the findings these fixes
> answer, and compare branches with
> `git diff vulnerable..hardened -- backend/src/server.js`.

## Run it (both branches)

```bash
# one command: Postgres + migrations + seed + app, on http://localhost:5173
docker compose up --build
```

Or run against your own Postgres without Docker:

```bash
npm install
npm run build                     # build the React client
export DATABASE_URL=postgresql://USER:PASS@localhost:5432/miraasloop
npm run db:setup                  # migrations + synthetic seed
npm start                         # API + client on http://localhost:3001
```

Seed logins (password `MiraasLoop-demo-2026` for all):
`lender@`, `organiser@`, `organiser-b@`, `conservator@`, `officer@` `miraasloop.test`.

## Reproduce the findings

```bash
BASE=http://localhost:5173 node tests/exploits.mjs     # 12/12 EXPLOITED here
```

The identical script run on the `hardened` branch reports every attack BLOCKED.

## Team

| Member | Registration | Primary responsibility |
| --- | --- | --- |
| Muhammad Awais (lead) | 231305 | Architecture, account/session layer, integration and Git review |
| Shaheer Ahmed | 231275 | Artifact catalog, frontend, uploads and evidence presentation |
| Taha Qamar | 231295 | Loan state machine, PostgreSQL design, API authorization and audit trail |

Ownership is provisional; every member must be able to explain the complete system and both security versions at viva.

## The four application roles

- **Lender**: registers an artifact, provides provenance/condition photos, and consents to individual requests.
- **Exhibition organiser**: browses available artifacts, submits a request and exhibition plan, follows approval, and begins return.
- **Conservator**: records pre-loan and post-return conditions; approves or flags condition issues.
- **Archive officer (administrator)**: gives final release approval, supervises physical handover and closure, manages privileged actions and reviews audit activity.

Public registration creates only lender or organiser accounts. Conservator and officer accounts are provisioned by a privileged administrator.

## Main loan path

`DRAFT → SUBMITTED → LENDER_CONSENTED → CONDITION_CLEARED → APPROVED → CHECKED_OUT → RETURN_PENDING → CLOSED`

Alternative paths include `REJECTED` and `ON_HOLD`. Only one active reservation for an artifact may overlap a requested time window. A pickup token is one-time and linked to an already approved loan. Return closure requires a post-return condition check. The exact transition/actor table is in [docs/workflow.md](docs/workflow.md).

## Technology plan

| Layer | Proposed choice |
| --- | --- |
| Web UI | React + Vite |
| HTTP API | Node.js + Express |
| Database | PostgreSQL |
| Sessions | Server-side cookie sessions in PostgreSQL |
| Uploads | Local non-public object directory, with metadata in PostgreSQL |
| Repeatable environment | Docker Compose |
| Verification | Postman or Python `requests`, plus browser tests and manual workflow checks |

**No JWT is proposed**; the project will assess session-cookie security rather than invent a JWT flaw.

## Project layout

```text
frontend/            React client (Phase 1 onward)
backend/             Express API and authorization services (Phase 1 onward)
db/                  PostgreSQL schema, migrations and synthetic seed data
secure-uploads/      Local storage mount; files never committed
docs/                Requirements, architecture, workflow, endpoints and test plan
tests/               Functional and security test specifications
evidence/            Local-only screenshots/HTTP traces from later phases
```

## Branches

- `main`: agreed scope, documentation, integration notes and reviewed milestones.
- `vulnerable`: purposely insecure but complete educational application, kept within an isolated local lab.
- `hardened`: same business functions with verified mitigations, traceable to the vulnerable findings.
- Temporary branches: `feature/<short-name>`, `fix/<finding-id>`, merged only after teammate review.

`main` tracks documentation and milestones; `vulnerable` and `hardened` are the two long-lived application branches. Compare them directly with `git diff vulnerable..hardened -- backend/src/server.js`.

Detailed documents: [architecture](docs/architecture.md) · [API](docs/api-outline.md) · [vulnerability plan](docs/vulnerability-plan.md) · [findings log](docs/findings-log.md) · [workflow](docs/workflow.md) · [team and schedule](docs/team-and-schedule.md) · [ethics](docs/ethics-and-ai-use.md).

## Creating the required PRIVATE GitHub repository

The prepared local repository is **not a substitute for** the private GitHub URL required by Phase 0. Create a new empty private repository named `miraasloop-cy351` in your GitHub account (do **not** initialize a second README). From this unpacked folder:

```bash
git remote add origin https://github.com/YOUR-USERNAME/miraasloop-cy351.git
git push -u origin main
git push -u origin vulnerable
git push -u origin hardened
```

Or, if authenticated with the GitHub CLI:

```bash
gh repo create miraasloop-cy351 --private --source=. --remote=origin --push
git push -u origin vulnerable
git push -u origin hardened
```

Invite the two teammates and the instructor only as authorized. Then enter the **actual** repo URL into the PDF before final submission. [More detailed steps](docs/repo-setup.md).

## Ethics and disclosure

This is a lab-owned target using fake data. No testing of public websites, third-party services, or real accounts. Vulnerability content remains in a private repository, and the intended vulnerable service will bind to localhost. Documentation and preliminary planning were assisted by an AI tool and must be acknowledged, reviewed and adapted by the student team. The team must personally implement, verify, and defend the code and findings; no synthetic proof should be presented as live evidence.
