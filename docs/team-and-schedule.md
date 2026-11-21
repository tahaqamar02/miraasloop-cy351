# Team ownership, trade-offs and five-week plan

| Member | Primary implementation | Security scenario lead |
|---|---|---|
| Muhammad Awais (231305), lead | Git/integration, auth, sessions, staff administration, cross-branch reviews | V01, V03, V06, V11 |
| Shaheer Ahmed (231275) | Catalog and its React pages, attachment handling, content display | V04, V05, V08 |
| Taha Qamar (231295) | PostgreSQL design, state-machine service, handover API, audit events | V02, V07, V09, V10 |

Each member will review at least one other member's code and demonstrate both positive and negative API tests. Final report contributions should be updated to reflect actual commits, not this provisional plan.

## Real design trade-offs

1. **Reversibility vs convenience:** server-side sessions can be invalidated quickly; they need a persistent session store and explicit CSRF work.
2. **Confidentiality vs exhibition browsing:** public-ish catalog fields are limited, while proof of ownership and private condition records require object-specific access.
3. **Security vs workflow speed:** each step has extra checks and separate sign-off, but the checks prevent fabricated handover and make audit entries interpretable.
4. **Forensic evidence vs privacy:** log actor IDs and transitions, but not passwords, raw handover codes or uploaded private documents.

## Phase deliverables

| Week | Planned deliverable | Evidence |
|---|---|---|
| 10, Phase 0 | Scope PDF, local repository setup, private GitHub remote, branch plan | PDF + actual private link after GitHub creation |
| 11, Phase 1 | Runnable auth/roles + catalog/loan API skeleton, migrations, seed data | Docker setup + endpoints + attack surface and threat map |
| 12, Phase 2 | Complete vulnerable workflow and at least 8 demonstrably distinct issues incl. chain | Structured findings, real requests/screenshots and test fixture IDs |
| 13, Phase 3 | Hardened app preserving business functionality | Same-request retests, patch mapping and three trade-offs |
| 14, Phase 4 | Side-by-side demo, full report and viva | Version tags, reproducible run steps, peer contributions |
