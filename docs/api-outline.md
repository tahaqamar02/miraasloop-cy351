# Planned REST API surface (not implemented yet)

Prefix: `/api/v1`. State changing operations use `POST` and (draft-only) `PATCH`. Most routes require an active session.

| Method | Route | Intended caller | Purpose |
|---|---|---|---|
| POST | `/auth/register` | Public | Create lender or organiser account only |
| POST | `/auth/login` | Public | Establish session |
| POST | `/auth/logout` | Signed in | Revoke server-side session |
| GET | `/me` | Signed in | Current account/role |
| GET | `/artifacts` | Signed in | Search browsable catalog |
| POST | `/artifacts` | Lender | Register artifact |
| GET | `/artifacts/:id` | Authorised viewer | Details, with safe field projection |
| POST | `/artifacts/:id/attachments` | Owner | Upload permitted provenance photo |
| POST | `/loans` | Organiser | Create draft loan request |
| GET | `/loans/:id` | Participant/reviewer | View loan record if authorised |
| PATCH | `/loans/:id` | Owning organiser | Change whitelisted draft fields only |
| POST | `/loans/:id/submit` | Owning organiser | Move to submitted |
| POST | `/loans/:id/consent` | Artifact lender | Owner approves or rejects |
| POST | `/loans/:id/condition` | Conservator | Record pre-loan assessment |
| POST | `/loans/:id/approve` | Archive officer | Final release decision |
| GET | `/loans/:id/handover-token` | Approved participant/officer | Protected one-time token retrieval |
| POST | `/handovers/confirm` | Archive officer | Verify correct token, actor and state |
| POST | `/loans/:id/return` | Owning organiser | Start return + attach evidence |
| POST | `/loans/:id/close` | Archive officer | Close after post-return assessment |
| GET | `/attachments/:id` | Authorised participant | Stream protected file |
| GET | `/admin/audit` | Archive officer | Filtered security/activity events |
| POST | `/admin/staff` | Archive officer | Provision conservator/officer account |

The intentionally vulnerable branch will deviate from selected intended permission and validation rules in documented, isolated ways. The hardened branch will implement the rule set above. Endpoint names may change during Phase 1, with changes tracked in commits and the final report.
