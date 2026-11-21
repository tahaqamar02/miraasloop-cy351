# High-level architecture — MiraasLoop

## Trust boundaries

```mermaid
flowchart LR
  U[Four role-based browser clients] -->|HTTPS / localhost dev| F[React / Vite UI]
  F -->|JSON + session cookie| A[Express API]
  subgraph Server [Application trust boundary]
    A --> I[Identity and role checks]
    A --> W[Loan state service]
    A --> C[Catalog and evidence service]
    A --> L[Audit service]
    I --> P[(PostgreSQL)]
    W --> P
    C --> P
    L --> P
    C --> S[(Non-public upload volume)]
  end
```

## Services/modules

1. **Identity/session**: register limited public roles, login/logout, server-side sessions, role middleware.
2. **Catalog**: create/describe artifacts, availability windows, owner-only edits and safe search.
3. **Loan and consent**: create requests, owner decision, date collision rule and status machine.
4. **Condition review**: before/after evidence, reviewer sign-off, condition outcome.
5. **Handover/return**: officer approval, short-lived one-time pickup code, return verification.
6. **Audit and administration**: append-only activity records, privileged review, account provisioning.

## Storage

PostgreSQL tables: `users`, `sessions`, `artifacts`, `loan_requests`, `condition_reports`, `attachments`, `handover_events`, `audit_events`.

Files: the upload directory is a private filesystem mount. PostgreSQL stores the path key, original name, stored content type, size, uploader, owning artifact/loan and timestamp. The hardened download route checks permission before streaming bytes. Real personal identity documents are out of scope.

## Relevant decisions

- Server-side sessions were chosen over JWT for easier revocation and cookie/CSRF testing.
- A REST API is a real trust boundary, not a frontend convenience. The server makes every authorization decision.
- We will keep a narrow state machine rather than allowing arbitrary `status` updates.
- Audit events are useful for reconstructing state changes, but they will not store upload contents, passwords or raw one-time codes.
- Prototype uses synthetic replicas/heritage display objects only and is run locally.
