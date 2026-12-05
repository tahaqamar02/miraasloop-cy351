-- Phase 2 schema: completes the loan workflow, condition reports, handover,
-- attachments and the append-only audit log. The same migration is applied by
-- both the vulnerable and hardened branches; the difference between the two
-- branches lives in the application layer, not the schema.

-- The Phase 1 skeleton pinned the status column to DRAFT only. The full
-- workflow needs every documented state. We keep a permissive CHECK so the
-- database still rejects garbage values, while leaving transition enforcement
-- to the application (where the vulnerable branch deliberately gets it wrong).
ALTER TABLE loan_requests DROP CONSTRAINT loan_requests_status_check;
ALTER TABLE loan_requests
    ADD CONSTRAINT loan_requests_status_check CHECK (status IN (
        'DRAFT', 'SUBMITTED', 'LENDER_CONSENTED', 'CONDITION_CLEARED',
        'APPROVED', 'CHECKED_OUT', 'RETURN_PENDING', 'CLOSED',
        'REJECTED', 'ON_HOLD'
    ));

ALTER TABLE loan_requests
    ADD COLUMN lender_consented boolean NOT NULL DEFAULT false,
    ADD COLUMN reviewer_id integer REFERENCES users(id),
    ADD COLUMN approver_id integer REFERENCES users(id),
    ADD COLUMN decision_reason text,
    ADD COLUMN pickup_code text,
    ADD COLUMN pickup_used boolean NOT NULL DEFAULT false,
    ADD COLUMN pickup_attempts integer NOT NULL DEFAULT 0;

-- Lender-authored "provenance story". Intended to be short rich text. The
-- vulnerable branch stores and renders it as raw HTML (stored XSS, V05).
ALTER TABLE artifacts ADD COLUMN story text NOT NULL DEFAULT '';

CREATE TABLE condition_reports (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    loan_id integer NOT NULL REFERENCES loan_requests(id),
    phase text NOT NULL CHECK (phase IN ('pre', 'post')),
    reviewer_id integer NOT NULL REFERENCES users(id),
    outcome text NOT NULL CHECK (outcome IN ('cleared', 'flagged')),
    notes text NOT NULL CHECK (char_length(notes) BETWEEN 1 AND 2000),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX condition_reports_loan_idx ON condition_reports (loan_id);

CREATE TABLE attachments (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    artifact_id integer REFERENCES artifacts(id),
    loan_id integer REFERENCES loan_requests(id),
    uploader_id integer NOT NULL REFERENCES users(id),
    original_name text NOT NULL,
    stored_name text NOT NULL UNIQUE,
    content_type text NOT NULL,
    byte_size integer NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX attachments_artifact_idx ON attachments (artifact_id);

-- Append-only activity log. The application never issues UPDATE/DELETE here.
CREATE TABLE audit_events (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor_id integer REFERENCES users(id),
    action text NOT NULL,
    loan_id integer REFERENCES loan_requests(id),
    detail text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_events_created_idx ON audit_events (created_at DESC);
