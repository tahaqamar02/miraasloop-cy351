CREATE TABLE users (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    email text NOT NULL UNIQUE,
    display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 80),
    password_hash text NOT NULL,
    role text NOT NULL CHECK (role IN ('lender', 'organiser', 'conservator', 'officer'))
);

CREATE TABLE sessions (
    sid varchar PRIMARY KEY,
    sess json NOT NULL,
    expire timestamp(6) NOT NULL
);
CREATE INDEX sessions_expire_idx ON sessions (expire);

CREATE TABLE artifacts (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    owner_id integer NOT NULL REFERENCES users(id),
    title text NOT NULL CHECK (char_length(title) BETWEEN 1 AND 100),
    description text NOT NULL CHECK (char_length(description) BETWEEN 1 AND 1000),
    seed_key text UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE loan_requests (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    artifact_id integer NOT NULL REFERENCES artifacts(id),
    organiser_id integer NOT NULL REFERENCES users(id),
    exhibition text NOT NULL CHECK (char_length(exhibition) BETWEEN 1 AND 120),
    starts_on date NOT NULL,
    ends_on date NOT NULL CHECK (ends_on >= starts_on),
    status text NOT NULL DEFAULT 'DRAFT' CHECK (status = 'DRAFT'),
    seed_key text UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX loan_requests_organiser_idx ON loan_requests (organiser_id, id);
