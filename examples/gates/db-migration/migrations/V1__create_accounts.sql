CREATE TABLE accounts (
  id bigserial PRIMARY KEY,
  name text NOT NULL,
  legacy_note text
);
CREATE TABLE audit_log (
  id bigserial PRIMARY KEY,
  event text NOT NULL
);
