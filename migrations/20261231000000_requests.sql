-- migrate:up
CREATE TABLE schema_version (version integer PRIMARY KEY);
INSERT INTO schema_version VALUES (1);

CREATE TABLE request (
    id uuid PRIMARY KEY,
    tenant text NOT NULL CHECK (tenant <> ''),
    machine_id text NOT NULL CHECK (machine_id <> ''),
    machine_name text NOT NULL CHECK (machine_name <> ''),
    item text NOT NULL CHECK (item IN ('user', 'operator')),
    code text,
    status text NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'expired', 'issued')),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    expires_at timestamptz,
    decided_by bigint CHECK (decided_by > 0),
    decided_at timestamptz,
    issued_at timestamptz,
    message_id bigint CHECK (message_id > 0),
    card_closed boolean NOT NULL DEFAULT false,
    CHECK ((status = 'issued') = (issued_at IS NOT NULL)),
    CHECK ((decided_at IS NULL) = (decided_by IS NULL)),
    CHECK (NOT card_closed OR (message_id IS NOT NULL AND status <> 'pending')),
    CHECK (issued_at >= COALESCE(decided_at, created_at)),
    CHECK (decided_at >= created_at AND decided_at < expires_at),
    CHECK (
        (item = 'user' AND status = 'issued' AND code IS NULL AND expires_at IS NULL
          AND decided_at IS NULL AND message_id IS NULL)
        OR
        (item = 'operator' AND code IS NOT NULL AND code ~ '^[A-Z2-7]{3}-[A-Z2-7]{3}$'
          AND expires_at IS NOT NULL AND expires_at > created_at
          AND (status = 'expired' OR (status = 'pending') = (decided_at IS NULL))
          AND (issued_at IS NULL OR issued_at < decided_at + interval '1 minute'))
    )
);

CREATE UNIQUE INDEX one_pending ON request (tenant, machine_id) WHERE status = 'pending';
CREATE INDEX last_operator ON request (tenant, machine_id, created_at DESC) WHERE item = 'operator';
CREATE INDEX active_requests ON request (status) WHERE status IN ('pending', 'approved');
CREATE INDEX open_cards ON request (id) WHERE message_id IS NOT NULL AND NOT card_closed;

-- migrate:down
DROP TABLE request;
DROP TABLE schema_version;
