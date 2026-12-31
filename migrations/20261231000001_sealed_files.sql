-- migrate:up
ALTER TABLE request
    ADD COLUMN name text CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    ADD COLUMN program text CHECK (program <> ''),
    DROP CONSTRAINT request_item_check,
    DROP CONSTRAINT request_check1,
    DROP CONSTRAINT request_check5,
    ADD CONSTRAINT request_item_check CHECK (item IN ('user', 'operator', 'unlock', 'allow')),
    ADD CONSTRAINT request_label_check CHECK (
        (name IS NOT NULL) = (item IN ('unlock', 'allow')) AND (program IS NOT NULL) = (item = 'unlock')
    ),
    ADD CONSTRAINT request_decision_check CHECK (
        (item = 'user' AND status = 'issued' AND code IS NULL AND expires_at IS NULL
          AND decided_at IS NULL AND decided_by IS NULL AND message_id IS NULL)
        OR
        (item <> 'user' AND code IS NOT NULL AND code ~ '^[A-Z2-7]{3}-[A-Z2-7]{3}$'
          AND (status = 'expired' OR (status = 'pending') = (decided_at IS NULL))
          AND (issued_at IS NULL OR issued_at < decided_at + interval '1 minute')
          AND (
            (expires_at IS NOT NULL AND expires_at > created_at AND (decided_at IS NULL) = (decided_by IS NULL))
            OR
            -- An allowance approved it, so there was no card.
            (item = 'unlock' AND expires_at IS NULL AND decided_at IS NOT NULL
              AND decided_by IS NULL AND message_id IS NULL)
          ))
    );

DROP INDEX last_operator;
CREATE INDEX last_card ON request (tenant, machine_id, created_at DESC) WHERE expires_at IS NOT NULL;

CREATE TABLE allowance (
    request_id uuid PRIMARY KEY REFERENCES request,
    tenant text NOT NULL,
    machine_id text NOT NULL,
    name text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    revoked_at timestamptz CHECK (revoked_at >= created_at)
);

CREATE UNIQUE INDEX active_allowance ON allowance (tenant, machine_id, name) WHERE revoked_at IS NULL;

-- migrate:down
DROP TABLE allowance;
DELETE FROM request WHERE item IN ('unlock', 'allow');

DROP INDEX last_card;
CREATE INDEX last_operator ON request (tenant, machine_id, created_at DESC) WHERE item = 'operator';

ALTER TABLE request
    DROP CONSTRAINT request_item_check,
    DROP CONSTRAINT request_decision_check,
    DROP COLUMN name,
    DROP COLUMN program,
    ADD CONSTRAINT request_item_check CHECK (item IN ('user', 'operator')),
    ADD CONSTRAINT request_check1 CHECK ((decided_at IS NULL) = (decided_by IS NULL)),
    ADD CONSTRAINT request_check5 CHECK (
        (item = 'user' AND status = 'issued' AND code IS NULL AND expires_at IS NULL
          AND decided_at IS NULL AND message_id IS NULL)
        OR
        (item = 'operator' AND code IS NOT NULL AND code ~ '^[A-Z2-7]{3}-[A-Z2-7]{3}$'
          AND expires_at IS NOT NULL AND expires_at > created_at
          AND (status = 'expired' OR (status = 'pending') = (decided_at IS NULL))
          AND (issued_at IS NULL OR issued_at < decided_at + interval '1 minute'))
    );
