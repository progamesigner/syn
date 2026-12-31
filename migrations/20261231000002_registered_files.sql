-- migrate:up
CREATE TABLE sealed_file (
    tenant text NOT NULL,
    digest bytea NOT NULL CHECK (length(digest) = 32),
    name text NOT NULL,
    machine_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant, digest)
);

-- migrate:down
DROP TABLE sealed_file;
