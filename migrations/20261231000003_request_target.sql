-- migrate:up
ALTER TABLE request ADD COLUMN target text;

-- migrate:down
ALTER TABLE request DROP COLUMN target;
