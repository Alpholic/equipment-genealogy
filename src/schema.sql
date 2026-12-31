-- Component genealogy and maintenance audit trail: relational schema.
--
-- What this schema can show: a stored event is the one a registered device key
-- signed, in the order that device signed it, and it is unchanged since anchoring.
-- What it cannot show: that the work was done, or that a meter reading was right.
--
-- Everything above the "@postgres-only" marker is written in the subset that both
-- PostgreSQL and SQLite accept, so the PoC runs the same DDL without a server.
-- Hashes, keys and signatures are lowercase hex.


-- ---------------------------------------------------------------- reference data

CREATE TABLE machines (
    machine_id       TEXT PRIMARY KEY,
    manufacturer     TEXT NOT NULL,
    model            TEXT NOT NULL,
    serial_no        TEXT NOT NULL,
    commissioned_at  TIMESTAMPTZ NOT NULL,
    UNIQUE (manufacturer, serial_no)
);

-- SERIALIZED parts have an individual history. LOT parts (filters, seals, oil) are
-- traceable to a batch only, so they never get a per-item remaining-life estimate.
CREATE TABLE parts (
    part_id            TEXT PRIMARY KEY,
    tracking_mode      TEXT NOT NULL CHECK (tracking_mode IN ('SERIALIZED', 'LOT')),
    component_type     TEXT NOT NULL,
    manufacturer       TEXT NOT NULL,
    part_number        TEXT NOT NULL,
    serial_no          TEXT,
    lot_no             TEXT,
    design_life_hours  BIGINT CHECK (design_life_hours > 0),
    UNIQUE (manufacturer, part_number, serial_no),
    CHECK (
        (tracking_mode = 'SERIALIZED' AND serial_no IS NOT NULL)
        OR (tracking_mode = 'LOT' AND lot_no IS NOT NULL
            AND serial_no IS NULL AND design_life_hours IS NULL)
    )
);

-- Signatures are meaningless without a record of which key belongs to which device.
-- Revocation is judged against lifecycle_events.received_at (server clock), never
-- occurred_at: whoever holds a stolen key can write any occurred_at they like.
-- machine_id is set for a unit built into a machine, and only for those. Such a unit
-- reads the hour meter itself, so its readings do not depend on what a person typed.
CREATE TABLE device_keys (
    key_id             TEXT PRIMARY KEY CHECK (length(key_id) = 64),
    device_id          TEXT NOT NULL,
    machine_id         TEXT REFERENCES machines (machine_id),
    public_key         TEXT NOT NULL UNIQUE CHECK (length(public_key) = 64),
    registered_at      TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at         TIMESTAMPTZ,
    revocation_reason  TEXT,
    UNIQUE (device_id, key_id),
    CHECK ((revoked_at IS NULL) = (revocation_reason IS NULL))
);


-- --------------------------------------------------------------- append-only log

-- canonical_body is the exact text that was hashed and signed, and is the only
-- authoritative copy. Apart from event_hash, signature and the two server-assigned
-- columns (ingest_seq, received_at), every column repeats a field from it so that it
-- can be indexed. Those copies are not signed: verifiers must compare them with
-- canonical_body, and must never re-serialise a row to check its hash.
CREATE TABLE lifecycle_events (
    event_id           UUID PRIMARY KEY,         -- chosen by the device; idempotency key
    ingest_seq         BIGINT NOT NULL UNIQUE,   -- assigned by the server, gapless from 1
    device_id          TEXT NOT NULL,
    key_id             TEXT NOT NULL,
    monotonic_seq      BIGINT NOT NULL CHECK (monotonic_seq >= 1),
    prev_hash          TEXT NOT NULL CHECK (length(prev_hash) = 64),
    event_hash         TEXT NOT NULL UNIQUE CHECK (length(event_hash) = 64),
    signature          TEXT NOT NULL CHECK (length(signature) = 128),
    event_type         TEXT NOT NULL CHECK (event_type IN (
                           'INSTALL', 'REMOVE', 'INSPECT', 'REPAIR', 'REBUILD',
                           'METER_READING', 'RETIRE', 'CORRECTION', 'CONFIRM')),
    part_id            TEXT REFERENCES parts (part_id),
    machine_id         TEXT REFERENCES machines (machine_id),
    actor_id           TEXT NOT NULL,            -- pseudonym: this row can never be erased
    occurred_at        TIMESTAMPTZ NOT NULL,     -- claimed by the device clock
    received_at        TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,  -- server clock
    corrects_event_id  UUID REFERENCES lifecycle_events (event_id),
    canonical_body     TEXT NOT NULL,

    -- One hash chain per device: offline devices cannot agree on a global order.
    UNIQUE (device_id, monotonic_seq),
    FOREIGN KEY (device_id, key_id) REFERENCES device_keys (device_id, key_id),
    CHECK (part_id IS NOT NULL OR machine_id IS NOT NULL),
    CHECK (event_type NOT IN ('INSTALL', 'REMOVE')
           OR (part_id IS NOT NULL AND machine_id IS NOT NULL)),
    -- A mistake is fixed by a new CORRECTION event that points at the old one.
    CHECK ((event_type = 'CORRECTION') = (corrects_event_id IS NOT NULL)),
    CHECK (corrects_event_id IS NULL OR corrects_event_id <> event_id)
);

CREATE INDEX lifecycle_events_part_idx ON lifecycle_events (part_id, occurred_at);
CREATE INDEX lifecycle_events_machine_idx ON lifecycle_events (machine_id, occurred_at);
CREATE INDEX lifecycle_events_corrects_idx ON lifecycle_events (corrects_event_id);


-- -------------------------------------------------------------- derived projection

-- A cache of the log. It can be dropped and rebuilt from lifecycle_events, and it is
-- not evidence of anything.
CREATE TABLE part_current_state (
    part_id             TEXT PRIMARY KEY REFERENCES parts (part_id),
    status              TEXT NOT NULL CHECK (status IN (
                            'IN_STOCK', 'INSTALLED', 'REMOVED', 'RETIRED')),
    machine_id          TEXT REFERENCES machines (machine_id),
    mount_position      TEXT,
    cumulative_hours    BIGINT NOT NULL DEFAULT 0 CHECK (cumulative_hours >= 0),
    rebuild_count       INTEGER NOT NULL DEFAULT 0 CHECK (rebuild_count >= 0),
    last_event_id       UUID REFERENCES lifecycle_events (event_id),
    through_ingest_seq  BIGINT NOT NULL DEFAULT 0,  -- log position this row reflects
    CHECK ((status = 'INSTALLED') = (machine_id IS NOT NULL))
);

-- Deliberately not UNIQUE. When two devices sync late, a new part's INSTALL can arrive
-- before the old part's REMOVE. That conflict should be reported, not refused.
CREATE INDEX part_current_state_position_idx
    ON part_current_state (machine_id, mount_position);


-- ---------------------------------------------------------------------- anchoring

-- Each batch covers a contiguous ingest_seq range, and its Merkle leaves are the
-- event_hash values in that order. The range replaces a batch_id column on the log
-- (which would need an UPDATE), and leaf_count exposes rows deleted later on.
-- parts_root covers the part index: one hash per part over all events that name it.
CREATE TABLE anchor_batches (
    batch_id          BIGINT PRIMARY KEY,
    first_ingest_seq  BIGINT NOT NULL UNIQUE REFERENCES lifecycle_events (ingest_seq),
    last_ingest_seq   BIGINT NOT NULL UNIQUE REFERENCES lifecycle_events (ingest_seq),
    leaf_count        BIGINT NOT NULL CHECK (leaf_count >= 1),
    merkle_root       TEXT NOT NULL CHECK (length(merkle_root) = 64),
    parts_root        TEXT NOT NULL CHECK (length(parts_root) = 64),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    ledger_name       TEXT,
    ledger_tx_ref     TEXT,
    anchored_at       TIMESTAMPTZ,   -- all three stay NULL until the ledger confirms
    CHECK (leaf_count = last_ingest_seq - first_ingest_seq + 1),
    CHECK ((ledger_tx_ref IS NULL) = (anchored_at IS NULL)),
    CHECK ((ledger_tx_ref IS NULL) = (ledger_name IS NULL))
);


-- @postgres-only ------------------------------------------------------------------
-- SQLite loaders stop reading here and install their own append-only triggers.

-- These guards stop application bugs and ordinary roles. A superuser can disable
-- them, which is why the hash chain and the external anchor exist.
CREATE FUNCTION reject_log_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'lifecycle_events is append-only: record a CORRECTION event instead';
END;
$$;

CREATE TRIGGER lifecycle_events_no_update_delete
    BEFORE UPDATE OR DELETE ON lifecycle_events
    FOR EACH ROW EXECUTE FUNCTION reject_log_mutation();

CREATE TRIGGER lifecycle_events_no_truncate
    BEFORE TRUNCATE ON lifecycle_events
    FOR EACH STATEMENT EXECUTE FUNCTION reject_log_mutation();

-- Refuse rows whose indexed copies disagree with the signed text. IS NOT DISTINCT
-- FROM is needed throughout: with "=", a field missing from the body would give NULL,
-- and a CHECK that evaluates to NULL passes.
ALTER TABLE lifecycle_events ADD CONSTRAINT lifecycle_events_match_signed_body CHECK (
    (canonical_body::jsonb ->> 'event_id')::uuid IS NOT DISTINCT FROM event_id
    AND canonical_body::jsonb ->> 'device_id' IS NOT DISTINCT FROM device_id
    AND canonical_body::jsonb ->> 'key_id' IS NOT DISTINCT FROM key_id
    AND (canonical_body::jsonb ->> 'monotonic_seq')::bigint
        IS NOT DISTINCT FROM monotonic_seq
    AND canonical_body::jsonb ->> 'prev_hash' IS NOT DISTINCT FROM prev_hash
    AND canonical_body::jsonb ->> 'event_type' IS NOT DISTINCT FROM event_type
    AND canonical_body::jsonb ->> 'actor_id' IS NOT DISTINCT FROM actor_id
    AND (canonical_body::jsonb ->> 'occurred_at')::timestamptz
        IS NOT DISTINCT FROM occurred_at
    AND canonical_body::jsonb ->> 'part_id' IS NOT DISTINCT FROM part_id
    AND canonical_body::jsonb ->> 'machine_id' IS NOT DISTINCT FROM machine_id
    AND (canonical_body::jsonb ->> 'corrects_event_id')::uuid
        IS NOT DISTINCT FROM corrects_event_id
);
