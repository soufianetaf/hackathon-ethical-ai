-- Les maillons historiques restent sans empreinte d'archive, car ils n'ont jamais été archivés.
ALTER TABLE custody ADD COLUMN archive_sha256 text, ADD COLUMN manifest_sha256 text;

CREATE TABLE batch_outbox (
    seq bigint PRIMARY KEY REFERENCES custody(seq),
    batch_id uuid NOT NULL UNIQUE,
    accepted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    subjects text[] NOT NULL,
    rows_copy bytea,
    object bytea NOT NULL,
    manifest bytea NOT NULL
);
ALTER TABLE batch_outbox ALTER COLUMN rows_copy SET STORAGE EXTERNAL,
    ALTER COLUMN object SET STORAGE EXTERNAL, ALTER COLUMN manifest SET STORAGE EXTERNAL;
CREATE INDEX projection_due ON batch_outbox(seq) WHERE rows_copy IS NOT NULL;

-- Une panne n'immobilise que les copies de ce nœud. Un bail expiré est repris après redémarrage.
CREATE TABLE replica_jobs (
    seq bigint REFERENCES batch_outbox(seq),
    node text CHECK (node IN ('n1','n2','n3')),
    attempts integer NOT NULL DEFAULT 0,
    due_at timestamptz NOT NULL DEFAULT now() + interval '0.5 seconds', -- le temps de voir si une forte charge commence
    PRIMARY KEY (seq, node)
);
CREATE INDEX replica_due ON replica_jobs(node, due_at, seq);
