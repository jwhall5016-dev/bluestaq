CREATE TABLE IF NOT EXISTS audit_event (
    tenant_id TEXT NOT NULL,
    reporting_sub TEXT NOT NULL,
    event_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('ACCESS', 'INGEST')),
    service_name TEXT NOT NULL,
    user_id TEXT NOT NULL,
    dataset_id TEXT NOT NULL,
    provider_id TEXT,
    occurred_at NUMERIC(26, 9) NOT NULL,
    record_count NUMERIC NOT NULL CHECK (record_count >= 0 AND record_count = trunc(record_count)),
    PRIMARY KEY (tenant_id, reporting_sub, event_id),
    CHECK (kind <> 'INGEST' OR provider_id IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS audit_event_occurrence_idx
    ON audit_event (tenant_id, kind, occurred_at);
