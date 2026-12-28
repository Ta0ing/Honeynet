-- Honeynet correlation extraction columns and lightweight skip indexes (v0.33+/v0.34).
-- Additive migration preserving ReplacingMergeTree(record_version) semantics.
ALTER TABLE security_events
    ADD COLUMN IF NOT EXISTS network_domain_id LowCardinality(String) DEFAULT '',
    ADD COLUMN IF NOT EXISTS ingress_mode LowCardinality(String) DEFAULT 'direct',
    ADD COLUMN IF NOT EXISTS client_fp String DEFAULT '',
    ADD COLUMN IF NOT EXISTS stack_hint String DEFAULT '',
    ADD COLUMN IF NOT EXISTS canary_breadcrumb_id String DEFAULT '',
    ADD COLUMN IF NOT EXISTS artifact_sha256 String DEFAULT '',
    ADD COLUMN IF NOT EXISTS episode_id String DEFAULT '';

ALTER TABLE security_events
    ADD INDEX IF NOT EXISTS idx_network_domain_id network_domain_id TYPE set(64) GRANULARITY 4,
    ADD INDEX IF NOT EXISTS idx_ingress_mode ingress_mode TYPE set(64) GRANULARITY 4,
    ADD INDEX IF NOT EXISTS idx_client_fp client_fp TYPE ngrambf_v1(4, 256, 2, 0) GRANULARITY 4,
    ADD INDEX IF NOT EXISTS idx_canary_breadcrumb_id canary_breadcrumb_id TYPE bloom_filter(0.001) GRANULARITY 4,
    ADD INDEX IF NOT EXISTS idx_artifact_sha256 artifact_sha256 TYPE bloom_filter(0.001) GRANULARITY 4,
    ADD INDEX IF NOT EXISTS idx_episode_id episode_id TYPE bloom_filter(0.001) GRANULARITY 4;
