# ClickHouse migrations

These migrations create Honeynet's analytical security-event store. They do
not replace or mutate the MySQL business database.

Apply files in lexical order with a least-privilege migration account, for
example:

```sh
clickhouse-client --database honeynet_analytics --multiquery < migrations/clickhouse/001_security_events.sql
clickhouse-client --database honeynet_analytics --multiquery < migrations/clickhouse/002_event_rollups.sql
clickhouse-client --database honeynet_analytics --multiquery < migrations/clickhouse/003_correlation_columns.sql
```

`003_correlation_columns.sql` (required for `minimumSchemaVersion = 3`) is an
additive migration on `security_events` that preserves
`ReplacingMergeTree(record_version)` semantics. It adds correlation columns
(`network_domain_id`, `ingress_mode`, `client_fp`, `stack_hint`,
`canary_breadcrumb_id`, `artifact_sha256`, `episode_id`) and matching skip
indexes (`idx_network_domain_id`, `idx_ingress_mode`, `idx_client_fp`,
`idx_canary_breadcrumb_id`, `idx_artifact_sha256`, `idx_episode_id`) to enable
filter pushdown and single-pass `AggregateSourceActivity` queries.

The application writer needs `INSERT` on `security_events`; query users need
`SELECT`. The table uses both deterministic insert deduplication tokens and
`ReplacingMergeTree(record_version)`. Initial query methods use `FINAL`, so
retries are invisible before background merges complete. The HTTP ingestion layer must not acknowledge an Agent
event until `InsertEvents` succeeds or a durable Server-side WAL has accepted
the event.
