#!/usr/bin/env bash
# Use a dedicated read-only account. Client arguments select the target explicitly.
set -euo pipefail
usage() {
  echo "Usage: $0 mysql|mysql-after|mysql-rollback|clickhouse [client options including database]" >&2
  exit 2
}
[[ $# -gt 1 ]] || usage
report() {
  awk -F '\t' '{print; if ($1 == "BLOCK") failed=1; if ($1 == "OK") seen=1}
                END {exit failed || !seen}'
}
case "${1:-}" in
  mysql-rollback)
    # A 0.27 server cannot consume a guarded snapshot or an interaction
    # follow-up. Include stopped instances and completed follow-ups.
    shift
    mysql "$@" --batch --skip-column-names <<'SQL' | report
SET SESSION lock_wait_timeout=5, MAX_EXECUTION_TIME=30000;
START TRANSACTION READ ONLY;
SELECT IF(COUNT(*)=0,'OK','BLOCK'),'guarded_instances',COUNT(*) FROM pot_instances
  WHERE deleted_at IS NULL AND (JSON_UNQUOTE(config->'$.ai_chat')='true' OR JSON_UNQUOTE(config->'$.ai_terminal')='true');
SELECT IF(COUNT(*)=0,'OK','BLOCK'),'interaction_followups',COUNT(*) FROM operation_followups
  WHERE deleted_at IS NULL AND topic='interaction';
SELECT IF(COUNT(*)=0,'OK','BLOCK'),'unconfirmed_snapshots',COUNT(*) FROM nodes
  WHERE deleted_at IS NULL AND (pot_sync_status<>'synced' OR pot_applied_revision<>pot_revision OR pot_revision=0);
ROLLBACK;
SQL
    ;;
  mysql|mysql-after)
    require_new=0
    if [[ "$1" == mysql-after ]]; then require_new=1; fi
    shift
    mysql "$@" --batch --skip-column-names --init-command="SET @require_new=$require_new" <<'SQL' | report
SET SESSION lock_wait_timeout=5, MAX_EXECUTION_TIME=30000;
START TRANSACTION READ ONLY;
SELECT 'INFO','mysql',VERSION(),DATABASE();
SELECT 'INFO','events_estimated_rows_data_bytes_index_bytes',table_rows,data_length,index_length
  FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='events';
SELECT IF((@require_new=0 AND COUNT(*)=0) OR (COUNT(*)=2 AND SUM(
    ((seq_in_index=1 AND column_name='ts') OR (seq_in_index=2 AND column_name='event_id'))
    AND sub_part IS NULL AND index_type='BTREE' AND is_visible='YES' AND collation='A' AND non_unique=1
  )=2),'OK','BLOCK'),'idx_event_time',COALESCE(GROUP_CONCAT(column_name ORDER BY seq_in_index),'to_create')
  FROM information_schema.statistics
  WHERE table_schema=DATABASE() AND table_name='events' AND index_name='idx_event_time';
SELECT IF(COUNT(*)=7 OR (@require_new=0 AND COUNT(*)=0),'OK','BLOCK'),'node_upgrade_columns',COUNT(*)
  FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='nodes'
    AND column_name IN ('pot_revision','pot_applied_revision','pot_sync_status','pot_sync_error',
                        'pot_synced_at','detection_rule_digest','health_observation');
SELECT IF(COUNT(*)=2 OR (@require_new=0 AND COUNT(*)=0),'OK','BLOCK'),'task_confirmation_columns',COUNT(*)
  FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='upgrade_tasks'
    AND column_name IN ('confirmed_pot_revision','confirmed_rule_digest');
SELECT IF(COUNT(*)=2 OR (@require_new=0 AND COUNT(*)=0),'OK','BLOCK'),'canary_challenge_columns',COUNT(*)
  FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='canary_breadcrumbs'
    AND column_name IN ('mysql_native_hash','nt_hash');
SELECT IF(@require_new=0 OR COUNT(*)=6,'OK','BLOCK'),'operations_tables',COUNT(*)
  FROM information_schema.tables WHERE table_schema=DATABASE() AND table_type='BASE TABLE'
    AND table_name IN ('operation_followups','coverage_scopes','incidents','incident_alerts','asset_markers','asset_marker_hits');
SELECT IF(@require_new=0 OR COUNT(*)=10,'OK','BLOCK'),'v033_new_tables',COUNT(*)
  FROM information_schema.tables WHERE table_schema=DATABASE() AND table_type='BASE TABLE'
    AND table_name IN ('attack_episodes','attacker_dossiers','web_bundles','response_leases','action_proposals','delegation_tokens','server_instances','server_leases','server_command_outboxes','console_broadcast_logs');
SELECT IF(COUNT(*)=1,'OK','BLOCK'),'sense_cidr_columns',COUNT(*)
  FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='node_sense_configs'
    AND column_name IN ('ignored_cidrs','ignored_c_id_rs');
SELECT 'INFO','nodes_instances_alerts',(SELECT COUNT(*) FROM nodes),
  (SELECT COUNT(*) FROM pot_instances),(SELECT COUNT(*) FROM alerts);
WITH settings AS (
  SELECT JSON_EXTRACT(config,'$.ai_defense') AS v, JSON_TYPE(config) AS kind FROM pot_instances
)
SELECT IF(COUNT(IF(kind<>'OBJECT' OR JSON_TYPE(v)<>'BOOLEAN',1,NULL))=0,'OK','BLOCK'),
  'ai_defense_absent_false_true',COUNT(*)-COUNT(v),
  COUNT(IF(JSON_TYPE(v)='BOOLEAN' AND JSON_UNQUOTE(v)='false',1,NULL)),
  COUNT(IF(JSON_TYPE(v)='BOOLEAN' AND JSON_UNQUOTE(v)='true',1,NULL)) FROM settings;
WITH flags AS (
  SELECT service_code, config->'$.ai_defense' AS defense, config->'$.ai_interaction' AS web,
         config->'$.ai_chat' AS chat, config->'$.ai_terminal' AS term
  FROM pot_instances WHERE deleted_at IS NULL
)
SELECT IF(COUNT(*)=0,'OK','BLOCK'),'invalid_interaction_settings',COUNT(*) FROM flags
  WHERE JSON_TYPE(web)<>'BOOLEAN' OR JSON_TYPE(chat)<>'BOOLEAN' OR JSON_TYPE(term)<>'BOOLEAN'
     OR (JSON_UNQUOTE(web)='true' AND (COALESCE(JSON_UNQUOTE(defense),'')<>'true' OR service_code NOT IN ('http','https')))
     OR (JSON_UNQUOTE(chat)='true' AND COALESCE(JSON_UNQUOTE(web),'')<>'true')
     OR (JSON_UNQUOTE(term)='true' AND (service_code NOT IN ('ssh','telnet') OR JSON_UNQUOTE(defense)='true'));
-- A textual match can be a YAML comment or page content. Report only the
-- count for operator review, never the template content itself.
SELECT 'INFO','review_reserved_event_templates',COUNT(*) FROM pot_templates
  WHERE deleted_at IS NULL AND REGEXP_LIKE(yaml,'event_type["'']?[[:space:]]*:[[:space:]]*["'']?(web[.]ai_(chat|interaction|defense)|terminal[.]ai_interaction)([^[:alnum:]_.-]|$)','c');
SELECT IF(COUNT(*)=0,'OK','BLOCK'),'invalid_events',COUNT(*) FROM events
  WHERE COALESCE(TRIM(event_id),'')='' OR COALESCE(TRIM(node_id),'')='' OR COALESCE(TRIM(event_type),'')=''
    OR ts IS NULL OR created_at IS NULL OR YEAR(ts)=0 OR YEAR(created_at)=0
    OR src_port NOT BETWEEN 0 AND 65535 OR dst_port NOT BETWEEN 0 AND 65535;
SELECT IF(COUNT(*)=0,'OK','BLOCK'),'invalid_checkpoints',COUNT(*) FROM event_migration_checkpoints c
  WHERE c.name='legacy-mysql-events-to-clickhouse-v1' AND (
    c.status<>'completed' OR c.completed_at IS NULL OR COALESCE(c.last_error,'')<>'' OR
    (c.last_created_at IS NULL)<>(COALESCE(c.last_event_id,'')='') OR
    (c.last_created_at IS NOT NULL AND NOT EXISTS (SELECT 1 FROM events e
      WHERE e.event_id=c.last_event_id AND e.created_at=c.last_created_at)) OR
    c.migrated_events<>(SELECT COUNT(*) FROM events e
      WHERE (e.created_at,e.event_id)<=(c.last_created_at,c.last_event_id)));
ROLLBACK;
SQL
    ;;
  clickhouse)
    shift
    clickhouse-client "$@" --readonly=1 --max_execution_time=30 --multiquery --format TSV <<'SQL' | report
SELECT 'INFO','clickhouse',version(),currentDatabase();
SELECT if(uniqExact(version)=3,'OK','BLOCK'),'required_migrations',uniqExact(version)
  FROM schema_migrations FINAL WHERE version IN (1,2,3);
SELECT if(count()=3,'OK','BLOCK'),'expected_engines',count() FROM system.tables
  WHERE database=currentDatabase() AND (name,engine) IN (
    ('schema_migrations','ReplacingMergeTree'),('security_events','ReplacingMergeTree'),
    ('security_events_daily_mv','MaterializedView'));
SELECT 'INFO','physical_rows_bytes',total_rows,total_bytes FROM system.tables
  WHERE database=currentDatabase() AND name='security_events';
SELECT event_id,node_id,pot_id,decoy_id,service,event_type,event_time,ingested_at,
  src_ip,src_port,dst_ip,dst_port,geo,asn,raw_packet,payload,tags,detections,
  agent_rule_revision,server_rule_revision,session_id,has_credential,credential_username,
  credential_password,credential_auth_response,credential_mechanism,record_version,
  network_domain_id,ingress_mode,client_fp,stack_hint,canary_breadcrumb_id,
  artifact_sha256,episode_id
  FROM security_events LIMIT 0;
SELECT day,event_ids FROM security_events_daily_mv LIMIT 0;
SQL
    ;;
  *) usage ;;
esac
