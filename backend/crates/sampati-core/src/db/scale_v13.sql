-- Schema v13 (issue #145): search indexes, worker queue indexes and
-- webhook recording only when somebody subscribes. v11 is the finding
-- remediation workflow (issue #143) and v12 the plugin integrity hash
-- (issue #147), which reached Development first.
--
-- Search: standalone FTS5 trigram tables mirror the fields each list
-- endpoint searches, so a substring search is an index lookup instead
-- of a LIKE '%term%' scan over the whole table. Trigram matching keeps
-- the old substring semantics (including punctuation) for terms of
-- three or more characters; shorter terms keep the LIKE path in code.
-- The rowid of an FTS row is the rowid of the source row. Triggers
-- keep the mirrors in sync; the backfill at the end of each section
-- rebuilds the mirror from the source table, which also makes this
-- script safe to re-run.

CREATE VIRTUAL TABLE IF NOT EXISTS controls_fts USING fts5(
    control_id, title, description, category, framework, requires, citations,
    tokenize = 'trigram'
);
DROP TRIGGER IF EXISTS trg_controls_fts_insert;
CREATE TRIGGER trg_controls_fts_insert AFTER INSERT ON controls BEGIN
    INSERT INTO controls_fts(rowid, control_id, title, description, category, framework, requires, citations)
    VALUES (NEW.rowid,
        REPLACE(REPLACE(NEW.control_id, '_', ' '), '-', ' '),
        REPLACE(REPLACE(NEW.title, '_', ' '), '-', ' '),
        REPLACE(REPLACE(NEW.description, '_', ' '), '-', ' '),
        REPLACE(REPLACE(NEW.category, '_', ' '), '-', ' '),
        REPLACE(REPLACE(NEW.framework, '_', ' '), '-', ' '),
        REPLACE(REPLACE(NEW.requires, '_', ' '), '-', ' '),
        REPLACE(REPLACE(NEW.citations, '_', ' '), '-', ' '));
END;
DROP TRIGGER IF EXISTS trg_controls_fts_update;
CREATE TRIGGER trg_controls_fts_update AFTER UPDATE ON controls
WHEN OLD.control_id IS NOT NEW.control_id OR OLD.title IS NOT NEW.title
  OR OLD.description IS NOT NEW.description OR OLD.category IS NOT NEW.category
  OR OLD.framework IS NOT NEW.framework OR OLD.requires IS NOT NEW.requires
  OR OLD.citations IS NOT NEW.citations
BEGIN
    DELETE FROM controls_fts WHERE rowid = OLD.rowid;
    INSERT INTO controls_fts(rowid, control_id, title, description, category, framework, requires, citations)
    VALUES (NEW.rowid,
        REPLACE(REPLACE(NEW.control_id, '_', ' '), '-', ' '),
        REPLACE(REPLACE(NEW.title, '_', ' '), '-', ' '),
        REPLACE(REPLACE(NEW.description, '_', ' '), '-', ' '),
        REPLACE(REPLACE(NEW.category, '_', ' '), '-', ' '),
        REPLACE(REPLACE(NEW.framework, '_', ' '), '-', ' '),
        REPLACE(REPLACE(NEW.requires, '_', ' '), '-', ' '),
        REPLACE(REPLACE(NEW.citations, '_', ' '), '-', ' '));
END;
DROP TRIGGER IF EXISTS trg_controls_fts_delete;
CREATE TRIGGER trg_controls_fts_delete AFTER DELETE ON controls BEGIN
    DELETE FROM controls_fts WHERE rowid = OLD.rowid;
END;
DELETE FROM controls_fts;
INSERT INTO controls_fts(rowid, control_id, title, description, category, framework, requires, citations)
SELECT rowid,
    REPLACE(REPLACE(control_id, '_', ' '), '-', ' '),
    REPLACE(REPLACE(title, '_', ' '), '-', ' '),
    REPLACE(REPLACE(description, '_', ' '), '-', ' '),
    REPLACE(REPLACE(category, '_', ' '), '-', ' '),
    REPLACE(REPLACE(framework, '_', ' '), '-', ' '),
    REPLACE(REPLACE(requires, '_', ' '), '-', ' '),
    REPLACE(REPLACE(citations, '_', ' '), '-', ' ')
FROM controls;

CREATE VIRTUAL TABLE IF NOT EXISTS evidence_fts USING fts5(
    evidence_type, resource_id, resource_name, source_plugin_id,
    tokenize = 'trigram'
);
DROP TRIGGER IF EXISTS trg_evidence_fts_insert;
CREATE TRIGGER trg_evidence_fts_insert AFTER INSERT ON evidence BEGIN
    INSERT INTO evidence_fts(rowid, evidence_type, resource_id, resource_name, source_plugin_id)
    VALUES (NEW.rowid, NEW.evidence_type, NEW.resource_id, NEW.resource_name, NEW.source_plugin_id);
END;
DROP TRIGGER IF EXISTS trg_evidence_fts_delete;
CREATE TRIGGER trg_evidence_fts_delete AFTER DELETE ON evidence BEGIN
    DELETE FROM evidence_fts WHERE rowid = OLD.rowid;
END;
DELETE FROM evidence_fts;
INSERT INTO evidence_fts(rowid, evidence_type, resource_id, resource_name, source_plugin_id)
SELECT rowid, evidence_type, resource_id, resource_name, source_plugin_id FROM evidence;

CREATE VIRTUAL TABLE IF NOT EXISTS manual_evidence_fts USING fts5(
    title, control_id, document_ref, summary,
    tokenize = 'trigram'
);
DROP TRIGGER IF EXISTS trg_manual_evidence_fts_insert;
CREATE TRIGGER trg_manual_evidence_fts_insert AFTER INSERT ON manual_evidence_uploads BEGIN
    INSERT INTO manual_evidence_fts(rowid, title, control_id, document_ref, summary)
    VALUES (NEW.rowid, NEW.title, NEW.control_id, NEW.document_ref, NEW.summary);
END;
DROP TRIGGER IF EXISTS trg_manual_evidence_fts_update;
CREATE TRIGGER trg_manual_evidence_fts_update AFTER UPDATE ON manual_evidence_uploads
WHEN OLD.title IS NOT NEW.title OR OLD.control_id IS NOT NEW.control_id
  OR OLD.document_ref IS NOT NEW.document_ref OR OLD.summary IS NOT NEW.summary
BEGIN
    DELETE FROM manual_evidence_fts WHERE rowid = OLD.rowid;
    INSERT INTO manual_evidence_fts(rowid, title, control_id, document_ref, summary)
    VALUES (NEW.rowid, NEW.title, NEW.control_id, NEW.document_ref, NEW.summary);
END;
DROP TRIGGER IF EXISTS trg_manual_evidence_fts_delete;
CREATE TRIGGER trg_manual_evidence_fts_delete AFTER DELETE ON manual_evidence_uploads BEGIN
    DELETE FROM manual_evidence_fts WHERE rowid = OLD.rowid;
END;
DELETE FROM manual_evidence_fts;
INSERT INTO manual_evidence_fts(rowid, title, control_id, document_ref, summary)
SELECT rowid, title, control_id, document_ref, summary FROM manual_evidence_uploads;

CREATE VIRTUAL TABLE IF NOT EXISTS findings_fts USING fts5(
    control_id, control_title, resource_id, reason, framework,
    tokenize = 'trigram'
);
DROP TRIGGER IF EXISTS trg_findings_fts_insert;
CREATE TRIGGER trg_findings_fts_insert AFTER INSERT ON findings BEGIN
    INSERT INTO findings_fts(rowid, control_id, control_title, resource_id, reason, framework)
    VALUES (NEW.rowid, NEW.control_id, NEW.control_title, NEW.resource_id, NEW.reason, NEW.framework);
END;
DROP TRIGGER IF EXISTS trg_findings_fts_update;
CREATE TRIGGER trg_findings_fts_update AFTER UPDATE ON findings
WHEN OLD.control_id IS NOT NEW.control_id OR OLD.control_title IS NOT NEW.control_title
  OR OLD.resource_id IS NOT NEW.resource_id OR OLD.reason IS NOT NEW.reason
  OR OLD.framework IS NOT NEW.framework
BEGIN
    DELETE FROM findings_fts WHERE rowid = OLD.rowid;
    INSERT INTO findings_fts(rowid, control_id, control_title, resource_id, reason, framework)
    VALUES (NEW.rowid, NEW.control_id, NEW.control_title, NEW.resource_id, NEW.reason, NEW.framework);
END;
DROP TRIGGER IF EXISTS trg_findings_fts_delete;
CREATE TRIGGER trg_findings_fts_delete AFTER DELETE ON findings BEGIN
    DELETE FROM findings_fts WHERE rowid = OLD.rowid;
END;
DELETE FROM findings_fts;
INSERT INTO findings_fts(rowid, control_id, control_title, resource_id, reason, framework)
SELECT rowid, control_id, control_title, resource_id, reason, framework FROM findings;

-- Worker queue: due-job claim, stuck-job recovery and retention.
CREATE INDEX IF NOT EXISTS ix_manual_evidence_tenant_common_latest
    ON manual_evidence_uploads(org_id, entity_id, common_control_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS ix_job_runs_due ON job_runs(status, next_attempt_at, created_at);
CREATE INDEX IF NOT EXISTS ix_job_runs_running_heartbeat ON job_runs(status, heartbeat_at);
CREATE INDEX IF NOT EXISTS ix_job_runs_finished ON job_runs(status, finished_at);
CREATE INDEX IF NOT EXISTS ix_plugin_instances_scheduled ON plugin_instances(enabled, schedule_cron);
CREATE INDEX IF NOT EXISTS ix_controls_category ON controls(category);
CREATE INDEX IF NOT EXISTS ix_controls_severity ON controls(severity);
CREATE INDEX IF NOT EXISTS ix_cc_findings_tenant_control_status
    ON common_control_findings(org_id, entity_id, common_control_id, status);
CREATE INDEX IF NOT EXISTS ix_webhook_events_created ON webhook_events(created_at);
CREATE INDEX IF NOT EXISTS ix_webhook_events_tenant_created
    ON webhook_events(org_id, entity_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS ix_webhook_deliveries_subscription
    ON webhook_deliveries(subscription_id, event_id);

-- Webhook events are only recorded when an enabled subscription for
-- that tenant actually wants the event type (#145). Before this, every
-- evidence record, finding and posture change wrote an event row even
-- on instances with no webhook subscribers at all, so the table grew
-- with collection history and nobody ever read it. The fan-out trigger
-- on webhook_events is unchanged.
DROP TRIGGER IF EXISTS trg_webhook_evidence;
CREATE TRIGGER trg_webhook_evidence AFTER INSERT ON evidence
WHEN EXISTS (
    SELECT 1 FROM webhook_subscriptions AS s
    WHERE s.org_id = NEW.org_id AND s.entity_id = NEW.entity_id AND s.enabled = 1
      AND EXISTS (SELECT 1 FROM json_each(s.events_json) WHERE value = 'evidence.collected')
)
BEGIN
    INSERT INTO webhook_events (id, org_id, entity_id, event_type, payload_json, created_at)
    SELECT x.id, NEW.org_id, NEW.entity_id, 'evidence.collected',
        json_object('id', x.id, 'type', 'evidence.collected', 'created_at', NEW.created_at, 'data', json_object('evidence_id', NEW.id, 'evidence_type', NEW.evidence_type, 'collection_status', NEW.collection_status, 'collected_at', NEW.collected_at)), NEW.created_at
    FROM (SELECT lower(hex(randomblob(16))) AS id) AS x;
END;

DROP TRIGGER IF EXISTS trg_webhook_finding;
CREATE TRIGGER trg_webhook_finding AFTER INSERT ON findings
WHEN EXISTS (
    SELECT 1 FROM webhook_subscriptions AS s
    WHERE s.org_id = NEW.org_id AND s.entity_id = NEW.entity_id AND s.enabled = 1
      AND EXISTS (SELECT 1 FROM json_each(s.events_json) WHERE value = 'finding.created')
)
BEGIN
    INSERT INTO webhook_events (id, org_id, entity_id, event_type, payload_json, created_at)
    SELECT x.id, NEW.org_id, NEW.entity_id, 'finding.created',
        json_object('id', x.id, 'type', 'finding.created', 'created_at', NEW.created_at, 'data', json_object('finding_id', NEW.id, 'framework', NEW.framework, 'control_id', NEW.control_id, 'status', NEW.status, 'severity', NEW.severity)), NEW.created_at
    FROM (SELECT lower(hex(randomblob(16))) AS id) AS x;
END;

DROP TRIGGER IF EXISTS trg_webhook_posture_insert;
CREATE TRIGGER trg_webhook_posture_insert AFTER INSERT ON posture_snapshots
WHEN EXISTS (
    SELECT 1 FROM webhook_subscriptions AS s
    WHERE s.org_id = NEW.org_id AND s.entity_id = NEW.entity_id AND s.enabled = 1
      AND EXISTS (SELECT 1 FROM json_each(s.events_json) WHERE value = 'posture.changed')
)
AND COALESCE((SELECT json_array(control_count, pass_count, fail_count, partial_count, unknown_count)
    FROM posture_snapshots WHERE org_id = NEW.org_id AND entity_id = NEW.entity_id
      AND framework = NEW.framework AND framework_version = NEW.framework_version
      AND snapshot_date < NEW.snapshot_date ORDER BY snapshot_date DESC LIMIT 1), '')
    != json_array(NEW.control_count, NEW.pass_count, NEW.fail_count, NEW.partial_count, NEW.unknown_count)
BEGIN
    INSERT INTO webhook_events (id, org_id, entity_id, event_type, payload_json, created_at)
    SELECT x.id, NEW.org_id, NEW.entity_id, 'posture.changed',
        json_object('id', x.id, 'type', 'posture.changed', 'created_at', NEW.recorded_at, 'data', json_object('framework', NEW.framework, 'framework_version', NEW.framework_version, 'control_count', NEW.control_count, 'pass_count', NEW.pass_count, 'fail_count', NEW.fail_count, 'partial_count', NEW.partial_count, 'unknown_count', NEW.unknown_count, 'posture_score', NEW.posture_score)), NEW.recorded_at
    FROM (SELECT lower(hex(randomblob(16))) AS id) AS x;
END;

DROP TRIGGER IF EXISTS trg_webhook_posture_update;
CREATE TRIGGER trg_webhook_posture_update AFTER UPDATE ON posture_snapshots
WHEN EXISTS (
    SELECT 1 FROM webhook_subscriptions AS s
    WHERE s.org_id = NEW.org_id AND s.entity_id = NEW.entity_id AND s.enabled = 1
      AND EXISTS (SELECT 1 FROM json_each(s.events_json) WHERE value = 'posture.changed')
)
AND (OLD.control_count != NEW.control_count OR OLD.pass_count != NEW.pass_count
  OR OLD.fail_count != NEW.fail_count OR OLD.partial_count != NEW.partial_count
  OR OLD.unknown_count != NEW.unknown_count)
BEGIN
    INSERT INTO webhook_events (id, org_id, entity_id, event_type, payload_json, created_at)
    SELECT x.id, NEW.org_id, NEW.entity_id, 'posture.changed',
        json_object('id', x.id, 'type', 'posture.changed', 'created_at', NEW.recorded_at, 'data', json_object('framework', NEW.framework, 'framework_version', NEW.framework_version, 'control_count', NEW.control_count, 'pass_count', NEW.pass_count, 'fail_count', NEW.fail_count, 'partial_count', NEW.partial_count, 'unknown_count', NEW.unknown_count, 'posture_score', NEW.posture_score)), NEW.recorded_at
    FROM (SELECT lower(hex(randomblob(16))) AS id) AS x;
END;

DROP TRIGGER IF EXISTS trg_webhook_posture_delete;
CREATE TRIGGER trg_webhook_posture_delete AFTER DELETE ON posture_snapshots
WHEN EXISTS (
    SELECT 1 FROM webhook_subscriptions AS s
    WHERE s.org_id = OLD.org_id AND s.entity_id = OLD.entity_id AND s.enabled = 1
      AND EXISTS (SELECT 1 FROM json_each(s.events_json) WHERE value = 'posture.changed')
)
BEGIN
    INSERT INTO webhook_events (id, org_id, entity_id, event_type, payload_json, created_at)
    SELECT x.id, OLD.org_id, OLD.entity_id, 'posture.changed',
        json_object('id', x.id, 'type', 'posture.changed', 'created_at', x.at,
            'data', json_object('framework', OLD.framework,
                'framework_version', OLD.framework_version, 'removed', 1)), x.at
    FROM (SELECT lower(hex(randomblob(16))) AS id,
        strftime('%Y-%m-%dT%H:%M:%fZ', 'now') AS at) AS x;
END;
