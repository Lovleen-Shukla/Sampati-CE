CREATE TABLE api_keys (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    entity_id TEXT NOT NULL REFERENCES entities(id),
    name TEXT NOT NULL,
    secret_digest BLOB NOT NULL,
    scopes_json TEXT NOT NULL,
    expires_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL
);
CREATE INDEX ix_api_keys_tenant ON api_keys(org_id, entity_id, created_at);

CREATE TABLE webhook_subscriptions (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    entity_id TEXT NOT NULL REFERENCES entities(id),
    destination_url TEXT NOT NULL,
    secret_id TEXT NOT NULL REFERENCES encrypted_secrets(id),
    events_json TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    created_at TEXT NOT NULL
);
CREATE INDEX ix_webhook_subscriptions_tenant ON webhook_subscriptions(org_id, entity_id, enabled);

CREATE TABLE webhook_events (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    entity_id TEXT NOT NULL REFERENCES entities(id),
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TRIGGER trg_webhook_event_no_update BEFORE UPDATE ON webhook_events
BEGIN
    SELECT RAISE(ABORT, 'webhook event payload is immutable');
END;

CREATE TABLE webhook_deliveries (
    id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL REFERENCES webhook_events(id),
    subscription_id TEXT NOT NULL REFERENCES webhook_subscriptions(id),
    status TEXT NOT NULL CHECK(status IN ('pending', 'leased', 'succeeded', 'failed', 'disabled')),
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT NOT NULL,
    lease_token TEXT,
    lease_until TEXT,
    finished_at TEXT,
    UNIQUE(event_id, subscription_id)
);
CREATE INDEX ix_webhook_deliveries_due ON webhook_deliveries(status, next_attempt_at, lease_until);

CREATE TABLE webhook_attempts (
    id TEXT PRIMARY KEY,
    delivery_id TEXT NOT NULL REFERENCES webhook_deliveries(id),
    attempt_number INTEGER NOT NULL,
    attempted_at TEXT NOT NULL,
    http_status INTEGER,
    outcome TEXT NOT NULL,
    UNIQUE(delivery_id, attempt_number)
);
CREATE INDEX ix_webhook_attempts_delivery ON webhook_attempts(delivery_id, attempt_number);

CREATE TRIGGER trg_webhook_event_fanout AFTER INSERT ON webhook_events
BEGIN
    INSERT INTO webhook_deliveries (id, event_id, subscription_id, status, next_attempt_at)
    SELECT lower(hex(randomblob(16))), NEW.id, s.id, 'pending', NEW.created_at
    FROM webhook_subscriptions AS s
    WHERE s.org_id = NEW.org_id AND s.entity_id = NEW.entity_id AND s.enabled = 1
      AND EXISTS (SELECT 1 FROM json_each(s.events_json) WHERE value = NEW.event_type);
END;

CREATE TRIGGER trg_webhook_evidence AFTER INSERT ON evidence
BEGIN
    INSERT INTO webhook_events (id, org_id, entity_id, event_type, payload_json, created_at)
    SELECT x.id, NEW.org_id, NEW.entity_id, 'evidence.collected',
        json_object('id', x.id, 'type', 'evidence.collected', 'created_at', NEW.created_at, 'data', json_object('evidence_id', NEW.id, 'evidence_type', NEW.evidence_type, 'collection_status', NEW.collection_status, 'collected_at', NEW.collected_at)), NEW.created_at
    FROM (SELECT lower(hex(randomblob(16))) AS id) AS x;
END;

CREATE TRIGGER trg_webhook_finding AFTER INSERT ON findings
BEGIN
    INSERT INTO webhook_events (id, org_id, entity_id, event_type, payload_json, created_at)
    SELECT x.id, NEW.org_id, NEW.entity_id, 'finding.created',
        json_object('id', x.id, 'type', 'finding.created', 'created_at', NEW.created_at, 'data', json_object('finding_id', NEW.id, 'framework', NEW.framework, 'control_id', NEW.control_id, 'status', NEW.status, 'severity', NEW.severity)), NEW.created_at
    FROM (SELECT lower(hex(randomblob(16))) AS id) AS x;
END;

CREATE TRIGGER trg_webhook_posture_insert AFTER INSERT ON posture_snapshots
WHEN COALESCE((SELECT json_array(control_count, pass_count, fail_count, partial_count, unknown_count)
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

CREATE TRIGGER trg_webhook_posture_update AFTER UPDATE ON posture_snapshots
WHEN OLD.control_count != NEW.control_count OR OLD.pass_count != NEW.pass_count
  OR OLD.fail_count != NEW.fail_count OR OLD.partial_count != NEW.partial_count
  OR OLD.unknown_count != NEW.unknown_count
BEGIN
    INSERT INTO webhook_events (id, org_id, entity_id, event_type, payload_json, created_at)
    SELECT x.id, NEW.org_id, NEW.entity_id, 'posture.changed',
        json_object('id', x.id, 'type', 'posture.changed', 'created_at', NEW.recorded_at, 'data', json_object('framework', NEW.framework, 'framework_version', NEW.framework_version, 'control_count', NEW.control_count, 'pass_count', NEW.pass_count, 'fail_count', NEW.fail_count, 'partial_count', NEW.partial_count, 'unknown_count', NEW.unknown_count, 'posture_score', NEW.posture_score)), NEW.recorded_at
    FROM (SELECT lower(hex(randomblob(16))) AS id) AS x;
END;

CREATE TRIGGER trg_webhook_posture_delete AFTER DELETE ON posture_snapshots
BEGIN
    INSERT INTO webhook_events (id, org_id, entity_id, event_type, payload_json, created_at)
    SELECT x.id, OLD.org_id, OLD.entity_id, 'posture.changed',
        json_object('id', x.id, 'type', 'posture.changed', 'created_at', x.at,
            'data', json_object('framework', OLD.framework,
                'framework_version', OLD.framework_version, 'removed', 1)), x.at
    FROM (SELECT lower(hex(randomblob(16))) AS id,
        strftime('%Y-%m-%dT%H:%M:%fZ', 'now') AS at) AS x;
END;
