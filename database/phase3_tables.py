"""Phase 3 database schema extensions for AgentGuard.

Defines the CREATE TABLE statements for the advanced security tables introduced
in Phase 3:

* trust_scores          - advanced trust score history per agent/org
* behavioral_baselines  - learned behavioral baselines per agent/org/tool
* risk_assessments      - dynamic risk assessments per agent/org
* a2a_messages          - signed agent-to-agent message envelopes (audit)
* threat_detections     - detected threats per agent/org
* event_traces          - cross-event correlation traces (request_id linkage)

These tables extend the Phase 1 audit_events schema without modifying it,
preserving backward compatibility. Organization isolation is enforced by
storing organization_id on every row.
"""

from __future__ import annotations

from typing import Final

AGENT_IDENTITIES_TABLE_SQL: Final = """
CREATE TABLE IF NOT EXISTS agent_identities (
    agent_id TEXT NOT NULL,
    organization_id TEXT NOT NULL,
    name TEXT NOT NULL,
    role TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'registered',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (agent_id, organization_id)
);
CREATE INDEX IF NOT EXISTS idx_agent_identities_org
    ON agent_identities (organization_id);
"""

TRUST_SCORES_TABLE_SQL: Final = """
CREATE TABLE IF NOT EXISTS trust_scores (
    agent_id TEXT NOT NULL,
    organization_id TEXT NOT NULL,
    score REAL NOT NULL CHECK (score >= 0.0 AND score <= 1.0),
    level TEXT NOT NULL,
    reason TEXT NOT NULL,
    change_reason TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    previous_score REAL,
    previous_level TEXT,
    updated_at TEXT NOT NULL,
    CONSTRAINT fk_trust_agent_org FOREIGN KEY (agent_id, organization_id)
        REFERENCES agent_identities(agent_id, organization_id)
);
CREATE INDEX IF NOT EXISTS idx_trust_scores_agent_org
    ON trust_scores (agent_id, organization_id, updated_at);
"""

BEHAVIORAL_BASELINES_TABLE_SQL: Final = """
CREATE TABLE IF NOT EXISTS behavioral_baselines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    organization_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    invocation_count INTEGER NOT NULL DEFAULT 0 CHECK (invocation_count >= 0),
    first_seen TEXT,
    last_seen TEXT,
    updated_at TEXT NOT NULL,
    CONSTRAINT fk_behavior_agent_org FOREIGN KEY (agent_id, organization_id)
        REFERENCES agent_identities(agent_id, organization_id)
);
CREATE INDEX IF NOT EXISTS idx_behavioral_baselines_agent_org
    ON behavioral_baselines (agent_id, organization_id, tool_name);
"""

RISK_ASSESSMENTS_TABLE_SQL: Final = """
CREATE TABLE IF NOT EXISTS risk_assessments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    organization_id TEXT NOT NULL,
    score REAL NOT NULL CHECK (score >= 0.0 AND score <= 1.0),
    level TEXT NOT NULL,
    trust_score REAL,
    anomaly_score REAL,
    cold_start INTEGER NOT NULL DEFAULT 0 CHECK (cold_start IN (0, 1)),
    assessed_at TEXT NOT NULL,
    CONSTRAINT fk_risk_agent_org FOREIGN KEY (agent_id, organization_id)
        REFERENCES agent_identities(agent_id, organization_id)
);
CREATE INDEX IF NOT EXISTS idx_risk_assessments_agent_org
    ON risk_assessments (agent_id, organization_id, assessed_at);
"""

A2A_MESSAGES_TABLE_SQL: Final = """
CREATE TABLE IF NOT EXISTS a2a_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id TEXT NOT NULL UNIQUE,
    correlation_id TEXT,
    sender_agent_id TEXT NOT NULL,
    sender_organization_id TEXT NOT NULL,
    recipient_agent_id TEXT NOT NULL,
    recipient_organization_id TEXT NOT NULL,
    message_type TEXT NOT NULL,
    scope TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    nonce TEXT NOT NULL,
    key_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    CONSTRAINT fk_a2a_sender FOREIGN KEY (sender_agent_id, sender_organization_id)
        REFERENCES agent_identities(agent_id, organization_id),
    CONSTRAINT fk_a2a_recipient FOREIGN KEY (recipient_agent_id, recipient_organization_id)
        REFERENCES agent_identities(agent_id, organization_id)
);
CREATE INDEX IF NOT EXISTS idx_a2a_messages_recipient
    ON a2a_messages (recipient_agent_id, recipient_organization_id, created_at);
CREATE INDEX IF NOT EXISTS idx_a2a_messages_correlation
    ON a2a_messages (correlation_id);
"""

THREAT_DETECTIONS_TABLE_SQL: Final = """
CREATE TABLE IF NOT EXISTS threat_detections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    detection_id TEXT NOT NULL UNIQUE,
    agent_id TEXT NOT NULL,
    organization_id TEXT NOT NULL,
    threat_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence REAL NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
    reason TEXT NOT NULL,
    detected_at TEXT NOT NULL,
    CONSTRAINT fk_threat_agent_org FOREIGN KEY (agent_id, organization_id)
        REFERENCES agent_identities(agent_id, organization_id)
);
CREATE INDEX IF NOT EXISTS idx_threat_detections_agent_org
    ON threat_detections (agent_id, organization_id, detected_at);
"""

EVENT_TRACES_TABLE_SQL: Final = """
CREATE TABLE IF NOT EXISTS event_traces (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    trace_id TEXT NOT NULL UNIQUE,
    request_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    organization_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    CONSTRAINT fk_trace_event FOREIGN KEY (event_id)
        REFERENCES audit_events(event_id)
);
CREATE INDEX IF NOT EXISTS idx_event_traces_request_id
    ON event_traces (request_id);
CREATE INDEX IF NOT EXISTS idx_event_traces_trace_id
    ON event_traces (trace_id);
"""

PHASE3_SCHEMA_SQL: Final = "\n".join(
    [
        AGENT_IDENTITIES_TABLE_SQL,
        TRUST_SCORES_TABLE_SQL,
        BEHAVIORAL_BASELINES_TABLE_SQL,
        RISK_ASSESSMENTS_TABLE_SQL,
        A2A_MESSAGES_TABLE_SQL,
        THREAT_DETECTIONS_TABLE_SQL,
        EVENT_TRACES_TABLE_SQL,
    ]
)

__all__ = [
    "AGENT_IDENTITIES_TABLE_SQL",
    "TRUST_SCORES_TABLE_SQL",
    "BEHAVIORAL_BASELINES_TABLE_SQL",
    "RISK_ASSESSMENTS_TABLE_SQL",
    "A2A_MESSAGES_TABLE_SQL",
    "THREAT_DETECTIONS_TABLE_SQL",
    "EVENT_TRACES_TABLE_SQL",
    "PHASE3_SCHEMA_SQL",
]
