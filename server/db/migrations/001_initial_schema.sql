-- CyberShield Initial PostgreSQL Schema

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY,
    legacy_mongo_id TEXT UNIQUE,
    name TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users (email);

CREATE TABLE IF NOT EXISTS threats (
    id UUID PRIMARY KEY,
    legacy_mongo_id TEXT UNIQUE,
    type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high')),
    source_ip TEXT NOT NULL,
    indicator TEXT NOT NULL DEFAULT '',
    indicator_type TEXT NOT NULL DEFAULT 'ip' CHECK (indicator_type IN ('ip', 'url', 'domain', 'hash', 'other')),
    lat DOUBLE PRECISION NOT NULL DEFAULT 0,
    lon DOUBLE PRECISION NOT NULL DEFAULT 0,
    country TEXT NOT NULL DEFAULT 'Unknown',
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'resolved')),
    source TEXT NOT NULL DEFAULT 'Manual Entry',
    data_origin TEXT NOT NULL DEFAULT 'manual' CHECK (data_origin IN ('live', 'cached', 'historical', 'manual', 'demo')),
    confidence INTEGER NOT NULL DEFAULT 75 CHECK (confidence >= 0 AND confidence <= 100),
    malware_family TEXT NOT NULL DEFAULT '',
    tags JSONB NOT NULL DEFAULT '[]'::jsonb,
    dedupe_key TEXT UNIQUE,
    first_seen TIMESTAMPTZ,
    last_seen TIMESTAMPTZ,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_threats_timestamp ON threats (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_threats_severity ON threats (severity);
CREATE INDEX IF NOT EXISTS idx_threats_status ON threats (status);
CREATE INDEX IF NOT EXISTS idx_threats_source_ip ON threats (source_ip);
CREATE INDEX IF NOT EXISTS idx_threats_origin ON threats (data_origin);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id UUID PRIMARY KEY,
    legacy_mongo_id TEXT UNIQUE,
    system_name TEXT NOT NULL,
    weakness_type TEXT NOT NULL,
    risk_level TEXT NOT NULL CHECK (risk_level IN ('low', 'medium', 'high')),
    score DOUBLE PRECISION NOT NULL DEFAULT 7.5 CHECK (score >= 0 AND score <= 10),
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'mitigated')),
    reported_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_vulnerabilities_created_at ON vulnerabilities (created_at DESC);

CREATE TABLE IF NOT EXISTS cve_records (
    id UUID PRIMARY KEY,
    legacy_mongo_id TEXT UNIQUE,
    cve_id TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    cvss_score DOUBLE PRECISION,
    severity TEXT NOT NULL DEFAULT 'unknown' CHECK (severity IN ('low', 'medium', 'high', 'critical', 'unknown')),
    published_at TIMESTAMPTZ,
    last_modified_at TIMESTAMPTZ,
    is_kev BOOLEAN NOT NULL DEFAULT FALSE,
    kev_vendor TEXT NOT NULL DEFAULT '',
    kev_product TEXT NOT NULL DEFAULT '',
    kev_due_date TEXT NOT NULL DEFAULT '',
    required_action TEXT NOT NULL DEFAULT '',
    ransomware_use TEXT NOT NULL DEFAULT 'Unknown',
    source TEXT NOT NULL DEFAULT 'NVD',
    data_origin TEXT NOT NULL DEFAULT 'live' CHECK (data_origin IN ('live', 'cached', 'historical')),
    cve_references JSONB NOT NULL DEFAULT '[]'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cve_kev_mod ON cve_records (is_kev DESC, last_modified_at DESC, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_cve_severity ON cve_records (severity);

CREATE TABLE IF NOT EXISTS feed_statuses (
    id UUID PRIMARY KEY,
    feed_id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    provider TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'ioc',
    requires_key BOOLEAN NOT NULL DEFAULT FALSE,
    configured BOOLEAN NOT NULL DEFAULT TRUE,
    status TEXT NOT NULL DEFAULT 'idle' CHECK (status IN ('healthy', 'degraded', 'unconfigured', 'error', 'idle')),
    last_attempt_at TIMESTAMPTZ,
    last_success_at TIMESTAMPTZ,
    last_error TEXT NOT NULL DEFAULT '',
    items_fetched INTEGER NOT NULL DEFAULT 0,
    items_inserted INTEGER NOT NULL DEFAULT 0,
    items_deduplicated INTEGER NOT NULL DEFAULT 0,
    refresh_interval_minutes INTEGER NOT NULL DEFAULT 30
);

CREATE TABLE IF NOT EXISTS activity_logs (
    id UUID PRIMARY KEY,
    legacy_mongo_id TEXT UNIQUE,
    activity TEXT NOT NULL,
    status TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'system',
    level TEXT NOT NULL DEFAULT 'info' CHECK (level IN ('info', 'warning', 'critical')),
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    time TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_activity_logs_time ON activity_logs (time DESC);

CREATE TABLE IF NOT EXISTS predictions (
    id UUID PRIMARY KEY,
    legacy_mongo_id TEXT UNIQUE,
    target_type TEXT NOT NULL CHECK (target_type IN ('indicator', 'vulnerability')),
    target_value TEXT NOT NULL,
    cve_id TEXT,
    prediction_category TEXT NOT NULL,
    probability DOUBLE PRECISION NOT NULL CHECK (probability >= 0 AND probability <= 1),
    risk_level TEXT NOT NULL CHECK (risk_level IN ('low', 'medium', 'high', 'critical')),
    model_name TEXT NOT NULL,
    model_version TEXT NOT NULL,
    top_contributing_features JSONB NOT NULL DEFAULT '[]'::jsonb,
    threat_family JSONB,
    anomaly JSONB,
    explanation TEXT NOT NULL,
    recommended_action TEXT NOT NULL,
    predicted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    requested_by TEXT NOT NULL DEFAULT 'system',
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_predictions_predicted_at ON predictions (predicted_at DESC, created_at DESC);

CREATE TABLE IF NOT EXISTS incidents (
    id UUID PRIMARY KEY,
    legacy_mongo_id TEXT UNIQUE,
    case_number TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'medium' CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    priority_score INTEGER NOT NULL DEFAULT 50 CHECK (priority_score >= 0 AND priority_score <= 100),
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'investigating', 'contained', 'resolved', 'closed')),
    linked_indicator TEXT NOT NULL DEFAULT '',
    linked_threat_id TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'Manual Investigation',
    assigned_to TEXT NOT NULL DEFAULT 'unassigned',
    mitre_techniques JSONB NOT NULL DEFAULT '[]'::jsonb,
    recommended_actions JSONB NOT NULL DEFAULT '[]'::jsonb,
    pending_containment_action JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_by TEXT NOT NULL DEFAULT 'system',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents (status);
CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents (severity);

CREATE TABLE IF NOT EXISTS incident_notes (
    id UUID PRIMARY KEY,
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    author TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_incident_notes_incident ON incident_notes (incident_id, created_at ASC);

CREATE TABLE IF NOT EXISTS incident_timeline (
    id UUID PRIMARY KEY,
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL CHECK (event_type IN ('created', 'status_change', 'note_added', 'action_proposed', 'action_approved')),
    message TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'system',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_incident_timeline_incident ON incident_timeline (incident_id, created_at ASC);
