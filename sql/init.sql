-- DDoS Detection Database Schema (updated)
CREATE EXTENSION IF NOT EXISTS timescaledb;
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Create schema
CREATE SCHEMA IF NOT EXISTS ddos;

-- =========================================================
-- Network events table (main data)
-- =========================================================
CREATE TABLE IF NOT EXISTS ddos.network_events (
    id BIGSERIAL,
    "timestamp" TIMESTAMPTZ NOT NULL,
    -- Relaxed NULL constraints to avoid bad inet inserts; pipeline sanitizes invalid IPs to NULL
    source_ip INET,
    dest_ip INET,
    source_port INTEGER,
    dest_port INTEGER,
    protocol VARCHAR(10),
    packet_size INTEGER,
    ttl INTEGER,
    flags VARCHAR(20),
    response_time_ms DOUBLE PRECISION,
    country VARCHAR(5),
    service VARCHAR(50),
    bytes_sent BIGINT DEFAULT 0,
    bytes_received BIGINT DEFAULT 0,
    packets_sent INTEGER DEFAULT 0,
    packets_received INTEGER DEFAULT 0,
    session_id VARCHAR(100),
    is_attack BOOLEAN DEFAULT FALSE,
    attack_type VARCHAR(50),
    http_method VARCHAR(10),
    uri_path TEXT,
    status_code INTEGER,
    user_agent TEXT,
    -- NEW: fields used by streaming ML & observability
    anomaly_score DOUBLE PRECISION,
    confidence DOUBLE PRECISION,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Convert to hypertable
SELECT create_hypertable(
    'ddos.network_events', 'timestamp',
    chunk_time_interval => INTERVAL '1 hour',
    if_not_exists => TRUE
);

-- Helpful indexes
CREATE INDEX IF NOT EXISTS idx_network_events_time
    ON ddos.network_events ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS idx_network_events_source_ip
    ON ddos.network_events (source_ip, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS idx_network_events_dest_ip
    ON ddos.network_events (dest_ip, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS idx_network_events_attack
    ON ddos.network_events (is_attack, attack_type, "timestamp" DESC);

-- =========================================================
-- Alerts table (append-only)
-- =========================================================
CREATE TABLE IF NOT EXISTS ddos.alerts (
    alert_id UUID DEFAULT uuid_generate_v4(),
    "timestamp" TIMESTAMPTZ NOT NULL,
    source_ip INET,
    dest_ip INET,
    attack_type VARCHAR(50) NOT NULL,
    severity VARCHAR(20) NOT NULL CHECK (severity IN ('CRITICAL','HIGH','MEDIUM','LOW')),
    confidence DOUBLE PRECISION,
    anomaly_score DOUBLE PRECISION,
    requests_per_minute INTEGER,
    unique_ports INTEGER,
    message TEXT,
    status VARCHAR(20) DEFAULT 'NEW',
    created_at TIMESTAMPTZ DEFAULT NOW(),
    resolved_at TIMESTAMPTZ,
    PRIMARY KEY (alert_id, "timestamp")
);

-- Convert alerts to hypertable
SELECT create_hypertable(
    'ddos.alerts', 'timestamp',
    chunk_time_interval => INTERVAL '1 day',
    if_not_exists => TRUE
);

-- Alert indexes
CREATE INDEX IF NOT EXISTS idx_alerts_time
    ON ddos.alerts ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_source_ip
    ON ddos.alerts (source_ip, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity
    ON ddos.alerts (severity, "timestamp" DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_status
    ON ddos.alerts (status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_attack_type
    ON ddos.alerts (attack_type);
CREATE INDEX IF NOT EXISTS idx_alerts_alert_id
    ON ddos.alerts (alert_id);

-- =========================================================
-- Attack statistics table
-- =========================================================
CREATE TABLE IF NOT EXISTS ddos.attack_stats (
    id BIGSERIAL PRIMARY KEY,
    window_start TIMESTAMPTZ NOT NULL,
    window_end TIMESTAMPTZ NOT NULL,
    source_ip INET,
    attack_type VARCHAR(50),
    event_count INTEGER,
    unique_targets INTEGER,
    total_bytes BIGINT,
    avg_packet_size DOUBLE PRECISION,
    severity VARCHAR(20),
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- =========================================================
-- Model performance table
-- =========================================================
CREATE TABLE IF NOT EXISTS ddos.model_performance (
    id BIGSERIAL PRIMARY KEY,
    model_name VARCHAR(100) NOT NULL,
    model_version VARCHAR(50),
    accuracy DOUBLE PRECISION,
    precision_score DOUBLE PRECISION,
    recall_score DOUBLE PRECISION,
    f1_score DOUBLE PRECISION,
    roc_auc DOUBLE PRECISION,
    confusion_matrix JSONB,
    feature_importance JSONB,
    training_time INTERVAL,
    test_samples INTEGER,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- =========================================================
-- Retention policies
-- =========================================================
SELECT add_retention_policy('ddos.network_events', INTERVAL '30 days', if_not_exists => TRUE);
SELECT add_retention_policy('ddos.alerts', INTERVAL '90 days', if_not_exists => TRUE);

-- =========================================================
-- Views for common queries
-- =========================================================
CREATE OR REPLACE VIEW ddos.recent_attacks AS
SELECT
    source_ip,
    dest_ip,
    attack_type,
    COUNT(*) as attack_count,
    MAX("timestamp") as last_seen,
    AVG(response_time_ms) as avg_response_time
FROM ddos.network_events
WHERE is_attack = TRUE
  AND "timestamp" >= NOW() - INTERVAL '24 hours'
GROUP BY source_ip, dest_ip, attack_type
ORDER BY attack_count DESC;

CREATE OR REPLACE VIEW ddos.active_alerts AS
SELECT *
FROM ddos.alerts
WHERE status IN ('NEW', 'ACKNOWLEDGED')
  AND "timestamp" >= NOW() - INTERVAL '24 hours'
ORDER BY "timestamp" DESC;

-- =========================================================
-- Grants
-- =========================================================
GRANT USAGE ON SCHEMA ddos TO ddos_app;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA ddos TO ddos_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA ddos TO ddos_app;

-- =========================================================
-- Continuous Aggregates for fast dashboards
-- =========================================================

-- 1-minute attack rate by type (last 7 days windowed refresh)
CREATE MATERIALIZED VIEW IF NOT EXISTS ddos.ca_attack_rate_1m
WITH (timescaledb.continuous) AS
SELECT
  time_bucket('1 minute', "timestamp") AS bucket,
  COALESCE(attack_type, 'NORMAL')      AS attack_type,
  COUNT(*)                             AS events,
  COUNT(*) FILTER (WHERE is_attack)    AS attacks
FROM ddos.network_events
GROUP BY 1, 2;

-- Refresh policy: keep it fresh every minute, look back 7d, look forward 1m
SELECT add_continuous_aggregate_policy(
  'ddos.ca_attack_rate_1m',
  start_offset     => INTERVAL '7 days',
  end_offset       => INTERVAL '1 minute',
  schedule_interval=> INTERVAL '1 minute',
  if_not_exists    => TRUE
);

CREATE INDEX IF NOT EXISTS idx_ca_attack_rate_1m_bucket
  ON ddos.ca_attack_rate_1m (bucket DESC);
CREATE INDEX IF NOT EXISTS idx_ca_attack_rate_1m_type_bucket
  ON ddos.ca_attack_rate_1m (attack_type, bucket DESC);

-- Top talkers (source_ip) per 5 minutes
CREATE MATERIALIZED VIEW IF NOT EXISTS ddos.ca_top_sources_5m
WITH (timescaledb.continuous) AS
SELECT
  time_bucket('5 minutes', "timestamp") AS bucket,
  source_ip,
  COUNT(*) FILTER (WHERE is_attack)     AS attacks,
  COUNT(*)                              AS events,
  SUM(bytes_sent + bytes_received)      AS total_bytes
FROM ddos.network_events
GROUP BY 1, 2;

SELECT add_continuous_aggregate_policy(
  'ddos.ca_top_sources_5m',
  start_offset      => INTERVAL '7 days',
  end_offset        => INTERVAL '5 minutes',
  schedule_interval => INTERVAL '2 minutes',
  if_not_exists     => TRUE
);

CREATE INDEX IF NOT EXISTS idx_ca_top_sources_5m_bucket
  ON ddos.ca_top_sources_5m (bucket DESC);
CREATE INDEX IF NOT EXISTS idx_ca_top_sources_5m_ip_bucket
  ON ddos.ca_top_sources_5m (source_ip, bucket DESC);

-- Daily alert mix by severity
CREATE MATERIALIZED VIEW IF NOT EXISTS ddos.ca_daily_alert_severity
WITH (timescaledb.continuous) AS
SELECT
  time_bucket('1 day', "timestamp") AS day,
  severity,
  COUNT(*)                          AS alert_count
FROM ddos.alerts
GROUP BY 1, 2;

SELECT add_continuous_aggregate_policy(
  'ddos.ca_daily_alert_severity',
  start_offset      => INTERVAL '30 days',
  end_offset        => INTERVAL '1 day',
  schedule_interval => INTERVAL '1 hour',
  if_not_exists     => TRUE
);

CREATE INDEX IF NOT EXISTS idx_ca_daily_alert_severity_day
  ON ddos.ca_daily_alert_severity (day DESC);