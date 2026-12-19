-- =====================================================================
-- BlackBox-IDS - Phase 2: database tables
-- PostgreSQL runs this file automatically the FIRST time the database
-- is created (it is mounted into /docker-entrypoint-initdb.d).
-- =====================================================================

-- ---------------------------------------------------------------------
-- 1) users: who can log in to the dashboard
-- ---------------------------------------------------------------------
CREATE TABLE users (
    id            SERIAL PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,                         -- bcrypt hash, never the real password
    role          TEXT NOT NULL CHECK (role IN ('admin', 'guest')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login    TIMESTAMPTZ
);

-- ---------------------------------------------------------------------
-- 2) flows: one row per network connection (millions of rows)
--    Split into monthly partitions by time.
-- ---------------------------------------------------------------------
CREATE TABLE flows (
    id          BIGSERIAL,
    ts          TIMESTAMPTZ NOT NULL,                    -- when the connection happened
    src_ip_enc  BYTEA NOT NULL,                          -- source IP, AES-256-GCM encrypted
    src_ip_idx  TEXT  NOT NULL,                          -- blind index (HMAC) of source IP, for searching
    dst_ip_enc  BYTEA NOT NULL,                          -- destination IP, encrypted
    src_port    INTEGER CHECK (src_port BETWEEN 0 AND 65535),
    dst_port    INTEGER CHECK (dst_port BETWEEN 0 AND 65535),
    protocol    TEXT,                                    -- TCP / UDP / ICMP
    packets     INTEGER CHECK (packets >= 0),
    bytes       BIGINT  CHECK (bytes >= 0),
    duration_ms INTEGER CHECK (duration_ms >= 0),
    payload_enc BYTEA,                                   -- first bytes of payload, encrypted (live traffic only)
    label       TEXT CHECK (label IN ('Normal', 'PortScan', 'Flood', 'BruteForce')),
    source      TEXT NOT NULL CHECK (source IN ('cicids2017', 'live')),
    PRIMARY KEY (id, ts)                                 -- partitioned tables need ts in the key
) PARTITION BY RANGE (ts);

-- the public dataset was recorded in July 2017
CREATE TABLE flows_2017_07 PARTITION OF flows FOR VALUES FROM ('2017-07-01') TO ('2017-08-01');

-- our own live traffic: one partition per month
CREATE TABLE flows_2026_12 PARTITION OF flows FOR VALUES FROM ('2026-12-01') TO ('2027-01-01');
CREATE TABLE flows_2027_01 PARTITION OF flows FOR VALUES FROM ('2027-01-01') TO ('2027-02-01');
CREATE TABLE flows_2027_02 PARTITION OF flows FOR VALUES FROM ('2027-02-01') TO ('2027-03-01');
CREATE TABLE flows_2027_03 PARTITION OF flows FOR VALUES FROM ('2027-03-01') TO ('2027-04-01');
CREATE TABLE flows_2027_04 PARTITION OF flows FOR VALUES FROM ('2027-04-01') TO ('2027-05-01');
CREATE TABLE flows_2027_05 PARTITION OF flows FOR VALUES FROM ('2027-05-01') TO ('2027-06-01');
CREATE TABLE flows_2027_06 PARTITION OF flows FOR VALUES FROM ('2027-06-01') TO ('2027-07-01');

-- safety net: any row with a date outside the partitions above lands here
CREATE TABLE flows_other PARTITION OF flows DEFAULT;

-- indexes make searching fast (created on every partition automatically)
CREATE INDEX idx_flows_ts     ON flows (ts);
CREATE INDEX idx_flows_label  ON flows (label);
CREATE INDEX idx_flows_srcidx ON flows (src_ip_idx);

-- ---------------------------------------------------------------------
-- 3) alerts: every attack the system detects
-- ---------------------------------------------------------------------
CREATE TABLE alerts (
    id           BIGSERIAL PRIMARY KEY,
    ts           TIMESTAMPTZ NOT NULL DEFAULT now(),
    attack_type  TEXT NOT NULL CHECK (attack_type IN ('PortScan', 'Flood', 'BruteForce', 'Anomaly')),
    confidence   REAL CHECK (confidence BETWEEN 0 AND 1),  -- how sure the ML model is (0 to 1)
    src_ip_enc   BYTEA NOT NULL,                           -- attacker IP, encrypted
    src_ip_idx   TEXT  NOT NULL,                           -- blind index of attacker IP
    packets      INTEGER,
    details      JSONB,                                    -- extra numbers the model used
    acknowledged BOOLEAN NOT NULL DEFAULT false            -- has an admin seen it?
);
CREATE INDEX idx_alerts_ts ON alerts (ts DESC);

-- ---------------------------------------------------------------------
-- 4) audit_log: who did what (logins, viewing decrypted data)
-- ---------------------------------------------------------------------
CREATE TABLE audit_log (
    id        BIGSERIAL PRIMARY KEY,
    ts        TIMESTAMPTZ NOT NULL DEFAULT now(),
    username  TEXT,
    action    TEXT NOT NULL,          -- e.g. 'login_ok', 'login_failed', 'view_decrypted_flows'
    details   JSONB
);
CREATE INDEX idx_audit_ts ON audit_log (ts DESC);
