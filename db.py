import os
import asyncpg

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS webhook_jobs (
    job_id UUID PRIMARY KEY,
    provider TEXT NOT NULL,
    event_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    aggregate_id TEXT,
    sequence_num BIGINT,
    priority INT NOT NULL DEFAULT 100,
    state TEXT NOT NULL,
    attempt INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 5,
    payload JSONB NOT NULL,
    lease_owner TEXT,
    lease_until TIMESTAMPTZ,
    next_retry_at TIMESTAMPTZ,
    last_error TEXT,
    dlq_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (provider, event_id)
);

CREATE TABLE IF NOT EXISTS aggregate_buffers (
    aggregate_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    expected_seq BIGINT NOT NULL DEFAULT 1,
    gap_deadline TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS tenant_limits (
    tenant_id TEXT PRIMARY KEY,
    max_in_flight INT NOT NULL DEFAULT 2,
    rate_limit_per_sec INT NOT NULL DEFAULT 20
);

CREATE TABLE IF NOT EXISTS fault_rules (
    scope_key TEXT PRIMARY KEY,
    mode TEXT NOT NULL,
    retry_after_sec INT NOT NULL DEFAULT 1,
    timeout_sec INT NOT NULL DEFAULT 2,
    kill_after_effect BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS circuit_breaker_state (
    provider TEXT PRIMARY KEY,
    state TEXT NOT NULL DEFAULT 'closed',
    failures INT NOT NULL DEFAULT 0,
    opened_until TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS side_effect_calls (
    id BIGSERIAL PRIMARY KEY,
    job_id UUID NOT NULL REFERENCES webhook_jobs(job_id) ON DELETE CASCADE,
    idempotency_key TEXT NOT NULL UNIQUE,
    attempt INT NOT NULL,
    status TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS job_events (
    id BIGSERIAL PRIMARY KEY,
    job_id UUID NOT NULL REFERENCES webhook_jobs(job_id) ON DELETE CASCADE,
    step TEXT NOT NULL,
    status TEXT NOT NULL,
    detail TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_jobs_claim ON webhook_jobs (state, priority, next_retry_at, created_at);
CREATE INDEX IF NOT EXISTS idx_jobs_tenant_state ON webhook_jobs (tenant_id, state);
"""

async def create_pool() -> asyncpg.Pool:
    dsn = os.environ["DATABASE_URL"]
    min_size = int(os.getenv("DB_POOL_MIN", "1"))
    max_size = int(os.getenv("DB_POOL_MAX", "4"))
    pool = await asyncpg.create_pool(dsn=dsn, min_size=min_size, max_size=max_size)
    async with pool.acquire() as conn:
        await conn.execute(SCHEMA_SQL)
        await conn.execute(
            """
            INSERT INTO circuit_breaker_state (provider, state, failures)
            VALUES ('stripe', 'closed', 0)
            ON CONFLICT (provider) DO NOTHING
            """
        )
    return pool
