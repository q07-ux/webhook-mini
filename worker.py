import argparse
import asyncio
import os
import random
import uuid
from datetime import datetime, timedelta, timezone
from db import create_pool

GLOBAL_IN_FLIGHT_CAP = int(os.getenv("GLOBAL_IN_FLIGHT_CAP", "8"))

async def log_event(conn, job_id: uuid.UUID, step: str, status: str, detail: str = ""):
    await conn.execute(
        "INSERT INTO job_events (job_id, step, status, detail) VALUES ($1, $2, $3, $4)",
        job_id, step, status, detail,
    )

async def is_cancelled(conn, job_id: uuid.UUID) -> bool:
    st = await conn.fetchval("SELECT state FROM webhook_jobs WHERE job_id=$1", job_id)
    return st in ("cancel_requested", "cancelled")

async def check_ordering(conn, row) -> bool:
    agg = row["aggregate_id"]
    seq = row["sequence_num"]
    if not agg or seq is None:
        return True
    buf = await conn.fetchrow("SELECT * FROM aggregate_buffers WHERE aggregate_id=$1", agg)
    now = datetime.now(timezone.utc)
    if not buf:
        expected = 1
        await conn.execute(
            "INSERT INTO aggregate_buffers (aggregate_id, tenant_id, expected_seq, gap_deadline) VALUES ($1,$2,1,$3)",
            agg, row["tenant_id"], now + timedelta(seconds=3),
        )
    else:
        expected = buf["expected_seq"]
    if seq == expected:
        return True
    if seq > expected:
        deadline = buf["gap_deadline"] if buf and buf["gap_deadline"] else now + timedelta(seconds=3)
        await conn.execute(
            "UPDATE aggregate_buffers SET gap_deadline=$2, updated_at=now() WHERE aggregate_id=$1",
            agg, deadline,
        )
        if now >= deadline:
            await conn.execute(
                "UPDATE webhook_jobs SET state='dlq', dlq_reason='sequence_gap_timeout', lease_owner=NULL, lease_until=NULL, updated_at=now() WHERE job_id=$1",
                row["job_id"],
            )
            await log_event(conn, row["job_id"], "ordering", "dlq", f"expected={expected}, got={seq}")
            return False
        await conn.execute(
            "UPDATE webhook_jobs SET state='buffered', lease_owner=NULL, lease_until=NULL, updated_at=now() WHERE job_id=$1",
            row["job_id"],
        )
        await log_event(conn, row["job_id"], "ordering", "buffered", f"expected={expected}, got={seq}")
        return False
    return True

async def cb_allows(conn, provider: str) -> bool:
    cb = await conn.fetchrow("SELECT * FROM circuit_breaker_state WHERE provider=$1", provider)
    if not cb:
        return True
    now = datetime.now(timezone.utc)
    if cb["state"] == "open":
        if cb["opened_until"] and now >= cb["opened_until"]:
            await conn.execute(
                "UPDATE circuit_breaker_state SET state='half_open', updated_at=now() WHERE provider=$1",
                provider,
            )
            return True
        return False
    return True

async def cb_record_failure(conn, provider: str):
    cb = await conn.fetchrow("SELECT * FROM circuit_breaker_state WHERE provider=$1", provider)
    failures = (cb["failures"] if cb else 0) + 1
    if failures >= 3:
        await conn.execute(
            """
            INSERT INTO circuit_breaker_state (provider, state, failures, opened_until, updated_at)
            VALUES ($1, 'open', $2, $3, now())
            ON CONFLICT (provider) DO UPDATE
            SET state='open', failures=$2, opened_until=$3, updated_at=now()
            """,
            provider, failures, datetime.now(timezone.utc) + timedelta(seconds=10),
        )
    else:
        await conn.execute(
            """
            INSERT INTO circuit_breaker_state (provider, state, failures, updated_at)
            VALUES ($1, 'closed', $2, now())
            ON CONFLICT (provider) DO UPDATE SET failures=$2, updated_at=now()
            """,
            provider, failures,
        )

async def cb_record_success(conn, provider: str):
    await conn.execute(
        """
        INSERT INTO circuit_breaker_state (provider, state, failures, opened_until, updated_at)
        VALUES ($1, 'closed', 0, NULL, now())
        ON CONFLICT (provider) DO UPDATE SET state='closed', failures=0, opened_until=NULL, updated_at=now()
        """,
        provider,
    )

async def claim_job(pool, worker_id: str):
    now = datetime.now(timezone.utc)
    async with pool.acquire() as conn:
        async with conn.transaction():
            in_flight = await conn.fetchval(
                "SELECT COUNT(*) FROM webhook_jobs WHERE state IN ('leased','running','cancel_requested')"
            )
            if in_flight >= GLOBAL_IN_FLIGHT_CAP:
                return None

            await conn.execute(
                """
                UPDATE webhook_jobs
                SET state='queued', lease_owner=NULL, lease_until=NULL, updated_at=now()
                WHERE state IN ('leased','running') AND lease_until IS NOT NULL AND lease_until < now()
                """
            )

            stale_buf = await conn.fetch(
                """
                SELECT j.job_id
                FROM webhook_jobs j
                JOIN aggregate_buffers b ON j.aggregate_id = b.aggregate_id
                WHERE j.state='buffered' AND b.gap_deadline IS NOT NULL AND b.gap_deadline < now()
                """
            )
            for s in stale_buf:
                await conn.execute(
                    "UPDATE webhook_jobs SET state='dlq', dlq_reason='sequence_gap_timeout', updated_at=now() WHERE job_id=$1",
                    s["job_id"],
                )
                await log_event(conn, s["job_id"], "ordering", "dlq", "gap timeout")

            row = await conn.fetchrow(
                """
                WITH active_per_tenant AS (
                    SELECT tenant_id, COUNT(*) AS cnt
                    FROM webhook_jobs
                    WHERE state IN ('leased','running','cancel_requested')
                    GROUP BY tenant_id
                ),
                candidates AS (
                    SELECT j.job_id
                    FROM webhook_jobs j
                    LEFT JOIN active_per_tenant a ON a.tenant_id = j.tenant_id
                    LEFT JOIN tenant_limits tl ON tl.tenant_id = j.tenant_id
                    WHERE (
                        (j.state='queued')
                        OR (j.state='retry_wait' AND (j.next_retry_at IS NULL OR j.next_retry_at <= $1))
                    )
                    AND COALESCE(a.cnt, 0) < COALESCE(tl.max_in_flight, 2)
                    ORDER BY COALESCE(a.cnt, 0) ASC, j.priority ASC, j.created_at ASC
                    FOR UPDATE OF j SKIP LOCKED
                    LIMIT 1
                )
                UPDATE webhook_jobs j
                SET state='leased',
                    attempt = j.attempt + 1,
                    lease_owner = $2,
                    lease_until = $3,
                    updated_at = now()
                FROM candidates c
                WHERE j.job_id = c.job_id
                RETURNING j.*
                """,
                now, worker_id, now + timedelta(seconds=6),
            )
            return row

async def process_job(pool, worker_id: str, row):
    job_id = row["job_id"]
    provider = row["provider"]
    tenant = row["tenant_id"]
    attempt = row["attempt"]
    idem_key = f"{provider}:{row['event_id']}:apply_effect"

    async with pool.acquire() as conn:
        await conn.execute(
            """
            UPDATE webhook_jobs SET state='running', updated_at=now()
            WHERE job_id=$1 AND lease_owner=$2 AND lease_until > now()
            """,
            job_id, worker_id,
        )
        if await is_cancelled(conn, job_id):
            await conn.execute("UPDATE webhook_jobs SET state='cancelled', lease_owner=NULL, lease_until=NULL WHERE job_id=$1", job_id)
            await log_event(conn, job_id, "cancel", "cancelled", "before validate")
            return

        if not await check_ordering(conn, row):
            return

        await log_event(conn, job_id, "validate", "ok")
        await log_event(conn, job_id, "normalize", "ok")

        if await is_cancelled(conn, job_id):
            await conn.execute("UPDATE webhook_jobs SET state='cancelled', lease_owner=NULL, lease_until=NULL WHERE job_id=$1", job_id)
            await log_event(conn, job_id, "cancel", "cancelled", "before apply_effect")
            return

        if not await cb_allows(conn, provider):
            await conn.execute(
                "UPDATE webhook_jobs SET state='retry_wait', next_retry_at=$2, last_error='circuit_open', lease_owner=NULL, lease_until=NULL WHERE job_id=$1",
                job_id, datetime.now(timezone.utc) + timedelta(seconds=2),
            )
            await log_event(conn, job_id, "circuit_breaker", "open", provider)
            return

        rule = await conn.fetchrow(
            "SELECT * FROM fault_rules WHERE scope_key = ANY($1::text[]) ORDER BY CASE WHEN scope_key=$2 THEN 0 ELSE 1 END LIMIT 1",
            [f"job:{job_id}", f"tenant:{tenant}"], f"job:{job_id}",
        )

        await log_event(conn, job_id, "apply_effect", "started", idem_key)

        if rule and rule["mode"] == "kill_before_effect":
            await conn.execute("DELETE FROM fault_rules WHERE scope_key=$1", rule["scope_key"])
            await log_event(conn, job_id, "fault", "killed_before_effect", worker_id)
            return

        if rule and rule["mode"] == "rate_limit_429":
            await conn.execute("DELETE FROM fault_rules WHERE scope_key=$1", rule["scope_key"])
            delay = rule["retry_after_sec"] + random.uniform(0.1, 0.4)
            await _schedule_retry(conn, row, "429 Retry-After", delay)
            return

        if rule and rule["mode"] == "timeout":
            await conn.execute("DELETE FROM fault_rules WHERE scope_key=$1", rule["scope_key"])
            await cb_record_failure(conn, provider)
            await _schedule_retry(conn, row, "external_timeout", 1.0)
            return

        fenced = await conn.fetchval(
            """
            SELECT 1 FROM webhook_jobs
            WHERE job_id=$1 AND lease_owner=$2 AND lease_until > now()
            """,
            job_id, worker_id,
        )
        if not fenced:
            await log_event(conn, job_id, "fence", "lost_lease_before_effect", worker_id)
            return

        await conn.execute(
            """
            INSERT INTO side_effect_calls (job_id, idempotency_key, attempt, status)
            VALUES ($1, $2, $3, 'ok')
            ON CONFLICT (idempotency_key) DO NOTHING
            """,
            job_id, idem_key, attempt,
        )
        await log_event(conn, job_id, "apply_effect", "ok", idem_key)

        if rule and rule["mode"] == "kill_after_effect_before_commit":
            await conn.execute("DELETE FROM fault_rules WHERE scope_key=$1", rule["scope_key"])
            await log_event(conn, job_id, "fault", "killed_after_effect_before_commit", worker_id)
            return

        if await is_cancelled(conn, job_id):
            await conn.execute("UPDATE webhook_jobs SET state='cancelled', lease_owner=NULL, lease_until=NULL WHERE job_id=$1", job_id)
            await log_event(conn, job_id, "cancel", "cancelled", "after apply_effect before notify")
            return

        await cb_record_success(conn, provider)
        await log_event(conn, job_id, "notify", "ok")

        updated = await conn.execute(
            """
            UPDATE webhook_jobs
            SET state='done', lease_owner=NULL, lease_until=NULL, updated_at=now()
            WHERE job_id=$1 AND lease_owner=$2 AND lease_until > now()
            """,
            job_id, worker_id,
        )
        if updated.endswith("0"):
            await log_event(conn, job_id, "fence", "lost_lease_before_done", worker_id)
            return

        if row["aggregate_id"] and row["sequence_num"] is not None:
            next_seq = row["sequence_num"] + 1
            await conn.execute(
                """
                UPDATE aggregate_buffers
                SET expected_seq = GREATEST(expected_seq, $2), gap_deadline = NULL, updated_at=now()
                WHERE aggregate_id=$1
                """,
                row["aggregate_id"], next_seq,
            )
            await conn.execute(
                """
                UPDATE webhook_jobs
                SET state='queued', updated_at=now()
                WHERE aggregate_id=$1 AND state='buffered' AND sequence_num=$2
                """,
                row["aggregate_id"], next_seq,
            )

async def _schedule_retry(conn, row, err: str, delay_sec: float):
    job_id = row["job_id"]
    if row["attempt"] >= row["max_attempts"]:
        await conn.execute(
            "UPDATE webhook_jobs SET state='dlq', dlq_reason=$2, last_error=$2, lease_owner=NULL, lease_until=NULL WHERE job_id=$1",
            job_id, err,
        )
        await log_event(conn, job_id, "retry", "dlq", err)
        return
    nxt = datetime.now(timezone.utc) + timedelta(seconds=delay_sec)
    await conn.execute(
        "UPDATE webhook_jobs SET state='retry_wait', next_retry_at=$2, last_error=$3, lease_owner=NULL, lease_until=NULL WHERE job_id=$1",
        job_id, nxt, err,
    )
    await log_event(conn, job_id, "retry", "scheduled", f"{err} in {delay_sec:.2f}s")

async def worker_loop(pool, worker_id: str, stop_event: asyncio.Event):
    while not stop_event.is_set():
        row = await claim_job(pool, worker_id)
        if not row:
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=0.35)
            except asyncio.TimeoutError:
                pass
            continue
        await process_job(pool, worker_id, row)

async def run_loop(worker_id: str):
    pool = await create_pool()
    stop_event = asyncio.Event()
    try:
        await worker_loop(pool, worker_id, stop_event)
    finally:
        await pool.close()

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker-id", default="worker-1")
    args = parser.parse_args()
    asyncio.run(run_loop(args.worker_id))

if __name__ == "__main__":
    main()
