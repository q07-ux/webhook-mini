import asyncio
import hashlib
import hmac
import json
import os
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse

from db import create_pool
from worker import worker_loop

SECRET = os.getenv("WEBHOOK_SECRET", "dev-secret").encode()
ADMIN_TOKEN = os.getenv("ADMIN_TOKEN", "dev-token")
MAX_BYTES = 256 * 1024


def sign_payload(raw: bytes) -> str:
    return "sha256=" + hmac.new(SECRET, raw, hashlib.sha256).hexdigest()


def verify_sig(raw: bytes, sig: str | None) -> bool:
    if not sig:
        return False
    expected = hmac.new(SECRET, raw, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig.removeprefix("sha256="))


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.pool = await create_pool()
    app.state.worker_stop = asyncio.Event()
    app.state.worker_id = f"inproc-{uuid.uuid4().hex[:6]}"
    app.state.worker_task = asyncio.create_task(
        worker_loop(app.state.pool, app.state.worker_id, app.state.worker_stop)
    )
    yield
    app.state.worker_stop.set()
    try:
        await asyncio.wait_for(app.state.worker_task, timeout=5)
    except asyncio.TimeoutError:
        app.state.worker_task.cancel()
    await app.state.pool.close()


app = FastAPI(lifespan=lifespan)


def _check_token(token: str):
    if token != ADMIN_TOKEN:
        raise HTTPException(status_code=403)


@app.post("/webhooks/{provider}", status_code=202)
async def ingress(provider: str, request: Request, x_signature: str | None = Header(default=None)):
    raw = await request.body()
    if len(raw) > MAX_BYTES:
        raise HTTPException(status_code=413, detail="payload too large")
    if not verify_sig(raw, x_signature):
        raise HTTPException(status_code=401, detail="bad signature")
    try:
        body = json.loads(raw.decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=400, detail="invalid json")

    event_id = str(body.get("event_id") or "")
    if not event_id:
        raise HTTPException(status_code=400, detail="missing event_id")

    tenant_id = str(body.get("tenant_id") or "default")
    job_id = uuid.uuid5(uuid.NAMESPACE_DNS, f"{provider}:{event_id}")

    async with app.state.pool.acquire() as conn:
        async with conn.transaction():
            await conn.execute(
                "INSERT INTO tenant_limits (tenant_id, max_in_flight, rate_limit_per_sec) VALUES ($1, 2, 20) ON CONFLICT DO NOTHING",
                tenant_id,
            )
            row = await conn.fetchrow(
                """
                INSERT INTO webhook_jobs (job_id, provider, event_id, tenant_id, aggregate_id, sequence_num, priority, state, payload)
                VALUES ($1,$2,$3,$4,$5,$6,$7,'queued',$8::jsonb)
                ON CONFLICT (provider, event_id) DO NOTHING
                RETURNING job_id
                """,
                job_id, provider, event_id, tenant_id,
                body.get("aggregate_id"), body.get("sequence"), int(body.get("priority", 100)),
                json.dumps(body),
            )
            if not row:
                existing = await conn.fetchval(
                    "SELECT job_id FROM webhook_jobs WHERE provider=$1 AND event_id=$2",
                    provider, event_id,
                )
                return {"job_id": str(existing), "deduplicated": True}
            await conn.execute(
                "INSERT INTO job_events (job_id, step, status, detail) VALUES ($1,'ingress','accepted',$2)",
                job_id, provider,
            )
    return {"job_id": str(job_id), "deduplicated": False}


@app.post("/jobs/{job_id}/cancel")
async def cancel_job(job_id: str, token: str = ""):
    _check_token(token)
    jid = uuid.UUID(job_id)
    async with app.state.pool.acquire() as conn:
        st = await conn.fetchval("SELECT state FROM webhook_jobs WHERE job_id=$1", jid)
        if not st:
            raise HTTPException(status_code=404)
        if st == "done":
            return {"job_id": job_id, "state": st}
        new_st = "cancelled" if st in ("queued", "retry_wait", "buffered") else "cancel_requested"
        await conn.execute("UPDATE webhook_jobs SET state=$2, updated_at=now() WHERE job_id=$1", jid, new_st)
        await conn.execute("INSERT INTO job_events (job_id, step, status, detail) VALUES ($1,'cancel',$2,'api')", jid, new_st)
        return {"job_id": job_id, "state": new_st}


@app.post("/dlq/{job_id}/requeue")
async def requeue_dlq(job_id: str, token: str = ""):
    _check_token(token)
    jid = uuid.UUID(job_id)
    async with app.state.pool.acquire() as conn:
        await conn.execute(
            "UPDATE webhook_jobs SET state='queued', dlq_reason=NULL, next_retry_at=NULL, updated_at=now() WHERE job_id=$1 AND state='dlq'",
            jid,
        )
    return {"job_id": job_id, "state": "queued"}


@app.get("/metrics")
async def metrics():
    async with app.state.pool.acquire() as conn:
        rows = await conn.fetch("SELECT state, COUNT(*) AS cnt FROM webhook_jobs GROUP BY state")
        cb = await conn.fetch("SELECT provider, state, failures FROM circuit_breaker_state")
    lines = [f'webhook_jobs_total{{state="{r["state"]}"}} {r["cnt"]}' for r in rows]
    lines += [f'circuit_breaker_state{{provider="{c["provider"]}",state="{c["state"]}"}} {c["failures"]}' for c in cb]
    return PlainTextResponse("\n".join(lines) + "\n")


def expected_job_id(provider: str, event_id: str) -> uuid.UUID:
    return uuid.uuid5(uuid.NAMESPACE_DNS, f"{provider}:{event_id}")


@app.post("/lab/run-all")
async def run_all(request: Request, token: str = ""):
    _check_token(token)
    base_url = str(request.base_url).rstrip("/")
    pool = app.state.pool
    results = []
    rid = uuid.uuid4().hex[:6]

    async def send_hook(provider: str, payload: dict, raw_override: bytes | None = None, sig_override: str | None = None):
        raw = raw_override if raw_override is not None else json.dumps(payload).encode()
        sig = sig_override if sig_override is not None else sign_payload(raw)
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.post(f"{base_url}/webhooks/{provider}", content=raw, headers={"X-Signature": sig})
            return r.status_code, (r.json() if r.headers.get("content-type", "").startswith("application/json") else {})

    # 1. Duplicate webhook
    t1 = f"lab_dup_{uuid.uuid4().hex[:6]}"
    ev1 = f"evt_1_{rid}"
    _, d1 = await send_hook("stripe", {"event_id": ev1, "tenant_id": t1})
    _, d2 = await send_hook("stripe", {"event_id": ev1, "tenant_id": t1})
    await asyncio.sleep(2.0)
    async with pool.acquire() as conn:
        jobs_cnt = await conn.fetchval("SELECT COUNT(*) FROM webhook_jobs WHERE tenant_id=$1", t1)
        fx_cnt = await conn.fetchval("SELECT COUNT(*) FROM side_effect_calls WHERE job_id=$1", uuid.UUID(d1["job_id"]))
    ok = d1["job_id"] == d2["job_id"] and jobs_cnt == 1 and fx_cnt == 1
    results.append({"name": "duplicate_webhook", "pass": ok, "expected": "1 job, 1 effect", "actual": f"{jobs_cnt} jobs, {fx_cnt} effects"})

    # 2. Same event_id, different provider
    t2 = f"lab_prov_{uuid.uuid4().hex[:6]}"
    ev2 = f"evt_shared_{rid}"
    _, p1 = await send_hook("stripe", {"event_id": ev2, "tenant_id": t2})
    _, p2 = await send_hook("adyen", {"event_id": ev2, "tenant_id": t2})
    results.append({"name": "same_event_diff_provider", "pass": p1["job_id"] != p2["job_id"], "expected": "2 jobs", "actual": f"{p1['job_id']} vs {p2['job_id']}"})

    # 3. Bad signature -> 401
    code, _ = await send_hook("stripe", {"event_id": f"evt_bad_{rid}"}, sig_override="sha256=deadbeef")
    results.append({"name": "bad_signature", "pass": code == 401, "expected": "401", "actual": str(code)})

    # 4. Invalid JSON with valid signature -> 400
    raw_bad = b"{broken"
    code, _ = await send_hook("stripe", {}, raw_override=raw_bad, sig_override=sign_payload(raw_bad))
    results.append({"name": "invalid_json", "pass": code == 400, "expected": "400", "actual": str(code)})

    # 5. Large payload -> 413
    raw_big = b'{"event_id":"big","pad":"' + (b"x" * (MAX_BYTES + 10)) + b'"}'
    code, _ = await send_hook("stripe", {}, raw_override=raw_big, sig_override=sign_payload(raw_big))
    results.append({"name": "large_payload", "pass": code == 413, "expected": "413", "actual": str(code)})

    # 6. Out-of-order seq=2 before seq=1 -> buffered, then unblocked
    t6 = f"lab_ooo_{uuid.uuid4().hex[:6]}"
    agg6 = f"agg_{t6}"
    _, j2 = await send_hook("stripe", {"event_id": f"s2_{rid}", "tenant_id": t6, "aggregate_id": agg6, "sequence": 2})
    await asyncio.sleep(1.5)
    async with pool.acquire() as conn:
        st_before = await conn.fetchval("SELECT state FROM webhook_jobs WHERE job_id=$1", uuid.UUID(j2["job_id"]))
    await send_hook("stripe", {"event_id": f"s1_{rid}", "tenant_id": t6, "aggregate_id": agg6, "sequence": 1})
    await asyncio.sleep(3.0)
    async with pool.acquire() as conn:
        st_after = await conn.fetchval("SELECT state FROM webhook_jobs WHERE job_id=$1", uuid.UUID(j2["job_id"]))
    results.append({"name": "out_of_order_seq", "pass": st_before == "buffered" and st_after == "done", "expected": "buffered->done", "actual": f"{st_before}->{st_after}"})

    # 7. Sequence gap timeout -> dlq
    t7 = f"lab_gap_{uuid.uuid4().hex[:6]}"
    agg7 = f"agg_{t7}"
    _, jg = await send_hook("stripe", {"event_id": f"g9_{rid}", "tenant_id": t7, "aggregate_id": agg7, "sequence": 9})
    async with pool.acquire() as conn:
        await conn.execute(
            "INSERT INTO aggregate_buffers (aggregate_id, tenant_id, expected_seq, gap_deadline) VALUES ($1,$2,1,$3) ON CONFLICT (aggregate_id) DO UPDATE SET gap_deadline=$3",
            agg7, t7, datetime.now(timezone.utc) - timedelta(seconds=1),
        )
    await asyncio.sleep(2.0)
    async with pool.acquire() as conn:
        row = await conn.fetchrow("SELECT state, dlq_reason FROM webhook_jobs WHERE job_id=$1", uuid.UUID(jg["job_id"]))
    ok = row and row["state"] == "dlq" and row["dlq_reason"] == "sequence_gap_timeout"
    results.append({"name": "sequence_gap_timeout", "pass": ok, "expected": "dlq:sequence_gap_timeout", "actual": f"{row['state']}:{row['dlq_reason']}"})

    # 8. Kill before side effect
    t8 = f"lab_k1_{uuid.uuid4().hex[:6]}"
    ev8 = f"k1_{rid}"
    jid_k1 = expected_job_id("stripe", ev8)
    async with pool.acquire() as conn:
        await conn.execute("INSERT INTO fault_rules (scope_key, mode) VALUES ($1,'kill_before_effect') ON CONFLICT (scope_key) DO UPDATE SET mode='kill_before_effect'", f"job:{jid_k1}")
    await send_hook("stripe", {"event_id": ev8, "tenant_id": t8})
    await asyncio.sleep(2.0)
    async with pool.acquire() as conn:
        ev = await conn.fetchval("SELECT COUNT(*) FROM job_events WHERE job_id=$1 AND step='fault'", jid_k1)
        fx = await conn.fetchval("SELECT COUNT(*) FROM side_effect_calls WHERE job_id=$1", jid_k1)
    results.append({"name": "kill_before_effect", "pass": ev >= 1 and fx == 0, "expected": "fault>=1, effect=0", "actual": f"fault={ev}, effect={fx}"})

    # 9. Kill after side effect before commit -> recovered, effect == 1
    t9 = f"lab_k2_{uuid.uuid4().hex[:6]}"
    ev9 = f"k2_{rid}"
    jid_k2 = expected_job_id("stripe", ev9)
    async with pool.acquire() as conn:
        await conn.execute("INSERT INTO fault_rules (scope_key, mode) VALUES ($1,'kill_after_effect_before_commit') ON CONFLICT (scope_key) DO UPDATE SET mode='kill_after_effect_before_commit'", f"job:{jid_k2}")
    await send_hook("stripe", {"event_id": ev9, "tenant_id": t9})
    await asyncio.sleep(10.0)
    async with pool.acquire() as conn:
        st = await conn.fetchval("SELECT state FROM webhook_jobs WHERE job_id=$1", jid_k2)
        fx = await conn.fetchval("SELECT COUNT(*) FROM side_effect_calls WHERE job_id=$1", jid_k2)
    results.append({"name": "kill_after_effect_recovery", "pass": st == "done" and fx == 1, "expected": "done, effect=1", "actual": f"{st}, effect={fx}"})

    # 10. Simulate 429 + Retry-After
    t10 = f"lab_429_{uuid.uuid4().hex[:6]}"
    ev10 = f"r429_{rid}"
    jid_429 = expected_job_id("stripe", ev10)
    async with pool.acquire() as conn:
        await conn.execute("INSERT INTO fault_rules (scope_key, mode, retry_after_sec) VALUES ($1,'rate_limit_429',1) ON CONFLICT (scope_key) DO UPDATE SET mode='rate_limit_429'", f"job:{jid_429}")
    await send_hook("stripe", {"event_id": ev10, "tenant_id": t10})
    await asyncio.sleep(4.0)
    async with pool.acquire() as conn:
        st = await conn.fetchval("SELECT state FROM webhook_jobs WHERE job_id=$1", jid_429)
    results.append({"name": "simulate_429_retry", "pass": st == "done", "expected": "done", "actual": str(st)})

    # 11. Simulate external timeout
    t11 = f"lab_to_{uuid.uuid4().hex[:6]}"
    ev11 = f"to1_{rid}"
    jid_to = expected_job_id("stripe", ev11)
    async with pool.acquire() as conn:
        await conn.execute("INSERT INTO fault_rules (scope_key, mode) VALUES ($1,'timeout') ON CONFLICT (scope_key) DO UPDATE SET mode='timeout'", f"job:{jid_to}")
    await send_hook("stripe", {"event_id": ev11, "tenant_id": t11})
    await asyncio.sleep(4.0)
    async with pool.acquire() as conn:
        st = await conn.fetchval("SELECT state FROM webhook_jobs WHERE job_id=$1", jid_to)
    results.append({"name": "simulate_timeout", "pass": st == "done", "expected": "done", "actual": str(st)})

    # 12. Cancel queued job
    t12 = f"lab_can_{uuid.uuid4().hex[:6]}"
    _, jcan = await send_hook("stripe", {"event_id": f"c1_{rid}", "tenant_id": t12})
    await cancel_job(jcan["job_id"], token=token)
    async with pool.acquire() as conn:
        st = await conn.fetchval("SELECT state FROM webhook_jobs WHERE job_id=$1", uuid.UUID(jcan["job_id"]))
        fx = await conn.fetchval("SELECT COUNT(*) FROM side_effect_calls WHERE job_id=$1", uuid.UUID(jcan["job_id"]))
    results.append({"name": "cancel_job", "pass": st in ("cancelled", "cancel_requested") and fx == 0, "expected": "cancelled, effect=0", "actual": f"{st}, effect={fx}"})

    # 13. DLQ requeue
    async with pool.acquire() as conn:
        dlq_id = await conn.fetchval("SELECT job_id FROM webhook_jobs WHERE state='dlq' LIMIT 1")
    if dlq_id:
        await requeue_dlq(str(dlq_id), token=token)
        async with pool.acquire() as conn:
            st = await conn.fetchval("SELECT state FROM webhook_jobs WHERE job_id=$1", dlq_id)
        results.append({"name": "dlq_requeue", "pass": st in ("queued", "leased", "running", "done"), "expected": "requeued", "actual": str(st)})
    else:
        results.append({"name": "dlq_requeue", "pass": False, "expected": "dlq job exists", "actual": "none"})

    # 14. Circuit breaker DB state
    async with pool.acquire() as conn:
        cb = await conn.fetchrow("SELECT state FROM circuit_breaker_state WHERE provider='stripe'")
    results.append({"name": "circuit_breaker_db", "pass": cb is not None, "expected": "row exists", "actual": str(cb["state"] if cb else None)})

    # 15. Backpressure / fairness: noisy vs quiet
    t_noisy = f"lab_noisy_{uuid.uuid4().hex[:6]}"
    t_quiet = f"lab_quiet_{uuid.uuid4().hex[:6]}"
    for i in range(15):
        await send_hook("stripe", {"event_id": f"n_{i}_{rid}", "tenant_id": t_noisy})
    _, jq = await send_hook("stripe", {"event_id": f"q_0_{rid}", "tenant_id": t_quiet})
    await asyncio.sleep(5.0)
    async with pool.acquire() as conn:
        q_state = await conn.fetchval("SELECT state FROM webhook_jobs WHERE job_id=$1", uuid.UUID(jq["job_id"]))
    results.append({"name": "noisy_vs_quiet_fairness", "pass": q_state == "done", "expected": "done", "actual": str(q_state)})

    passed = sum(1 for r in results if r["pass"])
    return {"passed": passed, "total": len(results), "results": results}


@app.get("/lab", response_class=HTMLResponse)
async def lab(token: str = ""):
    _check_token(token)
    return """<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{font-family:system-ui;margin:12px;overflow-x:hidden;background:#0f1115;color:#e6e8ec}
button{min-height:44px;width:100%;font-size:16px;border-radius:8px;border:0;background:#2563eb;color:#fff}
.row{padding:8px;margin:6px 0;border-radius:6px;background:#1a1d24;word-break:break-word}</style>
<h3>iPhone Chaos Console</h3>
<button onclick="runAll()">Run all (15)</button>
<pre id="out" style="white-space:pre-wrap"></pre>
<script>
const tok = new URLSearchParams(location.search).get('token');
async function runAll(){
  document.getElementById('out').textContent = 'Running...';
  const r = await fetch(`/lab/run-all?token=${encodeURIComponent(tok)}`, {method:'POST'});
  const data = await r.json();
  document.getElementById('out').textContent = JSON.stringify(data, null, 2);
}
</script>"""
