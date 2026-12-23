import hashlib
import hmac
import json
import os
import uuid
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse

ADMIN_TOKEN = os.getenv("ADMIN_TOKEN", "")
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "")
if not ADMIN_TOKEN or not WEBHOOK_SECRET:
    raise RuntimeError("ADMIN_TOKEN and WEBHOOK_SECRET must be set")

MAX_BODY = 256 * 1024
jobs: dict[str, str] = {}
app = FastAPI(title="Mini Chaos Console")


def signature_for(raw: bytes) -> str:
    digest = hmac.new(WEBHOOK_SECRET.encode(), raw, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


@app.post("/webhooks/{provider}")
async def receive_webhook(provider: str, request: Request):
    raw = await request.body()
    if len(raw) > MAX_BODY:
        raise HTTPException(status_code=413, detail="payload too large")

    supplied = request.headers.get("X-Signature", "")
    if not hmac.compare_digest(supplied, signature_for(raw)):
        raise HTTPException(status_code=401, detail="invalid signature")

    try:
        body: Any = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="invalid JSON")
    if not isinstance(body, dict) or not body.get("event_id"):
        raise HTTPException(status_code=400, detail="event_id is required")

    key = f"{provider}:{body['event_id']}"
    existing = jobs.get(key)
    if existing is not None:
        return JSONResponse(status_code=202, content={"job_id": existing, "deduplicated": True})

    job_id = str(uuid.uuid4())
    jobs[key] = job_id
    return JSONResponse(status_code=202, content={"job_id": job_id, "deduplicated": False})


def require_admin(token: str) -> None:
    if not hmac.compare_digest(token, ADMIN_TOKEN):
        raise HTTPException(status_code=403, detail="forbidden")


@app.post("/lab/self-test")
async def self_test(request: Request, token: str = Query(...)):
    require_admin(token)
    base_url = os.getenv("RENDER_EXTERNAL_URL", "").rstrip("/")
    if not base_url:
        base_url = str(request.base_url).rstrip("/")
    url = f"{base_url}/webhooks/stripe"

    async def send(raw: bytes, signature: str | None = None):
        headers = {"X-Signature": signature} if signature is not None else {}
        async with httpx.AsyncClient(timeout=15.0) as client:
            return await client.post(url, content=raw, headers=headers)

    results = []
    raw = json.dumps({"event_id": f"selftest-bad-{uuid.uuid4()}"}).encode()
    response = await send(raw, "sha256=dead")
    results.append({"name": "bad_signature", "expected": 401, "actual": response.status_code, "pass": response.status_code == 401})

    raw = b"{broken"
    response = await send(raw, signature_for(raw))
    results.append({"name": "invalid_json", "expected": 400, "actual": response.status_code, "pass": response.status_code == 400})

    raw = b"x" * (MAX_BODY + 1)
    response = await send(raw, signature_for(raw))
    results.append({"name": "large_payload", "expected": 413, "actual": response.status_code, "pass": response.status_code == 413})

    event_id = f"selftest-duplicate-{uuid.uuid4()}"
    raw = json.dumps({"event_id": event_id}).encode()
    signature = signature_for(raw)
    first = await send(raw, signature)
    second = await send(raw, signature)
    first_data = first.json() if first.headers.get("content-type", "").startswith("application/json") else {}
    second_data = second.json() if second.headers.get("content-type", "").startswith("application/json") else {}
    actual = {
        "first_status": first.status_code,
        "second_status": second.status_code,
        "same_job_id": bool(first_data.get("job_id")) and first_data.get("job_id") == second_data.get("job_id"),
        "second_deduplicated": second_data.get("deduplicated") is True,
    }
    passed = first.status_code == 202 and second.status_code == 202 and actual["same_job_id"] and actual["second_deduplicated"]
    results.append({
        "name": "duplicate_webhook",
        "expected": {"statuses": [202, 202], "same_job_id": True, "second_deduplicated": True},
        "actual": actual,
        "pass": passed,
    })
    return {"passed": sum(1 for item in results if item["pass"]), "total": 4, "results": results}


@app.get("/lab", response_class=HTMLResponse)
async def lab(token: str = Query(...)):
    require_admin(token)
    safe_token = json.dumps(token)
    html = """<!doctype html> <html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"> <title>Mini Chaos Console</title><style> *{box-sizing:border-box}html,body{margin:0;max-width:100%;overflow-x:hidden}body{font-family:system-ui,sans-serif;font-size:16px;padding:20px;background:#101318;color:#f4f6f8}main{width:100%;max-width:720px;margin:0 auto}h1{font-size:24px}button{width:100%;min-height:48px;padding:12px 16px;border:0;border-radius:12px;font:inherit;font-weight:700;background:#d7ff63;color:#111;cursor:pointer}button:disabled{opacity:.6}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#1b2028;border-radius:12px;padding:16px;min-height:80px}p{line-height:1.5;color:#c3cad4} </style></head><body><main><h1>Mini Chaos Console</h1><p>Four ingress checks, executed through real HTTP requests.</p> <button id="run">Run self-test (4 scenarios)</button><pre id="output">Ready.</pre></main><script> const token = TOKEN_VALUE; const button=document.getElementById('run');const output=document.getElementById('output'); button.addEventListener('click',async()=>{button.disabled=true;output.textContent='Running…';try{const response=await fetch('/lab/self-test?token='+encodeURIComponent(token),{method:'POST'});const data=await response.json();output.textContent=JSON.stringify(data,null,2)}catch(error){output.textContent=String(error)}finally{button.disabled=false}}); </script></body></html>""".replace("TOKEN_VALUE", safe_token)
    return HTMLResponse(html)
