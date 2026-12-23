import hashlib
import hmac
import json
import os
import uuid
import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse

app = FastAPI()

SECRET = os.getenv("WEBHOOK_SECRET", "dev-secret").encode()
ADMIN_TOKEN = os.getenv("ADMIN_TOKEN", "dev-token")
MAX_BYTES = 256 * 1024
SEEN_JOBS: dict[str, str] = {}


def sign_payload(raw: bytes) -> str:
    return "sha256=" + hmac.new(SECRET, raw, hashlib.sha256).hexdigest()


def verify_sig(raw: bytes, sig: str | None) -> bool:
    if not sig or not sig.startswith("sha256="):
        return False
    expected = hmac.new(SECRET, raw, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig.removeprefix("sha256="))


@app.post("/webhooks/{provider}", status_code=202)
async def ingress(
    provider: str,
    request: Request,
    x_signature: str | None = Header(default=None),
):
    raw = await request.body()
    if len(raw) > MAX_BYTES:
        raise HTTPException(status_code=413, detail="payload too large")
    if not verify_sig(raw, x_signature):
        raise HTTPException(status_code=401, detail="bad signature")
    try:
        body = json.loads(raw.decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=400, detail="invalid json")

    event_id = body.get("event_id") if isinstance(body, dict) else None
    if not event_id:
        raise HTTPException(status_code=400, detail="missing event_id")

    key = f"{provider}:{event_id}"
    if key in SEEN_JOBS:
        return {"job_id": SEEN_JOBS[key], "deduplicated": True}

    job_id = str(uuid.uuid4())
    SEEN_JOBS[key] = job_id
    return {"job_id": job_id, "deduplicated": False}


@app.post("/lab/self-test")
async def self_test(request: Request, token: str = ""):
    if token != ADMIN_TOKEN:
        raise HTTPException(status_code=403)

    base_url = str(request.base_url).rstrip("/")
    results = []

    async with httpx.AsyncClient(timeout=10.0) as client:
        # a) bad_signature
        raw_a = b'{"event_id":"evt_bad_sig"}'
        ra = await client.post(
            f"{base_url}/webhooks/stripe",
            content=raw_a,
            headers={"X-Signature": "sha256=dead"},
        )
        results.append({
            "name": "bad_signature",
            "expected": "401",
            "actual": str(ra.status_code),
            "pass": ra.status_code == 401,
        })

        # b) invalid_json
        raw_b = b"{broken"
        rb = await client.post(
            f"{base_url}/webhooks/stripe",
            content=raw_b,
            headers={"X-Signature": sign_payload(raw_b)},
        )
        results.append({
            "name": "invalid_json",
            "expected": "400",
            "actual": str(rb.status_code),
            "pass": rb.status_code == 400,
        })

        # c) large_payload
        raw_c = b'{"event_id":"evt_big","pad":"' + (b"x" * (MAX_BYTES + 16)) + b'"}'
        rc = await client.post(
            f"{base_url}/webhooks/stripe",
            content=raw_c,
            headers={"X-Signature": sign_payload(raw_c)},
        )
        results.append({
            "name": "large_payload",
            "expected": "413",
            "actual": str(rc.status_code),
            "pass": rc.status_code == 413,
        })

        # d) duplicate_webhook
        evt_id = f"evt_dup_{uuid.uuid4().hex[:8]}"
        raw_d = json.dumps({"event_id": evt_id}).encode()
        headers_d = {"X-Signature": sign_payload(raw_d)}
        rd1 = await client.post(f"{base_url}/webhooks/stripe", content=raw_d, headers=headers_d)
        rd2 = await client.post(f"{base_url}/webhooks/stripe", content=raw_d, headers=headers_d)
        j1 = rd1.json() if rd1.status_code == 202 else {}
        j2 = rd2.json() if rd2.status_code == 202 else {}
        ok_d = (
            rd1.status_code == 202
            and rd2.status_code == 202
            and bool(j1.get("job_id"))
            and j1.get("job_id") == j2.get("job_id")
            and j2.get("deduplicated") is True
        )
        results.append({
            "name": "duplicate_webhook",
            "expected": "202 same job_id, deduplicated=true",
            "actual": f"{rd1.status_code}/{rd2.status_code} {j1.get('job_id')}=={j2.get('job_id')} dedup={j2.get('deduplicated')}",
            "pass": ok_d,
        })

    passed = sum(1 for r in results if r["pass"])
    return {"passed": passed, "total": len(results), "results": results}


@app.get("/lab", response_class=HTMLResponse)
async def lab(token: str = ""):
    if token != ADMIN_TOKEN:
        raise HTTPException(status_code=403)
    return """<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Mini Chaos Console</title>
<style>
  html, body { margin: 0; padding: 16px; max-width: 100%; overflow-x: hidden; font-family: system-ui, sans-serif; font-size: 16px; background: #0f1115; color: #e6e8ec; box-sizing: border-box; }
  *, *::before, *::after { box-sizing: inherit; }
  button { width: 100%; min-height: 48px; font-size: 16px; font-weight: 600; border: 0; border-radius: 10px; background: #2563eb; color: #fff; cursor: pointer; }
  pre { margin-top: 16px; padding: 12px; background: #171a21; border-radius: 10px; font-size: 16px; white-space: pre-wrap; word-break: break-word; overflow-x: hidden; }
</style>
</head>
<body>
  <button id="run" onclick="runTest()">Run self-test (4 scenarios)</button>
  <pre id="out">Нажми кнопку для запуска.</pre>
  <script>
    const token = new URLSearchParams(location.search).get("token") || "";
    async function runTest() {
      const btn = document.getElementById("run");
      const out = document.getElementById("out");
      btn.disabled = true;
      out.textContent = "Running...";
      try {
        const res = await fetch(`/lab/self-test?token=${encodeURIComponent(token)}`, { method: "POST" });
        const data = await res.json();
        out.textContent = JSON.stringify(data, null, 2);
      } catch (e) {
        out.textContent = String(e);
      } finally {
        btn.disabled = false;
      }
    }
  </script>
</body>
</html>"""
