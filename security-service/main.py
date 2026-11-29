import os, hmac, hashlib, time
from datetime import datetime
from fastapi import FastAPI, Request, HTTPException
import httpx

app = FastAPI()

SECRET_KEY = os.getenv("HMAC_SECRET", "super_secret_key_for_hmac_validation").encode()
CA_SERVICE_URL = "http://ca-service:8000/verify"
MONITORING_URL = "http://monitoring-service:8000/api/logs"
TARGET_APP_URL = "http://target-app:8000/data"

async def log_security_event(event_type: str, source_ip: str, duration: float):
    log_data = {
        "event_type": event_type,
        "source_ip": source_ip,
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "severity": "CRITICAL" if "ATTACK" in event_type or "MISSING" in event_type else "INFO",
        "duration": duration,
    }
    async with httpx.AsyncClient() as client:
        try:
            await client.post(MONITORING_URL, json=log_data, timeout=5.0)
        except httpx.RequestError:
            pass

@app.get("/health")
async def health():
    return {"status": "ok"}

@app.post("/process")
async def process_data(request: Request):
    start = time.time()
    client_ip = request.client.host if request.client else "unknown"
    client_cert = request.headers.get("X-Client-Cert")
    if not client_cert:
        await log_security_event("MISSING_CERT", client_ip, time.time() - start)
        raise HTTPException(status_code=403, detail="Client certificate required")

    async with httpx.AsyncClient() as client:
        try:
            resp = await client.post(CA_SERVICE_URL, json={"cert": client_cert}, timeout=10.0)
            is_valid = resp.status_code == 200 and resp.json().get("is_valid")
        except httpx.RequestError:
            raise HTTPException(status_code=503, detail="Certificate Authority unavailable")

    if not is_valid:
        await log_security_event("INVALID_CERT_ATTACK", client_ip, time.time() - start)
        raise HTTPException(status_code=403, detail="Invalid or revoked certificate")

    received_hmac = request.headers.get("X-HMAC-Signature")
    if not received_hmac:
        await log_security_event("MISSING_HMAC", client_ip, time.time() - start)
        raise HTTPException(status_code=403, detail="Missing HMAC signature")

    body = await request.body()
    expected_hmac = hmac.new(SECRET_KEY, body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(received_hmac, expected_hmac):
        await log_security_event("HMAC_MISMATCH_ATTACK", client_ip, time.time() - start)
        raise HTTPException(status_code=403, detail="Data integrity violation")

    await log_security_event("ACCESS_GRANTED", client_ip, time.time() - start)
    async with httpx.AsyncClient() as client:
        target_resp = await client.post(TARGET_APP_URL, content=body, timeout=10.0)
    return target_resp.json()
