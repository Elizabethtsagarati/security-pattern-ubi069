import json
from fastapi import FastAPI, Response
from pydantic import BaseModel
from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST

app = FastAPI()

REQUESTS_TOTAL = Counter("security_requests_total", "Total requests", ["status"])
HMAC_ATTACKS = Counter("security_hmac_mismatch_attacks_total", "Blocked ARP-spoofing / HMAC attacks")
MTLS_ATTACKS = Counter("security_mtls_invalid_cert_attacks_total", "Blocked MAC-spoofing / mTLS attacks")
VALIDATION_DURATION = Histogram("security_validation_duration_seconds", "Validation duration in seconds")

class LogEvent(BaseModel):
    event_type: str
    source_ip: str
    timestamp: str
    severity: str
    duration: float = 0.005

@app.get("/health")
async def health():
    return {"status": "ok"}

"/api/logs"
async def receive_log(event: LogEvent):
    print(json.dumps(event.model_dump()), flush=True)
    VALIDATION_DURATION.observe(event.duration)
    if event.event_type == "ACCESS_GRANTED":
        REQUESTS_TOTAL.labels(status="allowed").inc()
    else:
        REQUESTS_TOTAL.labels(status="blocked").inc()
        if "HMAC" in event.event_type:
            HMAC_ATTACKS.inc()
        if "CERT" in event.event_type:
            MTLS_ATTACKS.inc()
    return {"status": "logged"}

@app.get("/metrics")
async def metrics():
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)
