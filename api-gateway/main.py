from fastapi import FastAPI, Request, Response
import httpx

app = FastAPI()
SECURITY_SERVICE_URL = "http://security-service:8000/process"

@app.get("/health")
async def health():
    return {"status": "ok"}

@app.post("/api/data")
async def proxy(request: Request):
    body = await request.body()
    headers = {
        "X-Client-Cert": request.headers.get("X-Client-Cert", ""),
        "X-HMAC-Signature": request.headers.get("X-HMAC-Signature", ""),
    }
    async with httpx.AsyncClient() as client:
        resp = await client.post(SECURITY_SERVICE_URL, content=body, headers=headers, timeout=5.0)
    return Response(content=resp.content, status_code=resp.status_code, media_type="application/json")
