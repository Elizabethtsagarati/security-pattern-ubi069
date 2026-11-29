from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI()

class CertRequest(BaseModel):
    cert: str

@app.get("/health")
async def health():
    return {"status": "ok"}

@app.post("/verify")
async def verify_cert(req: CertRequest):
    return {"is_valid": req.cert == "VALID_CLIENT_CERT_X509"}
