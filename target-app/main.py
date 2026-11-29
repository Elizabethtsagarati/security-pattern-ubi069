from fastapi import FastAPI, Request

app = FastAPI()

@app.get("/health")
async def health():
    return {"status": "ok"}

@app.post("/data")
async def receive_data(request: Request):
    payload = await request.json()
    return {"status": "accepted", "received": payload}
