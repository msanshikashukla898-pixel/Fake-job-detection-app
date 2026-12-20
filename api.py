from fastapi import FastAPI
from pydantic import BaseModel
import service

app = FastAPI(title="JobGuard API")

class Posting(BaseModel):
    text: str
    title: str = ""
    company: str = ""
    email: str = ""
    phone: str = ""
    url: str = ""

@app.get("/health")
def health(): return {"ok": True}

@app.post("/analyze")
def analyze(p: Posting): return service.analyze_posting(**p.model_dump())

@app.post("/report")
def report(p: Posting): return service.report_posting(**p.model_dump())

@app.get("/reports")
def reports(limit: int = 50): return service.list_reports(limit)
