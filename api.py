from fastapi import FastAPI
from pydantic import BaseModel
import detector, db
from detector import Finding

app = FastAPI(title="JobGuard API")
db.init_db()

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
def analyze(p: Posting):
    matches = db.find_matches(p.text, p.company, p.email, p.phone)
    extra = [Finding("Database match", f"Matches {len(matches)} previously reported fraudulent posting(s) (same text, company, email or phone)", 60)] if matches else []
    res = detector.analyze(p.text, p.title, p.company, p.email, p.phone, p.url, extra)
    res["database_matches"] = matches
    return res

@app.post("/report")
def report(p: Posting):
    res = detector.analyze(p.text, p.title, p.company, p.email, p.phone, p.url)
    rid = db.add_report(p.title, p.company, p.email, p.phone, p.url, p.text, res["risk_score"], res["summary"])
    return {"id": rid, "risk_score": res["risk_score"]}

@app.get("/reports")
def reports(limit: int = 50): return db.list_reports(limit)
