"""Shared logic used by both the FastAPI backend and the Streamlit app."""
import detector, db
from detector import Finding

db.init_db()

def analyze_posting(text, title="", company="", email="", phone="", url=""):
    matches = db.find_matches(text, company, email, phone)
    extra = [Finding("Database match", f"Matches {len(matches)} previously reported fraudulent posting(s) (same text, company, email or phone)", 60)] if matches else []
    res = detector.analyze(text, title, company, email, phone, url, extra)
    res["database_matches"] = matches
    return res

def report_posting(text, title="", company="", email="", phone="", url=""):
    res = detector.analyze(text, title, company, email, phone, url)
    rid = db.add_report(title, company, email, phone, url, text, res["risk_score"], res["summary"])
    return {"id": rid, "risk_score": res["risk_score"]}

def list_reports(limit=50): return db.list_reports(limit)
