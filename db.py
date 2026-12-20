import os, hashlib, re
from datetime import datetime
from sqlalchemy import create_engine, Column, Integer, String, Text, DateTime, or_
from sqlalchemy.orm import declarative_base, sessionmaker

URL = os.getenv("DATABASE_URL", "mysql+pymysql://root:password@localhost:3306/jobguard")
engine = create_engine(URL, pool_pre_ping=True)
Session = sessionmaker(bind=engine)
Base = declarative_base()

class ReportedPosting(Base):
    __tablename__ = "reported_postings"
    id = Column(Integer, primary_key=True)
    title = Column(String(255)); company = Column(String(255))
    contact_email = Column(String(255), index=True); contact_phone = Column(String(50), index=True)
    url = Column(String(500)); text_hash = Column(String(64), index=True)
    text = Column(Text); risk_score = Column(Integer); reason = Column(Text)
    reported_at = Column(DateTime, default=datetime.utcnow)

def init_db(): Base.metadata.create_all(engine)

def text_hash(t): return hashlib.sha256(re.sub(r"\s+", " ", t.lower()).strip().encode()).hexdigest()

def add_report(title, company, email, phone, url, text, score, reason):
    with Session() as s:
        r = ReportedPosting(title=title, company=company, contact_email=(email or "").lower(),
                            contact_phone=phone, url=url, text_hash=text_hash(text), text=text,
                            risk_score=score, reason=reason)
        s.add(r); s.commit(); return r.id

def find_matches(text, company="", email="", phone=""):
    conds = [ReportedPosting.text_hash == text_hash(text)]
    if email: conds.append(ReportedPosting.contact_email == email.lower())
    if phone: conds.append(ReportedPosting.contact_phone == phone)
    if company: conds.append(ReportedPosting.company.ilike(company))
    with Session() as s:
        return [{"id": r.id, "company": r.company, "email": r.contact_email, "reported_at": str(r.reported_at)}
                for r in s.query(ReportedPosting).filter(or_(*conds)).limit(5)]

def list_reports(limit=50):
    with Session() as s:
        return [{"id": r.id, "title": r.title, "company": r.company, "email": r.contact_email,
                 "risk_score": r.risk_score, "reported_at": str(r.reported_at)}
                for r in s.query(ReportedPosting).order_by(ReportedPosting.id.desc()).limit(limit)]
