"""Rule-based + ML scam detector for job postings."""
import os, re, math
from dataclasses import dataclass, asdict

MODEL_PATH = os.getenv("MODEL_PATH", "model.joblib")

PHRASES = {  # regex -> (weight, explanation)
    r"no experience (needed|required|necessary)": (8, "Promises a job with no experience required"),
    r"(earn|make) .{0,20}(from|at) home": (8, "'Earn from home' style pitch"),
    r"(urgent|immediate)ly? (hiring|joining|start)": (8, "Urgency pressure tactics"),
    r"limited (slots|positions|vacancies)": (8, "Artificial scarcity"),
    r"(guaranteed|assured) (income|salary|job|selection|placement)": (12, "Guarantees income or hiring"),
    r"no interview": (14, "Offers a job without an interview"),
    r"(hired|selected) (immediately|instantly|on the spot)": (10, "Instant hiring claim"),
    r"(whatsapp|telegram|signal)\b": (10, "Asks you to continue on a messaging app"),
    r"work (only )?\d+ (hours?|hrs?) (a|per) (day|week)": (6, "Very low hours for high pay"),
    r"be your own boss|financial freedom|passive income|easy money": (10, "Get-rich-quick language"),
    r"personal (assistant|shopper)|mystery shopper|package (forwarding|reshipping)": (10, "Role type commonly used in scams"),
    r"confidential|do not (tell|share)": (6, "Pushes secrecy"),
    r"(ssn|social security|passport (copy|scan)|aadhaar|bank (account )?(details|login)|otp)": (18, "Requests sensitive identity/bank data up front"),
}

PAYMENT = {
    r"(registration|application|processing|training|security|onboarding|admin|verification) (fee|charge|deposit)": "Asks for an upfront fee",
    r"(pay|send|transfer|deposit) .{0,30}(for|to cover) .{0,20}(equipment|laptop|kit|software|visa|uniform|training)": "Asks you to pay for equipment or training",
    r"(gift ?cards?|itunes|google play card|steam card)": "Mentions gift cards as payment",
    r"(bitcoin|crypto(currency)?|usdt|btc)": "Mentions cryptocurrency payment",
    r"(western union|moneygram|wire transfer|zelle|cash ?app)": "Mentions untraceable money transfer services",
    r"(cheque|check) (will be )?(sent|mailed|deposit)|deposit (the )?(cheque|check)": "Check-deposit scheme pattern (overpayment scam)",
    r"refundable (fee|deposit)": "'Refundable' deposit claim",
}

FREE_MAIL = {"gmail.com","yahoo.com","outlook.com","hotmail.com","aol.com","proton.me","protonmail.com","mail.com","gmx.com","yandex.com","rediffmail.com"}
BAD_TLDS = {"xyz","top","click","work","buzz","loan","icu","gq","tk","ml","cf","ga","monster","rest"}
SHORTENERS = {"bit.ly","tinyurl.com","t.co","goo.gl","cutt.ly","rb.gy","is.gd","shorturl.at"}

@dataclass
class Finding:
    category: str
    message: str
    weight: float
    evidence: str = ""

def _ctx(text, m, w=30):
    return text[max(0, m.start()-w): m.end()+w].replace("\n", " ").strip()

def check_phrases(text):
    out = []
    for pat, (w, msg) in PHRASES.items():
        m = re.search(pat, text, re.I)
        if m: out.append(Finding("Suspicious phrase", msg, w, _ctx(text, m)))
    return out

def check_payment(text):
    out = []
    for pat, msg in PAYMENT.items():
        m = re.search(pat, text, re.I)
        if m: out.append(Finding("Payment request", msg, 30, _ctx(text, m)))
    return out

_PERIOD = {"hour":2080,"hr":2080,"day":260,"week":52,"wk":52,"month":12,"mo":12,"year":1,"yr":1,"annum":1}
def check_salary(text):
    out = []
    pat = r"(?:\$|usd|£|€|rs\.?|inr|₹)\s?(\d[\d,]*(?:\.\d+)?)\s?(k)?(?:\s?(?:-|to)\s?(?:\$|£|€|₹)?\s?(\d[\d,]*(?:\.\d+)?)\s?(k)?)?\s*(?:/|per|a|each)?\s*(hour|hr|day|week|wk|month|mo|year|yr|annum)?"
    entry = re.search(r"no experience|entry[- ]level|fresher|beginner|students?|anyone can", text, re.I)
    for m in re.finditer(pat, text, re.I):
        period = (m.group(5) or "").lower()
        if not period: continue
        hi = m.group(3) or m.group(1)
        v = float(hi.replace(",", "")) * (1000 if (m.group(4) or m.group(2)) else 1)
        annual = v * _PERIOD[period]
        usd_like = "₹" not in m.group(0) and not re.search(r"rs|inr", m.group(0), re.I)
        if usd_like and entry and annual > 100_000:
            out.append(Finding("Unrealistic salary", f"Very high pay (~{annual:,.0f}/yr equivalent) for an entry-level/no-experience role", 25, m.group(0).strip()))
        elif usd_like and period in ("hour","hr") and v > 100:
            out.append(Finding("Unrealistic salary", f"Hourly rate of {v:,.0f} is far above normal", 20, m.group(0).strip()))
        elif usd_like and period in ("day",) and v > 1000:
            out.append(Finding("Unrealistic salary", f"Daily pay of {v:,.0f} is unusually high", 20, m.group(0).strip()))
        elif usd_like and period in ("week","wk") and v > 5000:
            out.append(Finding("Unrealistic salary", f"Weekly pay of {v:,.0f} is unusually high", 20, m.group(0).strip()))
        if out: break
    return out

def _domain_root(d): return d.split(".")[0] if d else ""

def check_company_contact(company, email, phone, url, text):
    out = []
    if not company or len(company.strip()) < 2:
        out.append(Finding("Company", "No company name given", 12))
    if email:
        dom = email.split("@")[-1].lower().strip()
        if dom in FREE_MAIL:
            out.append(Finding("Contact", f"Recruiter uses a free email provider ({dom}) instead of a company domain", 15, email))
        elif company:
            slug = re.sub(r"[^a-z0-9]", "", company.lower())
            root = re.sub(r"[^a-z0-9]", "", _domain_root(dom))
            if slug and root and slug[:5] not in root and root[:5] not in slug:
                out.append(Finding("Contact", f"Email domain '{dom}' doesn't match company '{company}'", 12, email))
        if dom.split(".")[-1] in BAD_TLDS:
            out.append(Finding("Contact", f"Email domain uses a TLD often abused by scammers (.{dom.split('.')[-1]})", 12, email))
        if re.search(r"(hr|career|jobs?|recruit)\w*\d{3,}@", email, re.I):
            out.append(Finding("Contact", "Email address looks auto-generated", 8, email))
    elif not phone:
        out.append(Finding("Contact", "No contact details provided", 6))
    if not email and phone and re.search(r"whatsapp|telegram", text, re.I):
        out.append(Finding("Contact", "Only a phone/messaging contact is offered", 8, phone))
    for u in re.findall(r"https?://([^/\s]+)", (url or "") + " " + text):
        u = u.lower().replace("www.", "")
        if u in SHORTENERS:
            out.append(Finding("Contact", f"Uses a link shortener ({u}) that hides the real destination", 12, u)); break
        if u.split(".")[-1] in BAD_TLDS:
            out.append(Finding("Contact", f"Link domain {u} uses a high-risk TLD", 10, u)); break
    return out

def style_checks(text):
    out = []
    letters = [c for c in text if c.isalpha()]
    if letters and sum(c.isupper() for c in letters)/len(letters) > 0.35:
        out.append(Finding("Style", "Excessive capital letters", 5))
    if text.count("!") >= 4:
        out.append(Finding("Style", "Excessive exclamation marks", 4))
    if len(text.split()) < 40:
        out.append(Finding("Style", "Very vague / short description with no real duties or requirements", 8))
    return out

_model = None
def ml_probability(text):
    global _model
    if _model is None:
        if not os.path.exists(MODEL_PATH): _model = False
        else:
            import joblib; _model = joblib.load(MODEL_PATH)
    if _model is False: return None
    return float(_model.predict_proba([text])[0][1])

def level(score):
    return "LOW" if score < 25 else "MEDIUM" if score < 50 else "HIGH" if score < 75 else "CRITICAL"

def analyze(text, title="", company="", email="", phone="", url="", extra_findings=None):
    full = f"{title}\n{text}"
    findings = (check_phrases(full) + check_salary(full) + check_payment(full)
                + check_company_contact(company, email, phone, url, full) + style_checks(text)
                + (extra_findings or []))
    total = sum(f.weight for f in findings)
    rule_score = 100 * (1 - math.exp(-total / 45))
    p = ml_probability(full)
    score = rule_score if p is None else 0.65 * rule_score + 0.35 * 100 * p
    # an upfront payment request is a near-certain scam signal
    if any(f.category == "Payment request" for f in findings): score = max(score, 70)
    if any(f.category == "Database match" for f in findings): score = max(score, 85)
    score = int(round(min(score, 100)))
    findings.sort(key=lambda f: -f.weight)
    top = [f.message for f in findings[:3]]
    summary = (f"{level(score)} risk. Main reasons: " + "; ".join(top)) if top else "No red flags detected."
    return {"risk_score": score, "risk_level": level(score), "ml_probability": p,
            "summary": summary, "findings": [asdict(f) for f in findings]}
