import os, streamlit as st

# Streamlit Cloud: put DATABASE_URL / API_URL in App settings -> Secrets
for k in ("DATABASE_URL", "API_URL"):
    try:
        if k in st.secrets: os.environ[k] = st.secrets[k]
    except Exception:
        pass

API = os.getenv("API_URL")  # optional: if unset, the app runs standalone

if API:
    import requests
    def analyze(p): return requests.post(f"{API}/analyze", json=p, timeout=30).json()
    def report(p): return requests.post(f"{API}/report", json=p, timeout=30).json()
    def reports(): return requests.get(f"{API}/reports", timeout=30).json()
else:
    import service
    def analyze(p): return service.analyze_posting(**p)
    def report(p): return service.report_posting(**p)
    def reports(): return service.list_reports()

st.set_page_config(page_title="JobGuard", page_icon="🛡️")
st.title("🛡️ JobGuard: Fake Job Detector")
tab1, tab2 = st.tabs(["Analyze", "Reported scams"])

with tab1:
    title = st.text_input("Job title")
    company = st.text_input("Company")
    c1, c2 = st.columns(2)
    email = c1.text_input("Contact email"); phone = c2.text_input("Contact phone")
    url = st.text_input("Posting URL")
    text = st.text_area("Job description", height=220)
    payload = dict(text=text, title=title, company=company, email=email, phone=phone, url=url)
    if st.button("Analyze", type="primary") and text.strip():
        st.session_state["last"] = (payload, analyze(payload))
    if "last" in st.session_state:
        payload, r = st.session_state["last"]
        icon = {"LOW":"🟢","MEDIUM":"🟡","HIGH":"🟠","CRITICAL":"🔴"}[r["risk_level"]]
        st.metric("Risk score", f"{r['risk_score']}/100", f"{icon} {r['risk_level']}")
        st.progress(r["risk_score"] / 100)
        st.write(r["summary"])
        for f in r["findings"]:
            st.warning(f"**{f['category']}:** {f['message']}" + (f"\n\n> …{f['evidence']}…" if f["evidence"] else ""))
        if st.button("🚩 Report as fraudulent"):
            report(payload); st.success("Reported. Thank you!")

with tab2:
    try:
        rows = reports()
        st.dataframe(rows) if rows else st.info("No reports yet.")
    except Exception as e:
        st.error(f"Could not load reports: {type(e).__name__}")
