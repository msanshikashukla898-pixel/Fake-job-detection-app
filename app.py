import os, requests, streamlit as st
API = os.getenv("API_URL", "http://localhost:8000")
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
        r = requests.post(f"{API}/analyze", json=payload).json()
        st.session_state["last"] = (payload, r)
    if "last" in st.session_state:
        payload, r = st.session_state["last"]
        color = {"LOW":"🟢","MEDIUM":"🟡","HIGH":"🟠","CRITICAL":"🔴"}[r["risk_level"]]
        st.metric("Risk score", f"{r['risk_score']}/100", f"{color} {r['risk_level']}")
        st.progress(r["risk_score"] / 100)
        st.write(r["summary"])
        for f in r["findings"]:
            st.warning(f"**{f['category']}:** {f['message']}" + (f"\n\n> …{f['evidence']}…" if f["evidence"] else ""))
        if st.button("🚩 Report as fraudulent"):
            requests.post(f"{API}/report", json=payload); st.success("Reported. Thank you!")

with tab2:
    rows = requests.get(f"{API}/reports").json()
    st.dataframe(rows) if rows else st.info("No reports yet.")
