# JobGuard – Fake Job Posting Detector
Python · NLP (TF-IDF + rules) · scikit-learn · FastAPI · MySQL · Streamlit

## Setup
    pip install -r requirements.txt
    mysql -u root -p < schema.sql           # or let the API auto-create the table
    export DATABASE_URL="mysql+pymysql://USER:PASS@localhost:3306/jobguard"
    python train.py fake_job_postings.csv   # optional: adds ML score (Kaggle EMSCAD dataset)
    uvicorn api:app --reload                # API on :8000 (docs at /docs)
    streamlit run app.py                    # UI on :8501

## How scoring works
Rule findings (phrases, salary, payment, company/contact, style) → weighted score.
If model.joblib exists it's blended in (65% rules / 35% ML). Any upfront-payment
request floors the score at 70; a match with the reported-scams DB floors it at 85.
Every finding is returned with its evidence snippet, which powers the explanations.
