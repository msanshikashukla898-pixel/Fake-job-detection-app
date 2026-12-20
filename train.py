"""Train the ML model. Usage: python train.py fake_job_postings.csv
Works with the EMSCAD/Kaggle 'Fake Job Postings' CSV (title, company_profile,
description, requirements, benefits, fraudulent) or any CSV with text,label."""
import sys, pandas as pd, joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

df = pd.read_csv(sys.argv[1]).fillna("")
if "fraudulent" in df:
    cols = [c for c in ["title","company_profile","description","requirements","benefits"] if c in df]
    X = df[cols].agg("\n".join, axis=1); y = df["fraudulent"]
else:
    X, y = df["text"], df["label"]
Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
pipe = Pipeline([("tfidf", TfidfVectorizer(stop_words="english", ngram_range=(1, 2), min_df=3, max_features=60000, sublinear_tf=True)),
                 ("clf", LogisticRegression(max_iter=1000, class_weight="balanced"))])
pipe.fit(Xtr, ytr)
print(classification_report(yte, pipe.predict(Xte)))
joblib.dump(pipe, "model.joblib"); print("Saved model.joblib")
