"""Train the phishing text classifier and save it to model/phishing_model.joblib.

Dataset: "Phishing Email Detection" (18,650 emails, LGPL-3.0), mirrored at
https://huggingface.co/datasets/zefang-liu/phishing-email-dataset

Usage:
    python train_model.py                  # downloads the CSV automatically
    python train_model.py path/to/file.csv # or use a local copy
"""

from __future__ import annotations

import sys
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

DATA_URL = "https://huggingface.co/datasets/zefang-liu/phishing-email-dataset/resolve/main/Phishing_Email.csv"
OUT = Path(__file__).resolve().parent / "model" / "phishing_model.joblib"


def load_data(source: str) -> tuple[pd.Series, pd.Series]:
    df = pd.read_csv(source)
    df = df.dropna(subset=["Email Text", "Email Type"])
    df = df[df["Email Text"].str.strip().str.lower() != "empty"]
    df = df.drop_duplicates(subset=["Email Text"])
    texts = df["Email Text"].astype(str)
    labels = (df["Email Type"] == "Phishing Email").astype(int)
    return texts, labels


def build_pipeline() -> Pipeline:
    return Pipeline([
        ("tfidf", TfidfVectorizer(
            lowercase=True,
            ngram_range=(1, 2),
            min_df=3,
            max_df=0.9,
            max_features=40_000,
            sublinear_tf=True,
            strip_accents="unicode",
        )),
        ("clf", LogisticRegression(max_iter=2000, class_weight="balanced")),
    ])


def main() -> None:
    source = sys.argv[1] if len(sys.argv) > 1 else DATA_URL
    print(f"Loading data from {source} ...")
    texts, labels = load_data(source)
    print(f"{len(texts)} emails ({labels.sum()} phishing, {(labels == 0).sum()} safe)")

    X_train, X_test, y_train, y_test = train_test_split(texts, labels, test_size=0.2, random_state=42, stratify=labels)
    pipe = build_pipeline()
    pipe.fit(X_train, y_train)
    print(classification_report(y_test, pipe.predict(X_test), target_names=["safe", "phishing"], digits=3))

    # Refit on everything before saving, so the shipped model sees all the data.
    pipe.fit(texts, labels)
    OUT.parent.mkdir(exist_ok=True)
    joblib.dump(pipe, OUT, compress=3)
    print(f"Saved model to {OUT} ({OUT.stat().st_size / 1e6:.1f} MB)")


if __name__ == "__main__":
    main()
