"""Machine learning part.

The original guide had two problems here:
  * it trained on 3 emails, which teaches the model nothing;
  * classify_email() used a `vectorizer` it never received, so it crashed.

Fix: train_model.py fits a scikit-learn Pipeline (TF-IDF + Logistic Regression)
on ~18,000 labelled emails and saves it as one file. Because the vectorizer
lives inside the pipeline, loading one object gives you everything.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import joblib

MODEL_PATH = Path(__file__).resolve().parent.parent / "model" / "phishing_model.joblib"


@lru_cache(maxsize=1)
def load_model(path: str | Path = MODEL_PATH):
    path = Path(path)
    if not path.exists():
        return None
    return joblib.load(path)


def phishing_probability(text: str, model=None) -> float | None:
    """Chance (0-1) that the text is phishing, or None if no model is available."""
    model = model if model is not None else load_model()
    if model is None or not text.strip():
        return None
    return float(model.predict_proba([text])[0][1])
