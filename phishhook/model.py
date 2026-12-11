"""
Text classifier: TF-IDF (word 1-2 grams + character 3-5 grams) -> Logistic Regression.

Why not the original RandomForest + SMOTE?
* Linear models on TF-IDF are the strong, well-known baseline for text; they're
  fast, calibrated and *explainable*: every word's contribution can be shown.
* Char n-grams catch obfuscation ("verlfy", "p@ypal", "acc0unt").
* SMOTE on sparse TF-IDF creates meaningless synthetic documents; class_weight
  handles imbalance instead.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score, recall_score,
                             roc_auc_score)
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.pipeline import FeatureUnion, Pipeline

MODEL_DIR = Path(__file__).parent / "model"
DATA_DIR = Path(__file__).parent / "data"


def build_pipeline() -> Pipeline:
    feats = FeatureUnion([
        ("word", TfidfVectorizer(lowercase=True, ngram_range=(1, 2), min_df=2, max_features=30000, sublinear_tf=True,
                                 token_pattern=r"(?u)\b[a-z0-9][a-z0-9'@.-]+\b")),
        ("char", TfidfVectorizer(lowercase=True, analyzer="char_wb", ngram_range=(3, 5), min_df=2,
                                 max_features=50000, sublinear_tf=True)),
    ])
    return Pipeline([("tfidf", feats),
                     ("clf", LogisticRegression(C=4.0, class_weight="balanced", max_iter=3000))])


def to_frame(df: pd.DataFrame, text_col: str | None = None, label_col: str = "label") -> tuple[pd.Series, np.ndarray]:
    if text_col:
        text = df[text_col].astype(str)
    else:
        cols = [c for c in ("subject", "from", "body", "text") if c in df.columns]
        text = df[cols].fillna("").astype(str).agg(" ".join, axis=1)
    lab = df[label_col].astype(str).str.strip().str.lower()
    mapping = {"phishing": 1, "phish": 1, "spam": 1, "1": 1, "malicious": 1, "fraud": 1,
               "legit": 0, "legitimate": 0, "ham": 0, "safe": 0, "0": 0, "benign": 0}
    y = lab.map(mapping)
    if y.isna().any():
        bad = sorted(lab[y.isna()].unique())[:5]
        raise ValueError(f"Unknown labels {bad}; use phishing/legit (or 1/0, spam/ham)")
    return text, y.astype(int).to_numpy()


def metrics(y, proba, thr: float = 0.5) -> dict:
    pred = (proba >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {"n": int(len(y)), "accuracy": round(accuracy_score(y, pred), 4),
            "precision": round(precision_score(y, pred, zero_division=0), 4),
            "recall": round(recall_score(y, pred, zero_division=0), 4),
            "f1": round(f1_score(y, pred, zero_division=0), 4),
            "roc_auc": round(roc_auc_score(y, proba), 4) if len(set(y)) > 1 else None,
            "false_positive_rate": round(fp / max(1, fp + tn), 4),
            "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}}


def train(train_df: pd.DataFrame, holdout_df: pd.DataFrame | None = None, text_col: str | None = None,
          label_col: str = "label", out_dir: Path = MODEL_DIR, verbose: bool = True) -> dict:
    X, y = to_frame(train_df, text_col, label_col)
    pipe = build_pipeline()
    folds = min(5, int(np.bincount(y).min()))
    report = {"trained_at": time.strftime("%Y-%m-%d %H:%M:%S"), "train_size": int(len(y)),
              "class_balance": {"legit": int((y == 0).sum()), "phishing": int((y == 1).sum())}}
    if folds >= 2:
        cv = StratifiedKFold(folds, shuffle=True, random_state=42)
        oof = cross_val_predict(pipe, X, y, cv=cv, method="predict_proba")[:, 1]
        report["cross_validation"] = {"folds": folds, **metrics(y, oof)}
    pipe.fit(X, y)
    if holdout_df is not None and len(holdout_df):
        Xh, yh = to_frame(holdout_df, None, "label")
        report["holdout_original_emails"] = metrics(yh, pipe.predict_proba(Xh)[:, 1])
    out_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipe, out_dir / "phishhook_text_model.joblib")
    (out_dir / "model_card.json").write_text(json.dumps(report, indent=2))
    if verbose:
        print(json.dumps(report, indent=2))
    return report


class TextModel:
    """Loads the trained pipeline lazily. Only load model files you created yourself (joblib = pickle)."""

    def __init__(self, path: Path = MODEL_DIR / "phishhook_text_model.joblib"):
        self.path = Path(path)
        self.pipe: Pipeline | None = None
        self.card: dict = {}
        if self.path.exists():
            self.pipe = joblib.load(self.path)
            card = self.path.parent / "model_card.json"
            self.card = json.loads(card.read_text()) if card.exists() else {}

    @property
    def ready(self) -> bool:
        return self.pipe is not None

    def predict(self, text: str) -> float:
        return float(self.pipe.predict_proba([text])[0, 1])

    def explain(self, text: str, k: int = 8) -> list[dict]:
        """Top word-level contributions (coef x tf-idf) pushing towards phishing / legit."""
        union: FeatureUnion = self.pipe.named_steps["tfidf"]
        clf: LogisticRegression = self.pipe.named_steps["clf"]
        word_vec = dict(union.transformer_list)["word"]
        n_word = len(word_vec.vocabulary_)
        x = word_vec.transform([text]).tocoo()
        names = word_vec.get_feature_names_out()
        contrib = [(names[j], float(v * clf.coef_[0, j])) for j, v in zip(x.col, x.data) if j < n_word]
        contrib.sort(key=lambda t: abs(t[1]), reverse=True)
        return [{"term": t, "contribution": round(c, 4), "direction": "phishing" if c > 0 else "legit"}
                for t, c in contrib[:k]]
