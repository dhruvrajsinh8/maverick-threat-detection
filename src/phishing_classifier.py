"""
Phishing Threat Classification Module
--------------------------------------
Trains a supervised ML classifier to detect phishing URLs using
lexical, host-based and content-based features.

Dataset: GregaVrbancic/Phishing-Dataset (public, 58,645 URLs, 111 features)
Source: https://github.com/GregaVrbancic/Phishing-Dataset

Model: Random Forest Classifier (chosen for high accuracy, interpretability
via feature importance, and low inference latency -- important for
real-time SOC pipelines).
"""

import json
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, roc_auc_score, confusion_matrix, classification_report
)
import joblib
import os

DATA_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "phishing_dataset.csv")
MODEL_PATH = os.path.join(os.path.dirname(__file__), "..", "outputs", "phishing_model.joblib")
METRICS_PATH = os.path.join(os.path.dirname(__file__), "..", "outputs", "phishing_metrics.json")


def load_data():
    df = pd.read_csv(DATA_PATH)
    X = df.drop(columns=["phishing"])
    y = df["phishing"]
    return X, y


def train_and_evaluate():
    X, y = load_data()
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    model = RandomForestClassifier(
        n_estimators=200,
        max_depth=20,
        random_state=42,
        n_jobs=-1,
        class_weight="balanced",
    )
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    y_proba = model.predict_proba(X_test)[:, 1]

    metrics = {
        "accuracy": round(accuracy_score(y_test, y_pred), 4),
        "precision": round(precision_score(y_test, y_pred), 4),
        "recall": round(recall_score(y_test, y_pred), 4),
        "f1_score": round(f1_score(y_test, y_pred), 4),
        "roc_auc": round(roc_auc_score(y_test, y_proba), 4),
        "confusion_matrix": confusion_matrix(y_test, y_pred).tolist(),
        "train_size": len(X_train),
        "test_size": len(X_test),
    }

    top_features = (
        pd.Series(model.feature_importances_, index=X.columns)
        .sort_values(ascending=False)
        .head(10)
        .round(4)
        .to_dict()
    )
    metrics["top_10_features"] = top_features

    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
    joblib.dump({"model": model, "feature_names": list(X.columns)}, MODEL_PATH)
    with open(METRICS_PATH, "w") as f:
        json.dump(metrics, f, indent=2)

    print("=== Phishing Classifier Results ===")
    print(json.dumps(metrics, indent=2))
    print("\nFull classification report:\n", classification_report(y_test, y_pred))

    return model, metrics


def predict_single(feature_dict):
    """Score a single URL given its extracted feature dict. Returns
    a threat verdict + confidence score, used by the live pipeline demo."""
    bundle = joblib.load(MODEL_PATH)
    model, feature_names = bundle["model"], bundle["feature_names"]
    row = pd.DataFrame([{c: feature_dict.get(c, 0) for c in feature_names}])
    proba = model.predict_proba(row)[0, 1]
    verdict = "PHISHING" if proba >= 0.5 else "LEGITIMATE"
    return {"verdict": verdict, "confidence": round(float(proba), 4)}


if __name__ == "__main__":
    train_and_evaluate()
