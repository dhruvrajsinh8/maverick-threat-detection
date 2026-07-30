"""
Network Anomaly Detection Module
---------------------------------
Detects anomalous network/traffic behaviour (e.g. port scans, data
exfiltration, brute-force, beaconing/C2) using unsupervised learning,
so it can flag *unknown* threats that have no signature -- a core
requirement for critical infrastructure defence.

Model: Isolation Forest (unsupervised). Chosen because critical
infrastructure attacks are rare/novel and rarely have labelled
training data; Isolation Forest isolates outliers without needing
attack labels, and scales linearly with data size (real-time capable).

Data: Synthetic network flow data generated to statistically mimic
real NetFlow/Zeek connection logs (duration, bytes, packets, port,
protocol) — normal traffic follows realistic business-hour patterns,
injected anomalies mimic port scanning, exfiltration and beaconing.
This keeps the demo self-contained and reproducible without requiring
a multi-GB benchmark (e.g. CICIDS2017/NSL-KDD) download.
"""

import json
import os
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import joblib

OUT_DIR = os.path.join(os.path.dirname(__file__), "..", "outputs")
DATA_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "network_traffic.csv")
MODEL_PATH = os.path.join(OUT_DIR, "anomaly_model.joblib")
METRICS_PATH = os.path.join(OUT_DIR, "anomaly_metrics.json")

RNG = np.random.default_rng(42)


def generate_traffic(n_normal=4000, n_anomalies=200):
    """Simulate connection-log style network flows."""
    normal = pd.DataFrame({
        "duration_sec": RNG.gamma(2, 3, n_normal),
        "src_bytes": RNG.normal(1500, 400, n_normal).clip(50, None),
        "dst_bytes": RNG.normal(3000, 900, n_normal).clip(50, None),
        "packet_count": RNG.poisson(30, n_normal),
        "dst_port": RNG.choice([80, 443, 22, 53, 3389, 8080], n_normal,
                                p=[0.35, 0.4, 0.05, 0.1, 0.05, 0.05]),
        "unique_dst_ips_per_min": RNG.poisson(2, n_normal),
        "failed_logins": RNG.poisson(0.1, n_normal),
        "label": "normal",
    })

    # Port-scan pattern: many dst ports, tiny payload, many unique IPs
    port_scan = pd.DataFrame({
        "duration_sec": RNG.uniform(0.01, 0.5, n_anomalies // 4),
        "src_bytes": RNG.uniform(20, 80, n_anomalies // 4),
        "dst_bytes": RNG.uniform(0, 40, n_anomalies // 4),
        "packet_count": RNG.poisson(2, n_anomalies // 4),
        "dst_port": RNG.integers(1, 65535, n_anomalies // 4),
        "unique_dst_ips_per_min": RNG.poisson(40, n_anomalies // 4),
        "failed_logins": 0,
        "label": "port_scan",
    })

    # Exfiltration pattern: huge outbound bytes, long duration
    exfil = pd.DataFrame({
        "duration_sec": RNG.uniform(200, 900, n_anomalies // 4),
        "src_bytes": RNG.uniform(5_000_000, 50_000_000, n_anomalies // 4),
        "dst_bytes": RNG.uniform(100, 2000, n_anomalies // 4),
        "packet_count": RNG.poisson(4000, n_anomalies // 4),
        "dst_port": RNG.choice([443, 8443, 21], n_anomalies // 4),
        "unique_dst_ips_per_min": RNG.poisson(1, n_anomalies // 4),
        "failed_logins": 0,
        "label": "exfiltration",
    })

    # Brute force: many failed logins, short duration, single port
    brute = pd.DataFrame({
        "duration_sec": RNG.uniform(0.1, 2, n_anomalies // 4),
        "src_bytes": RNG.uniform(100, 300, n_anomalies // 4),
        "dst_bytes": RNG.uniform(50, 150, n_anomalies // 4),
        "packet_count": RNG.poisson(5, n_anomalies // 4),
        "dst_port": 22,
        "unique_dst_ips_per_min": 1,
        "failed_logins": RNG.integers(10, 100, n_anomalies // 4),
        "label": "brute_force",
    })

    df = pd.concat([normal, port_scan, exfil, brute], ignore_index=True)
    df = df.sample(frac=1, random_state=42).reset_index(drop=True)
    return df


def train_and_evaluate():
    os.makedirs(OUT_DIR, exist_ok=True)
    df = generate_traffic()
    df.to_csv(DATA_PATH, index=False)

    feature_cols = ["duration_sec", "src_bytes", "dst_bytes", "packet_count",
                     "dst_port", "unique_dst_ips_per_min", "failed_logins"]
    X = df[feature_cols]

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    contamination = (df["label"] != "normal").mean()
    model = IsolationForest(
        n_estimators=200, contamination=contamination, random_state=42
    )
    model.fit(X_scaled)

    df["anomaly_score"] = -model.score_samples(X_scaled)  # higher = more anomalous
    df["predicted"] = np.where(model.predict(X_scaled) == -1, "anomaly", "normal")
    df["actual"] = np.where(df["label"] == "normal", "normal", "anomaly")

    tp = int(((df.predicted == "anomaly") & (df.actual == "anomaly")).sum())
    fp = int(((df.predicted == "anomaly") & (df.actual == "normal")).sum())
    fn = int(((df.predicted == "normal") & (df.actual == "anomaly")).sum())
    tn = int(((df.predicted == "normal") & (df.actual == "normal")).sum())

    precision = tp / (tp + fp) if (tp + fp) else 0
    recall = tp / (tp + fn) if (tp + fn) else 0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0

    detection_by_type = (
        df[df.label != "normal"]
        .groupby("label")["predicted"]
        .apply(lambda s: round((s == "anomaly").mean(), 4))
        .to_dict()
    )

    metrics = {
        "total_flows": len(df),
        "true_positives": tp, "false_positives": fp,
        "false_negatives": fn, "true_negatives": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "detection_rate_by_attack_type": detection_by_type,
    }

    joblib.dump({"model": model, "scaler": scaler, "feature_cols": feature_cols}, MODEL_PATH)
    with open(METRICS_PATH, "w") as f:
        json.dump(metrics, f, indent=2)

    print("=== Anomaly Detector Results ===")
    print(json.dumps(metrics, indent=2))
    return model, metrics


def score_flow(flow_dict):
    """Score a single live network flow. Used by the pipeline demo."""
    bundle = joblib.load(MODEL_PATH)
    model, scaler, cols = bundle["model"], bundle["scaler"], bundle["feature_cols"]
    row = pd.DataFrame([{c: flow_dict.get(c, 0) for c in cols}])
    X_scaled = scaler.transform(row)
    score = -model.score_samples(X_scaled)[0]
    is_anomaly = model.predict(X_scaled)[0] == -1
    return {"is_anomaly": bool(is_anomaly), "anomaly_score": round(float(score), 4)}


if __name__ == "__main__":
    train_and_evaluate()
