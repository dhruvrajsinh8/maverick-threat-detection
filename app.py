"""
Streamlit Dashboard - Critical Infrastructure Threat Detection
Maverick Effect AI Challenge 2026

Run with:  streamlit run app.py
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

import streamlit as st
import pandas as pd
import json

from phishing_classifier import predict_single, load_data
from anomaly_detector import score_flow
from playbook_engine import get_playbook, render_playbook_text

st.set_page_config(page_title="Threat Detection Dashboard", layout="wide")

st.title("🛡️ Critical Infrastructure Threat Detection")
st.caption("Maverick Effect AI Challenge 2026 — Phishing Classification · Anomaly Detection · Guided Response")

OUT_DIR = os.path.join(os.path.dirname(__file__), "outputs")


def load_metrics():
    metrics = {}
    for name in ["phishing_metrics.json", "anomaly_metrics.json"]:
        path = os.path.join(OUT_DIR, name)
        if os.path.exists(path):
            with open(path) as f:
                metrics[name] = json.load(f)
    return metrics


metrics = load_metrics()

tab1, tab2, tab3 = st.tabs(["📧 Phishing Classifier", "📡 Network Anomaly Detection", "📊 Model Performance"])

with tab1:
    st.subheader("Score a URL / Email Event")
    st.write("Pick a real sample from the held-out dataset to simulate an incoming alert.")
    X, y = load_data()
    idx = st.slider("Sample index", 0, len(X) - 1, 0)
    true_label = "PHISHING" if y.iloc[idx] == 1 else "LEGITIMATE"
    st.write(f"Ground truth label: **{true_label}**")

    if st.button("Run Classifier", key="phish_btn"):
        result = predict_single(X.iloc[idx].to_dict())
        col1, col2 = st.columns(2)
        col1.metric("Verdict", result["verdict"])
        col2.metric("Confidence", f"{result['confidence']:.1%}")

        if result["verdict"] == "PHISHING":
            plan = get_playbook("phishing", result["confidence"])
            st.markdown("### 🚨 Guided Response Playbook")
            st.code(render_playbook_text(plan))

with tab2:
    st.subheader("Score a Network Flow")
    preset = st.selectbox("Choose a sample flow", [
        "Normal web browsing", "Suspected port scan", "Suspected exfiltration", "Suspected brute force"
    ])

    presets = {
        "Normal web browsing": {"duration_sec": 4.2, "src_bytes": 1600, "dst_bytes": 3100,
                                 "packet_count": 28, "dst_port": 443, "unique_dst_ips_per_min": 1, "failed_logins": 0},
        "Suspected port scan": {"duration_sec": 0.05, "src_bytes": 40, "dst_bytes": 0,
                                 "packet_count": 1, "dst_port": 51413, "unique_dst_ips_per_min": 55, "failed_logins": 0},
        "Suspected exfiltration": {"duration_sec": 640, "src_bytes": 32_000_000, "dst_bytes": 900,
                                    "packet_count": 5200, "dst_port": 443, "unique_dst_ips_per_min": 1, "failed_logins": 0},
        "Suspected brute force": {"duration_sec": 0.8, "src_bytes": 200, "dst_bytes": 90,
                                   "packet_count": 4, "dst_port": 22, "unique_dst_ips_per_min": 1, "failed_logins": 42},
    }
    flow = presets[preset]
    st.json(flow)

    if st.button("Run Anomaly Detector", key="anom_btn"):
        result = score_flow(flow)
        col1, col2 = st.columns(2)
        col1.metric("Result", "ANOMALY" if result["is_anomaly"] else "NORMAL")
        col2.metric("Anomaly Score", f"{result['anomaly_score']:.3f}")

        if result["is_anomaly"]:
            if flow["unique_dst_ips_per_min"] > 20:
                threat_type = "port_scan"
            elif flow["src_bytes"] > 1_000_000:
                threat_type = "exfiltration"
            elif flow["failed_logins"] > 5:
                threat_type = "brute_force"
            else:
                threat_type = "port_scan"
            plan = get_playbook(threat_type)
            st.markdown("### 🚨 Guided Response Playbook")
            st.code(render_playbook_text(plan))

with tab3:
    st.subheader("Model Performance Metrics")
    if "phishing_metrics.json" in metrics:
        st.markdown("**Phishing Classifier (Random Forest)**")
        m = metrics["phishing_metrics.json"]
        cols = st.columns(5)
        cols[0].metric("Accuracy", f"{m['accuracy']:.1%}")
        cols[1].metric("Precision", f"{m['precision']:.1%}")
        cols[2].metric("Recall", f"{m['recall']:.1%}")
        cols[3].metric("F1", f"{m['f1_score']:.1%}")
        cols[4].metric("ROC-AUC", f"{m['roc_auc']:.1%}")
        st.markdown("Top predictive features:")
        st.bar_chart(pd.Series(m["top_10_features"]))

    if "anomaly_metrics.json" in metrics:
        st.markdown("---")
        st.markdown("**Anomaly Detector (Isolation Forest)**")
        m = metrics["anomaly_metrics.json"]
        cols = st.columns(3)
        cols[0].metric("Precision", f"{m['precision']:.1%}")
        cols[1].metric("Recall", f"{m['recall']:.1%}")
        cols[2].metric("F1", f"{m['f1_score']:.1%}")
        st.markdown("Detection rate by attack type:")
        st.bar_chart(pd.Series(m["detection_rate_by_attack_type"]))

    if not metrics:
        st.warning("Run `python src/phishing_classifier.py` and `python src/anomaly_detector.py` first to generate metrics.")
