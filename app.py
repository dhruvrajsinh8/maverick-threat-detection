"""
Guardian — AI Threat Detection Dashboard
SOC-Style Dark Interface | Maverick Effect AI Challenge 2026
Run with: streamlit run app.py
"""

import sys, os, json, time, random
from datetime import datetime, timedelta
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

import streamlit as st
import pandas as pd
import numpy as np
import plotly.graph_objects as go
import plotly.express as px
from plotly.subplots import make_subplots

from phishing_classifier import predict_single, load_data
from anomaly_detector import score_flow
from playbook_engine import get_playbook, render_playbook_text

# ─────────────────────────────────────────────────────────────────────────────
# PAGE CONFIG & THEME
# ─────────────────────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="Guardian | AI Threat Detection",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# ─────────────────────────────────────────────────────────────────────────────
# GLOBAL CSS  –  cyberpunk / SOC dark theme
# ─────────────────────────────────────────────────────────────────────────────
st.markdown("""
<style>
/* ── Base ─────────────────────────────────────────────── */
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;900&family=JetBrains+Mono:wght@400;500&display=swap');

html, body, [class*="css"] {
    font-family: 'Inter', sans-serif;
    background-color: #070b14;
    color: #c9d1e0;
}
.stApp { background-color: #070b14; }

/* ── Hide Streamlit chrome ──────────────────────────────── */
#MainMenu, footer, header { visibility: hidden; }
.block-container { padding-top: 1.2rem; padding-bottom: 2rem; max-width: 1400px; }

/* ── Custom scrollbar ───────────────────────────────────── */
::-webkit-scrollbar { width: 6px; }
::-webkit-scrollbar-track { background: #0d1424; }
::-webkit-scrollbar-thumb { background: #1e3a5f; border-radius: 3px; }

/* ── Header banner ──────────────────────────────────────── */
.guardian-header {
    background: linear-gradient(135deg, #0a1628 0%, #0d1f3c 50%, #091222 100%);
    border: 1px solid #1a3a5c;
    border-radius: 12px;
    padding: 1.4rem 2rem;
    margin-bottom: 1.4rem;
    position: relative;
    overflow: hidden;
}
.guardian-header::before {
    content: '';
    position: absolute;
    top: 0; left: 0; right: 0;
    height: 2px;
    background: linear-gradient(90deg, transparent, #00d4ff, #7b2fff, #00d4ff, transparent);
    animation: scanline 3s linear infinite;
}
@keyframes scanline { 0%{opacity:0.3} 50%{opacity:1} 100%{opacity:0.3} }

.header-title {
    font-size: 2rem; font-weight: 900;
    background: linear-gradient(135deg, #00d4ff, #7b2fff);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;
    letter-spacing: -0.5px; margin: 0;
}
.header-sub {
    font-size: 0.82rem; color: #5a7a9a; margin-top: 0.25rem;
    font-family: 'JetBrains Mono', monospace;
    letter-spacing: 0.05em;
}
.live-badge {
    display: inline-flex; align-items: center; gap: 6px;
    background: rgba(0,212,255,0.08); border: 1px solid rgba(0,212,255,0.25);
    color: #00d4ff; border-radius: 20px;
    padding: 4px 12px; font-size: 0.72rem; font-weight: 600;
    font-family: 'JetBrains Mono', monospace;
    letter-spacing: 0.08em;
}
.pulse-dot {
    width: 7px; height: 7px; border-radius: 50%;
    background: #00d4ff;
    animation: pulse 1.5s ease-in-out infinite;
    display: inline-block;
}
@keyframes pulse {
    0%,100%{box-shadow:0 0 0 0 rgba(0,212,255,0.6)}
    50%{box-shadow:0 0 0 6px rgba(0,212,255,0)}
}

/* ── KPI cards ───────────────────────────────────────────── */
.kpi-card {
    background: linear-gradient(145deg, #0d1a2e, #0a1422);
    border: 1px solid #1a3050;
    border-radius: 10px;
    padding: 1.1rem 1.3rem;
    position: relative; overflow: hidden;
    transition: transform 0.2s, border-color 0.2s;
}
.kpi-card:hover { transform: translateY(-2px); border-color: #2a5080; }
.kpi-card::after {
    content: '';
    position: absolute; top: 0; left: 0; width: 3px; height: 100%;
}
.kpi-card.blue::after  { background: linear-gradient(180deg, #00d4ff, #0066ff); }
.kpi-card.purple::after{ background: linear-gradient(180deg, #7b2fff, #c44eff); }
.kpi-card.red::after   { background: linear-gradient(180deg, #ff3860, #ff6b35); }
.kpi-card.green::after { background: linear-gradient(180deg, #00e676, #00bfa5); }
.kpi-label { font-size: 0.7rem; color: #4a6a8a; font-weight: 600;
             letter-spacing: 0.12em; text-transform: uppercase; }
.kpi-value { font-size: 1.9rem; font-weight: 800; line-height: 1.1;
             margin-top: 0.2rem; font-family: 'JetBrains Mono', monospace; }
.kpi-value.blue   { color: #00d4ff; }
.kpi-value.purple { color: #b06aff; }
.kpi-value.red    { color: #ff4d6d; }
.kpi-value.green  { color: #00e676; }
.kpi-delta { font-size: 0.72rem; color: #4a6a8a; margin-top: 0.2rem; }

/* ── Tabs ────────────────────────────────────────────────── */
.stTabs [data-baseweb="tab-list"] {
    gap: 4px;
    background: #0a1422;
    border-radius: 10px;
    padding: 4px;
    border: 1px solid #1a3050;
}
.stTabs [data-baseweb="tab"] {
    border-radius: 7px; padding: 8px 18px;
    font-size: 0.82rem; font-weight: 600;
    color: #4a6a8a; background: transparent;
    border: none; transition: all 0.2s;
}
.stTabs [aria-selected="true"] {
    background: linear-gradient(135deg, #0d2a4a, #1a1a3a) !important;
    color: #00d4ff !important;
    border: 1px solid #1a4060 !important;
}
.stTabs [data-baseweb="tab"]:hover { color: #00d4ff; }

/* ── Section headers ─────────────────────────────────────── */
.section-header {
    font-size: 0.72rem; font-weight: 700; color: #4a6a8a;
    letter-spacing: 0.15em; text-transform: uppercase;
    border-bottom: 1px solid #1a3050; padding-bottom: 0.5rem;
    margin-bottom: 1rem;
}

/* ── Threat event cards ─────────────────────────────────── */
.threat-card {
    background: #0d1a2e; border-radius: 8px;
    padding: 0.85rem 1rem; margin-bottom: 0.6rem;
    border-left: 3px solid #ff4d6d;
    transition: all 0.2s;
}
.threat-card.medium { border-left-color: #ffaa00; }
.threat-card.low    { border-left-color: #00d4ff; }
.threat-card.normal { border-left-color: #00e676; }
.threat-card:hover { background: #111e30; }
.threat-event-type {
    font-size: 0.78rem; font-weight: 700;
    letter-spacing: 0.08em; text-transform: uppercase;
}
.threat-event-type.critical { color: #ff4d6d; }
.threat-event-type.medium   { color: #ffaa00; }
.threat-event-type.info     { color: #00d4ff; }
.threat-event-type.normal   { color: #00e676; }
.threat-meta { font-size: 0.72rem; color: #4a6a8a; font-family: 'JetBrains Mono', monospace; }

/* ── Playbook cards ─────────────────────────────────────── */
.playbook-container {
    background: #070f1e;
    border: 1px solid #1a3050;
    border-radius: 10px;
    overflow: hidden;
    margin-top: 1rem;
}
.playbook-header {
    background: linear-gradient(135deg, #1a0a2e, #0a1a3a);
    padding: 0.9rem 1.2rem;
    border-bottom: 1px solid #1a3050;
    display: flex; align-items: center; gap: 0.75rem;
}
.severity-badge {
    display: inline-block; padding: 3px 10px;
    border-radius: 4px; font-size: 0.68rem; font-weight: 800;
    letter-spacing: 0.1em; text-transform: uppercase;
}
.severity-badge.CRITICAL { background: rgba(255,77,109,0.15); color: #ff4d6d; border: 1px solid rgba(255,77,109,0.3); }
.severity-badge.HIGH     { background: rgba(255,100,50,0.15);  color: #ff6432; border: 1px solid rgba(255,100,50,0.3); }
.severity-badge.MEDIUM   { background: rgba(255,170,0,0.12);   color: #ffaa00; border: 1px solid rgba(255,170,0,0.3); }
.severity-badge.LOW      { background: rgba(0,212,255,0.1);    color: #00d4ff; border: 1px solid rgba(0,212,255,0.25); }

.playbook-section { padding: 1rem 1.2rem; border-bottom: 1px solid #111e30; }
.playbook-section:last-child { border-bottom: none; }
.playbook-section-title {
    font-size: 0.65rem; font-weight: 700; text-transform: uppercase;
    letter-spacing: 0.15em; color: #4a6a8a; margin-bottom: 0.6rem;
}
.playbook-item {
    display: flex; align-items: flex-start; gap: 0.6rem;
    font-size: 0.82rem; color: #c9d1e0; margin-bottom: 0.4rem;
    line-height: 1.4;
}
.playbook-item::before { content: '›'; color: #00d4ff; font-weight: 700; margin-top: 1px; flex-shrink: 0; }
.playbook-item.investigate::before { color: #ffaa00; }
.playbook-item.notify::before { color: #b06aff; }

/* ── Flow feature chips ─────────────────────────────────── */
.feature-chip {
    display: inline-block; padding: 4px 10px; border-radius: 6px;
    font-size: 0.75rem; font-family: 'JetBrains Mono', monospace;
    background: #0d1a2e; border: 1px solid #1a3050; color: #7ab3d4;
    margin: 3px;
}

/* ── Buttons ─────────────────────────────────────────────── */
.stButton > button {
    background: linear-gradient(135deg, #0d2a4a, #1a1a4a) !important;
    color: #00d4ff !important;
    border: 1px solid #1a4a6a !important;
    border-radius: 8px !important;
    font-weight: 600 !important; font-size: 0.82rem !important;
    padding: 0.55rem 1.5rem !important;
    transition: all 0.2s !important;
    letter-spacing: 0.05em !important;
}
.stButton > button:hover {
    background: linear-gradient(135deg, #1a4a6a, #2a1a5a) !important;
    border-color: #00d4ff !important;
    box-shadow: 0 0 15px rgba(0,212,255,0.2) !important;
    transform: translateY(-1px) !important;
}

/* ── Sliders & selects ───────────────────────────────────── */
.stSlider [data-baseweb="slider"] { padding-top: 0.5rem; }
.stSlider .rc-slider-track { background: #00d4ff; }
.stSlider .rc-slider-handle { border-color: #00d4ff; }

.stSelectbox [data-baseweb="select"] > div {
    background: #0d1a2e !important;
    border-color: #1a3050 !important;
    color: #c9d1e0 !important;
}

/* ── Metric styling override ─────────────────────────────── */
[data-testid="stMetric"] {
    background: #0d1a2e; border: 1px solid #1a3050;
    border-radius: 8px; padding: 0.8rem 1rem;
}
[data-testid="stMetricLabel"] { color: #4a6a8a !important; font-size: 0.72rem !important; }
[data-testid="stMetricValue"] { color: #00d4ff !important; font-size: 1.5rem !important;
                                 font-family: 'JetBrains Mono', monospace !important; }

/* ── Incident log table ─────────────────────────────────── */
.incident-row {
    display: grid;
    grid-template-columns: 140px 1fr 110px 90px 80px;
    gap: 0.75rem; align-items: center;
    padding: 0.65rem 1rem; border-bottom: 1px solid #0f1e30;
    font-size: 0.78rem;
}
.incident-row:hover { background: #0d1a2e; }
.incident-header {
    font-size: 0.65rem; font-weight: 700; color: #2a5a8a;
    text-transform: uppercase; letter-spacing: 0.12em;
    background: #070f1e;
}
.mono { font-family: 'JetBrains Mono', monospace; font-size: 0.72rem; }

/* ── Network flow table ─────────────────────────────────── */
.stDataFrame { border: 1px solid #1a3050 !important; border-radius: 8px !important; }
</style>
""", unsafe_allow_html=True)

# ─────────────────────────────────────────────────────────────────────────────
# SESSION STATE — incident log
# ─────────────────────────────────────────────────────────────────────────────
if "incident_log" not in st.session_state:
    st.session_state.incident_log = []

OUT_DIR = os.path.join(os.path.dirname(__file__), "outputs")

@st.cache_data(show_spinner=False)
def get_metrics():
    metrics = {}
    for name in ["phishing_metrics.json", "anomaly_metrics.json"]:
        path = os.path.join(OUT_DIR, name)
        if os.path.exists(path):
            with open(path) as f:
                metrics[name] = json.load(f)
    return metrics

@st.cache_data(show_spinner=False)
def get_dataset():
    return load_data()

def log_incident(event_type, verdict, severity, confidence=None):
    st.session_state.incident_log.insert(0, {
        "time": datetime.now().strftime("%H:%M:%S"),
        "type": event_type,
        "verdict": verdict,
        "severity": severity,
        "confidence": f"{confidence:.1%}" if confidence is not None else "—",
    })
    if len(st.session_state.incident_log) > 50:
        st.session_state.incident_log = st.session_state.incident_log[:50]

# ─────────────────────────────────────────────────────────────────────────────
# HELPER – plotly dark layout defaults
# ─────────────────────────────────────────────────────────────────────────────
def dark_layout(**overrides):
    """Base dark layout. Pass xaxis/yaxis overrides directly to avoid duplicate keyword errors."""
    base = dict(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font_color="#7a9abf",
        font_family="Inter",
        margin=dict(l=10, r=10, t=30, b=10),
        xaxis=dict(gridcolor="#1a3050", linecolor="#1a3050", showgrid=True),
        yaxis=dict(gridcolor="#1a3050", linecolor="#1a3050", showgrid=True),
    )
    base.update(overrides)
    return base

def gauge_chart(value, title, color):
    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=value * 100,
        number={"suffix": "%", "font": {"size": 32, "color": color, "family": "JetBrains Mono"}},
        title={"text": title, "font": {"size": 12, "color": "#4a6a8a"}},
        gauge={
            "axis": {"range": [0, 100], "tickcolor": "#1a3050",
                     "tickfont": {"color": "#4a6a8a", "size": 10}},
            "bar": {"color": color, "thickness": 0.25},
            "bgcolor": "#0d1a2e",
            "borderwidth": 0,
            "steps": [
                {"range": [0, 50], "color": "#0a1020"},
                {"range": [50, 80], "color": "#0d1a2e"},
                {"range": [80, 100], "color": "#0f2035"},
            ],
            "threshold": {"line": {"color": color, "width": 3},
                          "thickness": 0.75, "value": value * 100},
        },
    ))
    fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", height=200,
                      font=dict(family="Inter"), margin=dict(l=20, r=20, t=30, b=10))
    return fig

def render_playbook_html(plan):
    sev = plan.get("severity", "MEDIUM")
    threat = plan.get("threat_type", "").upper()
    conf_html = ""
    if plan.get("confidence"):
        conf_html = f'<span style="font-size:0.78rem;color:#7a9abf;margin-left:auto;">Confidence: <span style="color:#00d4ff;font-family:\'JetBrains Mono\',monospace;">{plan["confidence"]:.1%}</span></span>'

    contain_items = "".join(
        f'<div class="playbook-item">{s}</div>' for s in plan.get("contain", [])
    )
    invest_items = "".join(
        f'<div class="playbook-item investigate">{s}</div>' for s in plan.get("investigate", [])
    )
    notify_items = "".join(
        f'<div class="playbook-item notify">{s}</div>' for s in plan.get("notify", [])
    )

    return f"""
    <div class="playbook-container">
      <div class="playbook-header">
        <span style="font-size:0.9rem;font-weight:800;color:#c9d1e0;">🚨 RESPONSE PLAYBOOK</span>
        <span class="severity-badge {sev}">{sev}</span>
        <span style="font-size:0.78rem;color:#7a9abf;">Threat: <strong style="color:#00d4ff;">{threat}</strong></span>
        {conf_html}
      </div>
      <div class="playbook-section">
        <div class="playbook-section-title">🔒 Containment Actions</div>
        {contain_items}
      </div>
      <div class="playbook-section">
        <div class="playbook-section-title">🔍 Investigation Steps</div>
        {invest_items}
      </div>
      <div class="playbook-section">
        <div class="playbook-section-title">📣 Notify</div>
        {notify_items}
      </div>
    </div>
    """

# ─────────────────────────────────────────────────────────────────────────────
# HEADER
# ─────────────────────────────────────────────────────────────────────────────
now = datetime.now()
col_h1, col_h2 = st.columns([3, 1])
with col_h1:
    st.markdown(f"""
    <div class="guardian-header">
      <h1 class="header-title">🛡️ GUARDIAN</h1>
      <div class="header-sub">AI-Powered Threat Detection for Critical Infrastructure &nbsp;·&nbsp; Maverick Effect AI Challenge 2026</div>
    </div>
    """, unsafe_allow_html=True)
with col_h2:
    st.markdown(f"""
    <div class="guardian-header" style="text-align:right; height:100%;">
      <div class="live-badge"><span class="pulse-dot"></span>SYSTEM LIVE</div>
      <div style="margin-top:0.6rem;font-family:'JetBrains Mono',monospace;font-size:0.82rem;color:#5a7a9a;">
        {now.strftime("%Y-%m-%d")}<br>{now.strftime("%H:%M:%S")} IST
      </div>
    </div>
    """, unsafe_allow_html=True)

# ─────────────────────────────────────────────────────────────────────────────
# KPI BAR
# ─────────────────────────────────────────────────────────────────────────────
metrics = get_metrics()
m_ph = metrics.get("phishing_metrics.json", {})
m_an = metrics.get("anomaly_metrics.json", {})
total_events = len(st.session_state.incident_log)
threats_found = sum(1 for e in st.session_state.incident_log if e["verdict"] not in ["LEGITIMATE", "NORMAL"])

k1, k2, k3, k4 = st.columns(4)
with k1:
    st.markdown(f"""
    <div class="kpi-card blue">
      <div class="kpi-label">Phishing Model Accuracy</div>
      <div class="kpi-value blue">{m_ph.get('accuracy', 0):.1%}</div>
      <div class="kpi-delta">ROC-AUC: {m_ph.get('roc_auc', 0):.1%}</div>
    </div>""", unsafe_allow_html=True)
with k2:
    st.markdown(f"""
    <div class="kpi-card purple">
      <div class="kpi-label">Anomaly Detection F1</div>
      <div class="kpi-value purple">{m_an.get('f1_score', 0):.1%}</div>
      <div class="kpi-delta">Precision: {m_an.get('precision', 0):.1%}</div>
    </div>""", unsafe_allow_html=True)
with k3:
    st.markdown(f"""
    <div class="kpi-card red">
      <div class="kpi-label">Threats Detected (Session)</div>
      <div class="kpi-value red">{threats_found}</div>
      <div class="kpi-delta">of {total_events} events scored</div>
    </div>""", unsafe_allow_html=True)
with k4:
    dr = m_an.get("detection_rate_by_attack_type", {})
    avg_dr = np.mean(list(dr.values())) if dr else 0
    st.markdown(f"""
    <div class="kpi-card green">
      <div class="kpi-label">Avg Attack Detection Rate</div>
      <div class="kpi-value green">{avg_dr:.1%}</div>
      <div class="kpi-delta">Port scan: 100% · Exfil: 100%</div>
    </div>""", unsafe_allow_html=True)

st.markdown("<br>", unsafe_allow_html=True)

# ─────────────────────────────────────────────────────────────────────────────
# MAIN TABS
# ─────────────────────────────────────────────────────────────────────────────
tab_ph, tab_net, tab_sim, tab_analytics, tab_log = st.tabs([
    "📧  Phishing Classifier",
    "📡  Network Anomaly Detector",
    "🔴  Live Threat Simulation",
    "📊  Model Analytics",
    "📁  Incident Log",
])

# ══════════════════════════════════════════════════════════════════════════════
# TAB 1 — PHISHING CLASSIFIER
# ══════════════════════════════════════════════════════════════════════════════
with tab_ph:
    col_left, col_right = st.columns([1, 1], gap="large")

    with col_left:
        st.markdown('<div class="section-header">URL / EMAIL EVENT SCORING</div>', unsafe_allow_html=True)
        st.markdown('<p style="color:#4a6a8a;font-size:0.82rem;">Select a sample from the held-out test set to simulate a live email-gateway alert hitting the classifier.</p>', unsafe_allow_html=True)

        X, y = get_dataset()
        idx = st.slider("**Sample index** (held-out test set)", 0, min(len(X) - 1, 200), 0)

        true_label = "PHISHING" if y.iloc[idx] == 1 else "LEGITIMATE"
        label_color = "#ff4d6d" if true_label == "PHISHING" else "#00e676"
        st.markdown(f"""
        <div style="background:#0d1a2e;border:1px solid #1a3050;border-radius:8px;padding:0.8rem 1rem;margin-bottom:0.75rem;">
          <span style="font-size:0.7rem;color:#4a6a8a;letter-spacing:0.1em;text-transform:uppercase;">Ground Truth Label</span><br>
          <span style="font-size:1.1rem;font-weight:800;color:{label_color};">{true_label}</span>
        </div>
        """, unsafe_allow_html=True)

        # Top features as chips
        top_feats = list(m_ph.get("top_10_features", {}).keys())[:5]
        chips = "".join(f'<span class="feature-chip">{f}</span>' for f in top_feats)
        st.markdown(f'<div style="margin-bottom:0.75rem;"><span style="font-size:0.7rem;color:#4a6a8a;text-transform:uppercase;letter-spacing:0.1em;">Key signal features</span><br>{chips}</div>', unsafe_allow_html=True)

        run_ph = st.button("⚡  Run Classifier", key="phish_btn")

    with col_right:
        if run_ph:
            with st.spinner("Scoring URL features…"):
                result = predict_single(X.iloc[idx].to_dict())

            verdict = result["verdict"]
            conf = result["confidence"]
            sev = "HIGH" if conf >= 0.85 else "MEDIUM"
            verdict_color = "#ff4d6d" if verdict == "PHISHING" else "#00e676"

            st.markdown('<div class="section-header">CLASSIFIER OUTPUT</div>', unsafe_allow_html=True)

            gc1, gc2 = st.columns(2)
            with gc1:
                st.plotly_chart(
                    gauge_chart(conf if verdict == "PHISHING" else (1 - conf),
                                "Threat Confidence", "#ff4d6d" if verdict == "PHISHING" else "#00e676"),
                    use_container_width=True, config={"displayModeBar": False},
                )
            with gc2:
                st.markdown(f"""
                <div style="padding:1rem;text-align:center;margin-top:2rem;">
                  <div style="font-size:0.7rem;color:#4a6a8a;letter-spacing:0.1em;text-transform:uppercase;">Verdict</div>
                  <div style="font-size:2.2rem;font-weight:900;color:{verdict_color};margin:0.3rem 0;">{verdict}</div>
                  <div style="font-size:0.78rem;color:#4a6a8a;">Confidence: <span style="color:#00d4ff;font-family:'JetBrains Mono',monospace;">{conf:.2%}</span></div>
                  <div style="margin-top:0.5rem;"><span class="severity-badge {sev}">{sev}</span></div>
                </div>
                """, unsafe_allow_html=True)

            if verdict == "PHISHING":
                plan = get_playbook("phishing", conf)
                st.markdown(render_playbook_html(plan), unsafe_allow_html=True)
                log_incident("Phishing URL", verdict, sev, conf)
            else:
                st.markdown("""
                <div style="background:rgba(0,230,118,0.06);border:1px solid rgba(0,230,118,0.2);
                     border-radius:10px;padding:1.2rem;text-align:center;margin-top:1rem;">
                  <div style="font-size:1.5rem;margin-bottom:0.3rem;">✅</div>
                  <div style="color:#00e676;font-weight:700;font-size:0.95rem;">URL classified as LEGITIMATE</div>
                  <div style="color:#4a6a8a;font-size:0.78rem;margin-top:0.3rem;">No response action required — continue monitoring.</div>
                </div>
                """, unsafe_allow_html=True)
                log_incident("Phishing URL", "LEGITIMATE", "NONE", conf)
        else:
            st.markdown("""
            <div style="height:320px;display:flex;flex-direction:column;align-items:center;justify-content:center;
                 background:#0d1a2e;border:1px dashed #1a3050;border-radius:10px;color:#2a5a8a;">
              <div style="font-size:2.5rem;margin-bottom:0.75rem;">🔍</div>
              <div style="font-size:0.85rem;font-weight:600;">Awaiting URL submission</div>
              <div style="font-size:0.75rem;margin-top:0.3rem;">Select a sample index and click Run Classifier</div>
            </div>
            """, unsafe_allow_html=True)

# ══════════════════════════════════════════════════════════════════════════════
# TAB 2 — NETWORK ANOMALY DETECTOR
# ══════════════════════════════════════════════════════════════════════════════
with tab_net:
    col_left, col_right = st.columns([1, 1], gap="large")

    PRESETS = {
        "🟢  Normal Web Browsing": {
            "duration_sec": 4.2, "src_bytes": 1600, "dst_bytes": 3100,
            "packet_count": 28, "dst_port": 443, "unique_dst_ips_per_min": 1, "failed_logins": 0,
            "_label": "normal",
        },
        "🔴  Suspected Port Scan": {
            "duration_sec": 0.05, "src_bytes": 40, "dst_bytes": 0,
            "packet_count": 1, "dst_port": 51413, "unique_dst_ips_per_min": 55, "failed_logins": 0,
            "_label": "port_scan",
        },
        "🔴  Suspected Data Exfiltration": {
            "duration_sec": 640, "src_bytes": 32_000_000, "dst_bytes": 900,
            "packet_count": 5200, "dst_port": 443, "unique_dst_ips_per_min": 1, "failed_logins": 0,
            "_label": "exfiltration",
        },
        "🟠  Suspected Brute Force (SSH)": {
            "duration_sec": 0.8, "src_bytes": 200, "dst_bytes": 90,
            "packet_count": 4, "dst_port": 22, "unique_dst_ips_per_min": 1, "failed_logins": 42,
            "_label": "brute_force",
        },
        "⚙️  Custom Flow": None,
    }

    with col_left:
        st.markdown('<div class="section-header">NETWORK FLOW INPUT</div>', unsafe_allow_html=True)
        preset_name = st.selectbox("**Select a flow preset**", list(PRESETS.keys()), key="net_preset")

        if PRESETS[preset_name] is None:
            # custom mode
            duration  = st.slider("Duration (sec)", 0.01, 1000.0, 5.0, key="c_dur")
            src_bytes = st.slider("Src bytes (outbound)", 0, 50_000_000, 2000, key="c_src")
            dst_bytes = st.slider("Dst bytes (inbound)", 0, 10_000_000, 3000, key="c_dst")
            packets   = st.slider("Packet count", 1, 10000, 30, key="c_pkt")
            dst_port  = st.select_slider("Dest port", [22, 53, 80, 443, 3389, 8080, "Other"], value=443, key="c_port")
            uniq_ips  = st.slider("Unique dst IPs/min", 0, 100, 2, key="c_ips")
            failed    = st.slider("Failed logins", 0, 100, 0, key="c_fail")
            flow = {
                "duration_sec": duration, "src_bytes": src_bytes, "dst_bytes": dst_bytes,
                "packet_count": packets, "dst_port": dst_port if dst_port != "Other" else 9999,
                "unique_dst_ips_per_min": uniq_ips, "failed_logins": failed,
                "_label": "custom",
            }
        else:
            flow = PRESETS[preset_name]
            # Display flow features as a styled table
            flow_display = {k: v for k, v in flow.items() if not k.startswith("_")}
            feat_rows = "".join(
                f"""<div style="display:flex;justify-content:space-between;padding:0.35rem 0;
                    border-bottom:1px solid #0f1e30;font-size:0.8rem;">
                    <span style="color:#4a6a8a;">{k.replace('_',' ').title()}</span>
                    <span style="font-family:'JetBrains Mono',monospace;color:#c9d1e0;">{v:,}" if isinstance(v,(int,float)) else f"{v}</span></div>"""
                for k, v in flow_display.items()
            )
            st.markdown(f"""
            <div style="background:#0d1a2e;border:1px solid #1a3050;border-radius:8px;padding:0.9rem 1rem;margin-top:0.5rem;">
              <div style="font-size:0.65rem;color:#2a5a8a;letter-spacing:0.12em;text-transform:uppercase;margin-bottom:0.5rem;">Flow Telemetry (NetFlow/Zeek)</div>
              {feat_rows}
            </div>
            """, unsafe_allow_html=True)

        run_net = st.button("⚡  Run Anomaly Detector", key="anom_btn")

    with col_right:
        if run_net:
            clean_flow = {k: v for k, v in flow.items() if not k.startswith("_")}
            with st.spinner("Scoring network flow…"):
                result = score_flow(clean_flow)

            is_anom = result["is_anomaly"]
            score   = result["anomaly_score"]

            # Determine threat type
            if is_anom:
                if clean_flow.get("unique_dst_ips_per_min", 0) > 20:
                    threat_type = "port_scan"
                elif clean_flow.get("src_bytes", 0) > 1_000_000:
                    threat_type = "exfiltration"
                elif clean_flow.get("failed_logins", 0) > 5:
                    threat_type = "brute_force"
                else:
                    threat_type = "port_scan"

            st.markdown('<div class="section-header">DETECTOR OUTPUT</div>', unsafe_allow_html=True)

            result_color = "#ff4d6d" if is_anom else "#00e676"
            result_label = "ANOMALY DETECTED" if is_anom else "TRAFFIC NORMAL"
            result_icon  = "🚨" if is_anom else "✅"

            # Score bar chart
            fig_score = go.Figure()
            fig_score.add_trace(go.Bar(
                x=[score], y=["Anomaly Score"],
                orientation="h",
                marker=dict(
                    color=result_color,
                    line=dict(color=result_color, width=0),
                ),
                text=[f"{score:.3f}"],
                textfont=dict(color="#fff", size=12, family="JetBrains Mono"),
                textposition="auto",
            ))
            fig_score.update_layout(**dark_layout(
                height=80,
                xaxis=dict(range=[0, 1], tickformat=".1f", gridcolor="#1a3050"),
                yaxis=dict(showgrid=False, showticklabels=False),
                showlegend=False,
            ))
            st.plotly_chart(fig_score, use_container_width=True, config={"displayModeBar": False})

            st.markdown(f"""
            <div style="text-align:center;padding:1rem 0;">
              <div style="font-size:2.5rem;">{result_icon}</div>
              <div style="font-size:1.6rem;font-weight:900;color:{result_color};margin:0.3rem 0;">{result_label}</div>
              <div style="font-size:0.8rem;color:#4a6a8a;">Score: <span style="color:#00d4ff;font-family:'JetBrains Mono',monospace;">{score:.4f}</span>
              &nbsp;·&nbsp; Threshold: <span style="font-family:'JetBrains Mono',monospace;">~0.52</span></div>
            </div>
            """, unsafe_allow_html=True)

            if is_anom:
                plan = get_playbook(threat_type)
                st.markdown(render_playbook_html(plan), unsafe_allow_html=True)
                sev = plan.get("severity", "MEDIUM")
                log_incident(f"Network Flow ({threat_type})", "ANOMALY", sev)
            else:
                log_incident("Network Flow", "NORMAL", "NONE")
        else:
            st.markdown("""
            <div style="height:350px;display:flex;flex-direction:column;align-items:center;justify-content:center;
                 background:#0d1a2e;border:1px dashed #1a3050;border-radius:10px;color:#2a5a8a;">
              <div style="font-size:2.5rem;margin-bottom:0.75rem;">📡</div>
              <div style="font-size:0.85rem;font-weight:600;">Awaiting flow telemetry</div>
              <div style="font-size:0.75rem;margin-top:0.3rem;">Choose a preset and click Run Anomaly Detector</div>
            </div>
            """, unsafe_allow_html=True)

# ══════════════════════════════════════════════════════════════════════════════
# TAB 3 — LIVE THREAT SIMULATION
# ══════════════════════════════════════════════════════════════════════════════
with tab_sim:
    st.markdown('<div class="section-header">LIVE THREAT EVENT STREAM — Simulated SOC Feed</div>', unsafe_allow_html=True)
    st.markdown('<p style="color:#4a6a8a;font-size:0.82rem;">Simulates a continuous stream of security events hitting Guardian\'s detection pipeline. Each run generates a fresh batch of mixed normal and malicious events through both models.</p>', unsafe_allow_html=True)

    n_events = st.slider("Number of events to simulate", 5, 30, 10, key="sim_n")

    if st.button("▶  Run Simulation", key="sim_btn"):
        X, y = get_dataset()
        events_html = ""
        sim_results = []

        progress = st.progress(0, text="Running threat simulation…")
        for i in range(n_events):
            event_type = random.choice(["phishing", "network"])
            time_str = (datetime.now() - timedelta(seconds=(n_events - i) * 3)).strftime("%H:%M:%S")

            if event_type == "phishing":
                # randomly pick a real sample
                sample_idx = random.randint(0, min(len(X) - 1, 500))
                result = predict_single(X.iloc[sample_idx].to_dict())
                verdict = result["verdict"]
                conf = result["confidence"]
                is_threat = verdict == "PHISHING"
                sev = "CRITICAL" if conf > 0.9 else "HIGH" if conf > 0.7 else "NORMAL"
                card_class = "threat-card" if is_threat else "threat-card normal"
                badge_class = "critical" if conf > 0.85 else "info"
                badge_text = sev if is_threat else "CLEAN"
                desc = f"Phishing URL · Confidence {conf:.1%}"
                src_ip = f"192.168.{random.randint(1,10)}.{random.randint(2,254)}"
                sim_results.append({"type": "Phishing", "verdict": verdict, "severity": sev if is_threat else "NONE", "confidence": conf})
                if is_threat:
                    log_incident("Phishing URL [SIM]", verdict, sev, conf)
            else:
                preset_list = [
                    {"duration_sec": 4.2, "src_bytes": 1600, "dst_bytes": 3100, "packet_count": 28, "dst_port": 443, "unique_dst_ips_per_min": 1, "failed_logins": 0},
                    {"duration_sec": 0.05, "src_bytes": 40, "dst_bytes": 0, "packet_count": 1, "dst_port": 51413, "unique_dst_ips_per_min": random.randint(30, 80), "failed_logins": 0},
                    {"duration_sec": random.uniform(300, 900), "src_bytes": random.randint(5_000_000, 40_000_000), "dst_bytes": 900, "packet_count": 5200, "dst_port": 443, "unique_dst_ips_per_min": 1, "failed_logins": 0},
                    {"duration_sec": 0.8, "src_bytes": 200, "dst_bytes": 90, "packet_count": 4, "dst_port": 22, "unique_dst_ips_per_min": 1, "failed_logins": random.randint(20, 80)},
                ]
                # Bias toward normal traffic
                weights = [0.65, 0.12, 0.12, 0.11]
                flow = random.choices(preset_list, weights=weights)[0]
                result = score_flow(flow)
                is_threat = result["is_anomaly"]
                score = result["anomaly_score"]
                if is_threat:
                    if flow.get("unique_dst_ips_per_min", 0) > 20: tt = "port_scan"; sev = "MEDIUM"
                    elif flow.get("src_bytes", 0) > 1_000_000: tt = "exfiltration"; sev = "CRITICAL"
                    else: tt = "brute_force"; sev = "HIGH"
                    verdict = f"ANOMALY ({tt.replace('_',' ').title()})"
                    badge_class = "critical" if sev == "CRITICAL" else "medium" if sev == "HIGH" else "info"
                    card_class = "threat-card" if sev == "CRITICAL" else "threat-card medium"
                    badge_text = sev
                    log_incident(f"Network [{tt}] [SIM]", "ANOMALY", sev)
                else:
                    tt = "normal"; sev = "NONE"
                    verdict = "NORMAL"; badge_class = "normal"; card_class = "threat-card normal"; badge_text = "CLEAN"
                desc = f"Network Flow · Score {score:.3f}"
                src_ip = f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(2,254)}"
                sim_results.append({"type": "Network", "verdict": verdict, "severity": sev, "confidence": score})

            events_html += f"""
            <div class="{card_class}">
              <div style="display:flex;align-items:center;justify-content:space-between;">
                <span class="threat-event-type {badge_class}">{badge_text}</span>
                <span class="threat-meta">{time_str}</span>
              </div>
              <div style="font-size:0.82rem;color:#c9d1e0;margin-top:0.25rem;">{desc}</div>
              <div class="threat-meta">SRC: {src_ip} &nbsp;·&nbsp; Type: {"Email/URL" if event_type == "phishing" else "NetFlow"}</div>
            </div>
            """

            progress.progress((i + 1) / n_events, text=f"Processing event {i+1}/{n_events}…")
            time.sleep(0.05)

        progress.empty()

        # Summary chart
        total = len(sim_results)
        threats_sim = sum(1 for r in sim_results if r["verdict"] not in ["LEGITIMATE", "NORMAL"])
        normal_sim = total - threats_sim

        fig_summary = go.Figure()
        fig_summary.add_trace(go.Pie(
            labels=["Threats Detected", "Normal/Clean"],
            values=[threats_sim, normal_sim],
            hole=0.65,
            marker=dict(colors=["#ff4d6d", "#00e676"],
                        line=dict(color="#070b14", width=3)),
            textfont=dict(size=11, color="#c9d1e0"),
        ))
        fig_summary.update_layout(
            paper_bgcolor="rgba(0,0,0,0)", height=220,
            margin=dict(l=10, r=10, t=20, b=10),
            showlegend=True,
            legend=dict(font=dict(color="#7a9abf", size=11), bgcolor="rgba(0,0,0,0)"),
            annotations=[dict(text=f"<b>{threats_sim}/{total}</b>", x=0.5, y=0.5,
                              font=dict(size=22, color="#ff4d6d", family="JetBrains Mono"), showarrow=False)],
        )

        sc1, sc2 = st.columns([1, 2])
        with sc1:
            st.plotly_chart(fig_summary, use_container_width=True, config={"displayModeBar": False})
        with sc2:
            st.markdown(events_html, unsafe_allow_html=True)

# ══════════════════════════════════════════════════════════════════════════════
# TAB 4 — MODEL ANALYTICS
# ══════════════════════════════════════════════════════════════════════════════
with tab_analytics:
    if not metrics:
        st.warning("Run `python src/phishing_classifier.py` and `python src/anomaly_detector.py` first.")
    else:
        # ── Phishing Metrics ─────────────────────────────────────────────────
        st.markdown('<div class="section-header">PHISHING CLASSIFIER — Random Forest (58,645 URLs · 111 Features)</div>', unsafe_allow_html=True)

        if m_ph:
            mc1, mc2, mc3, mc4, mc5 = st.columns(5)
            cols_ph = [mc1, mc2, mc3, mc4, mc5]
            labels = ["Accuracy", "Precision", "Recall", "F1-Score", "ROC-AUC"]
            keys   = ["accuracy", "precision", "recall", "f1_score", "roc_auc"]
            for c, lab, key in zip(cols_ph, labels, keys):
                val = m_ph.get(key, 0)
                c.markdown(f"""
                <div style="background:#0d1a2e;border:1px solid #1a3050;border-radius:8px;
                     padding:0.8rem;text-align:center;margin-bottom:0.5rem;">
                  <div style="font-size:0.65rem;color:#4a6a8a;letter-spacing:0.1em;text-transform:uppercase;">{lab}</div>
                  <div style="font-size:1.5rem;font-weight:800;color:#00d4ff;font-family:'JetBrains Mono',monospace;">{val:.1%}</div>
                </div>
                """, unsafe_allow_html=True)

            # Feature importance + confusion matrix
            fc1, fc2 = st.columns([3, 2])
            with fc1:
                feats = m_ph.get("top_10_features", {})
                fig_fi = go.Figure(go.Bar(
                    x=list(feats.values())[::-1],
                    y=[k.replace("_", " ").title() for k in feats.keys()][::-1],
                    orientation="h",
                    marker=dict(
                        color=list(feats.values())[::-1],
                        colorscale=[[0, "#1a3a6a"], [1, "#00d4ff"]],
                        showscale=False,
                    ),
                    text=[f"{v:.3f}" for v in list(feats.values())[::-1]],
                    textposition="auto",
                    textfont=dict(color="#c9d1e0", size=10, family="JetBrains Mono"),
                ))
                fig_fi.update_layout(**dark_layout(), height=320, title="Top 10 Predictive Features (Importance Score)")
                st.plotly_chart(fig_fi, use_container_width=True, config={"displayModeBar": False})

            with fc2:
                cm = m_ph.get("confusion_matrix", [[0, 0], [0, 0]])
                fig_cm = go.Figure(go.Heatmap(
                    z=cm,
                    x=["Pred: Legit", "Pred: Phishing"],
                    y=["Actual: Legit", "Actual: Phishing"],
                    text=[[str(v) for v in row] for row in cm],
                    texttemplate="%{text}",
                    textfont=dict(size=16, color="#fff", family="JetBrains Mono"),
                    colorscale=[[0, "#0d1a2e"], [0.5, "#1a3a6a"], [1, "#00d4ff"]],
                    showscale=False,
                ))
                fig_cm.update_layout(**dark_layout(
                    height=320,
                    title="Confusion Matrix (Test Set)",
                    xaxis=dict(showgrid=False, linecolor="#1a3050"),
                    yaxis=dict(showgrid=False, linecolor="#1a3050"),
                ))
                st.plotly_chart(fig_cm, use_container_width=True, config={"displayModeBar": False})

        st.markdown("<br>", unsafe_allow_html=True)

        # ── Anomaly Metrics ──────────────────────────────────────────────────
        st.markdown('<div class="section-header">ANOMALY DETECTOR — Isolation Forest (4,150 Network Flows)</div>', unsafe_allow_html=True)

        if m_an:
            ac1, ac2, ac3 = st.columns(3)
            for c, lab, key in zip([ac1, ac2, ac3], ["Precision", "Recall", "F1-Score"], ["precision", "recall", "f1_score"]):
                val = m_an.get(key, 0)
                c.markdown(f"""
                <div style="background:#0d1a2e;border:1px solid #1a3050;border-radius:8px;
                     padding:0.8rem;text-align:center;margin-bottom:0.5rem;">
                  <div style="font-size:0.65rem;color:#4a6a8a;letter-spacing:0.1em;text-transform:uppercase;">{lab}</div>
                  <div style="font-size:1.5rem;font-weight:800;color:#b06aff;font-family:'JetBrains Mono',monospace;">{val:.1%}</div>
                </div>
                """, unsafe_allow_html=True)

            dr = m_an.get("detection_rate_by_attack_type", {})
            fig_dr = go.Figure()
            colors = {"brute_force": "#ff6432", "exfiltration": "#ff4d6d", "port_scan": "#b06aff"}
            for k, v in dr.items():
                fig_dr.add_trace(go.Bar(
                    name=k.replace("_", " ").title(),
                    x=[k.replace("_", " ").title()],
                    y=[v * 100],
                    marker_color=colors.get(k, "#00d4ff"),
                    text=[f"{v:.0%}"], textposition="auto",
                    textfont=dict(color="#fff", size=14, family="JetBrains Mono"),
                ))
            fig_dr.update_layout(**dark_layout(
                height=280,
                title="Per-Attack-Type Detection Rate",
                yaxis=dict(range=[0, 105], ticksuffix="%", gridcolor="#1a3050"),
                showlegend=False, barmode="group",
            ))
            st.plotly_chart(fig_dr, use_container_width=True, config={"displayModeBar": False})

            # TP/FP/FN/TN breakdown
            tp = m_an.get("true_positives", 0)
            fp = m_an.get("false_positives", 0)
            fn = m_an.get("false_negatives", 0)
            tn = m_an.get("true_negatives", 0)

            fig_cm2 = go.Figure(go.Heatmap(
                z=[[tp, fp], [fn, tn]],
                x=["Pred: Anomaly", "Pred: Normal"],
                y=["Actual: Anomaly", "Actual: Normal"],
                text=[[str(tp), str(fp)], [str(fn), str(tn)]],
                texttemplate="%{text}",
                textfont=dict(size=18, color="#fff", family="JetBrains Mono"),
                colorscale=[[0, "#0d1a2e"], [0.5, "#2a1a5a"], [1, "#b06aff"]],
                showscale=False,
            ))
            fig_cm2.update_layout(**dark_layout(
                height=250,
                title="Confusion Matrix — Anomaly Detector",
                xaxis=dict(showgrid=False, linecolor="#1a3050"),
                yaxis=dict(showgrid=False, linecolor="#1a3050"),
            ))
            st.plotly_chart(fig_cm2, use_container_width=True, config={"displayModeBar": False})

# ══════════════════════════════════════════════════════════════════════════════
# TAB 5 — INCIDENT LOG
# ══════════════════════════════════════════════════════════════════════════════
with tab_log:
    st.markdown('<div class="section-header">INCIDENT LOG — Current Session</div>', unsafe_allow_html=True)

    col_clr, col_cnt = st.columns([1, 5])
    with col_clr:
        if st.button("🗑  Clear Log", key="clear_log"):
            st.session_state.incident_log = []
            st.rerun()
    with col_cnt:
        st.markdown(f'<span style="color:#4a6a8a;font-size:0.78rem;">{len(st.session_state.incident_log)} events recorded this session</span>', unsafe_allow_html=True)

    if not st.session_state.incident_log:
        st.markdown("""
        <div style="text-align:center;padding:3rem;color:#2a5a8a;">
          <div style="font-size:2rem;margin-bottom:0.5rem;">📭</div>
          <div>No incidents logged yet — run the classifiers or simulation to populate the log.</div>
        </div>
        """, unsafe_allow_html=True)
    else:
        header_html = """
        <div class="incident-row incident-header">
          <span>TIME</span><span>EVENT TYPE</span><span>VERDICT</span><span>SEVERITY</span><span>CONFIDENCE</span>
        </div>
        """
        rows_html = ""
        sev_colors = {"CRITICAL": "#ff4d6d", "HIGH": "#ff6432", "MEDIUM": "#ffaa00", "NONE": "#00e676", "LOW": "#00d4ff"}
        for ev in st.session_state.incident_log:
            sev = ev.get("severity", "NONE")
            sev_color = sev_colors.get(sev, "#7a9abf")
            verdict_color = "#ff4d6d" if ev["verdict"] not in ["LEGITIMATE", "NORMAL"] else "#00e676"
            rows_html += f"""
            <div class="incident-row" style="border-left:2px solid {sev_color}15;">
              <span class="mono" style="color:#4a6a8a;">{ev['time']}</span>
              <span style="font-size:0.8rem;color:#c9d1e0;">{ev['type']}</span>
              <span style="font-weight:700;color:{verdict_color};font-size:0.78rem;">{ev['verdict']}</span>
              <span style="color:{sev_color};font-size:0.75rem;font-weight:700;">{sev}</span>
              <span class="mono" style="color:#00d4ff;">{ev['confidence']}</span>
            </div>
            """

        st.markdown(f"""
        <div style="background:#070f1e;border:1px solid #1a3050;border-radius:10px;overflow:hidden;max-height:500px;overflow-y:auto;">
          {header_html}
          {rows_html}
        </div>
        """, unsafe_allow_html=True)

        # Mini chart
        if len(st.session_state.incident_log) >= 3:
            import collections
            sev_counts = collections.Counter(e["severity"] for e in st.session_state.incident_log)
            fig_sev = go.Figure(go.Bar(
                x=list(sev_counts.keys()),
                y=list(sev_counts.values()),
                marker_color=[sev_colors.get(s, "#7a9abf") for s in sev_counts.keys()],
                text=list(sev_counts.values()), textposition="auto",
                textfont=dict(color="#fff", size=13, family="JetBrains Mono"),
            ))
            fig_sev.update_layout(**dark_layout(
                height=220,
                title="Session Events by Severity",
                showlegend=False,
            ))
            st.plotly_chart(fig_sev, use_container_width=True, config={"displayModeBar": False})

# ─────────────────────────────────────────────────────────────────────────────
# FOOTER
# ─────────────────────────────────────────────────────────────────────────────
st.markdown("""
<div style="text-align:center;padding:1.5rem 0 0.5rem;border-top:1px solid #0f1e30;margin-top:2rem;">
  <span style="font-size:0.7rem;color:#2a5a8a;font-family:'JetBrains Mono',monospace;">
    GUARDIAN · Maverick Effect AI Challenge 2026 · Cybersecurity Threat Detection Track
    &nbsp;·&nbsp; Built with scikit-learn · Streamlit · Plotly
  </span>
</div>
""", unsafe_allow_html=True)
