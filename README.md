# 🛡️ Guardian — AI Threat Detection for Critical Infrastructure

**Maverick Effect AI Challenge 2026 — Cybersecurity Threat Detection Track**

> Build actionable threat detection for critical digital infrastructure with
> phishing classification, anomaly detection, and guided response playbooks.

Guardian is an end-to-end AI security pipeline that **detects** threats
across two of the most common attack vectors against critical infrastructure
(phishing and anomalous network behaviour), and — unlike most ML security
demos that stop at a probability score — automatically **prescribes** a
ranked, actionable incident-response playbook so a SOC analyst knows exactly
what to do next.

---

## 🎯 Problem this solves

Critical infrastructure operators (power, water, healthcare, finance) face
two persistent, high-volume attack surfaces:

1. **Phishing** — the initial-access vector in the majority of infrastructure
   breaches (credential theft, malware delivery).
2. **Anomalous network behaviour** — port scanning, data exfiltration, and
   brute-force credential attacks that often have no known signature.

Most detection tools stop at "here's a suspicious score." Analysts are then
left to manually figure out what to do — which is slow, inconsistent, and
doesn't scale during a real incident. Guardian closes that gap.

---

## 🏗️ Architecture

```mermaid
flowchart LR
    A[Incoming Email / URL] --> B[Phishing Classifier<br/>Random Forest]
    C[Network Flow Telemetry] --> D[Anomaly Detector<br/>Isolation Forest]
    B -->|verdict + confidence| E[Guided Response<br/>Playbook Engine]
    D -->|anomaly + type| E
    E --> F[Containment Steps]
    E --> G[Investigation Steps]
    E --> H[Stakeholder Notification]
```

| Module | File | Technique | Why |
|---|---|---|---|
| Phishing Classification | `src/phishing_classifier.py` | Random Forest (supervised) | High accuracy, interpretable via feature importance, fast inference for real-time scoring |
| Anomaly Detection | `src/anomaly_detector.py` | Isolation Forest (unsupervised) | Detects *novel/unlabeled* attacks (port scans, exfiltration, brute force) without needing attack signatures — critical since infrastructure attacks are rare and often unseen |
| Guided Response | `src/playbook_engine.py` | Rule-based decision engine mapped to NIST SP 800-61 phases | Converts a raw detection into concrete containment/investigation/notification actions, ranked by severity |
| Orchestration | `src/pipeline_demo.py` | — | Simulates a live event stream through the full detect → respond pipeline |
| Dashboard | `app.py` | Streamlit | Interactive demo UI for judges/analysts |

---

## 📊 Results

### Phishing Classifier
Trained on the public [GregaVrbancic/Phishing-Dataset](https://github.com/GregaVrbancic/Phishing-Dataset)
(58,645 real URLs, 111 lexical/host/content features).

| Metric | Score |
|---|---|
| Accuracy | **95.4%** |
| Precision | 95.4% |
| Recall | 95.8% |
| F1-score | 95.6% |
| ROC-AUC | **99.1%** |

Top predictive features: directory length, domain activation time, URL slash
count, URL length, hostname TTL, ASN of hosting IP — consistent with known
phishing infrastructure patterns (freshly registered domains, obfuscated
paths).

### Anomaly Detector
Evaluated on 4,150 simulated network flows (normal traffic + injected port
scan / exfiltration / brute-force patterns).

| Metric | Score |
|---|---|
| Precision | **99.3%** |
| Recall | 99.3% |
| F1-score | 99.3% |
| Detection rate — port scan | 100% |
| Detection rate — exfiltration | 100% |
| Detection rate — brute force | 98% |

Full metrics are regenerated on every run into `outputs/*.json`.

---

## 🚀 Running it

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Train both models (generates outputs/*.joblib and outputs/*_metrics.json)
python src/phishing_classifier.py
python src/anomaly_detector.py

# 3. Run the end-to-end pipeline demo in the terminal
python src/pipeline_demo.py

# 4. OR launch the interactive dashboard
streamlit run app.py
```

---

## 🧠 Design decisions & innovation

- **Two complementary paradigms, not one.** Phishing uses a *supervised*
  model (labelled ground truth exists at scale). Network threats use an
  *unsupervised* model (labels rarely exist for novel infrastructure
  attacks) — matching the technique to the realistic data constraint rather
  than defaulting to one algorithm everywhere.
- **Detection → Decision, not just Detection.** The playbook engine is the
  differentiator: it turns a model score into a severity-ranked, phase-based
  action plan (contain / investigate / notify), reducing analyst
  mean-time-to-respond (MTTR) instead of just adding another alert to a
  queue.
- **Explainability built in.** Feature importances are surfaced for the
  phishing model and anomaly scores are continuous (not just binary),
  so analysts can triage by confidence rather than trust a black box.

## 📈 Scalability & real-world path

- Both models are lightweight (Random Forest / Isolation Forest) — sub-10ms
  inference per event, meaning they can run inline at email-gateway or
  firewall speed without specialized hardware.
- The pipeline is stateless per-event, so it horizontally scales behind a
  message queue (Kafka/SQS) for high-throughput SOC environments.
- Playbooks are defined as structured data (`PLAYBOOKS` dict in
  `playbook_engine.py`), so new attack types or organization-specific
  response steps can be added without touching model code — and could be
  swapped for a SOAR platform integration (e.g. auto-executing the
  containment steps via API) as a next iteration.
- Next steps for production: connect live SIEM/NetFlow feeds, retrain on
  organization-specific traffic baselines, add a transformer-based email
  body/NLP classifier alongside the URL-feature model, and add human-in-the-loop
  feedback to continuously retrain both models.

## ⚠️ Notes on data

The phishing dataset is real and public. The network traffic dataset is
**synthetically generated** (`src/anomaly_detector.py::generate_traffic`) to
statistically mimic real connection-log telemetry (NetFlow/Zeek-style
fields) for four traffic classes (normal, port scan, exfiltration, brute
force), since large labelled critical-infrastructure network captures are
not freely redistributable. The same pipeline can be pointed at a real
NetFlow/Zeek export by matching column names.

---

## 📁 Repo structure

```
maverick-threat-detection/
├── app.py                       # Streamlit dashboard
├── requirements.txt
├── data/
│   ├── phishing_dataset.csv     # public dataset
│   └── network_traffic.csv      # generated on first run
├── src/
│   ├── phishing_classifier.py
│   ├── anomaly_detector.py
│   ├── playbook_engine.py
│   └── pipeline_demo.py
├── outputs/                     # metrics + trained models (generated)
└── docs/
    └── submission_writeups.md   # challenge portal text blocks
```

---

## 🏆 Built for the Maverick Effect AI Challenge 2026
Track: Cybersecurity Threat Detection
