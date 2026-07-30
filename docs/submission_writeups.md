# Maverick Effect AI Challenge 2026 — Submission Write-ups
Track: Cybersecurity Threat Detection
(Each block is written to stay under the 3000-character portal limit — paste directly.)

---

## 1. Relevance to Problem Statement

Our solution, Guardian, directly implements all three components requested in the
problem statement — phishing classification, anomaly detection, and guided response
playbooks — as one connected pipeline rather than three disconnected demos.

A phishing classifier scores incoming URLs/emails using 111 lexical, host-based and
content-based features (URL length, domain age, hostname TTL, hosting ASN, etc.),
trained on a real public dataset of 58,645 URLs, achieving 95.4% accuracy and 99.1%
ROC-AUC. An anomaly detector uses unsupervised learning (Isolation Forest) on network
flow telemetry to catch threats with no known signature — port scanning, data
exfiltration, and brute-force login attempts — achieving 99.3% precision/recall across
4,150 evaluated flows. Both feed into a guided response playbook engine that converts a
raw detection into a severity-ranked, phase-based action plan (containment,
investigation, stakeholder notification), mapped to the NIST SP 800-61 incident
handling lifecycle.

This matters for critical digital infrastructure specifically because such
environments (power, water, healthcare, finance) cannot tolerate downtime for manual
triage — every extra minute between detection and containment increases blast radius.
By pairing detection with an immediate, structured response plan, Guardian reduces
analyst mean-time-to-respond instead of just adding another alert to a queue, which is
the real-world failure mode most detection-only tools have. The system also runs
end-to-end (`pipeline_demo.py`) simulating a live event stream from raw
email/network input to final playbook output, demonstrating the complete detect →
decide → respond loop the problem statement calls for.

---

## 2. Innovation and Creativity

The core innovation is architectural, not just algorithmic: we deliberately paired two
different learning paradigms to match the real constraints of each threat type, rather
than defaulting to one model everywhere. Phishing detection uses a supervised Random
Forest because large labelled phishing datasets exist. Network threat detection uses
unsupervised Isolation Forest because critical-infrastructure attacks are rare and
often novel — labelled examples of the *next* attack rarely exist in advance, so a
supervised model would fail exactly when it matters most. This choice reflects how
real SOC teams actually reason about detection strategy.

The second innovation is closing the "last mile" that most hackathon security
projects skip: turning a model's probability score into an actual decision. Our
playbook engine is a structured, extensible rules layer (not hardcoded if/else per
case) that maps threat type + confidence to severity, containment steps,
investigation steps, and notification targets — the same output structure a real SOC
runbook would use, and one that could plug directly into a SOAR platform for
auto-execution as a next step.

Third, we made the anomaly detector's training data reflect distinct, realistic
attack behavioural signatures (port scan = many ports/IPs, tiny payload;
exfiltration = huge outbound bytes over long duration; brute force = many failed
logins on a single port) rather than generic random noise, so the "anomaly" the model
learns to catch is grounded in how these attacks actually look in flow telemetry, and
the playbook engine can meaningfully differentiate the response for each.

---

## 3. Technical Accuracy

Phishing classifier: Random Forest (200 trees, max depth 20, balanced class weights),
trained/tested with an 80/20 stratified split on the public GregaVrbancic
Phishing-Dataset (58,645 URLs, 111 engineered features covering URL structure, domain
registration data, and content signals). Results: 95.4% accuracy, 95.4% precision,
95.8% recall, 95.6% F1, 99.1% ROC-AUC on held-out test data — evaluated with
scikit-learn's standard classification metrics and a full confusion matrix, not
cherry-picked numbers.

Anomaly detector: Isolation Forest (200 estimators, contamination parameter set to the
true anomaly rate) on standardized network flow features (duration, bytes in/out,
packet count, destination port, unique destination IPs/min, failed logins). Evaluated
against ground-truth labels for four traffic classes (normal, port scan, exfiltration,
brute force): 99.3% precision, 99.3% recall, 99.3% F1, with per-attack-type detection
rates of 100% (port scan), 100% (exfiltration), and 98% (brute force).

Guided response engine: deterministic rule-based system (not an LLM, by design — 
incident response playbooks must be reproducible, auditable, and fast, which a
probabilistic generator cannot guarantee), with severity thresholds explicitly tied
to model confidence output, so the playbook selected is directly traceable to the
detection score that triggered it.

All models are trained via reproducible scripts with fixed random seeds (random_state=42
throughout), metrics are written to JSON on every run for auditability, and the full
pipeline is demonstrated end-to-end in `pipeline_demo.py` with both a phishing event
and three distinct network flow types.

---

## 4. Implementation Quality

The solution is implemented as a clean, modular Python codebase: three independent,
testable modules (phishing_classifier.py, anomaly_detector.py, playbook_engine.py)
each with a single responsibility, tied together by an orchestration script
(pipeline_demo.py) and an interactive Streamlit dashboard (app.py) for live
demonstration. Each module can be run standalone (`python src/phishing_classifier.py`)
to retrain and re-evaluate, or imported as a library function
(`predict_single()`, `score_flow()`, `get_playbook()`) for integration into a larger
system.

Code includes docstrings explaining the "why" behind each design choice (e.g., why
Random Forest vs. Isolation Forest), structured output (JSON metrics, JSON playbooks)
for downstream tooling, and a requirements.txt for one-command environment setup. The
Streamlit dashboard exposes all three components through tabs (classifier, anomaly
detector, performance metrics) so a non-technical judge can interact with real
predictions and see the guided playbook rendered live, without reading code.

Efficiency: both models are lightweight, tree-based ensembles rather than deep
learning, giving sub-10ms inference per event on commodity hardware — appropriate
for inline scoring at an email gateway or network sensor where latency matters. The
repo follows standard structure (src/, data/, outputs/, docs/) so it is
immediately understandable and extensible by another engineer.

---

## 5. Scalability and Impact

The architecture is designed to scale horizontally: every detection is a stateless,
independent function call, so the pipeline can sit behind a message queue
(Kafka/SQS) and scale out across workers to handle enterprise-scale event volume
without architectural changes. Both models are small enough (Random Forest,
Isolation Forest) to be retrained frequently on organization-specific traffic
baselines without GPU infrastructure, which matters for critical infrastructure
operators who often lack large ML ops budgets.

The playbook engine is defined as structured data rather than hardcoded logic, so
new attack types, severity thresholds, or organization-specific response steps
(e.g., a utility's specific NERC CIP compliance notification requirements) can be
added by editing a dictionary — no retraining or redeployment of the ML layer needed.
This also creates a clear integration path into existing SOAR platforms, where our
playbook output format (containment/investigation/notify lists) could trigger
automated actions instead of just displaying to an analyst.

Real-world impact: reducing time-to-containment is one of the highest-leverage
interventions in incident response — industry data consistently shows breach cost
and blast radius scale with dwell time. By combining high-precision detection
(95-99% across both models) with an immediate, standardized response plan, this
system targets the actual bottleneck in most SOC workflows: not a lack of alerts,
but a lack of fast, consistent decisions once an alert fires. This is directly
applicable to power grids, water treatment SCADA networks, hospital networks, and
financial infrastructure, where both phishing and network-based intrusion are
leading attack vectors.

---

## 6. Clarity and Effectiveness of Documentation/Presentation

The submission includes a full README with a Mermaid architecture diagram, a
results table with real evaluated metrics for both models, explicit reasoning for
every technical choice (why Random Forest, why Isolation Forest, why rule-based
playbooks instead of an LLM), setup/run instructions, and an honest data provenance
note (real public dataset for phishing, clearly-labelled synthetic data for network
traffic, with an explanation of why and how it maps to real NetFlow/Zeek data).

The repo is organized so a judge can either (a) read the README end-to-end in under
five minutes and understand the full system, (b) run `python src/pipeline_demo.py`
for a scripted terminal walkthrough of a phishing + three network events flowing
through detection and response, or (c) launch `streamlit run app.py` for an
interactive live demo with sliders, sample selectors, and rendered playbooks — giving
flexibility depending on how much time a reviewer has. All metrics referenced in this
submission are reproducible by running the two training scripts, not asserted without
evidence.
