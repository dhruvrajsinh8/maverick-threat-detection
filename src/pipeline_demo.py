"""
End-to-End Threat Detection Pipeline Demo
-------------------------------------------
Simulates a stream of incoming security events (a suspicious email/URL
and several network flows) flowing through the full detection ->
response pipeline built for the Maverick Effect AI Challenge 2026:

  1. Phishing Classification   (src/phishing_classifier.py)
  2. Network Anomaly Detection (src/anomaly_detector.py)
  3. Guided Response Playbook  (src/playbook_engine.py)

Run:  python src/pipeline_demo.py
(Run phishing_classifier.py and anomaly_detector.py once first to train
 and save the models.)
"""

import json
import os
from phishing_classifier import predict_single, load_data
from anomaly_detector import score_flow
from playbook_engine import get_playbook, render_playbook_text

OUT_DIR = os.path.join(os.path.dirname(__file__), "..", "outputs")


def demo_phishing_event():
    print("\n" + "#" * 70)
    print("EVENT 1: Incoming URL flagged by mail gateway for scoring")
    print("#" * 70)

    # Pull one real phishing-labelled row and one legit row from the dataset
    X, y = load_data()
    phishing_row = X[y == 1].iloc[0].to_dict()

    result = predict_single(phishing_row)
    print(f"Classifier verdict: {result['verdict']}  (confidence={result['confidence']:.2%})")

    if result["verdict"] == "PHISHING":
        plan = get_playbook("phishing", result["confidence"])
        print("\n--- GUIDED RESPONSE PLAYBOOK ---")
        print(render_playbook_text(plan))
    return result


def demo_network_events():
    print("\n" + "#" * 70)
    print("EVENT 2-4: Live network flow telemetry scored in real time")
    print("#" * 70)

    sample_flows = {
        "normal_web_browsing": {
            "duration_sec": 4.2, "src_bytes": 1600, "dst_bytes": 3100,
            "packet_count": 28, "dst_port": 443, "unique_dst_ips_per_min": 1,
            "failed_logins": 0,
        },
        "suspected_port_scan": {
            "duration_sec": 0.05, "src_bytes": 40, "dst_bytes": 0,
            "packet_count": 1, "dst_port": 51413, "unique_dst_ips_per_min": 55,
            "failed_logins": 0,
        },
        "suspected_exfiltration": {
            "duration_sec": 640, "src_bytes": 32_000_000, "dst_bytes": 900,
            "packet_count": 5200, "dst_port": 443, "unique_dst_ips_per_min": 1,
            "failed_logins": 0,
        },
    }

    results = {}
    for name, flow in sample_flows.items():
        result = score_flow(flow)
        label = "ANOMALY" if result["is_anomaly"] else "NORMAL"
        print(f"\nFlow[{name}] -> {label}  (score={result['anomaly_score']:.3f})")
        results[name] = result

        if result["is_anomaly"]:
            # crude type inference for the demo, in production this would be
            # a secondary classifier / rule set over the flow features
            if flow["unique_dst_ips_per_min"] > 20:
                threat_type = "port_scan"
            elif flow["src_bytes"] > 1_000_000:
                threat_type = "exfiltration"
            elif flow["failed_logins"] > 5:
                threat_type = "brute_force"
            else:
                threat_type = "port_scan"

            plan = get_playbook(threat_type)
            print("--- GUIDED RESPONSE PLAYBOOK ---")
            print(render_playbook_text(plan))

    return results


if __name__ == "__main__":
    phishing_result = demo_phishing_event()
    network_results = demo_network_events()

    summary = {"phishing_event": phishing_result, "network_events": network_results}
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(os.path.join(OUT_DIR, "pipeline_demo_output.json"), "w") as f:
        json.dump(summary, f, indent=2)

    print("\n\nFull demo output saved to outputs/pipeline_demo_output.json")
