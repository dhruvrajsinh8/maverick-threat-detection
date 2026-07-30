"""
Guided Response Playbook Engine
---------------------------------
Takes a detection event (from the phishing classifier or the anomaly
detector) and returns a ranked, actionable incident-response playbook:
severity, containment steps, investigation steps, and stakeholders to
notify -- mapped loosely to NIST SP 800-61 (Incident Handling) phases:
Detect & Analyze -> Contain -> Eradicate -> Recover -> Post-Incident.

This closes the loop from "detection" to "action", which is the gap
most ML-only security demos leave open -- critical infrastructure SOC
teams need next-step guidance, not just a probability score.
"""

import json
import os

OUT_DIR = os.path.join(os.path.dirname(__file__), "..", "outputs")

PLAYBOOKS = {
    "phishing": {
        "severity_high": {
            "trigger": "confidence >= 0.85",
            "severity": "HIGH",
            "contain": [
                "Block sender domain / URL at email gateway and web proxy",
                "Quarantine the message across all mailboxes it was delivered to",
                "Force password reset for any user who clicked the link",
                "Revoke active sessions/tokens for affected accounts",
            ],
            "investigate": [
                "Check mail logs for other recipients of the same sender/domain",
                "Check proxy/DNS logs for beaconing to the phishing domain",
                "Review affected endpoint for malware drop (EDR sweep)",
            ],
            "notify": ["SOC on-call", "Email/Identity admin", "Affected user's manager"],
        },
        "severity_medium": {
            "trigger": "0.5 <= confidence < 0.85",
            "severity": "MEDIUM",
            "contain": [
                "Flag message for analyst review, hold in quarantine",
                "Add URL to watchlist for 72h",
            ],
            "investigate": [
                "Analyst reviews headers, sender reputation, and URL sandbox result",
            ],
            "notify": ["SOC analyst queue"],
        },
    },
    "port_scan": {
        "severity_medium": {
            "trigger": "detected",
            "severity": "MEDIUM",
            "contain": [
                "Rate-limit / temporarily block source IP at perimeter firewall",
                "Enable enhanced logging on targeted subnet",
            ],
            "investigate": [
                "Correlate source IP against threat-intel feeds",
                "Check if scan is followed by exploitation attempts (chained alert)",
            ],
            "notify": ["SOC on-call"],
        },
    },
    "exfiltration": {
        "severity_high": {
            "trigger": "detected",
            "severity": "CRITICAL",
            "contain": [
                "Immediately isolate source host from network (NAC/EDR)",
                "Block destination IP/domain at egress firewall",
                "Suspend credentials associated with the host/session",
            ],
            "investigate": [
                "Identify data classification of transferred files (DLP logs)",
                "Pull full packet capture for the session if available",
                "Check for lateral movement from the source host in last 24h",
            ],
            "notify": ["SOC on-call", "CISO", "Legal/Compliance (possible breach)"],
        },
    },
    "brute_force": {
        "severity_medium": {
            "trigger": "detected",
            "severity": "HIGH" ,
            "contain": [
                "Lock targeted account(s) after threshold",
                "Block source IP at perimeter / SSH gateway",
                "Enforce MFA re-enrollment for targeted accounts",
            ],
            "investigate": [
                "Check for successful login following failed attempts",
                "Review account for privilege escalation post-compromise",
            ],
            "notify": ["SOC on-call", "Identity/Access admin"],
        },
    },
}


def get_playbook(threat_type: str, confidence: float = None):
    """Return the matching playbook for a detection event."""
    book = PLAYBOOKS.get(threat_type)
    if not book:
        return {"error": f"No playbook defined for threat_type='{threat_type}'"}

    if threat_type == "phishing":
        key = "severity_high" if (confidence or 0) >= 0.85 else "severity_medium"
    else:
        key = next(iter(book))  # single-tier playbooks

    plan = dict(book[key])
    plan["threat_type"] = threat_type
    plan["confidence"] = confidence
    return plan


def render_playbook_text(plan: dict) -> str:
    lines = [
        f"THREAT: {plan['threat_type'].upper()}  |  SEVERITY: {plan['severity']}",
    ]
    if plan.get("confidence") is not None:
        lines.append(f"Confidence: {plan['confidence']:.2%}")
    lines.append("\nCONTAINMENT:")
    lines += [f"  - {s}" for s in plan["contain"]]
    lines.append("\nINVESTIGATION:")
    lines += [f"  - {s}" for s in plan["investigate"]]
    lines.append("\nNOTIFY:")
    lines += [f"  - {s}" for s in plan["notify"]]
    return "\n".join(lines)


if __name__ == "__main__":
    examples = [
        ("phishing", 0.93),
        ("phishing", 0.6),
        ("port_scan", None),
        ("exfiltration", None),
        ("brute_force", None),
    ]
    all_plans = []
    for t, c in examples:
        plan = get_playbook(t, c)
        all_plans.append(plan)
        print(render_playbook_text(plan))
        print("=" * 60)

    os.makedirs(OUT_DIR, exist_ok=True)
    with open(os.path.join(OUT_DIR, "sample_playbooks.json"), "w") as f:
        json.dump(all_plans, f, indent=2)
