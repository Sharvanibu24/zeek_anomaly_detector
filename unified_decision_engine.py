
import json
import os

RISK_FILE = "adaptive_risk_report.json"
DEVICE_FILE = "device_profiles.json"
OUTPUT_FILE = "unified_security_report.json"


def load_json(filename):
    with open(filename, "r", encoding="utf-8") as file:
        return json.load(file)


def evaluate_device(device, risk_data):
    source_ip = device.get("source_ip", "")
    
    authenticated = device.get("authenticated", False)
    authorized = device.get("authorized", False)
    trusted = device.get("trusted", False)

    matching_events = [
        event for event in risk_data
        if event.get("source_ip") == source_ip
    ]

    risk_score = max(
        (event.get("risk_score", 0) for event in matching_events),
        default=None
    )

    reasons = []

    # Zero Trust verification
    if not authenticated:
        reasons.append("Authentication failed")

    if not authorized:
        reasons.append("Device is not authorized")

    if not trusted:
        reasons.append("Device is not trusted")

    # Unified security decision
    if not authenticated or not authorized or not trusted:
        decision = "DENY"

    elif risk_score is None:
        decision = "REVIEW"
        reasons.append("No matching network risk data available")

    elif risk_score >= 50:
        decision = "REVIEW"
        reasons.append("Network risk score requires investigation")

    else:
        decision = "ALLOW"
        reasons.append("Device checks passed and network risk is below threshold")

    return {
        "device_id": device.get("device_id"),
        "source_ip": source_ip,
        "authenticated": authenticated,
        "authorized": authorized,
        "trusted": trusted,
        "network_risk_score": risk_score,
        "matched_network_events": len(matching_events),
        "access_decision": decision,
        "reasons": reasons
    }


def main():
    if not os.path.exists(RISK_FILE):
        print("Error: Adaptive risk report not found")
        return

    if not os.path.exists(DEVICE_FILE):
        print("Error: Device profiles not found")
        return

    risk_data = load_json(RISK_FILE)
    devices = load_json(DEVICE_FILE)

    results = [
        evaluate_device(device, risk_data)
        for device in devices
    ]

    with open(OUTPUT_FILE, "w", encoding="utf-8") as file:
        json.dump(results, file, indent=4)

    print("\nAI-NGFW Unified Security Assessment")
    print("=" * 45)

    for result in results:
        print(f"\nDevice: {result['device_id']}")
        print(f"Network Risk: {result['network_risk_score']}")
        print(f"Access Decision: {result['access_decision']}")
        print(f"Reasons: {', '.join(result['reasons'])}")

    print(f"\nReport saved: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
