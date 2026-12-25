
import json
import os
from datetime import datetime, timezone

INPUT_FILE = "unified_security_report.json"
OUTPUT_FILE = "firewall_enforcement_report.json"


def determine_action(device):
    decision = device.get("access_decision")
    source_ip = device.get("source_ip", "UNKNOWN")

    if decision == "ALLOW":
        action = "PERMIT"
        message = "Connection permitted by security policy"

    elif decision == "REVIEW":
        action = "ADMIN_REVIEW"
        message = "Connection requires administrator investigation"

    elif decision == "DENY":
        action = "SIMULATED_BLOCK"
        message = "Connection denied by Zero Trust policy"

    else:
        action = "MANUAL_REVIEW"
        message = "Unknown decision; manual investigation required"

    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "device_id": device.get("device_id"),
        "source_ip": source_ip,
        "network_risk_score": device.get("network_risk_score"),
        "security_decision": decision,
        "firewall_action": action,
        "status": "SIMULATED",
        "message": message
    }


def main():
    if not os.path.exists(INPUT_FILE):
        print("Error: unified_security_report.json not found")
        return

    with open(INPUT_FILE, "r", encoding="utf-8") as file:
        devices = json.load(file)

    enforcement_results = [
        determine_action(device)
        for device in devices
    ]

    with open(OUTPUT_FILE, "w", encoding="utf-8") as file:
        json.dump(enforcement_results, file, indent=4)

    print("\nAI-NGFW Firewall Enforcement")
    print("=" * 45)

    for result in enforcement_results:
        print(f"\nDevice: {result['device_id']}")
        print(f"Source IP: {result['source_ip']}")
        print(f"Decision: {result['security_decision']}")
        print(f"Firewall Action: {result['firewall_action']}")
        print(f"Status: {result['status']}")
        print(f"Message: {result['message']}")

    print(f"\nReport saved: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
