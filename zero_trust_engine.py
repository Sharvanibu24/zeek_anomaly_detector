
import json

INPUT_FILE = "device_profiles.json"
OUTPUT_FILE = "zero_trust_report.json"


def evaluate_device(device):
    reasons = []

    device_id = device.get("device_id", "UNKNOWN")
    authenticated = device.get("authenticated", False)
    authorized = device.get("authorized", False)
    trusted = device.get("trusted", False)

    if not authenticated:
        reasons.append("Device authentication failed")

    if not authorized:
        reasons.append("Device is not authorized")

    if not trusted:
        reasons.append("Device trust verification failed")

    access_decision = (
        "ALLOW"
        if authenticated and authorized and trusted
        else "DENY"
    )

    return {
        "device_id": device_id,
        "authenticated": authenticated,
        "authorized": authorized,
        "trusted": trusted,
        "access_decision": access_decision,
        "reasons": reasons
    }


def main():
    try:
        with open(INPUT_FILE, "r", encoding="utf-8") as file:
            devices = json.load(file)
    except FileNotFoundError:
        print("Error: device_profiles.json not found")
        return
    except json.JSONDecodeError:
        print("Error: Invalid JSON in device_profiles.json")
        return

    results = [
        evaluate_device(device)
        for device in devices
    ]

    with open(OUTPUT_FILE, "w", encoding="utf-8") as file:
        json.dump(results, file, indent=4)

    print("\nAI-NGFW Zero Trust Assessment")
    print("=" * 40)

    for result in results:
        print(f"\nDevice: {result['device_id']}")
        print(f"Authenticated: {result['authenticated']}")
        print(f"Authorized: {result['authorized']}")
        print(f"Trusted: {result['trusted']}")
        print(f"Decision: {result['access_decision']}")
        print(f"Reasons: {', '.join(result['reasons']) or 'All checks passed'}")

    print(f"\nReport saved: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
