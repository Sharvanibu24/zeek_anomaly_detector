
import csv
import json
import os
from collections import Counter

INPUT_FILE = "results.csv"
TLS_FILE = "tls_analysis_report.json"
OUTPUT_FILE = "adaptive_risk_report.json"


def classify_risk(score):
    if score >= 75:
        return "CRITICAL"
    elif score >= 50:
        return "HIGH"
    elif score >= 25:
        return "MEDIUM"
    return "LOW"


def load_tls_data():
    if not os.path.exists(TLS_FILE):
        print("Warning: TLS report not found.")
        return []

    with open(TLS_FILE, "r", encoding="utf-8") as file:
        return json.load(file)


def calculate_risk(event, source_counts, tls_data):
    score = 0
    reasons = []

    name = event.get("name", "").lower()
    source_ip = event.get("id.orig_h", "")
    destination_ip = event.get("id.resp_h", "")
    prediction = event.get("pred", "0")

    # Original anomaly detector
    if prediction == "1":
        score += 20
        reasons.append("Flagged by original anomaly detector")

    # Network event analysis
    if "checksum" in name:
        score += 5
        reasons.append("Checksum anomaly observed")

    if "connection_reuse" in name:
        score += 20
        reasons.append("Unusual connection reuse observed")

    # Repeated anomaly events from the same source
    count = source_counts[source_ip,name]

    if count >= 3:
        score += 20
        reasons.append("Multiple flagged events from same source")
    elif count == 2:
        score += 10
        reasons.append("Repeated flagged event from same source")

    # Match TLS metadata to the network event
    matching_tls = [
        item for item in tls_data
        if item.get("source_ip") == source_ip
        and item.get("destination_ip") == destination_ip
    ]

    for tls in matching_tls:
        version = tls.get("tls_version", "-")
        cipher = tls.get("cipher_suite", "-")

        # Record missing metadata without treating it as an attack
        if version == "-":
            reasons.append("TLS version metadata unavailable")

        if cipher == "-":
            reasons.append("TLS cipher metadata unavailable")

    score = min(score, 100)

    return score, reasons, len(matching_tls)


def main():
    if not os.path.exists(INPUT_FILE):
        print("Error: results.csv not found")
        return

    with open(INPUT_FILE, "r", newline="", encoding="utf-8") as file:
        events = list(csv.DictReader(file))

    source_counts = Counter(
    (
        event.get("id.orig_h", ""),
        event.get("name", "").lower()
    )
    for event in events
    if event.get("id.orig_h") and event.get("name")
)

    tls_data = load_tls_data()

    report = []

    for event in events:
        risk_score, reasons, tls_matches = calculate_risk(
            event, source_counts, tls_data
        )

        report.append({
            "source_ip": event.get("id.orig_h"),
            "destination_ip": event.get("id.resp_h"),
            "event": event.get("name"),
            "original_anomaly_score": event.get("score"),
            "risk_score": risk_score,
            "severity": classify_risk(risk_score),
            "tls_metadata_matches": tls_matches,
            "reasons": reasons
        })

    with open(OUTPUT_FILE, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\nAI-NGFW Integrated Risk Analysis")
    print("=" * 45)

    for item in report:
        print(f"\nSource: {item['source_ip']}")
        print(f"Event: {item['event']}")
        print(f"Risk Score: {item['risk_score']}/100")
        print(f"Severity: {item['severity']}")
        print(f"TLS Metadata Matches: {item['tls_metadata_matches']}")
        print(f"Reasons: {', '.join(item['reasons'])}")

    print(f"\nReport saved: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
