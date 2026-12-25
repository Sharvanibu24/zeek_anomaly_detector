
import csv
import json
import os

INPUT_FILE = "ssl.log"
OUTPUT_FILE = "tls_analysis_report.json"


def analyze_tls(record):
    findings = []

    tls_version = record.get("version", "-")
    cipher = record.get("cipher", "-")
    server_name = record.get("server_name", "-")

    if tls_version == "-":
        findings.append("TLS version unavailable")

    if cipher == "-":
        findings.append("Cipher suite unavailable")

    if server_name == "-":
        findings.append("SNI information unavailable")

    return {
        "source_ip": record.get("id.orig_h", "-"),
        "destination_ip": record.get("id.resp_h", "-"),
        "destination_port": record.get("id.resp_p", "-"),
        "tls_version": tls_version,
        "cipher_suite": cipher,
        "curve": record.get("curve", "-"),
        "server_name": server_name,
        "session_resumed": record.get("resumed", "-"),
        "findings": findings
    }


def main():
    if not os.path.exists(INPUT_FILE):
        print("Error: ssl.log not found")
        return

    with open(INPUT_FILE, "r", encoding="utf-8") as file:
        lines = file.readlines()

    # Extract Zeek field names
    header = next(
        (line for line in lines if line.startswith("#fields")),
        None
    )

    if header is None:
        print("Error: Zeek #fields header not found")
        return

    field_names = header.strip().split("\t")[1:]

    # Extract actual TLS records
    data_lines = [
        line for line in lines
        if line.strip() and not line.startswith("#")
    ]

    reader = csv.DictReader(
        data_lines,
        fieldnames=field_names,
        delimiter="\t"
    )

    results = [
        analyze_tls(row)
        for row in reader
    ]

    # Save JSON report
    with open(OUTPUT_FILE, "w", encoding="utf-8") as file:
        json.dump(results, file, indent=4)

    # Display results
    print("\nAI-NGFW TLS Traffic Analysis")
    print("=" * 40)

    if not results:
        print("No TLS records found.")
    else:
        for result in results:
            print(f"\nSource IP: {result['source_ip']}")
            print(f"Destination IP: {result['destination_ip']}")
            print(f"Destination Port: {result['destination_port']}")
            print(f"TLS Version: {result['tls_version']}")
            print(f"Cipher Suite: {result['cipher_suite']}")
            print(f"Curve: {result['curve']}")
            print(f"Server Name: {result['server_name']}")
            print(f"Findings: {', '.join(result['findings']) or 'None'}")

    print(f"\nReport saved: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
