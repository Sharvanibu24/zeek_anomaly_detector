import streamlit as st
import pandas as pd
import json
import os

st.set_page_config(
    page_title="AI-NGFW Security Dashboard",
    page_icon="🛡️",
    layout="wide"
)

# Load reports
def load_json(filename):
    if os.path.exists(filename):
        try:
            with open(filename, "r", encoding="utf-8") as file:
                return json.load(file)
        except (json.JSONDecodeError, OSError):
            return []
    return []

risk_data = load_json("adaptive_risk_report.json")
tls_data = load_json("tls_analysis_report.json")
zt_data = load_json("unified_security_report.json")
firewall_data = load_json("firewall_enforcement_report.json")

# Sidebar
st.sidebar.title("🛡️ AI-NGFW")
st.sidebar.caption("Next-Generation Firewall")
page = st.sidebar.radio(
    "Navigation",
    [
        "Security Overview",
        "Adaptive Risk Analysis",
        "Encrypted Traffic Analysis",
        "Zero Trust Assessment",
        "Firewall Enforcement"
    ]
)

st.title("AI-Driven Next-Generation Firewall")
st.caption("Encrypted Traffic Analysis | Adaptive Risk Scoring | Zero Trust")
st.divider()

# Metrics
total_events = len(risk_data)
total_tls = len(tls_data)
total_devices = len(zt_data)

allow_count = sum(x.get("access_decision") == "ALLOW" for x in zt_data)
review_count = sum(x.get("access_decision") == "REVIEW" for x in zt_data)
deny_count = sum(x.get("access_decision") == "DENY" for x in zt_data)

# Security Overview
if page == "Security Overview":
    st.subheader("Security Overview")

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Network Anomalies", total_events)
    c2.metric("TLS Connections", total_tls)
    c3.metric("Devices Assessed", total_devices)
    c4.metric("Access Denied", deny_count)

    st.divider()

    st.subheader("Zero Trust Decisions")

    decision_df = pd.DataFrame({
        "Decision": ["ALLOW", "REVIEW", "DENY"],
        "Devices": [allow_count, review_count, deny_count]
    })

    st.bar_chart(decision_df.set_index("Decision"))

    st.subheader("Recent Network Risk Events")

    if risk_data:
        st.dataframe(pd.DataFrame(risk_data), use_container_width=True)
    else:
        st.info("No risk events available.")

# Adaptive Risk Analysis
elif page == "Adaptive Risk Analysis":
    st.subheader("Adaptive Risk Analysis")

    if risk_data:
        risk_df = pd.DataFrame(risk_data)

        if "severity" in risk_df.columns:
            st.subheader("Risk Severity Distribution")
            st.bar_chart(risk_df["severity"].value_counts())

        if "event" in risk_df.columns and "risk_score" in risk_df.columns:
            st.subheader("Event Risk Scores")
            st.bar_chart(risk_df.set_index("event")["risk_score"])

        st.subheader("Detailed Risk Report")
        st.dataframe(risk_df, use_container_width=True)
    else:
        st.info("No adaptive risk report available.")

# Encrypted Traffic Analysis
elif page == "Encrypted Traffic Analysis":
    st.subheader("TLS Encrypted Traffic Analysis")
    st.caption("Analysis of encrypted connection metadata without decrypting payloads.")

    if tls_data:
        tls_df = pd.DataFrame(tls_data)
        st.metric("TLS Connections Analyzed", len(tls_data))
        st.dataframe(tls_df, use_container_width=True)
    else:
        st.info("No TLS analysis report available.")

# Zero Trust Assessment
elif page == "Zero Trust Assessment":
    st.subheader("Zero Trust Device Assessment")

    if zt_data:
        zt_df = pd.DataFrame(zt_data)

        c1, c2, c3 = st.columns(3)
        c1.metric("Allowed", allow_count)
        c2.metric("Under Review", review_count)
        c3.metric("Denied", deny_count)

        st.subheader("Device Access Decisions")
        st.bar_chart(
            pd.DataFrame({
                "Decision": ["ALLOW", "REVIEW", "DENY"],
                "Devices": [allow_count, review_count, deny_count]
            }).set_index("Decision")
        )

        st.subheader("Device Assessment Details")
        st.dataframe( 
           risk_df,
           use_container_width=True,
           hide_index=True,
           height=400
        )
    else:
        st.info("No Zero Trust report available.")

# Firewall Enforcement
elif page == "Firewall Enforcement":
    st.subheader("Firewall Enforcement Logs")
    st.caption("Prototype enforcement decisions. Actions are simulated, not applied to a live firewall.")

    if firewall_data:
        firewall_df = pd.DataFrame(firewall_data)

        st.metric("Enforcement Records", len(firewall_data))
        st.dataframe(firewall_df, use_container_width=True)
    else:
        st.info("No firewall enforcement report available.")

st.divider()
st.caption("AI-NGFW Prototype | Security Monitoring and Access Control")