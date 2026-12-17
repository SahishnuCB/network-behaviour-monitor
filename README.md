
# Network Behaviour Monitor

A defensive cybersecurity tool that captures network traffic, converts raw packets into structured communication flows, and identifies unusual network behaviour through baseline analysis and risk scoring.

Built using Python for packet capture and network analysis, with an Elixir/Phoenix dashboard for interactive network inspection.

## Dashboard Preview

![Network Behaviour Monitor Dashboard](dashboard.png)

## Features

- Live network packet capture using Scapy.
- Network flow aggregation and traffic statistics.
- Behavioural baselining across IP addresses, ports, protocols and services.
- Threshold-based anomaly detection on packet counts and transfer sizes.
- Risk scoring and classification of unusual network activity.
- Explainable security alerts with detection reasons.
- Cached public IP intelligence, including ASN and network ownership.
- Interactive network topology visualisation.
- Individual host and connection inspection.
- Interactive Phoenix dashboard that initiates captures and displays analysis results.

## System Architecture

```text
Network Traffic
      |
      v
Packet Capture (Scapy)
      |
      v
Network Flow Aggregation
      |
      v
Behavioural Baseline Analysis
      |
      v
Anomaly Detection & Risk Scoring
      |
      v
IP Intelligence Enrichment
      |
      v
Python Analysis Output (JSON)
      |
      v
Elixir / Phoenix Dashboard
```

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Packet processing and network analysis |
| Scapy | Network packet capture |
| IPWhois | Public IP intelligence and ASN lookups |
| Elixir | Dashboard application logic |
| Phoenix | Interactive web interface |
| JavaScript | Network visualisation and dashboard interactions |
| JSON | Data exchange between Python and Phoenix |

## How It Works

1. Captures network packets from a local network interface.
2. Aggregates packets into structured communication flows.
3. Establishes a baseline of observed network behaviour, including known IP addresses, destination ports, protocols and application services.
4. Identifies deviations from the baseline using threshold-based analysis.
5. Assigns risk classifications and generates alerts with human-readable explanations.
6. Enriches network flows with cached public IP intelligence.
7. Writes analysis results to JSON, which the Phoenix dashboard reads and displays.

## Quick Start

### Requirements

- Python 3 with the Windows Python launcher (`py`).
- Elixir 1.15 or later, compatible with project dependencies.
- Erlang/OTP.
- Npcap on Windows.
- Appropriate permissions for packet capture.

The dashboard uses Phoenix 1.8.5 and Python dependencies including Scapy and IPWhois.

### 1. Clone the repository

```powershell
git clone https://github.com/SahishnuCB/network-behaviour-monitor.git
cd network-behaviour-monitor
```

### 2. Install Python dependencies

```powershell
py -m pip install -r requirements.txt
```

### 3. Establish a network baseline

If the existing baseline does not match your local device, capture normal network activity:

```powershell
py src/capture_packets.py
```

Save the captured packets as the local baseline:

```powershell
Copy-Item data/captured_packets.json data/baseline_packets.json
```

This replaces the baseline file if it already exists.

### 4. Capture and analyse traffic

```powershell
py src/capture_packets.py
py src/main.py
```

Each capture runs for 20 seconds.

Analysis results are written to:

```text
data/analysis_result.json
```

### 5. Start the dashboard

```powershell
cd nbm_dashboard
mix setup
mix phx.server
```

Open the dashboard at:

```text
http://localhost:4000
```

The **Run Analysis** button initiates packet capture and analysis directly from the dashboard.

## Demo Results

The following results were recorded in a saved demonstration run:

| Metric | Result |
|---|---:|
| Baseline flows | 14 |
| Baseline packets | 34 |
| Test capture flows | 20 |
| Test capture packets | 122 |
| Capture duration | 20 seconds |
| Alerts generated | 1 |

These figures represent a demonstration run, not maximum throughput, scalability or detection accuracy.

## Example Alert

An example from the saved analysis results, with IP addresses omitted for privacy:

| Property | Value |
|---|---|
| Alert type | Suspicious Flow |
| Protocol | TCP |
| Service | HTTP |
| Destination port | 80 |
| Packet count | 5 |
| Transferred data | 393 bytes |
| Risk score | 2 |
| Risk level | Low |

### Detection Reasons

- The destination was a public IP address that had not previously been observed in the baseline.
- Destination port 80 was not present in the baseline, although it is commonly associated with HTTP traffic.

This approach provides contextual explanations rather than presenting unexplained risk scores.

## Project Structure

```text
network-behaviour-monitor/
├── data/
│   ├── baseline_packets.json
│   ├── analysis_result.json
│   └── ...
├── nbm_dashboard/
│   └── Elixir/Phoenix dashboard
├── src/
│   ├── capture_packets.py
│   └── main.py
├── dashboard.png
├── requirements.txt
├── .gitignore
└── README.md
```

## Current Status

The project is a functional prototype with an implemented packet capture pipeline, behavioural analysis engine, risk classification system and interactive network visualisation dashboard.

The system has been tested using synthetic packet data and local network traffic captures.

## Limitations

- Detection is currently based on behavioural baselines and predefined thresholds.
- The system is designed for local network monitoring.
- Network behaviour changes may require rebuilding the baseline.
- Large-scale detection accuracy and performance have not yet been formally benchmarked.
- Maximum packet throughput has not been established.

## Future Development

- Machine learning-based anomaly detection.
- Adaptive behavioural baselines.
- Continuous network monitoring.
- Historical traffic analysis.
- Automated security alert notifications.
- Improved risk classification.
- Performance and detection accuracy benchmarking.

## Ethical Scope and Privacy

This project is intended exclusively for defensive cybersecurity, educational purposes and authorised network monitoring.

It does not perform offensive operations, exploitation or credential attacks.

Captured network traffic may contain sensitive information. Only monitor devices and networks that you own or have explicit authorisation to monitor.

Avoid publishing raw packet captures, sensitive IP addresses or personally identifiable network information.

## Author

**Sahishnu Chandra Bheemaraju**

B.Tech Electronics and Communication Engineering  
Vellore Institute of Technology, Vellore

[GitHub](https://github.com/SahishnuCB) |
[LinkedIn](https://www.linkedin.com/in/sahishnu-chandra-bheemaraju-bb960b375/)
