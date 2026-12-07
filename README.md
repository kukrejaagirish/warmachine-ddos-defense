# WARMACHINE: Autonomous Enterprise L7 DDoS Mitigation, eBPF Threat Blocker & Adaptive Rate Limiting Engine

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python: 3.10+](https://img.shields.io/badge/python-3.10+-brightgreen.svg)](https://www.python.org/)
[![Security: Line--Rate eBPF](https://img.shields.io/badge/eBPF-XDP%20Fast%20Path-purple.svg)](https://ebpf.io/)
[![Compliance: NIST & RBI](https://img.shields.io/badge/Compliance-NIST%20SP%20800--189%20%7C%20RBI-success.svg)](https://csrc.nist.gov/)
[![Build: Passing](https://img.shields.io/badge/build-passing-brightgreen.svg)](tests/)

> **WARMACHINE** is an autonomous, production-grade Layer-7 DDoS mitigation, eBPF kernel fast-path threat blocker, and adaptive rate-limiting engine engineered for high-availability enterprise edge gateways, banking infrastructure, and mission-critical cloud perimeters.

Developed by **Mr. Girish Ramesh Kukreja** (`Cybersecurity Researcher`), WARMACHINE delivers hardware-accelerated, zero-overhead mitigation against sophisticated application-layer denial-of-service vectors—including HTTP/2 Rapid Reset (CVE-2023-44487), Slowloris thread starvation, RUDY slow POST attacks, and algorithmic cache-busting query storms.

---

## Operational Telemetry & DDoS Mitigation Scorecards

Below are live production execution captures from WARMACHINE's CLI HUD runner demonstrating real-time vector interception, kernel-level fast drops, and regulatory scoring.

### 1. HTTP/2 Rapid Reset (CVE-2023-44487) & L7 Volumetric Interception
<p align="center">
  <a href="docs/images/warmachine_http2_rapid_reset.svg">
    <img src="docs/images/warmachine_http2_rapid_reset.svg" alt="WARMACHINE HTTP/2 Rapid Reset Interception" width="900" />
  </a>
</p>

### 2. Linux eBPF/XDP Kernel Fast Drop & Subnet BGP Flowspec Null-Route
<p align="center">
  <a href="docs/images/warmachine_ebpf_xdp_drop.svg">
    <img src="docs/images/warmachine_ebpf_xdp_drop.svg" alt="WARMACHINE eBPF XDP Fast Drop" width="900" />
  </a>
</p>

### 3. Adaptive Multi-Tier Rate Limiting & Dynamic Bot Challenge
<p align="center">
  <a href="docs/images/warmachine_adaptive_rate_limiter.svg">
    <img src="docs/images/warmachine_adaptive_rate_limiter.svg" alt="WARMACHINE Adaptive Rate Limiter" width="900" />
  </a>
</p>

### 4. Executive Resilience & Regulatory Compliance Scorecard
<p align="center">
  <a href="docs/images/warmachine_executive_scorecard.svg">
    <img src="docs/images/warmachine_executive_scorecard.svg" alt="WARMACHINE Executive Compliance Scorecard" width="900" />
  </a>
</p>

---

## Architectural Highlights

- **eBPF/XDP Fast-Path Packet Filtering**: Simulates sub-microsecond packet drops at the Network Interface Card (NIC) driver level, bypassing Linux kernel network stack overhead and eliminating OS context switching during volumetric attacks.
- **Dynamic BGP Flowspec (RFC 8955 / RFC 5575)**: Autonomous propagation of ephemeral null-route rules to upstream border routers when distributed botnet nodes concentrate within specific /24 or /16 CIDR subnets.
- **L7 Protocol Abuse Neutralization**: Real-time identification and mitigation of stateful connection exhaustion (Slowloris), slow payload injection (RUDY), and HTTP/2 stream cancellation loops (CVE-2023-44487).
- **Behavioral & TLS Fingerprint Rate Limiting**: Sliding-window token bucket paired with JA3/JA4 TLS signature auditing and adaptive Proof-of-Work (PoW) cryptographic challenges for automated botnets.
- **Enterprise Regulatory Compliance**: Automated telemetry mapping to **NIST SP 800-189**, **RBI Cyber Security Framework Annex I**, **CERT-In 6-Hour Incident Reporting Mandate**, and **ISO/IEC 27001:2022 Control A.8.20**.

---

## Quickstart

```bash
# Clone the repository
git clone https://github.com/kukrejaagirish/warmachine-ddos-defense.git
cd warmachine-ddos-defense

# Install package in development mode
pip install -e .

# Run the complete autonomous L7 DDoS mitigation HUD
python3 -m warmachine.cli --scenario warmachine/scenarios/ddos_attack_campaign.json

# Run the automated unit test suite
python3 -m unittest discover tests/ -v
```

---

## Author & Research Attribution

- **Researcher**: Mr. Girish Ramesh Kukreja
- **Designation**: Cybersecurity Researcher
- **Contact**: `kukrejaagirish@gmail.com`
- **LinkedIn**: [Girish Ramesh Kukreja](https://www.linkedin.com/in/girish-ramesh-kukreja-a12b37365)
- **GitHub**: [@kukrejaagirish](https://github.com/kukrejaagirish)
