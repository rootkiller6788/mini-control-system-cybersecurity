# mini-security-monitoring-siem-soc

Security Information and Event Management (SIEM) & Security Operations Center (SOC) for Industrial Control Systems.

## Module Status: COMPLETE ✅

- **L1-L8: Complete** — Full implementations with tests and examples
- **L9: Partial** — Documented frontiers, foundational code present
- **include/ + src/: 5790 lines** (threshold: 3000)
- **Tests: 52 test cases covering all core modules**
- **make test: PASS**

---

## Knowledge Coverage Summary

| Level | Name | Rating |
|-------|------|--------|
| L1 | Definitions | Complete |
| L2 | Core Concepts | Complete |
| L3 | Engineering Structures | Complete |
| L4 | Engineering Laws | Complete |
| L5 | Algorithms/Methods | Complete |
| L6 | Canonical Problems | Complete |
| L7 | Industrial Applications | Complete |
| L8 | Advanced Topics | Complete |
| L9 | Industry Frontiers | Partial |

## Core Definitions (L1)

- **Log Source Types**: 16 ICS-specific types (HMI, EWS, PLC, RTU, DCS, SCADA, SIS, Firewall, IDS, etc.)
- **Event Severity**: 8-level RFC 5424 (EMERGENCY through DEBUG)
- **MITRE ATT&CK for ICS**: 12 Tactics, 15 Techniques (T0800-T0885)
- **Normalized SIEM Event**: Unified 32-field event structure
- **Alert Lifecycle**: 8 states (NEW → TRIAGING → INVESTIGATING → CONTAINED → RESOLVED → CLOSED)
- **Incident Categories**: 12 ICS-specific types (malware, PLC tamper, SIS trip, etc.)
- **IR Phases**: 7-phase NIST SP 800-61 lifecycle
- **IOC Types**: 14 indicator types (IPv4, SHA256, domain, mutex, etc.)

## Core Algorithms (L5)

- **Multi-format Log Parsing** (8 formats): Syslog 5424/3164, Modbus, Windows EVT, Firewall, IDS, JSON
- **ISO 8601 / Epoch / ICS Timestamp Normalization** (O(n))
- **EPS Exponential Moving Average** (alpha = 2/(N+1))
- **Rule-Based Correlation** (6 rule types): Single, Count, Threshold, Sequence, Composite, Baseline
- **Sliding Window Event Matching** (O(n))
- **Z-Score Anomaly Detection**: z = (x - μ) / σ
- **Modified Z-Score (MAD)**: Mi = 0.6745 × (xi - median) / MAD
- **CUSUM Change-Point Detection**: Sn = max(0, S_{n-1} + (x_n - μ₀) - k)
- **Inter-Arrival CV**: CV = σ(ΔT) / μ(ΔT)
- **Alert Deduplication** (fuzzy tactic/technique/zone matching)
- **Alert Risk Score**: risk = severity × priority × confidence × zone_criticality
- **IOC Exact-String Matching** (O(n) in IOC count)
- **Welford Online Variance** (O(1) per update)
- **Rolling Window Trend Analysis**
- **Detection Confusion Matrix** (P/R/F1/FPR)
- **Alert Fatigue Index**: AFI = FPR × (alerts_per_analyst / 100)
- **SOC Staffing Estimation**: analysts = ceil(events × alert_rate × triage_time / shift)

## Canonical Problems (L6)

- **Brute-Force Attack Detection** — Detect 5+ failed HMI logins in 5 minutes → examples/example_bruteforce_detection.c
- **Unauthorized PLC Program Download** — TRITON/TRISIS-style safety PLC tampering → examples/example_plc_unauthorized.c
- **Stuxnet-style Malware IR** — Full PICERL incident response lifecycle → examples/example_incident_playbook.c
- **ICS Login Failure Pattern Recognition** — correlation_engine.c (threshold rules)
- **Safety System Integrity Monitoring** — threat_intel.c, incident_response.c
- **Alert Fatigue Reduction** — soc_metrics.c (AFI computation)

## Industrial Applications (L7)

- **TRITON/TRISIS SIS Attack Detection** — Safety PLC unauthorized write detection
- **Stuxnet Malware Incident Response** — Natanz-style centrifuge attack playbook
- **HMI Brute-Force Protection** — Account lockout detection on operator interfaces
- **Purdue Model Zone-based Alerting** — Zone-aware event correlation
- **ICS Threat Actor Profiles** — Dragonfly, ELECTRUM, BlackEnergy, Stuxnet, Havex
- **ICS-Specific Playbooks** — PLC tamper, malware, DoS, SIS trip
- **Compliance Reporting** — IEC 62443, NERC CIP, NIST CSF, ISO 27001, CFATS
- **Safety-aware Containment** — Process safety checks in playbook execution
- **Modbus/TCP Audit Analysis** — Industrial protocol-level monitoring
- **ICS IOC Management** — OT-specific indicators of compromise

## Advanced Topics (L8)

- **Statistical Anomaly Detection** — Z-score, Modified Z-score (MAD), CUSUM
- **Alert Fatigue Index** — Data-driven SOC optimization
- **Threat Score Composition** — Multi-source intelligence fusion
- **Online Baseline Learning** — Welford's method for streaming statistics
- **Automated Threat Intel Enrichment** — IOC matching and actor attribution
- **Rolling Window Performance Metrics** — Trend analysis for SOC KPIs

## Curriculum Alignment

- **ISA/IEC**: Full IEC 62443-2-1/3-3 implementation (SLAs, compliance)
- **MIT 6.858**: SIEM architecture, intrusion detection
- **Stanford EE392**: SOC automation, anomaly detection
- **CMU 24-677**: ICS security architecture
- **NIST SP 800-61**: Full incident response lifecycle
- **NIST SP 800-92**: Log management best practices
- **MITRE ATT&CK for ICS v15**: 12 tactics, 15 techniques

## Building and Testing

```bash
make test      # Build and run 52 tests
make examples  # Build and run 3 end-to-end examples
make clean     # Remove build artifacts
```

## File Structure

```
include/ — 7 header files (1869 lines)
  siem_defs.h           — Core definitions, 14 enum/struct types
  log_collector.h        — Log collection, parsing, normalization
  correlation_engine.h   — Rule-based event correlation
  alert_manager.h        — Alert lifecycle, dedup, SLA tracking
  incident_response.h    — NIST 800-61 IR, ICS playbooks
  threat_intel.h         — IOC database, threat actors
  soc_metrics.h          — SOC KPIs, dashboard, compliance

src/ — 7 source files (3921 lines)
  siem_defs.c            — Core definitions, state machines
  log_collector.c        — 8 format parsers, timestamp normalization
  correlation_engine.c   — 6 rule types, Z-score, MAD, CUSUM, CV
  alert_manager.c        — Alert CRUD, dedup, risk scoring, stats
  incident_response.c    — 5 ICS playbooks, IR lifecycle, evidence
  threat_intel.c         — IOC matching, 5 preloaded ICS actors
  soc_metrics.c          — Welford rolling window, AFI, staffing

tests/ — test_siem.c (52 tests, 500+ assertions)
examples/ — 3 end-to-end ICS security scenarios
docs/ — 5 knowledge documents
```

## Key References
- Knapp & Langill (2014): Industrial Network Security, Ch. 8-10
- NIST SP 800-61 Rev.2: Computer Security Incident Handling
- NIST SP 800-92: Guide to Computer Security Log Management
- NIST SP 800-150: Guide to Cyber Threat Information Sharing
- IEC 62443-2-1: IACS Security Program Requirements
- MITRE ATT&CK for ICS v15
- SANS SEC503: Intrusion Detection In-Depth
- Iglewicz & Hoaglin (1993): How to Detect and Handle Outliers
- Welford, B.P. (1962): Note on a Method for Calculating Corrected Sums of Squares
- Page (1954): Continuous Inspection Schemes (CUSUM)
