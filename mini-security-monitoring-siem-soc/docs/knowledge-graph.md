# Knowledge Graph — SIEM & SOC for ICS

## L1 — Definitions (Complete)

| # | Concept | Type | C Implementation |
|---|---------|------|------------------|
| 1 | Log Source Types (16 ICS types) | enum | siem_defs.h |
| 2 | Event Severity (RFC 5424) | enum | siem_defs.h |
| 3 | MITRE ATT&CK for ICS Tactics (12) | enum | siem_defs.h |
| 4 | MITRE ATT&CK for ICS Techniques (15) | enum | siem_defs.h |
| 5 | Normalized SIEM Event | struct | siem_defs.h |
| 6 | Alert Lifecycle States (8) | enum | siem_defs.h |
| 7 | Alert Priority (4 levels) | enum | siem_defs.h |
| 8 | Alert Record | struct | siem_defs.h |
| 9 | Incident Severity (4 levels) | enum | siem_defs.h |
| 10 | Incident Categories (12 ICS types) | enum | siem_defs.h |
| 11 | IR Phases (NIST SP 800-61, 7 phases) | enum | siem_defs.h |
| 12 | Playbook Action Types (10) | enum | siem_defs.h |
| 13 | Threat Intel Source Types (6) | enum | siem_defs.h |
| 14 | IOC Types (14) | enum | siem_defs.h |

## L2 — Core Concepts (Complete)

| # | Concept | Implementation |
|---|---------|---------------|
| 1 | Log Collection & Aggregation | log_collector.h/c |
| 2 | Log Normalization | log_collector.c |
| 3 | Event Correlation | correlation_engine.h/c |
| 4 | Alert Triage & Lifecycle | alert_manager.h/c |
| 5 | Incident Response Lifecycle | incident_response.h/c |
| 6 | Threat Intelligence Integration | threat_intel.h/c |
| 7 | SOC Metrics & KPIs | soc_metrics.h/c |
| 8 | Alert Deduplication | alert_manager.c |
| 9 | Security Playbooks | incident_response.h/c |
| 10 | Regulatory Reporting | soc_metrics.c, threat_intel.c |

## L3 — Engineering Structures (Complete)

| # | Structure | Implementation |
|---|-----------|---------------|
| 1 | Log Collector Pipeline | siem_log_collector_t |
| 2 | Format Mapping Tables | siem_format_map_t |
| 3 | Sliding Event Window (circular buffer) | siem_event_window_t |
| 4 | Correlation Rule Engine | siem_correlation_engine_t |
| 5 | Alert Manager with dedup groups | siem_alert_manager_t |
| 6 | Incident Record with phase tracking | siem_incident_t |
| 7 | Playbook Step Workflow | siem_playbook_step_t |
| 8 | IOC Database | siem_ioc_t |
| 9 | Threat Actor Profile | siem_threat_actor_t |
| 10 | Rolling Window Statistics (Welford) | siem_rolling_window_t |
| 11 | SOC Dashboard Data Model | soc_dashboard_t |
| 12 | Detection Metrics (confusion matrix) | siem_detection_metrics_t |

## L4 — Engineering Laws/Standards (Complete)

| # | Standard/Law | Implementation |
|---|-------------|---------------|
| 1 | NIST SP 800-92 (Log Management) | log_collector.c |
| 2 | NIST SP 800-61 Rev.2 (Incident Handling) | incident_response.c |
| 3 | NIST SP 800-150 (Threat Sharing) | threat_intel.c |
| 4 | IEEE RFC 5424 (Syslog Protocol) | log_collector.c (syslog parser) |
| 5 | IEEE RFC 3164 (BSD Syslog) | log_collector.c (syslog parser) |
| 6 | IEC 62443-2-1 (IACS Security Program) | soc_metrics.c |
| 7 | IEC 62443-3-3 (System Requirements) | alert_manager.c (SLAs) |
| 8 | MITRE ATT&CK for ICS v15 | siem_defs.h/c, correlation_engine.c |
| 9 | ISO 27035 (Incident Management) | incident_response.c |
| 10 | NIST Cybersecurity Framework | soc_metrics.c |
| 11 | NERC CIP (Electric Grid) | soc_metrics.c |
| 12 | FIRST CVSS v3.1 | threat_intel.h/c |

## L5 — Algorithms/Methods (Complete)

| # | Algorithm | Implementation |
|---|-----------|---------------|
| 1 | Multi-format Log Parsing (8 formats) | log_collector.c |
| 2 | ISO 8601 Timestamp Parsing | log_collector.c |
| 3 | Epoch/ICS Timestamp Normalization | log_collector.c |
| 4 | EPS Exponential Moving Average | log_collector.c |
| 5 | Rule-Based Event Correlation (6 types) | correlation_engine.c |
| 6 | Sliding Window Event Counting | correlation_engine.c |
| 7 | Sequence Detection in Windows | correlation_engine.c |
| 8 | Z-Score Anomaly Detection | correlation_engine.c |
| 9 | Modified Z-Score (MAD-based) | correlation_engine.c |
| 10 | CUSUM Change-Point Detection | correlation_engine.c |
| 11 | Inter-Arrival Time CV | correlation_engine.c |
| 12 | Alert Deduplication (fuzzy matching) | alert_manager.c |
| 13 | Alert Risk Score Computation | alert_manager.c |
| 14 | IOC Exact-String Matching | threat_intel.c |
| 15 | Threat Score Composition | threat_intel.c |
| 16 | Welford Online Variance | soc_metrics.c |
| 17 | Rolling Window Trend Analysis | soc_metrics.c |
| 18 | Detection Confusion Matrix (P/R/F1/FPR) | soc_metrics.c |
| 19 | Alert Fatigue Index | soc_metrics.c |
| 20 | SOC Staffing Estimation | soc_metrics.c |

## L6 — Canonical Problems (Complete)

| # | Problem | Solution |
|---|---------|----------|
| 1 | Brute-Force Attack Detection on HMI | example_bruteforce_detection.c |
| 2 | Unauthorized PLC Program Download | example_plc_unauthorized.c |
| 3 | Stuxnet-style Malware IR | example_incident_playbook.c |
| 4 | ICS Login Failure Pattern Recognition | correlation_engine.c |
| 5 | Safety System Integrity Monitoring | threat_intel.c, incident_response.c |
| 6 | Alert Fatigue in High-Volume SOC | soc_metrics.c (AFI) |
| 7 | Multi-Stage Attack Correlation | correlation_engine.c |
| 8 | Tamper-Evident Audit Verification | (IEC 62443 audit from companion module) |

## L7 — Industrial Applications (Complete)

| # | Application | Implementation |
|---|------------|---------------|
| 1 | TRITON/TRISIS SIS Attack Detection | example_plc_unauthorized.c |
| 2 | Stuxnet Malware Incident Response | example_incident_playbook.c |
| 3 | HMI Brute-Force Protection | example_bruteforce_detection.c |
| 4 | Purdue Model Zone-based Alerting | siem_defs.h (zone fields) |
| 5 | ICS Threat Actor Profiles (Dragonfly, TRISIS, etc.) | threat_intel.c |
| 6 | ICS-specific Playbooks (PLC tamper, malware, DoS, SIS) | incident_response.c |
| 7 | Compliance Reporting (IEC 62443, NERC CIP, NIST CSF) | soc_metrics.c |
| 8 | Safety-aware Incident Containment | incident_response.c |
| 9 | Modbus/TCP Audit Log Analysis | log_collector.c |
| 10 | ICS IOC Management | threat_intel.c |

## L8 — Advanced Topics (Complete)

| # | Topic | Implementation |
|---|-------|---------------|
| 1 | Statistical Anomaly Detection (Z-score, MAD, CUSUM) | correlation_engine.c |
| 2 | Alert Fatigue Index & SOC Optimization | soc_metrics.c |
| 3 | Threat Score Composition from Multiple Sources | threat_intel.c |
| 4 | Online Baseline Learning (Welford's method) | soc_metrics.c |
| 5 | Automated Threat Intel Enrichment | threat_intel.c |
| 6 | Rolling Window Performance Metrics | soc_metrics.c |

## L9 — Industry Frontiers (Partial)

| # | Topic | Status |
|---|-------|--------|
| 1 | AI-Driven SOC Automation (SOAR) | Documented: playbook execution framework |
| 2 | ML-Based Anomaly Detection (UEBA) | Foundation: baseline learning, Z-score methods |
| 3 | IT/OT Converged SOC | Documented: Purdue zone-aware alerting |
| 4 | Zero-Trust SOC Operations | Foundation: threat scoring, IOC enrichment |
| 5 | Industrial 5G Security Monitoring | Documented: future protocol support |
| 6 | Autonomous Security Operations (L4 Autonomous) | Documented: automated playbook execution |
| 7 | Supply Chain Threat Intelligence | Foundation: IOC management, vendor TI sources |
