# Course Alignment — SIEM & SOC for ICS

## Nine-School Curriculum Mapping

| School | Course | Topics Covered | Module Section |
|--------|--------|---------------|----------------|
| **MIT** | 6.858 Computer Systems Security | SIEM architecture, log analysis, intrusion detection | correlation_engine.c, log_collector.c |
| **Stanford** | EE392 Industrial AI | SOC automation, anomaly detection, threat scoring | soc_metrics.c, threat_intel.c |
| **CMU** | 24-677 Adv Ctrl Systems | ICS security architecture, Purdue model, zones | siem_defs.h (zone fields) |
| **Berkeley** | CS 261 Security in Computer Systems | Event correlation, alert management, false positive reduction | alert_manager.c, correlation_engine.c |
| **Georgia Tech** | ECE 4115 ICS Security | OT network monitoring, Modbus audit, ICS-specific threats | log_collector.c, threat_intel.c |
| **Purdue** | ME 575 Industrial Control | ICS incident response, safety-aware containment | incident_response.c |
| **RWTH Aachen** | Industrial Control Security | SIEM deployment in manufacturing, German ICS standards | soc_metrics.c (compliance) |
| **Tsinghua** | 工业互联网安全 (Industrial Internet Security) | Chinese ICS security landscape, SOC operations | soc_metrics.c (metrics) |
| **ISA/IEC** | IEC 62443-2-1, IEC 62443-3-3 | Security program, SLAs, compliance reporting | alert_manager.c, soc_metrics.c |

## Standards Alignment

| Standard | Coverage | Implementation |
|----------|----------|---------------|
| NIST SP 800-92 (Log Management) | Full | log_collector.c (all log management practices) |
| NIST SP 800-61 Rev.2 (Incident Handling) | Full | incident_response.c (full lifecycle) |
| NIST SP 800-150 (Threat Info Sharing) | Partial | threat_intel.c (IOC exchange) |
| NIST CSF (Cybersecurity Framework) | Full | soc_metrics.c (Identify/Protect/Detect/Respond/Recover) |
| IEC 62443-2-1 (IACS Program) | Full | alert_manager.c, soc_metrics.c |
| IEC 62443-3-3 (System Requirements) | Full | siem_defs.h (SLs, FRs mapped) |
| ISO 27035 (Incident Mgmt) | Full | incident_response.c |
| NERC CIP v6 | Partial | soc_metrics.c (compliance report) |
| MITRE ATT&CK for ICS v15 | Full | siem_defs.h/c, correlation_engine.c, threat_intel.c |

## Key Textbook References
- **Knapp & Langill (2014)**: Industrial Network Security — Ch. 8-10 (SIEM, monitoring, IR)
- **NIST SP 800-82 Rev.2**: Guide to ICS Security — Ch. 5 (ICS overlay), Ch. 8 (IR)
- **MITRE ATT&CK for ICS**: Techniques T0806, T0843, T0866
- **SANS SEC503**: Intrusion Detection In-Depth — correlation, SIEM architecture
- **IEC 62443-2-1**: Security program requirements for IACS asset owners
