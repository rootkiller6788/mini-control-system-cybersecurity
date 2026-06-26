# Course Tree — SIEM & SOC for ICS

## Prerequisites Dependency Graph

```
mini-security-monitoring-siem-soc
├── mini-iec62443-industrial-security (SL definitions, zone model)
├── mini-industrial-firewall-ids-ips (firewall/IDS log formats)
├── mini-network-segmentation-vlan-nat (Purdue model, zones)
├── mini-controller-authentication-rbac (login events, user tracking)
├── mini-defense-in-depth-zones-conduits (security architecture)
└── mini-incident-response-disaster-recovery (complementary IR module)

Precursor concepts from other modules:
├── Modbus/TCP protocol understanding (from mini-industrial-communication-protocol)
├── Syslog format (from OS fundamentals)
├── Windows Event Log (from IT security)
└── MITRE ATT&CK framework (from cybersecurity fundamentals)
```

## Internal Dependency Order (Learning Path)

```
L1: Definitions
  └── L2: Core Concepts
       ├── L3: Engineering Structures
       │    ├── L4: Engineering Laws/Standards
       │    │    ├── L5: Algorithms/Methods
       │    │    │    ├── L6: Canonical Problems
       │    │    │    │    ├── L7: Industrial Applications
       │    │    │    │    │    ├── L8: Advanced Topics
       │    │    │    │    │    │    └── L9: Industry Frontiers
       │    │    │    │    │    │
       │    │    │    │    │    └── examples/
       │    │    │    │    └── tests/
       │    │    │    └── src/ (correlation, stats)
       │    │    └── include/ (all headers)
       │    └── src/siem_defs.c (standards implementation)
       └── src/ (collector, alert, IR, TI, metrics)
```

## File Dependency Graph

```
include/siem_defs.h           ← No internal deps (foundational)
include/log_collector.h        ← siem_defs.h
include/correlation_engine.h   ← siem_defs.h
include/alert_manager.h        ← siem_defs.h
include/incident_response.h    ← siem_defs.h
include/threat_intel.h         ← siem_defs.h
include/soc_metrics.h          ← siem_defs.h, alert_manager.h, incident_response.h

src/siem_defs.c                ← siem_defs.h
src/log_collector.c            ← log_collector.h, siem_defs.h
src/correlation_engine.c       ← correlation_engine.h
src/alert_manager.c            ← alert_manager.h
src/incident_response.c        ← incident_response.h
src/threat_intel.c             ← threat_intel.h
src/soc_metrics.c              ← soc_metrics.h

tests/test_siem.c              ← All 7 headers
examples/*.c                   ← All 7 headers
```

## Knowledge Progression Within This Module

1. **Understand** the data flowing through a SIEM (L1: event, alert, incident definitions)
2. **Collect** logs from diverse ICS sources (L3: log_collector)
3. **Normalize** heterogeneous formats (L5: multi-format parsing)
4. **Correlate** events to detect threats (L5: correlation rules, statistics)
5. **Manage** alerts through lifecycle (L3/L5: alert_manager)
6. **Respond** to incidents with playbooks (L6/L7: incident_response)
7. **Enrich** with threat intelligence (L7/L8: threat_intel)
8. **Measure** and improve SOC performance (L5/L8: soc_metrics)

## Recommended Study Order
1. Read siem_defs.h → understand all data structures
2. Study log_collector.c → see how real-world logs become structured events
3. Understand correlation_engine.c → how rules and statistics detect attacks
4. Follow alert_manager.c → the SOC analyst workflow
5. Review incident_response.c → the full IR lifecycle
6. Examine threat_intel.c → how intelligence enriches detection
7. Learn soc_metrics.c → how to measure and improve SOC operations
8. Run examples/ → end-to-end ICS security scenarios
9. Run make test → verify understanding with 52+ assertions
