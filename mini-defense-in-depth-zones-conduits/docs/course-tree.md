# Course Prerequisite Tree: Defense in Depth — Zones and Conduits

## Prerequisites

This module builds on the following foundational knowledge:

`
mini-defense-in-depth-zones-conduits
├── mini-industrial-communication-protocol (protocols: Modbus, PROFINET, DNP3, etc.)
├── mini-safety-instrumented-system (IEC 61511, SIL concepts)
├── mini-plc-iec61131-fundamentals (control system architecture)
├── mini-scada-hmi-engineering (supervisory architecture)
└── mini-dcs-architecture-application (distributed control system topology)
`

## Dependencies by Knowledge Level

### L1 (Definitions): Self-contained
- All IEC 62443 terminology defined within module
- No external prerequisites beyond general cybersecurity knowledge

### L2 (Core Concepts): Requires
- Understanding of network architecture (from communication protocol module)
- Understanding of control system hierarchy (from PLC/DCS modules)

### L3 (Structures): Self-contained
- Graph theory concepts explained within module

### L4 (Standards): Self-contained
- All standards defined with full descriptions

### L5 (Algorithms): Requires
- Basic graph theory (DFS, BFS, max flow) — explained inline
- Basic probability (Bayes theorem) — structure defined

### L6 (Problems): Requires
- Domain knowledge of water/power/chemical systems (explained inline)

## What Depends on This Module

`
mini-defense-in-depth-zones-conduits (this module)
└── (future) mini-ics-security-operations
    └── (future) mini-incident-response-forensics
`

## Learning Path Order

1. Read IEC 62443-1-1 for terminology foundation
2. Read IEC 62443-3-2 for zones and conduits methodology
3. Study security_zone.h and security_conduit.h for C data structures
4. Work through test_all.c for API usage patterns
5. Run water_treatment_plant.c as first end-to-end example
6. Study Lean formalization for theorem-level understanding
7. Review NIST SP 800-82 for U.S. regulatory perspective

## L9 Research Frontiers Dependencies

Current research frontiers (not required for module completion):
- Zero trust architecture: NIST SP 800-207
- AI/ML for anomaly detection: ICS-specific ML techniques
- Autonomous response: SOAR platforms for OT
- Quantum-safe cryptography: NIST post-quantum standardization
