# Course Tree — mini-secure-remote-access-dmz

## Prerequisites

```
mini-secure-remote-access-dmz depends on:
├── mini-industrial-communication-protocol (Modbus TCP, DNP3, OPC UA)
├── mini-safety-instrumented-system (SIL, security levels)
├── mini-plc-iec61131-fundamentals (PLC architecture)
├── mini-scada-hmi-engineering (SCADA network topology)
└── mini-industrial-real-time-database (Historian data flow)
```

## Knowledge Dependency Graph

```
Network Fundamentals
    ├── TCP/IP Stack (firewall_rules.c depends on)
    ├── Industrial Protocols (ids_inspection.c depends on)
    └── Cryptography Basics (vpn_tunnel.c depends on)

ICS Architecture
    ├── Purdue Model (dmz_topology.c depends on)
    ├── SCADA/DCS Systems (bastion_session.c depends on)
    └── Safety Instrumented Systems

Security Fundamentals
    ├── Authentication (secure_auth.c depends on)
    ├── Authorization (access_control.c depends on)
    └── Network Security (firewall_rules.c depends on)

This Module Provides Foundation For:
    ├── mini-industrial-ai-control-fusion (AI-based security)
    ├── Advanced IPS/IDS with ML
    └── OT Zero Trust Implementation
```

## Learning Path

1. Start with `dmz_topology.c` — Understand Purdue Model zone architecture
2. Study `firewall_rules.c` — Learn stateful inspection and rule optimization
3. Explore `vpn_tunnel.c` — Master cryptographic tunnel establishment
4. Review `access_control.c` — Implement RBAC and session management
5. Examine `secure_auth.c` — Understand TOTP, MFA, and rate limiting
6. Analyze `ids_inspection.c` — Apply DPI and anomaly detection
7. Read `security_theorems.lean` — Formal verification of security properties