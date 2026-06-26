# Course Tree — Network Segmentation, VLAN, and NAT

## Prerequisite Knowledge

```
Network Segmentation, VLAN, and NAT
├── Layer 2 Networking (IEEE 802.1Q)
│   ├── Ethernet Frame Structure
│   ├── MAC Addressing
│   └── Bridge Forwarding (IEEE 802.1D)
├── Layer 3 Networking (IP)
│   ├── IPv4 Addressing (RFC 791)
│   ├── CIDR Subnetting (RFC 4632)
│   ├── Private Addressing (RFC 1918)
│   └── IP Routing Basics
├── Layer 4 Protocols
│   ├── TCP (RFC 793) — stateful, connection-oriented
│   ├── UDP (RFC 768) — stateless
│   └── Port Numbers (IANA assignments)
├── Network Security Fundamentals
│   ├── Firewall Concepts (ACL, stateful, NGFW)
│   ├── Access Control Models
│   └── Defense in Depth
├── ICS/SCADA Architecture
│   ├── Purdue Model (ISA-95 / IEC 62264)
│   ├── ICS Communication Protocols (Modbus, DNP3, OPC UA)
│   └── Safety Instrumented Systems (IEC 61511)
├── Graph Theory
│   ├── BFS and DFS Traversal
│   ├── Shortest Paths
│   ├── Betweenness Centrality
│   └── Minimum Cut
└── Formal Methods (Lean 4)
    ├── Inductive Types and Structures
    ├── Theorem Proving Basics
    └── Network Property Specification
```

## Module Dependencies within mini-control-engineering-practice
- **Prerequisite**: mini-industrial-communication-protocol (Modbus, DNP3, OPC UA)
- **Prerequisite**: mini-safety-instrumented-system (IEC 61511, SIS isolation)
- **Prerequisite**: mini-defense-in-depth-zones-conduits (IEC 62443 ZCR model)
- **Related**: mini-industrial-firewall-ids-ips (ACL, stateful inspection)
- **Related**: mini-secure-remote-access-dmz (VPN, DMZ architecture)
- **Related**: mini-iec62443-industrial-security (Standards)

## Learning Path
1. Start with: Ethernet + IP fundamentals (L2/L3 networking)
2. Understand: Purdue Model and ICS architecture
3. Learn: IEEE 802.1Q VLAN tagging and port types
4. Master: NAT types and behaviors (RFC 4787)
5. Apply: Policy definition and rule evaluation
6. Analyze: Attack paths and segmentation quality
7. Verify: Formal properties in Lean 4
