# Knowledge Graph — mini-secure-remote-access-dmz

## L1: Definitions (Complete)
- Purdue Model Levels (0-5 + 3.5 DMZ)
- Network Zone Types (Enterprise, DMZ, Manufacturing, Supervisory, Control, Field, External)
- DMZ Architecture Types (Single, Dual, Multi-Tier, Service-Tier)
- Security Levels (Unclassified to Critical)
- RBAC Roles (Viewer, Operator, Engineer, Supervisor, Administrator, Auditor, Emergency)
- Access Permissions (15 permission bits)
- Firewall Actions (Accept, Drop, Reject, Log, Rate-Limit)
- Connection States (New, Established, Related, Invalid, Closed)
- Protocol Types (TCP, UDP, ICMP, Modbus, DNP3, EtherCAT, PROFINET, EtherNet/IP, OPC UA)
- VPN Tunnel Protocols (IPsec ESP, WireGuard, OpenVPN, L2TP, TLS VPN)
- Tunnel States (Closed, IKE Init, IKE Auth, Established, Rekeying, Dying, Error)
- MFA Factors (Password, TOTP, Certificate, Biometric, Hardware)
- Bastion Session Types (SSH, RDP, VNC, HTTPS, OPC UA, Modbus TCP, Serial)
- ICS Protocol IDs (Modbus, DNP3, EtherNet/IP, PROFINET, OPC UA, EtherCAT, S7comm, BACnet)
- IDS Severity Levels (Info, Low, Medium, High, Critical)

## L2: Core Concepts (Complete)
- Defense in Depth (multiple security layers)
- Least Privilege (minimum access principle)
- Network Segmentation (zone-based isolation)
- Stateful Firewall Inspection
- Zero-Trust Architecture
- Multi-Factor Authentication
- Encrypted Communication Channels
- Audit Logging & Session Recording
- Session Management & Timeout
- Rate Limiting / Brute-Force Protection
- Connection Tracking & State Transitions
- Network Address Translation (NAT)
- Deep Packet Inspection (DPI)
- Anomaly Detection (rate-based)

## L3: Engineering Structures (Complete)
- Purdue Model Zone Hierarchy with connectivity rules
- DMZ Topology Data Structure (zones + rules + services)
- Firewall 5-Tuple Rule Chain (src/dst IP, src/dst port, protocol)
- VPN Tunnel State Machine (7 states)
- Security Association (SPI, sequence numbers, key material)
- X.509 Certificate Structure
- TOTP Configuration and Time-Step Structure
- Modbus TCP ADU/MBAP Header Structure
- DNP3 Header Structure
- RBAC Role-Permission Matrix
- ACL Entry Structure (IP/port/permission matching)
- Session Token Structure

## L4: Engineering Laws/Standards (Complete)
- IEC 62443-3-3 SR 1.1: Network Segmentation
- IEC 62443-3-3 SR 1.2: Identification and Authentication Control
- IEC 62443-3-3 SR 1.13: Access via Untrusted Networks
- IEC 62443-3-3 SR 2.8: Auditable Events
- NIST SP 800-82 Rev.2: Guide to ICS Security
- ISA-95 / IEC 62264: Purdue Model
- RFC 7296: IKEv2
- RFC 6238: TOTP
- RFC 3526: MODP Diffie-Hellman Groups
- RFC 2104: HMAC
- NIST SP 800-38D: GCM Mode
- FIPS 180-4: SHA-256

## L5: Algorithms/Methods (Complete)
- Diffie-Hellman Key Exchange (MODP 2048)
- SHA-256 Hash Function
- HMAC-SHA256 Message Authentication
- AES-256-GCM Authenticated Encryption
- HKDF Key Derivation
- TOTP Code Generation (RFC 6238)
- PBKDF2 Password Hashing
- Set-Theoretic Firewall Rule Conflict Detection
- EWMA Rate-Based Anomaly Detection
- BFS Security Distance Computation
- Longest Prefix Match (LPM) IP Lookup
- Constant-Time Comparison (timing attack prevention)

## L6: Canonical Problems (Complete)
- Purdue Model DMZ Network Design (example_dmz_design.c)
- VPN Tunnel for Remote Engineering Access (example_vpn_remote_access.c)
- Bastion Host / Jump Server Configuration (example_bastion_jumphost.c)
- Firewall Rule Optimization (example_firewall_optimization.c)

## L7: Industrial Applications (Complete)
- Siemens SIMATIC Remote Access: VPN + bastion pattern to S7-1500 PLC
- Rockwell/Allen-Bradley Connectivity: EtherNet/IP through DMZ
- OSIsoft PI Historian Replica: Data diode pattern with DMZ historian replica

## L8: Advanced Topics (Partial)
- Zero-Trust Architecture for OT: deny-by-default + continuous verification (implemented)
- EWMA-Based Network Anomaly Detection (implemented)
- Certificate Pinning for MITM Prevention
- Microsegmentation
- Quantum-Resistant Key Exchange

## L9: Research Frontiers (Partial)
- IT/OT Zero Trust Convergence
- 5G URLLC Security for Industrial Control
- AI-Driven Autonomous Security Response