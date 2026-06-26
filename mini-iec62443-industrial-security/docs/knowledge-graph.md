# Knowledge Graph — IEC 62443 Industrial Security

## L1 — Definitions (Complete)

| # | Concept | Type | C Implementation |
|---|---------|------|------------------|
| 1 | Security Level (SL 0-4) | enum | iec62443_defs.h/c |
| 2 | Foundational Requirements (FR 1-7) | enum | iec62443_defs.h/c |
| 3 | System Requirements (SR 1.x-7.x) | struct | iec62443_defs.h/c |
| 4 | Zone | struct | iec62443_defs.h, iec62443_zone_conduit.c |
| 5 | Conduit | struct | iec62443_defs.h, iec62443_zone_conduit.c |
| 6 | Purdue Model Levels (0-5) | enum | iec62443_defs.h/c |
| 7 | Threat Source (6 types) | enum | iec62443_defs.h/c |
| 8 | Attack Consequence | struct | iec62443_defs.h/c |
| 9 | Maturity Model (CMMI-based) | enum | iec62443_defs.h/c |
| 10 | RBAC Permissions | enum | iec62443_access.h/c |
| 11 | IACS Roles (8 predefined) | struct | iec62443_access.h/c |
| 12 | Audit Event Categories | enum | iec62443_audit.h/c |
| 13 | Asset Types | enum | iec62443_zone_conduit.h |

## L2 — Core Concepts (Complete)

| # | Concept | Implementation |
|---|---------|---------------|
| 1 | Defense-in-Depth (7 layers) | iec62443_defense.c |
| 2 | Zone-Conduit Model | iec62443_zone_conduit.c |
| 3 | Least Privilege | iec62443_access.c |
| 4 | Separation of Duties (SoD) | iec62443_access.c |
| 5 | Network Segmentation | iec62443_zone_conduit.c |
| 6 | Defense Layers counting | iec62443_zone_conduit.c |
| 7 | Default Deny Policy | iec62443_defense.c |

## L3 — Engineering Structures (Complete)

| # | Structure | Implementation |
|---|-----------|---------------|
| 1 | Zone topology (graph model) | iec62443_topology_t |
| 2 | Conduit directionality | iec62443_conduit_dir_t |
| 3 | Circular audit log buffer | iec62443_audit_log_t |
| 4 | Firewall rule priority-based ordering | iec62443_fw_rule_set_t |
| 5 | IDMZ service architecture | iec62443_idmz_component_t |
| 6 | Zero-trust micro-segmentation | iec62443_zt_device_t |
| 7 | AES state matrix (4x4) | iec62443_crypto.c |
| 8 | SHA-256 Merkle-Damgard | iec62443_crypto.c |

## L4 — Engineering Laws/Standards (Complete)

| # | Standard/Law | Implementation |
|---|-------------|---------------|
| 1 | IEC 62443-1-1 (Terminology) | iec62443_defs.c |
| 2 | IEC 62443-2-4 (Maturity Model) | iec62443_defs.c |
| 3 | IEC 62443-3-2 (Risk Assessment) | iec62443_risk.c |
| 4 | IEC 62443-3-3 (System Requirements) | iec62443_defs.c |
| 5 | NIST SP 800-30 (Risk Management) | iec62443_risk.c |
| 6 | NIST SP 800-82 (ICS Security Guide) | iec62443_defense.c |
| 7 | FIPS 197 (AES) | iec62443_crypto.c |
| 8 | FIPS 180-4 (SHA-256) | iec62443_crypto.c |
| 9 | FIPS 198-1 (HMAC) | iec62443_crypto.c |
| 10 | RFC 8018 (PBKDF2) | iec62443_crypto.c |
| 11 | ISO 27005 (Risk Management) | iec62443_risk.c |

## L5 — Algorithms/Methods (Complete)

| # | Algorithm | Implementation |
|---|-----------|---------------|
| 1 | Qualitative 5x5 Risk Matrix | iec62443_risk.c |
| 2 | Semi-Quantitative Risk Scoring | iec62443_risk.c |
| 3 | Annualized Loss Expectancy (ALE) | iec62443_risk.c |
| 4 | Control Cost-Benefit Analysis | iec62443_risk.c |
| 5 | RMS Risk Aggregation | iec62443_risk.c |
| 6 | Multi-Criteria Risk Prioritization | iec62443_risk.c |
| 7 | AES-256 Key Expansion | iec62443_crypto.c |
| 8 | AES-256-GCM Authenticated Encryption | iec62443_crypto.c |
| 9 | SHA-256 Hash | iec62443_crypto.c |
| 10 | HMAC-SHA256 | iec62443_crypto.c |
| 11 | PBKDF2 Key Derivation | iec62443_crypto.c |
| 12 | CRC-16-IBM (Modbus) | iec62443_crypto.c |
| 13 | Challenge-Response Auth | iec62443_crypto.c |
| 14 | RBAC Role Hierarchy Resolution | iec62443_access.c |
| 15 | Effective Permission Computation | iec62443_access.c |
| 16 | SoD Conflict Detection | iec62443_access.c |
| 17 | Hash-Chained Audit Integrity | iec62443_audit.c |
| 18 | Firewall Rule Shadowing Detection | iec62443_defense.c |
| 19 | Zero-Trust Trust Scoring | iec62443_defense.c |
| 20 | BFS Pathfinding (zone graph) | iec62443_zone_conduit.c |

## L6 — Canonical Problems (Complete)

| # | Problem | Solution |
|---|---------|----------|
| 1 | Chemical Reactor Risk Assessment | examples/example_risk_assessment.c |
| 2 | Gas Plant Network Segmentation | examples/example_zone_segmentation.c |
| 3 | Secure IACS Communication | examples/example_crypto_ics.c |
| 4 | Zone SL Compliance Verification | test_iec62443.c |
| 5 | Conduit Compliance Checking | iec62443_zone_conduit.c |
| 6 | Tamper-Evident Audit Trail | iec62443_audit.c |
| 7 | Firewall Policy Analysis | iec62443_defense.c |
| 8 | Isolated Zone Detection | iec62443_zone_conduit.c |

## L7 — Industrial Applications (Complete)

| # | Application | Implementation |
|---|------------|---------------|
| 1 | TRITON/TRISIS SIS Attack Scenario | examples/example_risk_assessment.c |
| 2 | Modbus RTU CRC-16 | iec62443_crypto.c |
| 3 | OPC UA Secure Communication | examples/example_crypto_ics.c |
| 4 | Purdue Model L0-L5 Architecture | examples/example_zone_segmentation.c |
| 5 | Industrial DMZ Design | iec62443_defense.c |
| 6 | IACS Operator RBAC | iec62443_access.c |
| 7 | Secure PLC Download | iec62443_access.c |

## L8 — Advanced Topics (Complete)

| # | Topic | Implementation |
|---|-------|---------------|
| 1 | Zero-Trust Architecture for OT | iec62443_defense.c |
| 2 | Dynamic Trust Scoring | iec62443_defense.c |
| 3 | Micro-Segmentation | iec62443_defense.c |
| 4 | Continuous Authentication | iec62443_defense.c |
| 5 | Behavioral Trust Modeling | iec62443_defense.c |

## L9 — Industry Frontiers (Partial)

| # | Topic | Status |
|---|-------|--------|
| 1 | IT/OT Convergence Security | Documented: IDMZ bridges IT-OT gap |
| 2 | Industrial 5G Security | Documented: future wireless zone model |
| 3 | Autonomous Security Operations | Documented: zero-trust foundation |
| 4 | Industrial AI Anomaly Detection | Documented: trust score basis |
| 5 | Supply Chain Security for IACS | Documented: asset tracking in iec62443_asset_t |