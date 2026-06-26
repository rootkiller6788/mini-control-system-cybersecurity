# Knowledge Graph: Defense in Depth — Zones and Conduits

## L1: Definitions (Complete)

| Term | Definition | Source | C Type | Lean Type |
|------|-----------|--------|--------|-----------|
| Security Level (SL) | Tiered protection level 0-4 per IEC 62443-3-3 Sec 5 | IEC 62443-3-3 | security_level_t | SecurityLevel |
| Foundational Requirement (FR) | One of 7 security objectives (IAC, UC, SI, DC, RDF, TRE, RA) | IEC 62443-1-1 Sec 5.2 | foundational_requirement_t | FoundationalRequirement |
| SL Vector | 7-element vector of SL per FR | IEC 62443-3-3 Sec 5 | sl_vector_t | SLVector |
| SL-T (Target) | Desired security level for a zone | IEC 62443-3-2 Sec 4.2.6 | sl_target field | SecurityZone field |
| SL-A (Achieved) | Actual security level currently in place | IEC 62443-3-2 Sec 4.2.6 | sl_achieved field | SecurityZone field |
| SL-C (Capability) | Inherent component capability | IEC 62443-3-2 Sec 4.2.6 | sl_capability field | SecurityZone field |
| Security Zone | Grouping of assets with common security requirements | IEC 62443-3-2 Sec 4.2 | security_zone_t | SecurityZone |
| Security Conduit | Communication channel between zones | IEC 62443-3-2 Sec 4.3 | security_conduit_t | Conduit |
| Defense in Depth | Multiple independent layers of protection | NIST SP 800-82 Sec 5 | defense_depth_model_t | — |
| Defense Layer | One of 6 independent protection layers | IEC 62443-3-2 Sec 5 | defense_layer_t | — |
| Risk Level | Categorical assessment: threat x consequence | IEC 62443-3-2 Annex A | risk_level_t | RiskLevel |
| Threat | Potential cause of unwanted incident | IEC 62443-3-2 Sec 4.2.3 | threat_t | — |
| Vulnerability | Weakness that can be exploited | CVSS v3.1 | vulnerability_t | — |
| CVSS Score | Numeric vulnerability severity (0-10) | FIRST CVSS v3.1 | cvss_v3_base_score() | — |
| ALE | Annualized Loss Expectancy = SLE x ARO | NIST SP 800-30 | risk_annualized_loss_expectancy() | — |
| ALARP | As Low As Reasonably Practicable | UK HSE / IEC 62443 | risk_is_alarp() | — |

## L2: Core Concepts (Complete)

- Zone Segmentation: Partitioning system into security zones → zone_create(), zone_add_asset()
- Conduit Control: All inter-zone communication through conduits → conduit_check_traffic()
- SL Vector Comparison: Pointwise SL comparison → zone_is_compliant(), SLVector.ge
- Compliance Verification: SL-A >= SL-T for all FRs → zone_is_compliant()
- Achievability: SL-C must support SL-T → zone_sl_achievable()
- Defense Layering: Independent protection at each layer → did_verify_layers()
- Least Privilege: Zone access control per SL → conduit_add_flow_rule()
- Data Diode Pattern: Unidirectional conduits → conduit_set_direction()
- Protocol Whitelisting: Allow only approved ICS protocols → conduit_protocol_is_ics()
- Risk-Based SL Assignment: Risk level → SL-T → risk_to_sl_target()

## L3: Engineering Structures (Complete)

- SL Vector Algebra: Comparison, gap computation → zone_compute_sl_gap(), SLVector.maxGap
- Risk Matrix: 6x6 likelihood-consequence matrix → iec62443_risk_matrix
- Zone-Conduit Graph: Zones as vertices, conduits as edges → zone_conduit_graph_t
- Adjacency Matrix: Direct connection representation → adjacency[][]
- Flow Rule Engine: Ordered rule evaluation → conduit_check_traffic()
- Defense Layer Stack: 6-layer representation → defense_layer_t
- Attack Graph: DFS path enumeration → zc_graph_find_paths()
- Min-Cut Identification: Edmonds-Karp → zc_graph_min_cut()
- DOT Export: Graphviz visualization → zc_graph_export_dot()

## L4: Engineering Laws/Standards (Complete)

- IEC 62443-3-2 Sec 4: Zone and conduit model
- IEC 62443-3-2 Annex A: Risk assessment methodology → iec62443_risk_matrix
- IEC 62443-3-3 Sec 5: Security level definitions
- IEC 62443-3-3: System requirements (SRs)
- IEC 62443-2-2: Security program maturity → iec62443_maturity_describe()
- NIST SP 800-82 Rev 2: ICS security architecture → did_nist800_82_compliance()
- NIST CSF v1.1: 5 functions → nist_csf_to_iec62443()
- ISO 27001:2022 Annex A: 93 controls → iso27001_to_iec62443()
- CVSS v3.1: Base score formula → cvss_v3_base_score()
- IEEE 1686-2013: Substation IED cybersecurity (referenced)
- NERC CIP-005-7: Electronic security perimeter (referenced)
- IEC 61511: Functional safety for process industry (referenced)
- IEC 61850: Substation automation (protocol support)

## L5: Algorithms/Methods (Complete)

- Risk Level Calculation: Matrix lookup → risk_calculate_level()
- SL-T Derivation: Risk → SL vector → risk_to_sl_target()
- CVSS Base Score: ISS + Exploitability → cvss_v3_base_score()
- ALE Computation: SLE x ARO → risk_annualized_loss_expectancy()
- ALARP Decision: Cost-benefit disproportionality → risk_is_alarp()
- SL Gap Analysis: max(0, SL-T[i] - SL-A[i]) → zone_compute_sl_gap()
- Defense Effectiveness: Weighted average → did_effectiveness_score()
- Layer Independence: Surviving layers → did_independence_check()
- Hardening Ranking: Cost-effectiveness → did_recommend_hardening()
- DFS Path Enumeration: Simple paths → zc_graph_find_paths()
- BFS Reachability: Connected components → zc_graph_reachable()
- BFS Shortest Path: Hop count → zc_graph_distance()
- Edmonds-Karp Max Flow: Min cut → zc_graph_min_cut()
- Critical Path (DAG DP): Longest by criticality → did_find_critical_path()
- Graph Validation: Structural checks → zc_graph_validate()

## L6: Canonical Problems (Complete)

1. Water Treatment Plant (6 zones, 5 conduits, 13 measures) — examples/water_treatment_plant.c
2. Power Substation (4 zones, 3 conduits, 8 measures) — examples/power_substation.c
3. Chemical Batch Plant (5 zones, 4 conduits, 13 measures) — examples/chemical_plant.c

## L7: Industrial Applications (Complete)

- Water Sector: AWWA G430-14, NIST SP 800-82 Sec 6.2.10
- Power Grid: NERC CIP-005/007/010, IEEE 1686, IEC 61850
- Chemical Sector: ISA-88, IEC 61511, 21 CFR Part 11
- Protocol Database: 13 real ICS protocols
- Standards Cross-Reference: NIST CSF <-> IEC 62443 <-> ISO 27001
- Compliance Scoring: IEC 62443-2-2 maturity model

## L8: Advanced Topics (Partial)

- Stochastic Threat Modeling: BayesianRiskModel structure
- Monte Carlo Simulation: Min-cut/flow analysis foundation
- Defense Optimization: Cost-effectiveness hardening priority

## L9: Research Frontiers (Partial — Documented)

- Zero Trust Architecture for OT
- AI-Driven Anomaly Detection
- Autonomous Security Response
- Quantum-Resistant Encryption

---

Knowledge Score: L1 Complete(2) + L2 Complete(2) + L3 Complete(2) + L4 Complete(2) + L5 Complete(2) + L6 Complete(2) + L7 Complete(2) + L8 Partial(1) + L9 Partial(1) = 16/18
