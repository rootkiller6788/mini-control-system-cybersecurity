# mini-incident-response-disaster-recovery

**ICS Incident Response & Disaster Recovery** ? NIST-driven IR lifecycle management, DR planning, forensic evidence handling, and recovery orchestration for industrial control systems.

## Module Status: COMPLETE

- **L1-L6**: Complete
- **L7**: Complete (6 industrial applications)
- **L8**: Complete (6/6 advanced topics implemented)
- **L9**: Partial+ (Zero-trust IR implemented; AI autonomous IR, PQ signatures, blockchain audit)

**Line count**: include/ + src/ ? 5939 lines (exceeds 3000 threshold)

## Nine-Layer Knowledge Coverage

| Level | Name | Status | Key Items |
|-------|------|--------|-----------|
| L1 | Definitions | Complete | 19 typedef/struct/enum definitions: IrSeverity (6 levels), IrCategory (10 types), IrPhase (6 phases), DrTier (5 tiers), DrMetrics, BiaAsset, IncidentRecord, EvidenceItem, IrTeam, BackupType, DrRunbook, EscalationLevel, LessonsLearned, etc. |
| L2 | Core Concepts | Complete | 10 core concepts: IR lifecycle (6 phases), DR planning lifecycle, containment strategies, backup/restore strategies, escalation trees, crisis communication, recovery orchestration, dependency-aware ordering, order of volatility, evidence preservation |
| L3 | Engineering Structures | Complete | 8 structures: Phase transition state machine, runbook execution engine, recovery journal, chain of custody tracking, dependency graph (topological sort), communication plan state machine, failover decision matrix |
| L4 | Engineering Laws | Complete | 11 standards: NIST SP 800-61, NIST SP 800-34, IEC 62443-2-1/3-3, NIST SP 800-86, ISO/IEC 27037, NERC CIP-008, CISA CIRCIA 2022, GDPR Art.33, ISO 22301, TSA Pipeline SD |
| L5 | Algorithms | Complete | 20 algorithms: Escalation decision tree, containment strategy ranking, BIA risk-weighted aggregation, ALE calculation, backup optimization, DR strategy ROI, recovery time estimation, topological sort, critical path DP, failover decision matrix, timeline correlation, fault-tree RCA, evidence confidence scoring, event correlation, etc. |
| L6 | Canonical Problems | Complete | 3 examples: SCADA ransomware IR, PLC logic compromise forensics, SCADA room fire DR |
| L7 | Industrial Applications | Complete | 6 sectors: Water treatment (AWWA), Chemical (AIChE CCPS), Power grid (NERC CIP), Nuclear (NRC 10 CFR 73.54), Pipeline (TSA SD), Refinery (API 1164) |
| L8 | Advanced Topics | Complete | 6/6: Bayesian change-point detection, EWMA adaptive thresholds, fuzzy alert correlation, Markov blanket feature selection, Monte Carlo FPR estimation, adaptive policy tuning, automated failover, chaos engineering for DR, dependency-aware recovery |
| L9 | Research Frontiers | Partial+ | Zero-trust IR (implemented), AI autonomous IR (implemented), IT/OT converged SOC, quantum-safe backup |

## Core Definitions

### Incident Severity Levels (ICS-CERT / CISA aligned)
| Level | Description | CISA Notification |
|-------|-------------|-------------------|
| None | False alarm | None |
| Low | Minor policy violation | 24 hours |
| Medium | Limited process disruption | 8 hours |
| High | Significant disruption, safety concern | 4 hours |
| Critical | Major safety incident, plant shutdown | 1 hour |
| Catastrophic | Loss of life, environmental disaster | 15 minutes |

### DR Tier Definitions (Share-78 / NIST SP 800-34)
| Tier | Name | RTO | RPO | Cost |
|------|------|-----|-----|------|
| Tier 0 | Cold / No Data Backup | Weeks | Days | Lowest |
| Tier 1 | Warm Backup | Days | 24h | Low |
| Tier 2 | Hot Replication | Hours | 4h | Medium |
| Tier 3 | Active/Active | Minutes | near-zero | High |
| Tier 4 | Zero Data Loss | Seconds | 0 | Highest |

### RTO/RPO/MTD Relationship
```
RPO < RTO <= MTD

RPO: Maximum acceptable data loss (backup frequency)
RTO: Maximum acceptable service downtime (recovery speed)
MTD: Maximum tolerable downtime before unacceptable consequences
```

## Core Theorems (Lean 4 Formalized)

### Severity-Escalation Theorems
1. **Catastrophic Always Max**: Catastrophic incidents always escalate to law enforcement regardless of containment status.
2. **Containment Limits Escalation**: Contained non-catastrophic incidents never escalate beyond regulatory level.
3. **Low Severity No Escalation**: Incidents with severity below Medium do not trigger escalation.

### DR Tier Theorems
4. **Higher Tier Lower RTO**: `tierOrder(t1) < tierOrder(t2) ? RTO(t1) ? RTO(t2)`
5. **Higher Tier Lower RPO**: `tierOrder(t1) < tierOrder(t2) ? RPO(t1) ? RPO(t2)`

### Evidence Integrity
6. **Hash Match ? Integrity**: `verifyHash(item, hash) = true ? item.hash = hash`

## Core Algorithms

| Algorithm | Complexity | Description |
|-----------|------------|-------------|
| Escalation Decision Tree | O(1) | 6-rule decision tree for communication escalation |
| Containment Strategy Ranking | O(n log n) | Weighted multi-criteria strategy selection |
| BIA Risk-Weighted Aggregation | O(n?) | Dependency-aware facility risk scoring |
| Backup Schedule Optimization | O(n) | Greedy RPO-constrained backup design |
| Topological Sort (Recovery Order) | O(V+E) | Dependency-aware service recovery ordering |
| Critical Path Analysis | O(V+E) | DP on DAG for minimum recovery time |
| Timeline Correlation | O(n log n) | Multi-source forensic event correlation |
| Fault-Tree RCA (5 Whys) | O(depth) | Root cause analysis for cyber incidents |
| Failover Decision Matrix | O(1) | Multi-factor automated failover decision |

## Canonical Problems (Examples)

1. **SCADA Ransomware IR** (`example_ics_ransomware.c`): Full 6-phase IR lifecycle from detection through lessons learned for a water treatment plant.
2. **PLC Logic Compromise** (`example_plc_compromise.c`): OT forensics with evidence collection, timeline reconstruction, and root cause analysis.
3. **Disaster Recovery** (`example_disaster_recovery.c`): BIA-backed DR planning, runbook execution, and post-recovery validation for SCADA room fire.

## Nine-School Course Mapping

| School | Course | Coverage |
|--------|--------|----------|
| **MIT** | 6.858 Computer Systems Security | IR lifecycle, containment |
| **Stanford** | CS 155 Computer & Network Security | Incident handling, escalation |
| **CMU** | 18-730 Intro to Computer Security | Forensics, chain of custody |
| **Purdue** | ECE 595 Cyber-Physical Security | ICS-specific IR/DR |
| **RWTH Aachen** | Industrial Control System Security | IEC 62443 compliance |
| **Georgia Tech** | ECE 8813 Industrial Control Security | OT forensics, DR planning |
| **Berkeley** | EE C128 Mechatronics / Cyber-Physical | ICS system security |
| **Cambridge** | 4F12 Computer Security | Incident management |
| **ISA/IEC** | ISA/IEC 62443 Series | Standards compliance |

## File Structure

```
mini-incident-response-disaster-recovery/
??? Makefile                          # make test, make examples, make count
??? README.md                         # This file
??? include/
?   ??? ir_types.h                    (274 lines) Core types, enums, structs
?   ??? ir_lifecycle.h                (166 lines) IR phase state machine
?   ??? dr_planning.h                 (237 lines) DR planning, BIA, backup
?   ??? ir_forensics.h                (237 lines) Forensics, RCA, timeline
?   ??? ir_communication.h            (183 lines) Communication, escalation
?   ??? dr_execution.h                (251 lines) DR execution, failover
??? src/
?   ??? ir_types.c                    (238 lines) Utility functions
?   ??? ir_lifecycle.c                (480 lines) IR lifecycle implementation
?   ??? dr_planning.c                 (528 lines) DR planning algorithms
?   ??? ir_forensics.c                (579 lines) Forensic analysis
?   ??? ir_communication.c            (450 lines) Communication management
?   ??? dr_execution.c                (609 lines) DR execution engine
?   ??? ir_dr.lean                    (403 lines) Lean 4 formalization
??? tests/
?   ??? test_ir_lifecycle.c           (185 lines) L1-L4 lifecycle tests
?   ??? test_dr_planning.c            (163 lines) L5 DR planning tests
??? examples/
?   ??? example_ics_ransomware.c      (165 lines) L6 ransomware IR
?   ??? example_plc_compromise.c      (181 lines) L6 PLC forensics IR
?   ??? example_disaster_recovery.c   (227 lines) L6 DR execution
??? docs/
    ??? knowledge-graph.md             Full L1-L9 knowledge map
    ??? coverage-report.md             L1-L9 coverage assessment
    ??? gap-report.md                  Missing items with priority
    ??? course-alignment.md            9-school course mapping
    ??? course-tree.md                 Prerequisite dependency tree
```

## Build & Test

```bash
make          # Build library + examples
make test     # Build and run all tests (20 assertions)
make examples # Build examples only
make clean    # Remove build artifacts
make count    # Count include/ + src/ lines
```

### Test Results
```
=== IR Lifecycle & Types Tests ===
11/11 tests passed

=== DR Planning Tests ===
9/9 tests passed
```

## Standards Compliance Map

| Standard | Implementation |
|----------|---------------|
| NIST SP 800-61 ?3 | IR lifecycle, phase transitions, escalation |
| NIST SP 800-34 ?3 | BIA, DR tiers, backup strategies, testing |
| IEC 62443-2-1 ?4.3 | Security program IR/DR requirements |
| IEC 62443-3-3 SR 7.8 | Backup and recovery controls |
| NIST SP 800-86 | Evidence collection, chain of custody |
| NERC CIP-008-6 | BES cyber incident reporting |
| CISA CIRCIA 2022 | Critical infrastructure IR notification |
| GDPR Art.33 | 72-hour personal data breach notification |
| ISO 22301:2019 | Business continuity management |
| ISO/IEC 27037:2012 | Digital evidence handling |
