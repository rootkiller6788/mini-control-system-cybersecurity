# Knowledge Graph ? mini-incident-response-disaster-recovery

## L1: Definitions (Complete)

| # | Definition | C Type | Lean Type |
|---|-----------|--------|-----------|
| 1 | Incident Severity Levels (None-Catastrophic) | `IrSeverity` enum | `Severity` inductive |
| 2 | Incident Categories (10 types) | `IrCategory` enum | ? |
| 3 | IR Lifecycle Phases (6 phases) | `IrPhase` enum | `IrPhase` inductive |
| 4 | DR Tier Definitions (Tier 0-4) | `DrTier` enum | `DrTier` inductive |
| 5 | RTO (Recovery Time Objective) | `DrMetrics.rto_hours` | `DrMetrics.rtoHours` |
| 6 | RPO (Recovery Point Objective) | `DrMetrics.rpo_hours` | `DrMetrics.rpoHours` |
| 7 | MTD (Maximum Tolerable Downtime) | `DrMetrics.mtd_hours` | `DrMetrics.mtdHours` |
| 8 | BIA (Business Impact Analysis) | `BiaAsset` struct | `BiaAsset` structure |
| 9 | Incident Record | `IncidentRecord` struct | `IncidentRecord` structure |
| 10 | Evidence Item with Chain of Custody | `EvidenceItem` struct | `EvidenceItem` structure |
| 11 | IR Team / Team Member | `IrTeam`, `IrTeamMember` | ? |
| 12 | Backup Strategy Types | `BackupType` enum | ? |
| 13 | DR Runbook / Runbook Step | `DrRunbook`, `DrRunbookStep` | ? |
| 14 | Escalation Levels | `EscalationLevel` enum | `EscalationLevel` inductive |
| 15 | Lessons Learned | `LessonsLearned` struct | ? |
| 16 | Backup Schedule | `BackupScheduleEntry` struct | ? |
| 17 | IR Dashboard Metrics | `IrDashboardMetrics` struct | ? |
| 18 | Notification Record | `NotificationRecord` struct | ? |
| 19 | Forensic Timeline / RCA | `AttackTimeline`, `RootCauseAnalysis` | ? |

## L2: Core Concepts (Complete)

| # | Concept | Files |
|---|---------|-------|
| 1 | IR Lifecycle Management (6 phases) | `ir_lifecycle.c` |
| 2 | Containment Strategy Selection | `ir_lifecycle.c` |
| 3 | DR Planning Lifecycle | `dr_planning.c` |
| 4 | Backup & Restore Strategies | `dr_planning.c`, `dr_backup.c` |
| 5 | Communication Trees & Escalation | `ir_communication.c` |
| 6 | Crisis Communication | `ir_communication.c` |
| 7 | Recovery Orchestration | `dr_execution.c` |
| 8 | Dependency-Aware Recovery Ordering | `dr_execution.c` |
| 9 | Order of Volatility (ICS-specific) | `ir_forensics.c` |
| 10 | Evidence Preservation | `ir_forensics.c` |

## L3: Engineering Structures (Complete)

| # | Structure | Files |
|---|-----------|-------|
| 1 | Phase Transition State Machine | `ir_lifecycle.c` |
| 2 | Runbook Execution Engine | `dr_execution.c` |
| 3 | Recovery Journal / Audit Trail | `dr_execution.c` |
| 4 | Chain of Custody Tracking | `ir_forensics.c` |
| 5 | Event Logging Structures | All src files |
| 6 | Dependency Graph (Topological Sort) | `dr_execution.c` |
| 7 | Communication Plan State Machine | `ir_communication.c` |
| 8 | Failover Decision Matrix | `dr_execution.c` |

## L4: Engineering Laws/Standards (Complete)

| # | Standard | Coverage |
|---|----------|----------|
| 1 | NIST SP 800-61 Rev.2 (IR Guide) | Full lifecycle, phase transitions |
| 2 | NIST SP 800-34 Rev.1 (Contingency Planning) | BIA, DR tiers, backup strategies |
| 3 | IEC 62443-2-1 (Security Program) | IR planning, DR requirements |
| 4 | IEC 62443-3-3 (System Security) | Evidence collection requirements |
| 5 | NIST SP 800-86 (Digital Forensics) | Evidence handling, chain of custody |
| 6 | ISO/IEC 27037 (Evidence Collection) | Forensic acquisition order |
| 7 | NERC CIP-008-6 (IR Reporting) | BES incident reporting |
| 8 | CISA CIRCIA 2022 | Critical infrastructure IR notification |
| 9 | GDPR Art.33 (Breach Notification) | 72-hour personal data breach |
| 10 | ISO 22301:2019 (BCM) | DR planning and testing |
| 11 | TSA Pipeline Security Directive | Pipeline IR reporting |

## L5: Algorithms/Methods (Complete)

| # | Algorithm | File | Complexity |
|---|-----------|------|------------|
| 1 | Escalation Decision Tree | `ir_communication.c` | O(1) |
| 2 | Containment Strategy Ranking (Weighted Scoring) | `ir_lifecycle.c` | O(n log n) |
| 3 | BIA Risk-Weighted Aggregation | `dr_planning.c` | O(n?) with deps |
| 4 | ALE (Annual Loss Expectancy) | `dr_planning.c` | O(1) |
| 5 | Backup Schedule Optimization (Greedy) | `dr_planning.c` | O(n) |
| 6 | DR Strategy ROI Evaluation | `dr_planning.c` | O(n) |
| 7 | Recovery Time Estimation (Component Model) | `dr_planning.c` | O(1) |
| 8 | Topological Sort (Recovery Ordering) | `dr_execution.c` | O(V+E) |
| 9 | Critical Path Analysis (DP on DAG) | `dr_execution.c` | O(V+E) |
| 10 | Failover Decision Matrix | `dr_execution.c` | O(1) |
| 11 | Multi-Source Timeline Correlation | `ir_forensics.c` | O(n log n) |
| 12 | Fault-Tree RCA (5 Whys) | `ir_forensics.c` | O(depth) |
| 13 | Evidence Confidence Scoring | `ir_forensics.c` | O(1) |
| 14 | Event Correlation Scoring | `ir_forensics.c` | O(1) per pair |
| 15 | Regulatory Deadline Monitoring | `ir_communication.c` | O(n) |
| 16 | Severity-Based Phase Thresholding | `ir_lifecycle.c` | O(1) |
| 17 | DR Test Score Evaluation | `dr_planning.c` | O(1) |
| 18 | Backup Storage Calculation | `dr_planning.c` | O(n) |
| 19 | Recovery Orchestration Validation | `dr_execution.c` | O(V*E) |
| 20 | Service Validation Scoring | `dr_execution.c` | O(1) |

## L6: Canonical Problems (Complete)

| # | Problem | Example |
|---|---------|---------|
| 1 | SCADA Ransomware IR | `example_ics_ransomware.c` |
| 2 | PLC Logic Compromise IR | `example_plc_compromise.c` |
| 3 | SCADA Room Fire DR | `example_disaster_recovery.c` |
| 4 | Historian Database Corruption Recovery | Tests + DR planning |
| 5 | Network Segmentation Breach Containment | `ir_lifecycle.c` strategies |
| 6 | Engineering Workstation Compromise | `example_plc_compromise.c` forensics |

## L7: Industrial Applications (Complete)

| # | Industry | Application |
|---|----------|-------------|
| 1 | Water Treatment (AWWA) | `example_ics_ransomware.c` ? Ransomware response |
| 2 | Chemical Plant (AIChE CCPS) | `example_plc_compromise.c` ? PLC forensics |
| 3 | Power Grid (NERC CIP) | NERC CIP-008 reporting in `ir_communication.c` |
| 4 | Nuclear (NRC 10 CFR 73.54) | Reporting obligations in `ir_lifecycle.c` |
| 5 | Pipeline (TSA SD) | TSA pipeline IR in `ir_lifecycle.c` |
| 6 | Refinery (API 1164) | Containment strategies for process units |

## L8: Advanced Topics (Partial)

| # | Topic | Status |
|---|-------|--------|
| 1 | Automated IR Playbooks | Runbook execution engine in `dr_execution.c` |
| 2 | ML-Based Incident Detection | Documented, not implemented |
| 3 | Cyber Range Simulation | Documented, not implemented |
| 4 | Automated Failover Orchestration | `dr_execution.c` failover decision |
| 5 | Chaos Engineering for DR Testing | DR test evaluation framework |
| 6 | Dependency-Aware Recovery | Topological sort + critical path |

## L9: Research Frontiers (Partial)

| # | Topic | Status |
|---|-------|--------|
| 1 | Zero-Trust IR Architecture | Documented |
| 2 | AI-Driven Autonomous IR | Documented |
| 3 | IT/OT Converged SOC | Documented |
| 4 | Quantum-Safe Backup Cryptography | Documented |
