# Course Alignment: Defense in Depth — Zones and Conduits

## Nine-School Curriculum Mapping

| School | Key Course | Module Coverage |
|--------|-----------|----------------|
| MIT | 6.858 Computer Systems Security | Security architecture, threat modeling, defense in depth |
| Stanford | CS 155 Computer and Network Security | Network segmentation, firewall architecture, protocol security |
| Berkeley | CS 261 Security in Computer Systems | Access control, security policies, vulnerability assessment |
| CMU | 14-741 Intro to Information Security | Risk assessment, security economics (ALE, ALARP) |
| Georgia Tech | CS 6238 Secure Computer Systems | Defense in depth, security metrics, system hardening |
| Purdue | CS 52600 Information Security | NIST CSF, ISO 27001, compliance frameworks |
| RWTH Aachen | IT-Security in der Automatisierungstechnik | IEC 62443 full series, OT security architecture |
| Tsinghua | Industrial Control System Security | ICS protocols, PLC security, China MLPS 2.0 alignment |
| ISA/IEC | ISA/IEC 62443 Certificate Programs | Zones and conduits model, risk assessment, SL definition |

## IEC 62443 Standard Mapping

| Standard Part | Module Coverage | Implementation |
|--------------|-----------------|----------------|
| IEC 62443-1-1 | Terminology, concepts | Complete typedefs for all core terms |
| IEC 62443-2-1 | Security program | Maturity model in iec62443_maturity_describe() |
| IEC 62443-2-2 | Program ratings | Compliance scoring framework |
| IEC 62443-3-2 | Risk assessment for system design | Complete zones+conduits model, risk matrix |
| IEC 62443-3-3 | System security requirements | All 7 FRs with SL 0-4, 35 entry SL descriptions |
| IEC 62443-4-1 | Secure product development | Referenced (product lifecycle not in scope) |
| IEC 62443-4-2 | Component security requirements | Referenced (component-level not in scope) |

## NIST Framework Mapping

| NIST CSF Function | Module Implementation |
|-------------------|---------------------|
| Identify (ID) | Asset management, risk assessment, vulnerability tracking |
| Protect (PR) | Access control, data security, defense measures, network segmentation |
| Detect (DE) | Network monitoring, IDS integration, event monitoring in SL descriptions |
| Respond (RS) | Incident response planning, ALARP decision framework |
| Recover (RC) | Backup measures, availability requirements, redundancy planning |
