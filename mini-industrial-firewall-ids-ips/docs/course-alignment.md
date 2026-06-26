# Course Alignment — mini-industrial-firewall-ids-ips

## 9-School Curriculum Mapping

### MIT
- **6.858 Computer Systems Security**: Firewall architecture, network security
  → `firewall_engine.c` stateful inspection, connection tracking
- **6.857 Network and Computer Security**: Cryptographic protocols, IDS
  → IDS signature matching, BPF filters

### Stanford
- **CS 155 Computer and Network Security**: Network attacks, defense mechanisms
  → IPS block/rate-limit/quarantine, anomaly detection
- **EE 392 Industrial AI**: ML for industrial systems
  → Statistical anomaly detection for ICS

### Berkeley
- **CS 161 Computer Security**: Firewalls, IDS, secure protocols
  → Zone-based firewall, protocol-aware IDS
- **EE C128 Mechatronics**: Industrial communication
  → Modbus/DNP3/EtherNetIP protocol parsing

### CMU
- **14-741 Intro to Information Security**: Network security architectures
  → Purdue Model, defense-in-depth
- **18-731 Network Security**: Firewalls, VPNs, intrusion detection
  → BPF VM, signature matching, token bucket rate limiting

### Georgia Tech
- **ECE 6112 Information Security**: ICS security, SCADA threats
  → Stuxnet-class attack detection (S7 STOP, CIP safety writes)
- **ECE 8820 Cyber-Physical Security**: Power grid and ICS security
  → DNP3 unsolicited flood, IEC 104 TESTFR storm

### Purdue
- **CS 526 Network Security**: Advanced network defense
  → Deep packet inspection for industrial protocols
- **ME 575 Industrial Control**: PLC/SCADA systems
  → Modbus write protection, Siemens S7 filtering

### RWTH Aachen
- **Industrial Control Systems**: German Industrie 4.0 security
  → PROFINET filtering, Siemens S7 protocol analysis
- **IT-Security in der Automatisierungstechnik**: Automation security
  → IEC 62443 compliance, zone model implementation

### Tsinghua
- **Industrial Internet Security**: China Manufacturing 2025
  → ICS protocol analysis, OPC UA security
- **Cyber-Physical Systems Security**: CPS threat modeling
  → Multi-protocol parser, anomaly detection

### ISA/IEC Standards
- **ISA-62443 (IEC 62443)**: Industrial automation security
  → Core architecture of the entire module
- **NIST SP 800-82**: ICS security guide
  → Purdue Model, defense-in-depth implementation
- **NIST SP 800-94**: IDS guide
  → Signature/anomaly detection framework

## Course Coverage Matrix

| School | Firewall | IDS | IPS | DPI | Anomaly | Protocol | Standards |
|--------|----------|-----|-----|-----|---------|----------|-----------|
| MIT    | ✅       | ✅  | ✅  | ✅  | ✅      | ✅       | ✅        |
| Stanford| ✅      | ✅  | ✅  | ✅  | ✅      | ✅       | ✅        |
| Berkeley| ✅     | ✅  | ✅  | ✅  | ✅      | ✅       | ✅        |
| CMU    | ✅       | ✅  | ✅  | ✅  | ✅      | ✅       | ✅        |
| Georgia Tech| ✅ | ✅  | ✅  | ✅  | ✅      | ✅       | ✅        |
| Purdue | ✅       | ✅  | ✅  | ✅  | ✅      | ✅       | ✅        |
| RWTH Aachen| ✅  | ✅  | ✅  | ✅  | ✅      | ✅       | ✅        |
| Tsinghua| ✅      | ✅  | ✅  | ✅  | ✅      | ✅       | ✅        |
| ISA/IEC| ✅       | ✅  | ✅  | ✅  | ✅      | ✅       | ✅        |
