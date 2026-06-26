# Course Tree — mini-industrial-firewall-ids-ips

## Prerequisite Knowledge Dependencies

```
                          ┌─────────────────────────┐
                          │  Industrial Firewall +  │
                          │  IDS + IPS              │
                          └────────────┬────────────┘
                                       │
           ┌───────────────────────────┼───────────────────────────┐
           │                           │                           │
    ┌──────▼──────┐           ┌────────▼────────┐         ┌───────▼───────┐
    │  Networking │           │   ICS Security  │         │   Statistics  │
    │  Fundamentals│          │   Fundamentals  │         │   & ML        │
    └──────┬──────┘           └────────┬────────┘         └───────┬───────┘
           │                           │                           │
  ┌────────┼────────┐         ┌────────┼────────┐         ┌───────┼───────┐
  │        │        │         │        │        │         │       │       │
  ▼        ▼        ▼         ▼        ▼        ▼         ▼       ▼       ▼
TCP/IP  Ethernet  BPF    IEC62443  Modbus   DNP3    Welford  CUSUM   Entropy
(793)   (802.3)  (McCanne)│       (V1.1b3) (1815)  (1962)  (1954)   (1948)
                          │
              ┌───────────┼───────────┐
              │           │           │
              ▼           ▼           ▼
          Purdue     Defense-in-   NIST SP
          Model      Depth         800-82/94
```

## Internal Module Dependencies

```
firewall_engine.h/c
  ├── packet_filter.h/c      (BPF, packet parsing)
  ├── security_zone.h/c      (zone/conduit model)
  ├── modbus_inspection.h/c  (DPI for Modbus)
  └── ics_protocol_parser.h/c (protocol detection)

ids_engine.h/c
  ├── anomaly_detector.h/c   (statistical detection)
  └── packet_filter.h/c      (payload inspection)

ips_actions.h/c
  └── (independent, but consumes IDS alerts)

anomaly_detector.h/c
  └── (independent, pure statistics)

ics_protocol_parser.h/c
  └── (independent, protocol definitions)

ics_security.lean
  └── (independent formalization)
```

## Knowledge Dependency Order (Recommended Learning Path)

1. **Networking Basics** — TCP/IP, Ethernet frame structure, well-known ports
   → `packet_filter.h/c`
2. **ICS Protocols** — Modbus, DNP3, EtherNet/IP, OPC UA, IEC 104, S7
   → `ics_protocol_parser.h/c`, `modbus_inspection.h/c`
3. **Security Fundamentals** — CIA triad, threat modeling, access control
   → `security_zone.h/c`
4. **IEC 62443 Standard** — Zones, conduits, security levels, Purdue Model
   → `security_zone.h/c`, `firewall_engine.h/c`
5. **Firewall Engineering** — Stateful inspection, rule matching, connection tracking
   → `firewall_engine.h/c`
6. **IDS/IPS** — Signature matching, anomaly detection, automated response
   → `ids_engine.h/c`, `ips_actions.h/c`
7. **Statistical Methods** — Welford, EMA, CUSUM, MAD, entropy
   → `anomaly_detector.h/c`
8. **BPF / Advanced Filtering** — Berkeley Packet Filter VM
   → `packet_filter.h/c`
9. **Formal Verification** — Lean 4 type theory for security properties
   → `ics_security.lean`

## Topological Sort of Implementation Files

```
1.  include/packet_filter.h          (base definitions: Ethernet, IP, TCP)
2.  include/ics_protocol_parser.h    (ICS protocol constants)
3.  include/modbus_inspection.h      (Modbus structures)
4.  include/security_zone.h          (zone/conduit model)
5.  include/anomaly_detector.h       (statistical types)
6.  include/firewall_engine.h        (firewall types, depends on packet_filter)
7.  include/ids_engine.h             (IDS types)
8.  include/ips_actions.h            (IPS types)
9.  src/packet_filter.c              (BPF VM, packet parsing)
10. src/ics_protocol_parser.c        (multi-protocol parser)
11. src/modbus_inspection.c          (Modbus DPI)
12. src/security_zone.c              (zone model implementation)
13. src/anomaly_detector.c           (statistical algorithms)
14. src/firewall_engine.c            (firewall engine, depends on 9,12)
15. src/ids_engine.c                 (IDS engine, depends on 13)
16. src/ips_actions.c                (IPS engine)
17. src/ics_security.lean            (formal verification)
```
