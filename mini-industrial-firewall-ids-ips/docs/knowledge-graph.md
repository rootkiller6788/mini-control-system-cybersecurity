# Knowledge Graph — mini-industrial-firewall-ids-ips

## L1: Definitions

| # | Knowledge Point | C Implementation | Lean Formalization |
|---|----------------|-----------------|-------------------|
| 1 | Firewall action types (Allow/Deny/Reject/Log/Alert) | `fw_action_t` in `firewall_engine.h` | `FwAction` in `ics_security.lean` |
| 2 | Firewall direction (Inbound/Outbound/Internal) | `fw_direction_t` in `firewall_engine.h` | — |
| 3 | ICS Protocol ID (Modbus/DNP3/EtherNetIP/OPCUA/PROFINET/IEC104/S7) | `proto_id_t` in `firewall_engine.h` | — |
| 4 | Security Level (SL 1-4 per IEC 62443-3-3) | `security_level_t` in `firewall_engine.h` | `SecurityLevel` in `ics_security.lean` |
| 5 | Connection 5-tuple (src_ip/dst_ip/src_port/dst_port/proto) | `fw_flow_key_t` in `firewall_engine.h` | — |
| 6 | IDS signature types (exact/regex/hex/threshold/behavioral) | `ids_sig_type_t` in `ids_engine.h` | — |
| 7 | IDS severity levels (Info/Low/Medium/High/Critical) | `ids_severity_t` in `ids_engine.h` | — |
| 8 | IPS action types (Block/RateLimit/Quarantine/TCP_RST/Honeypot) | `ips_action_t` in `ips_actions.h` | — |
| 9 | Modbus MBAP header & function codes | `modbus_mbap_t`, `MODBUS_FC_*` in `modbus_inspection.h` | — |
| 10 | Purdue Model levels (L0-L5) | `purdue_level_t` in `security_zone.h` | `PurdueLevel` in `ics_security.lean` |
| 11 | Zone and conduit concepts | `sz_zone_def_t`, `sz_conduit_def_t` in `security_zone.h` | `Zone`, `Conduit` in `ics_security.lean` |
| 12 | Anomaly types (point/contextual/collective) | `anomaly_type_t` in `anomaly_detector.h` | — |
| 13 | DNP3 frame structure, CIP service codes | Constants in `ics_protocol_parser.h` | — |
| 14 | BPF filter instruction set | `pf_bpf_insn_t`, `pf_opcode_t` in `packet_filter.h` | — |
| 15 | Token bucket rate limiting | `ips_token_bucket_t` in `ips_actions.h` | — |

## L2: Core Concepts

| # | Knowledge Point | Implementation |
|---|----------------|---------------|
| 1 | Stateful firewall with connection tracking | `fw_conn_lookup()` in `firewall_engine.c` |
| 2 | Zone-based access control (IEC 62443) | `fw_conduit_check()` + `sz_check_zone_traffic()` |
| 3 | Whitelist/blacklist firewall rules | `fw_rule_match()` in `firewall_engine.c` |
| 4 | Signature-based intrusion detection | `ids_inspect_packet()` in `ids_engine.c` |
| 5 | Deep packet inspection for ICS | `pf_parse_packet()` + `mb_parse_adu()` |
| 6 | Protocol-aware filtering | `mb_check_policy()` in `modbus_inspection.c` |
| 7 | Anomaly baseline profiling | `ad_profile_update()` in `anomaly_detector.c` |
| 8 | Automated intrusion prevention | `ips_block_source()` + `ips_rate_limit_check()` |

## L3: Engineering Structures

| # | Knowledge Point | Implementation |
|---|----------------|---------------|
| 1 | FNV-1a hash for connection tracking | `fw_hash_flow_key()` in `firewall_engine.c` |
| 2 | Berkeley Packet Filter VM | `pf_bpf_execute()` in `packet_filter.c` |
| 3 | Modbus/TCP ADU parsing (MBAP + PDU) | `mb_parse_mbap()` + `mb_parse_pdu()` |
| 4 | DNP3 frame parsing | `ics_parse_dnp3()` in `ics_protocol_parser.c` |
| 5 | OPC UA binary header parsing | `ics_parse_opc_ua()` in `ics_protocol_parser.c` |
| 6 | IEC 60870-5-104 APCI parsing | `ics_parse_iec104()` in `ics_protocol_parser.c` |
| 7 | Siemens S7 protocol parsing | `ics_parse_s7()` in `ics_protocol_parser.c` |
| 8 | Token bucket data structure | `ips_token_bucket_t` in `ips_actions.c` |
| 9 | Welford online statistics structure | `ad_welford_t` in `anomaly_detector.c` |
| 10 | EMA with adaptive alpha/beta | `ad_ema_t` in `anomaly_detector.c` |
| 11 | CUSUM accumulator | `ad_cusum_t` in `anomaly_detector.c` |
| 12 | Alert ring buffer | `ids_alert_ring_entry_t` in `ids_engine.h` |

## L4: Engineering Laws/Standards

| # | Standard | Implementation |
|---|----------|---------------|
| 1 | IEC 62443-3-3 (System Security Requirements) | Firewall engine with SL enforcement |
| 2 | NIST SP 800-82 Rev.3 (OT Security Guide) | Purdue Model zone structure |
| 3 | NIST SP 800-94 (Guide to IDS/IPS) | Signature-based + anomaly IDS |
| 4 | NIST SP 800-61 Rev.2 (Incident Response) | IPS block/quarantine actions |
| 5 | IEC 62443-1-1 (Terminology) | Zone/conduit definitions |
| 6 | IEC 62443-3-2 (Risk Assessment) | `sz_risk_assess_zone()` |
| 7 | RFC 6146 (Stateful NAT64) | Connection tracking |
| 8 | RFC 791/793/768 (IPv4/TCP/UDP) | `pf_parse_ipv4/tcp/udp()` |
| 9 | MODBUS Spec V1.1b3 | `mb_parse_adu()` |
| 10 | IEEE 1815-2012 (DNP3) | `ics_parse_dnp3()` |
| 11 | ODVA CIP Specification | `ics_parse_eth_ip()` |
| 12 | IEC 62541-6 (OPC UA) | `ics_parse_opc_ua()` |
| 13 | IEC 60870-5-104 | `ics_parse_iec104()` |

## L5: Algorithms/Methods

| # | Algorithm | Implementation |
|---|----------|---------------|
| 1 | FNV-1a hash function | `fw_hash_flow_key()` in `firewall_engine.c` |
| 2 | Priority-sorted rule matching | `fw_rule_add()` insertion sort + `fw_process_packet()` |
| 3 | Boyer-Moore-Horspool pattern matching | `bmh_search()` in `ids_engine.c` |
| 4 | Shannon entropy | `ids_compute_entropy()` in `ids_engine.c` |
| 5 | Welford's online mean/variance | `ad_welford_update()` in `anomaly_detector.c` |
| 6 | Exponential Moving Average (EMA) | `ad_ema_update()` in `anomaly_detector.c` |
| 7 | CUSUM change detection | `ad_cusum_update()` in `anomaly_detector.c` |
| 8 | Token bucket rate limiting | `ips_bucket_consume()` in `ips_actions.c` |
| 9 | Median Absolute Deviation (MAD) | `ad_mad_threshold()` in `anomaly_detector.c` |
| 10 | Modified Z-score | `ad_modified_zscore()` in `anomaly_detector.c` |
| 11 | Linear probing hash table | `fw_conn_lookup()` in `firewall_engine.c` |
| 12 | Berkeley Packet Filter VM | `pf_bpf_execute()` in `packet_filter.c` |
| 13 | Ensemble anomaly scoring | `ad_ensemble_score()` in `anomaly_detector.c` |

## L6: Canonical Problems

| # | Problem | Solution |
|---|---------|---------|
| 1 | Modbus write protection | `mb_inspect_request()` with write_protect bitmap |
| 2 | DNP3 unsolicited response flood | `ics_dnp3_unsolicited_flood_check()` |
| 3 | OPC UA unauthorized browse | OPC UA message type detection in `ics_parse_opc_ua()` |
| 4 | Ethernet/IP CIP write to safety class | `ics_is_critical_operation()` |
| 5 | Siemens S7 STOP PLC command | `ics_s7_is_dangerous_function()` |
| 6 | SCADA protocol replay detection | `fw_conn_lookup()` state tracking |
| 7 | Port scanning detection | IDS threshold-based `PORT_SCAN_ICS` signature |
| 8 | Purdue Model inter-level communication | `fw_conduit_check()` + Purdue level-based routing |

## L7: Industrial Applications

| # | Application | Implementation |
|---|------------|---------------|
| 1 | SCALANCE/Cisco IE firewall ACL pattern | Zone-based rule model with Purdue levels |
| 2 | Tofino/Tripwire industrial firewall | Modbus DPI + write protection |
| 3 | Snort/Suricata ICS rule loading | `ids_load_snort_rule()` |
| 4 | Nozomi/Claroty/Dragos anomaly principles | Statistical anomaly detection engine |
| 5 | Rockwell ControlLogix CIP protection | Ethernet/IP `CIP_SAFETY_WRITE` signature |
| 6 | Siemens S7-1500 security | S7 protocol parsing + STOP detection |

## L8: Advanced Topics

| # | Topic | Implementation |
|---|-------|---------------|
| 1 | Ensemble anomaly detection | `ad_ensemble_score()` with weighted scoring |
| 2 | Adaptive thresholding via CUSUM | `ad_cusum_update()` with drift parameter |
| 3 | Online statistical profiling | Welford + EMA for streaming data |
| 4 | BPF virtual machine JIT concepts | `pf_bpf_execute()` interpreter for reference |
| 5 | Bayesian alert correlation | `ids_alert_t.correlated` + `correlation_group` fields |

## L9: Research Frontiers

| # | Topic | Status |
|---|-------|--------|
| 1 | Zero-trust architecture for OT | Documented in `security_zone.h` (zone micro-segmentation) |
| 2 | AI-driven threat hunting | Anomaly detector as foundation for ML-based detection |
| 3 | Federated anomaly detection | `ad_engine_t` supports distributed profiling |
| 4 | IT/OT convergence security | Purdue Model + DMZ model addressing convergence |
| 5 | eBPF for industrial protocol inspection | BPF VM in `packet_filter.h` as eBPF precursor |
