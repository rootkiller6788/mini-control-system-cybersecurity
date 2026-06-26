# Knowledge Graph — Network Segmentation, VLAN, and NAT

## L1: Definitions
| Term | Definition | Source | Implemented |
|------|------------|--------|-------------|
| VLAN (IEEE 802.1Q) | Virtual LAN: logical broadcast domain at Layer 2 | IEEE 802.1Q-2022 Sec 9 | vlan_8021q.h/typedef |
| VLAN ID (VID) | 12-bit identifier (1-4094) in 802.1Q tag | IEEE 802.1Q Sec 9.6 | vlan_8021q.h/defines |
| PCP (Priority Code Point) | 3-bit QoS priority in VLAN tag | IEEE 802.1Q Sec 6.5.3 | vlan_pcp_t enum |
| DEI (Drop Eligible Indicator) | 1-bit congestion notification flag | IEEE 802.1Q Sec 6.9.3 | vlan_tci_t struct |
| Access Port | Port carrying traffic for single VLAN, untagged | IEEE 802.1Q Sec 8.6 | PORT_TYPE_ACCESS |
| Trunk Port | Port carrying multiple VLANs with tags | IEEE 802.1Q Sec 8.6 | PORT_TYPE_TRUNK |
| SNAT (Source NAT) | Translates source IP/port of outbound packets | RFC 3022 Sec 2.1 | nat_direction_t |
| DNAT (Destination NAT) | Translates destination IP/port of inbound packets | RFC 3022 Sec 2.2 | nat_direction_t |
| PAT/NAPT | Multiplexes many internal hosts through one external IP | RFC 3022 Sec 5 | NAT_PAT enum |
| Full Cone NAT (EIM) | Any external host can reach internal after mapping | RFC 4787 Sec 4.1 | NAT_MAP_EIM |
| Restricted Cone NAT (ADM) | Only hosts previously contacted can reach back | RFC 4787 Sec 4.2 | NAT_MAP_ADM |
| Port-Restricted Cone (APDM) | Only exact IP:port previously contacted | RFC 4787 Sec 4.3 | NAT_MAP_APDM |
| CIDR Block | Classless Inter-Domain Routing: network/prefix | RFC 4632 Sec 3 | cidr_block_t |
| Purdue Level | ISA-95/IEC 62264 functional hierarchy level | Williams (1994) | purdue_level_t |
| Security Perimeter | Electronic boundary protecting ICS assets | NERC CIP-005-7 | perimeter_zone_t |
| DMZ | Demilitarized Zone: buffer between IT and OT | NIST SP 800-82 Sec 5.2 | PERIMETER_DMZ |
| Data Diode | Unidirectional network gateway for safety | IEC 62443-3-3 | ENFORCE_DATA_DIODE |
| Segmentation Zone | Grouping of assets with common security needs | IEC 62443-3-2 Sec 4.2 | network_segment_t |

## L2: Core Concepts
| Concept | Description | Implementation |
|---------|-------------|----------------|
| VLAN Isolation | Separate broadcast domains at Layer 2 | vlan_are_isolated() |
| Defense in Depth | Multiple independent security controls | perimeter_defense_score() |
| Deny-by-Default | Block all traffic not explicitly allowed | policy->deny_by_default |
| Least Privilege | Minimum access necessary for function | policy_evaluate() first-match-wins |
| Need-to-Know | Data access limited to operational necessity | policy verification |
| East-West Filtering | Traffic control between peers at same level | perimeter->east_west_filtering |
| North-South Filtering | Traffic control between different Purdue levels | perimeter->north_south_filtering |
| NAT Hairpinning | Internal hosts reach each other via external IP | nat_hairpin_translate() |
| VLAN Pruning | Reduce broadcast flooding to needed ports | vlan_bridge_prune() |
| Micro-segmentation | Fine-grained isolation within a zone | policy adjacency matrix |
| Macro-segmentation | Coarse-grained isolation between zones | Purdue VLAN layout |
| Route Summarization | Aggregating multiple subnets into supernet | subnet_supernet() |
| IP Address Hiding | NAT prevents direct exposure of internal addresses | nat_translate_outbound() |
| Broadcast Domain Separation | VLANs limit broadcast traffic scope | vlan_are_isolated() |

## L3: Engineering Structures
| Structure | Description | File |
|-----------|-------------|------|
| 802.1Q Tag (TCI) | 16-bit TCI: PCP[15:13] DEI[12] VID[11:0] | vlan_8021q.h |
| VLAN Port Configuration | PVID, untagged/tagged membership sets | vlan_port_config_t |
| NAT Binding Table | Maps internal 5-tuple to external IP:port | nat_binding_t |
| NAT 5-tuple Flow Key | (src_ip, src_port, dst_ip, dst_port, protocol) | nat_flow_key_t |
| NAT Pool Bitmap | 256-bit bitmap for port allocation | nat_pool_entry_t |
| Policy Rule Chain | Ordered list of allow/deny/inspect rules | policy_rule_t |
| Segmentation Adjacency Matrix | SxS matrix of allowed communications | policy_adjacency_matrix() |
| Topology Graph | Nodes (devices) + edges (links) | ics_topology_t |
| CIDR Block Arithmetic | Network address + prefix length operations | cidr_block_t + functions |
| IP Address (Dotted Decimal) | 32-bit IPv4 in A.B.C.D format | ip_to/from_string() |

## L4: Engineering Standards
| Standard | Description | Implementation |
|----------|-------------|----------------|
| IEEE 802.1Q-2022 | Virtual Bridged LANs | vlan_8021q.c full implementation |
| IEEE 802.1D-2004 | Spanning Tree Protocol (bridge priority) | bridge_priority field |
| RFC 2663 | NAT Terminology and Considerations | nat_type_names[] |
| RFC 3022 | Traditional IP NAT | nat_translate_outbound/inbound |
| RFC 4787 | NAT Behavioral Requirements (UDP) | nat_check_eif/adf/apdf |
| RFC 5382 | NAT Behavioral Requirements (TCP) | TCP timeouts in NAT gateway |
| RFC 1918 | Private Address Allocation | rfc1918 defines in subnet_allocation.h |
| RFC 4632 | Classless Inter-Domain Routing | CIDR operations in subnet_allocation.c |
| RFC 3021 | 31-bit Prefixes (P2P) | subnet_usable_hosts /31=2 |
| IEC 62443-3-2 | ZCR Model | segmentation_policy + topology |
| IEC 62443-3-3 | System Security Requirements | policy_verify_sl_compliance |
| ISA-95 / IEC 62264 | Purdue Model | purdue_level_t + compliance checks |
| NIST SP 800-82 Rev.3 | Guide to ICS Security | All perimeter/compliance checks |
| NERC CIP-005-7 | Electronic Security Perimeter | perimeter_audit_report() |
| CISA CPG 2.V | ICS Security | perimeter_full_consistency_check() |

## L5: Algorithms
| Algorithm | Description | Complexity | Location |
|-----------|-------------|------------|----------|
| BFS Connectivity | Find all reachable nodes | O(V+E) | topology_reachable_nodes() |
| BFS Shortest Path | Minimum hop count | O(V+E) | topology_shortest_path() |
| DFS Attack Path Enumeration | Find all paths untrusted->critical | O(V!/(V-D)!) bounded | topology_enum_attack_paths() |
| Betweenness Centrality | Identify critical intermediate nodes | O(V*(V+E)) | topology_find_critical_nodes() |
| First-Fit Subnet Allocation | Allocate from first available block | O(n) | subnet_allocate_first_fit() |
| Best-Fit Subnet Allocation | Allocate from smallest fitting block | O(n^2) | subnet_allocate_best_fit() |
| Hierarchical Allocation | Top-down Purdue level allocation | O(n) | subnet_allocate_hierarchical() |
| Policy Conflict Detection | Find overlapping rules with different actions | O(r^2) | policy_detect_conflicts() |
| Rule Optimization (Merge) | Combine adjacent rules | O(r^2) | policy_optimize_rules() |
| NAT Port Allocation (Secure) | Randomized port selection from pool | O(k) bounded | nat_pool_allocate_port() |
| NAT Binding Timeout Sweep | Remove expired entries | O(b) | nat_sweep_expired() |
| VLAN Pruning | Remove unnecessary VLAN memberships | O(V*P) | vlan_bridge_prune() |
| CIDR Supernet | Find smallest containing block | O(32) | subnet_supernet() |
| Fragmentation Analysis | Address space fragmentation ratio | O(n) | subnet_fragmentation_ratio() |

## L6: Canonical Problems
| Problem | Description | Implementation |
|---------|-------------|----------------|
| Purdue Model Segmentation | 7-layer VLAN + subnet layout | vlan_bridge_configure_purdue() |
| IT/OT DMZ Configuration | VLAN+NAT+Policy for DMZ boundary | example_vlan_nat_dmz.c |
| Safety System Isolation | Air-gapped safety VLAN + data diode | vlan_8021q safety flags |
| Attack Path Analysis | DFS enumeration of all untrusted->critical paths | topology_enum_attack_paths() |
| NERC CIP-005 Compliance | Electronic Security Perimeter audit | perimeter_audit_report() |
| IEC 62443 SL Gap Analysis | SL-T vs SL-A compliance checking | policy_verify_sl_compliance() |
| Plant-wide IP Addressing | Hierarchical Purdue subnet allocation | example_purdue_segmentation.c |
| Configuration Drift Detection | Cross-mechanism consistency checking | perimeter_full_consistency_check() |

## L7: Industrial Applications
| Application | Technology | Implementation |
|-------------|-----------|----------------|
| Rockwell Stratix Switch | Cisco IOS VLAN configuration | VLAN bridge model compatible |
| Cisco IE Industrial Switch | IEEE 802.1Q + REP ring protocol | bridge_priority + MAC fields |
| Siemens SCALANCE X | PROFINET + VLAN | device_type_t references |
| Palo Alto NGFW (OT) | App-ID for ICS protocols | policy rule protocol matching |
| Honeywell Experion | DCS network architecture | Purdue model topology |
| Tofino / mGuard | Industrial firewall + NAT | NAT gateway with ICS timeouts |

## L8: Advanced Topics
| Topic | Description | Location |
|-------|-------------|----------|
| Zero-trust Micro-segmentation | Every communication explicitly authorized | zero_trust_microsegmentation_spec (Lean) |
| Dynamic VLAN Assignment (802.1X) | RADIUS-based port authentication for VLAN | dynamic_vlan_assignment_spec (Lean) |
| Software-Defined Perimeter | identity-centric boundary | L8 in knowledge-graph |
| NAT Traversal for ICS P2P | STUN/TURN for ICS remote access | hairpinning support |
| Defense-in-Depth Scoring | Quantitative layered defense assessment | perimeter_defense_score() |

## L9: Industry Frontiers
| Topic | Description |
|-------|-------------|
| IT/OT Convergence with 5G | Ultra-reliable low-latency for wireless ICS |
| Cloud-based OT Segmentation | SASE/SSE for distributed control systems |
| Zero-trust Architecture for ICS | NIST SP 800-207 applied to OT |
| AI-driven Network Anomaly Detection | ML-based east-west traffic baselining |
| IEC 62443-4-2 Component Security | Embedded device security requirements |