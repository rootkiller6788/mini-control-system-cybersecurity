/**
 * @file ics_network_topology.h
 * @brief ICS Network Topology Model with Purdue Architecture
 *
 * Models the physical and logical topology of an industrial control
 * system network. Integrates VLAN assignments, NAT boundaries, and
 * firewall perimeters into a unified graph representation.
 *
 * The topology graph has:
 *   - Nodes: Network devices (switches, routers, firewalls, PLCs, HMIs, etc.)
 *   - Edges: Physical or logical links (Ethernet, serial, wireless)
 *   - Subgraphs: Security zones inherited from segmentation policy
 *
 * Key concept (L2): The topology must ensure that any path from an
 * untrusted zone to a critical zone traverses at least one security
 * enforcement point (firewall, NAT, or DMZ).
 *
 * Reference: Purdue Reference Model (Williams, 1994)
 * Reference: IEC 62443-3-2:2020 Annex A (ZCR example architectures)
 * Reference: NIST SP 800-82 Rev.3 Section 5 (ICS Network Architecture)
 *
 * Knowledge Coverage:
 *   L1 (Definitions): Topology node, edge, path, enforcement point,
 *                      trust boundary, perimeter, choke point
 *   L2 (Core Concepts): Layered defense, zone-based topology,
 *                        redundant paths, ring topology
 *   L3 (Structures): Adjacency list/matrix, node attributes, path
 *   L4 (Standards): Purdue Model, IEC 62443 ZCR, ISA-95 hierarchy
 *   L5 (Algorithms): Shortest path, attack path enumeration,
 *                     critical node identification, connectivity audit
 */

#ifndef ICS_NETWORK_TOPOLOGY_H
#define ICS_NETWORK_TOPOLOGY_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "segmentation_policy.h"

/* ============================================================
 * L1: Network Device Types in ICS
 * ============================================================ */
typedef enum {
    DEV_TYPE_SWITCH_L2       = 0,
    DEV_TYPE_SWITCH_L3       = 1,
    DEV_TYPE_ROUTER          = 2,
    DEV_TYPE_FIREWALL        = 3,
    DEV_TYPE_NAT_GATEWAY     = 4,
    DEV_TYPE_PLC             = 5,
    DEV_TYPE_RTU             = 6,
    DEV_TYPE_DCS_CONTROLLER  = 7,
    DEV_TYPE_HMI             = 8,
    DEV_TYPE_SCADA_SERVER    = 9,
    DEV_TYPE_ENG_WORKSTATION = 10,
    DEV_TYPE_HISTORIAN       = 11,
    DEV_TYPE_SIS_CONTROLLER  = 12,
    DEV_TYPE_IED             = 13,
    DEV_TYPE_WIRELESS_AP     = 14,
    DEV_TYPE_REMOTE_ACCESS   = 15,
    DEV_TYPE_DMZ_PROXY       = 16,
    DEV_TYPE_SENSOR_ACTUATOR = 17
} device_type_t;

extern const char* const device_type_names[];

/* ============================================================
 * L1: Trust Level for network nodes
 *
 * Determines the inherent trustworthiness of a device based on its
 * position in the Purdue hierarchy and security controls.
 * ============================================================ */
typedef enum {
    TRUST_UNTRUSTED        = 0,
    TRUST_LOW              = 1,
    TRUST_MEDIUM           = 2,
    TRUST_HIGH             = 3,
    TRUST_CRITICAL         = 4
} trust_level_t;

extern const char* const trust_level_names[];

/* ============================================================
 * L1: Network Link Type
 * ============================================================ */
typedef enum {
    LINK_ETHERNET          = 0,
    LINK_SERIAL_RS232      = 1,
    LINK_SERIAL_RS485      = 2,
    LINK_FIBER_OPTIC       = 3,
    LINK_WIRELESS_WIFI     = 4,
    LINK_WIRELESS_CELLULAR = 5,
    LINK_VPN_TUNNEL        = 6,
    LINK_VIRTUAL           = 7
} link_type_t;

extern const char* const link_type_names[];

/* ============================================================
 * L3: Network Node (Device)
 * ============================================================ */
#define NODE_NAME_MAX    64
#define NODE_IFACE_MAX   8

typedef struct {
    uint32_t        node_id;
    char            name[NODE_NAME_MAX];
    device_type_t   dev_type;
    purdue_level_t  purdue_level;
    trust_level_t   trust;
    uint32_t        ip_address;
    uint32_t        subnet_mask;
    uint8_t         mac_address[6];
    uint16_t        vlans[NODE_IFACE_MAX];
    uint32_t        vlan_count;
    bool            is_enforcement_point;
    bool            is_critical;
    bool            is_redundant;
    uint32_t        segment_id;
    double          compromise_probability;
    double          impact_score;
} topology_node_t;

/* ============================================================
 * L3: Network Link (Edge)
 * ============================================================ */
typedef struct {
    uint32_t        link_id;
    uint32_t        node_a;
    uint32_t        node_b;
    link_type_t     type;
    uint32_t        bandwidth_kbps;
    bool            is_redundant_path;
    bool            is_encrypted;
    uint16_t        vlan_id;
    double          latency_ms;
    double          packet_loss_rate;
} topology_link_t;

/* ============================================================
 * L3: ICS Network Topology Graph
 * ============================================================ */
#define TOPO_MAX_NODES  128
#define TOPO_MAX_LINKS  512

typedef struct {
    char                name[NODE_NAME_MAX];
    topology_node_t     nodes[TOPO_MAX_NODES];
    uint32_t            node_count;
    topology_link_t     links[TOPO_MAX_LINKS];
    uint32_t            link_count;
    /** Adjacency matrix: adj[i][j] = link_id+1 (0 = no link) */
    uint32_t            adjacency[TOPO_MAX_NODES][TOPO_MAX_NODES];
} ics_topology_t;

/* ============================================================
 * L2: Topology Management API
 * ============================================================ */

ics_topology_t* topology_create(const char* name);
void topology_destroy(ics_topology_t** topo);

int topology_add_node(ics_topology_t* topo, const topology_node_t* node);
int topology_add_link(ics_topology_t* topo, uint32_t node_a, uint32_t node_b,
                      link_type_t type, uint32_t bandwidth_kbps);

/**
 * Find a device node by name.
 * @return Node index or -1 if not found.
 */
int topology_find_node(const ics_topology_t* topo, const char* name);

/**
 * Find a node by its device type (first match).
 * @return Node index or -1 if not found.
 */
int topology_find_by_type(const ics_topology_t* topo, device_type_t dev_type);

/**
 * Verify that the topology conforms to the Purdue Model.
 *
 * Checks:
 *   1. No direct links between enterprise (L4/5) and control (L0/L1)
 *   2. All inter-level links pass through proper enforcement points
 *   3. Safety devices are on isolated segments
 *   4. DMZ exists between enterprise and manufacturing zones
 *
 * @param topo ICS topology
 * @param violations_buf Output buffer for violation descriptions
 * @param buf_sz Buffer size
 * @return Number of violations found.
 */
int topology_verify_purdue(const ics_topology_t* topo,
                           char* violations_buf, size_t buf_sz);

/**
 * Enumerate all attack paths from untrusted nodes to critical nodes.
 *
 * An "attack path" is a sequence of links from an untrusted entry point
 * to a critical asset. This function uses depth-first search with
 * cycle detection to find all simple paths.
 *
 * Each path is evaluated for:
 *   - Minimum trust level along the path
 *   - Number of enforcement points traversed
 *   - Path length (hops)
 *
 * @param topo ICS topology
 * @param paths_buf Output buffer for path descriptions
 * @param buf_sz Buffer size
 * @param max_path_len Maximum path length to enumerate
 * @return Number of attack paths found.
 *
 * Complexity: O(V! / (V-D)!) worst case (D = max depth), bounded by max_path_len.
 */
int topology_enum_attack_paths(const ics_topology_t* topo,
                                char* paths_buf, size_t buf_sz,
                                int max_path_len);

/**
 * Identify critical nodes whose removal most increases
 * the network segmentation.
 *
 * Critical nodes are those that:
 *   1. Bridge between Purdue levels (single points of failure)
 *   2. Are sole enforcement points between zones
 *   3. Have high betweenness centrality
 *
 * @param topo ICS topology
 * @param critical_ids Output: critical node IDs in descending order
 * @param max_critical Maximum number to return
 * @return Number of critical nodes identified.
 *
 * Complexity: O(V * (V+E)) using Brandes' betweenness algorithm.
 */
int topology_find_critical_nodes(const ics_topology_t* topo,
                                 uint32_t* critical_ids, int max_critical);

/**
 * Compute reachability: which nodes are reachable from a source node.
 * Uses BFS traversal.
 *
 * @param topo ICS topology
 * @param start_node Starting node index
 * @param reachable Output: bool array of reachable flags
 * @param max_nodes Size of reachable array
 * @return Number of reachable nodes.
 *
 * Complexity: O(V + E)
 */
int topology_reachable_nodes(const ics_topology_t* topo, uint32_t start_node,
                             bool* reachable, int max_nodes);

/**
 * Check if there exists a path between two nodes that bypasses
 * all enforcement points. This would indicate a segmentation gap.
 *
 * @param topo ICS topology
 * @param source Source node index
 * @param target Target node index
 * @return true if an unenforced path exists.
 *
 * Algorithm: Removes all enforcement point nodes from the graph
 *            and checks if source and target are still connected.
 * Complexity: O(V + E)
 */
bool topology_has_unenforced_path(const ics_topology_t* topo,
                                   uint32_t source, uint32_t target);

/**
 * Compute the segmentation quality metric.
 *
 * SQM = (number of enforcement points between levels) /
 *       (number of cross-level links) * 100
 *
 * A score of 100 means every cross-level link has an enforcement point.
 * Below 50 is considered inadequate for ICS.
 *
 * @param topo ICS topology
 * @return SQM score [0, 100]
 */
int topology_segmentation_quality(const ics_topology_t* topo);

/**
 * Find the shortest path in hops between two nodes.
 * Uses BFS for unweighted graphs.
 *
 * @param topo ICS topology
 * @param source Source node index
 * @param target Target node index
 * @return Hop count, or -1 if no path exists.
 */
int topology_shortest_path(const ics_topology_t* topo,
                           uint32_t source, uint32_t target);

/**
 * Export topology in Graphviz DOT format for visualization.
 */
int topology_export_dot(const ics_topology_t* topo, char* buf, size_t bufsz);

/**
 * Print summary of topology to stdout.
 */
void topology_print_summary(const ics_topology_t* topo);

/**
 * Compute the trust boundary map: for each Purdue level, find the
 * minimum trust level of nodes and the enforcement points guarding
 * transitions between levels.
 *
 * @param topo ICS topology
 * @param level_min_trust Output: [8] array indexed by purdue_level_t
 * @param enforcement_score Output: per-level enforcement score
 */
void topology_trust_boundary_map(const ics_topology_t* topo,
                                 trust_level_t* level_min_trust,
                                 double* enforcement_score);

/**
 * Check if VLAN assignments are consistent with the topology.
 *
 * Nodes at the same Purdue level with the same VLAN should be
 * directly connected. Nodes with different VLANs should be
 * separated by a router or L3 switch.
 *
 * @param topo ICS topology
 * @param err_buf Error message buffer
 * @param buf_sz Buffer size
 * @return 0 if consistent, positive error count otherwise.
 */
int topology_verify_vlan_consistency(const ics_topology_t* topo,
                                     char* err_buf, size_t buf_sz);

#endif /* ICS_NETWORK_TOPOLOGY_H */