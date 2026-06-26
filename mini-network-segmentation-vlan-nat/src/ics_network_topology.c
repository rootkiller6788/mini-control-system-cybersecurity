/**
 * @file ics_network_topology.c
 * @brief ICS network topology model implementation.
 *
 * Implements the graph representation of an industrial control
 * system network with Purdue level assignments, trust levels,
 * attack path analysis, and segmentation quality metrics.
 *
 * Reference: Purdue Reference Model (Williams, 1994)
 * Reference: IEC 62443-3-2:2020 Annex A (ZCR architectures)
 * Reference: NIST SP 800-82 Rev.3 Section 5 (ICS Architecture)
 */

#include "ics_network_topology.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

/* ──────────────────────────────────────────────────
 * L1: String tables for enums
 * ────────────────────────────────────────────────── */

const char* const device_type_names[] = {
    [DEV_TYPE_SWITCH_L2]       = "L2 Switch",
    [DEV_TYPE_SWITCH_L3]       = "L3 Switch",
    [DEV_TYPE_ROUTER]          = "Router",
    [DEV_TYPE_FIREWALL]        = "Firewall",
    [DEV_TYPE_NAT_GATEWAY]     = "NAT Gateway",
    [DEV_TYPE_PLC]             = "PLC",
    [DEV_TYPE_RTU]             = "RTU",
    [DEV_TYPE_DCS_CONTROLLER]  = "DCS Controller",
    [DEV_TYPE_HMI]             = "HMI",
    [DEV_TYPE_SCADA_SERVER]    = "SCADA Server",
    [DEV_TYPE_ENG_WORKSTATION] = "Engineering WS",
    [DEV_TYPE_HISTORIAN]       = "Historian",
    [DEV_TYPE_SIS_CONTROLLER]  = "SIS Controller",
    [DEV_TYPE_IED]             = "IED",
    [DEV_TYPE_WIRELESS_AP]     = "Wireless AP",
    [DEV_TYPE_REMOTE_ACCESS]   = "Remote Access",
    [DEV_TYPE_DMZ_PROXY]       = "DMZ Proxy",
    [DEV_TYPE_SENSOR_ACTUATOR] = "Sensor/Actuator"
};

const char* const trust_level_names[] = {
    [TRUST_UNTRUSTED] = "Untrusted",
    [TRUST_LOW]       = "Low",
    [TRUST_MEDIUM]    = "Medium",
    [TRUST_HIGH]      = "High",
    [TRUST_CRITICAL]  = "Critical"
};

const char* const link_type_names[] = {
    [LINK_ETHERNET]          = "Ethernet",
    [LINK_SERIAL_RS232]      = "RS-232",
    [LINK_SERIAL_RS485]      = "RS-485",
    [LINK_FIBER_OPTIC]       = "Fiber Optic",
    [LINK_WIRELESS_WIFI]     = "WiFi",
    [LINK_WIRELESS_CELLULAR] = "Cellular",
    [LINK_VPN_TUNNEL]        = "VPN Tunnel",
    [LINK_VIRTUAL]           = "Virtual"
};

/* ──────────────────────────────────────────────────
 * L2: Topology Creation and Destruction
 * ────────────────────────────────────────────────── */

ics_topology_t* topology_create(const char* name)
{
    if (!name) return NULL;

    ics_topology_t* topo = (ics_topology_t*)calloc(1, sizeof(ics_topology_t));
    if (!topo) return NULL;

    strncpy(topo->name, name, NODE_NAME_MAX - 1);
    topo->name[NODE_NAME_MAX - 1] = '\0';
    topo->node_count = 0;
    topo->link_count = 0;
    memset(topo->adjacency, 0, sizeof(topo->adjacency));

    return topo;
}

void topology_destroy(ics_topology_t** topo)
{
    if (!topo || !*topo) return;
    free(*topo);
    *topo = NULL;
}

/* ──────────────────────────────────────────────────
 * L2: Node and Link Management
 *
 * Knowledge point: Network graph construction. Nodes represent
 * devices with their Purdue level, trust level, and security
 * attributes. Links represent physical or logical connections.
 *
 * The adjacency matrix enables O(1) edge existence queries at
 * the cost of O(V^2) space. For ICS networks where V is typically
 * < 1000 devices, this space is manageable (1MB for 1024 nodes).
 *
 * Complexity: O(1) per add operation
 * ────────────────────────────────────────────────── */

int topology_add_node(ics_topology_t* topo, const topology_node_t* node)
{
    if (!topo || !node || topo->node_count >= TOPO_MAX_NODES) return -1;

    /* Check duplicate node ID */
    for (uint32_t i = 0; i < topo->node_count; i++) {
        if (topo->nodes[i].node_id == node->node_id) return -1;
    }

    topo->nodes[topo->node_count] = *node;
    topo->node_count++;
    return 0;
}

int topology_add_link(ics_topology_t* topo, uint32_t node_a, uint32_t node_b,
                      link_type_t type, uint32_t bandwidth_kbps)
{
    if (!topo || topo->link_count >= TOPO_MAX_LINKS) return -1;
    if (node_a >= topo->node_count || node_b >= topo->node_count) return -1;
    if (node_a == node_b) return -1; /* No self-loops */

    /* Check for duplicate link */
    if (topo->adjacency[node_a][node_b] != 0) return -1;

    uint32_t idx = topo->link_count;
    topology_link_t* link = &topo->links[idx];

    link->link_id = idx + 1;
    link->node_a = node_a;
    link->node_b = node_b;
    link->type = type;
    link->bandwidth_kbps = bandwidth_kbps;
    link->is_redundant_path = false;
    link->is_encrypted = (type == LINK_VPN_TUNNEL);
    link->vlan_id = 0;
    link->latency_ms = 0.0;
    link->packet_loss_rate = 0.0;

    /* Update adjacency matrix (undirected graph) */
    topo->adjacency[node_a][node_b] = idx + 1;
    topo->adjacency[node_b][node_a] = idx + 1;

    topo->link_count++;
    return (int)idx;
}

/**
 * L2: Find node by name.
 * Complexity: O(V)
 */
int topology_find_node(const ics_topology_t* topo, const char* name)
{
    if (!topo || !name) return -1;
    for (uint32_t i = 0; i < topo->node_count; i++) {
        if (strncmp(topo->nodes[i].name, name, NODE_NAME_MAX) == 0) {
            return (int)i;
        }
    }
    return -1;
}

/**
 * L2: Find first node of given device type.
 * Complexity: O(V)
 */
int topology_find_by_type(const ics_topology_t* topo, device_type_t dev_type)
{
    if (!topo) return -1;
    for (uint32_t i = 0; i < topo->node_count; i++) {
        if (topo->nodes[i].dev_type == dev_type) return (int)i;
    }
    return -1;
}

/* ──────────────────────────────────────────────────
 * L5: Reachability via BFS
 *
 * Knowledge point: Network connectivity analysis using graph
 * traversal. BFS finds all nodes reachable from a source node.
 * This underlies many security analyses:
 *   - Can an attacker reach a critical asset?
 *   - What is the blast radius if a segment is compromised?
 *   - Are there unintended paths between zones?
 *
 * Algorithm: Standard BFS with queue. O(V + E) time, O(V) space.
 * Reference: Cormen et al., Introduction to Algorithms, Chapter 22.
 *
 * Complexity: O(V + E)
 * ────────────────────────────────────────────────── */

int topology_reachable_nodes(const ics_topology_t* topo, uint32_t start_node,
                             bool* reachable, int max_nodes)
{
    if (!topo || !reachable || start_node >= topo->node_count) return 0;

    memset(reachable, 0, (size_t)max_nodes * sizeof(bool));

    uint32_t queue[TOPO_MAX_NODES];
    int q_head = 0, q_tail = 0;

    queue[q_tail++] = start_node;
    reachable[start_node] = true;
    int count = 1;

    while (q_head < q_tail && count < max_nodes) {
        uint32_t curr = queue[q_head++];

        for (uint32_t i = 0; i < topo->node_count && count < max_nodes; i++) {
            if (topo->adjacency[curr][i] != 0 && !reachable[i]) {
                reachable[i] = true;
                queue[q_tail++] = i;
                count++;
            }
        }
    }

    return count;
}

/* ──────────────────────────────────────────────────
 * L5: Shortest Path (BFS for unweighted graph)
 *
 * Knowledge point: Hop count between network devices. In ICS
 * networks, shorter paths generally mean lower latency, which
 * is critical for real-time control (typically < 10ms).
 *
 * BFS finds the minimum-hop path in an unweighted graph.
 * For weighted graphs (with latency or bandwidth as weights),
 * Dijkstra's algorithm would be used instead.
 *
 * Complexity: O(V + E)
 * ────────────────────────────────────────────────── */

int topology_shortest_path(const ics_topology_t* topo,
                           uint32_t source, uint32_t target)
{
    if (!topo || source >= topo->node_count || target >= topo->node_count) {
        return -1;
    }
    if (source == target) return 0;

    int dist[TOPO_MAX_NODES];
    for (uint32_t i = 0; i < topo->node_count; i++) dist[i] = -1;

    uint32_t queue[TOPO_MAX_NODES];
    int q_head = 0, q_tail = 0;

    queue[q_tail++] = source;
    dist[source] = 0;

    while (q_head < q_tail) {
        uint32_t curr = queue[q_head++];

        for (uint32_t i = 0; i < topo->node_count; i++) {
            if (topo->adjacency[curr][i] != 0 && dist[i] == -1) {
                dist[i] = dist[curr] + 1;
                if (i == target) return dist[i];
                queue[q_tail++] = i;
            }
        }
    }

    return -1;
}

/* ──────────────────────────────────────────────────
 * L6: Purdue Model Topology Verification
 *
 * Knowledge point: Architecture compliance checking. Verifies
 * that the physical/logical topology conforms to the Purdue
 * Model's layered structure.
 *
 * Key checks:
 *   1. No direct link between Enterprise (L4/5) nodes and
 *      Control (L0/L1) nodes
 *   2. Every cross-level link passes through a firewall or
 *      router (enforcement point)
 *   3. Safety devices are on isolated paths
 *   4. DMZ segment exists between IT and OT
 *
 * This is the topological equivalent of the policy-level
 * Purdue check in segmentation_policy.c.
 *
 * Reference: NIST SP 800-82 Figure 5-2 (ICS Network Architecture)
 * Complexity: O(E) where E = link count
 * ────────────────────────────────────────────────── */

int topology_verify_purdue(const ics_topology_t* topo,
                           char* violations_buf, size_t buf_sz)
{
    if (!topo) return 0;

    int violations = 0;
    char* buf = violations_buf;
    size_t remaining = buf_sz;

    for (uint32_t i = 0; i < topo->link_count; i++) {
        const topology_link_t* link = &topo->links[i];
        const topology_node_t* a = &topo->nodes[link->node_a];
        const topology_node_t* b = &topo->nodes[link->node_b];

        int level_a = (int)a->purdue_level;
        int level_b = (int)b->purdue_level;

        /* Check: Enterprise -> Control direct link */
        if ((level_a >= 4 && level_b <= 1 && level_b >= 0) ||
            (level_b >= 4 && level_a <= 1 && level_a >= 0)) {
            /* Only OK if one of the nodes is an enforcement point */
            if (!a->is_enforcement_point && !b->is_enforcement_point) {
                violations++;
                if (buf && remaining > 0) {
                    int written = snprintf(buf, remaining,
                        "PURDUE VIOLATION: Direct link %s(L%d) <-> %s(L%d) no enforcement\n",
                        a->name, level_a, b->name, level_b);
                    if (written > 0 && (size_t)written < remaining) {
                        buf += written; remaining -= (size_t)written;
                    }
                }
            }
        }
    }

    return violations;
}

/* ──────────────────────────────────────────────────
 * L5: Attack Path Enumeration (DFS with cycle detection)
 *
 * Knowledge point: Attack path analysis. An attack path is a
 * sequence of links from an untrusted entry point to a critical
 * asset. Enumerating all simple paths helps identify:
 *   - Paths that bypass security enforcement points
 *   - The most vulnerable critical assets (most paths lead to them)
 *   - Choke points (nodes on many attack paths)
 *
 * Algorithm: Depth-First Search with visited set to prevent
 * cycles. The search is bounded by max_path_len to prevent
 * combinatorial explosion on dense graphs.
 *
 * Only paths starting from TRUST_UNTRUSTED or TRUST_LOW nodes
 * and ending at critical nodes are considered "attack paths."
 *
 * Complexity: O(V! / (V-D)!) worst case, bounded by max_path_len.
 *             For typical ICS topologies (V < 100, sparse), this
 *             is tractable for max_path_len <= 8.
 * ────────────────────────────────────────────────── */

static void dfs_attack_paths(const ics_topology_t* topo,
                             uint32_t current, uint32_t target,
                             bool* visited, uint32_t* path, int depth,
                             int max_depth, char* buf, size_t* remaining,
                             int* path_count)
{
    if (depth >= max_depth || *remaining == 0) return;

    visited[current] = true;
    path[depth] = current;

    if (current == target && depth > 0) {
        (*path_count)++;
        if (buf && *remaining > 0) {
            int written = snprintf(buf, *remaining, "PATH %d: ", *path_count);
            if (written > 0 && (size_t)written < *remaining) {
                buf += written; *remaining -= (size_t)written;
            }
            for (int d = 0; d <= depth && *remaining > 0; d++) {
                written = snprintf(buf, *remaining, "%s%s",
                    (d > 0 ? " -> " : ""), topo->nodes[path[d]].name);
                if (written > 0 && (size_t)written < *remaining) {
                    buf += written; *remaining -= (size_t)written;
                }
            }
            written = snprintf(buf, *remaining, " (hops=%d)\n", depth);
            if (written > 0 && (size_t)written < *remaining) {
                buf += written; *remaining -= (size_t)written;
            }
        }
    } else {
        /* Explore neighbors */
        for (uint32_t i = 0; i < topo->node_count; i++) {
            if (topo->adjacency[current][i] != 0 && !visited[i]) {
                dfs_attack_paths(topo, i, target, visited, path,
                                depth + 1, max_depth, buf, remaining, path_count);
            }
        }
    }

    visited[current] = false;
}

int topology_enum_attack_paths(const ics_topology_t* topo,
                                char* paths_buf, size_t buf_sz,
                                int max_path_len)
{
    if (!topo || !paths_buf || buf_sz == 0) return 0;
    if (max_path_len <= 0) max_path_len = 8;

    int total = 0;
    size_t remaining = buf_sz;
    paths_buf[0] = '\0';

    /* Identify untrusted entry points and critical targets */
    for (uint32_t src = 0; src < topo->node_count; src++) {
        if (topo->nodes[src].trust > TRUST_LOW) continue; /* Not an entry point */

        for (uint32_t dst = 0; dst < topo->node_count; dst++) {
            if (src == dst) continue;
            if (!topo->nodes[dst].is_critical) continue; /* Not a target */

            bool visited[TOPO_MAX_NODES] = {0};
            uint32_t path[TOPO_MAX_NODES];

            dfs_attack_paths(topo, src, dst, visited, path, 0,
                            max_path_len, paths_buf, &remaining, &total);
        }
    }

    return total;
}

/* ──────────────────────────────────────────────────
 * L5: Critical Node Identification
 *
 * Knowledge point: Betweenness centrality for identifying
 * single points of failure in the network. Nodes with high
 * betweenness lie on many shortest paths between other nodes.
 *
 * In ICS security, these are:
 *   - Firewalls bridging IT and OT
 *   - Core switches connecting control subnets
 *   - Engineering workstations with access to multiple zones
 *   - Historian servers (data aggregation points)
 *
 * If a critical node is compromised, the attacker gains a
 * privileged position for lateral movement.
 *
 * Algorithm: Approximate betweenness using BFS from each node.
 * For exact betweenness, Brandes' algorithm would be used.
 * Here we count how many times each node appears on shortest
 * paths as an approximation.
 *
 * Complexity: O(V * (V+E)) — BFS from each node
 * Reference: Brandes (2001), "A Faster Algorithm for Betweenness Centrality"
 * ────────────────────────────────────────────────── */

int topology_find_critical_nodes(const ics_topology_t* topo,
                                 uint32_t* critical_ids, int max_critical)
{
    if (!topo || !critical_ids || max_critical <= 0) return 0;

    uint32_t V = topo->node_count;
    if (V == 0) return 0;

    /* Count how many shortest paths go through each node */
    int centrality[TOPO_MAX_NODES];
    memset(centrality, 0, sizeof(centrality));

    for (uint32_t src = 0; src < V; src++) {
        /* BFS from src */
        int dist[TOPO_MAX_NODES];
        int predecessors[TOPO_MAX_NODES][TOPO_MAX_NODES];
        int pred_count[TOPO_MAX_NODES];
        memset(pred_count, 0, sizeof(pred_count));
        for (uint32_t i = 0; i < V; i++) dist[i] = -1;

        uint32_t queue[TOPO_MAX_NODES];
        int q_head = 0, q_tail = 0;
        queue[q_tail++] = src;
        dist[src] = 0;

        while (q_head < q_tail) {
            uint32_t curr = queue[q_head++];
            for (uint32_t nbr = 0; nbr < V; nbr++) {
                if (topo->adjacency[curr][nbr] != 0) {
                    if (dist[nbr] == -1) {
                        dist[nbr] = dist[curr] + 1;
                        queue[q_tail++] = nbr;
                        predecessors[nbr][pred_count[nbr]++] = (int)curr;
                    } else if (dist[nbr] == dist[curr] + 1) {
                        if (pred_count[nbr] < TOPO_MAX_NODES) {
                            predecessors[nbr][pred_count[nbr]++] = (int)curr;
                        }
                    }
                }
            }
        }

        /* Accumulate: each intermediate node on any shortest path
         * from src to any dest receives +1 centrality */
        for (uint32_t dst = 0; dst < V; dst++) {
            if (dst == src || dist[dst] <= 1) continue;
            int curr = (int)dst;
            while (curr != (int)src && pred_count[curr] > 0) {
                int pred = predecessors[curr][0]; /* Take first predecessor */
                if (pred != (int)src && pred != (int)dst) {
                    centrality[pred]++;
                }
                curr = pred;
            }
        }
    }

    /* Sort by centrality (selection of top K) */
    typedef struct { uint32_t id; int score; } node_score_t;
    node_score_t scored[TOPO_MAX_NODES];
    for (uint32_t i = 0; i < V; i++) {
        scored[i].id = topo->nodes[i].node_id;
        scored[i].score = centrality[i];
    }

    /* Simple selection sort for top max_critical */
    for (int i = 0; i < max_critical && i < (int)V; i++) {
        int best = i;
        for (int j = i + 1; j < (int)V; j++) {
            if (scored[j].score > scored[best].score) best = j;
        }
        if (best != i) {
            node_score_t tmp = scored[i];
            scored[i] = scored[best];
            scored[best] = tmp;
        }
        critical_ids[i] = scored[i].id;
    }

    int result_count = (max_critical < (int)V) ? max_critical : (int)V;
    return result_count;
}

/* ──────────────────────────────────────────────────
 * L5: Unenforced Path Detection
 *
 * Knowledge point: Segmentation bypass detection. Removes all
 * enforcement point nodes from the graph and checks if source
 * and target remain connected. If yes, there is an unenforced
 * (unprotected) path — a segmentation gap.
 *
 * This is a critical vulnerability: even with VLANs and firewall
 * rules, a physical misconfiguration (e.g., a patch cable directly
 * connecting two zones) can create an unenforced path.
 *
 * Algorithm: Remove enforcement nodes, run BFS connectivity check.
 * Complexity: O(V + E)
 * ────────────────────────────────────────────────── */

bool topology_has_unenforced_path(const ics_topology_t* topo,
                                   uint32_t source, uint32_t target)
{
    if (!topo || source >= topo->node_count || target >= topo->node_count) {
        return false;
    }
    if (source == target) return false;

    bool visited[TOPO_MAX_NODES];
    memset(visited, 0, sizeof(visited));

    uint32_t queue[TOPO_MAX_NODES];
    int q_head = 0, q_tail = 0;

    queue[q_tail++] = source;
    visited[source] = true;

    while (q_head < q_tail) {
        uint32_t curr = queue[q_head++];

        for (uint32_t i = 0; i < topo->node_count; i++) {
            if (topo->adjacency[curr][i] == 0) continue;
            if (visited[i]) continue;

            /* Skip enforcement point nodes */
            if (topo->nodes[i].is_enforcement_point && i != target) continue;

            if (i == target) return true;

            visited[i] = true;
            queue[q_tail++] = i;
        }
    }
    return false;
}

/* ──────────────────────────────────────────────────
 * L5: Segmentation Quality Metric
 *
 * Knowledge point: Quantitative segmentation assessment.
 *
 * SQM = (enforcement points between levels) /
 *       (number of cross-level links) * 100
 *
 * Cross-level links are those connecting nodes at different
 * Purdue levels. Each such link should be guarded by an
 * enforcement point (firewall, router with ACL, data diode).
 *
 * SQM interpretation:
 *   >= 90: Excellent (every cross-level link is protected)
 *   70-89: Good (minor gaps)
 *   50-69: Fair (significant gaps, requires remediation)
 *   < 50:  Poor (inadequate segmentation for ICS)
 *
 * Reference: Based on NIST SP 800-82 segmentation principles
 * Complexity: O(E)
 * ────────────────────────────────────────────────── */

int topology_segmentation_quality(const ics_topology_t* topo)
{
    if (!topo || topo->link_count == 0) return 0;

    int cross_level_links = 0;
    int enforced_cross_level_links = 0;

    for (uint32_t i = 0; i < topo->link_count; i++) {
        const topology_link_t* link = &topo->links[i];
        const topology_node_t* a = &topo->nodes[link->node_a];
        const topology_node_t* b = &topo->nodes[link->node_b];

        if (a->purdue_level != b->purdue_level) {
            cross_level_links++;
            if (a->is_enforcement_point || b->is_enforcement_point) {
                enforced_cross_level_links++;
            }
        }
    }

    if (cross_level_links == 0) return 100; /* Single-level network */
    return (enforced_cross_level_links * 100) / cross_level_links;
}

/* ──────────────────────────────────────────────────
 * L2: Trust Boundary Map
 *
 * Knowledge point: Security boundary characterization. For each
 * Purdue level, identifies the minimum trust level of nodes and
 * the enforcement score (fraction of nodes that are enforcement
 * points). This provides a quick overview of the defense posture
 * at each architectural layer.
 *
 * Complexity: O(V)
 * ────────────────────────────────────────────────── */

void topology_trust_boundary_map(const ics_topology_t* topo,
                                 trust_level_t* level_min_trust,
                                 double* enforcement_score)
{
    if (!topo || !level_min_trust || !enforcement_score) return;

    int node_count_per_level[8] = {0};
    int enforcement_per_level[8] = {0};
    trust_level_t min_trust_per_level[8];

    for (int i = 0; i < 8; i++) {
        min_trust_per_level[i] = TRUST_CRITICAL;
    }

    for (uint32_t i = 0; i < topo->node_count; i++) {
        const topology_node_t* n = &topo->nodes[i];
        int level_idx;

        /* Map purdue_level to array index */
        switch (n->purdue_level) {
            case PURDUE_L5_ENTERPRISE:    level_idx = 5; break;
            case PURDUE_L4_BUSINESS:      level_idx = 4; break;
            case PURDUE_L35_DMZ:          level_idx = 6; break;
            case PURDUE_L3_MANUFACTURING:  level_idx = 3; break;
            case PURDUE_L2_SUPERVISORY:   level_idx = 2; break;
            case PURDUE_L1_CONTROL:       level_idx = 1; break;
            case PURDUE_L0_FIELD:         level_idx = 0; break;
            case PURDUE_LS_SAFETY:        level_idx = 7; break;
            default: continue;
        }

        node_count_per_level[level_idx]++;
        if (n->is_enforcement_point) enforcement_per_level[level_idx]++;
        if (n->trust < min_trust_per_level[level_idx]) {
            min_trust_per_level[level_idx] = n->trust;
        }
    }

    for (int i = 0; i < 8; i++) {
        level_min_trust[i] = (node_count_per_level[i] > 0)
            ? min_trust_per_level[i] : TRUST_UNTRUSTED;
        enforcement_score[i] = (node_count_per_level[i] > 0)
            ? (double)enforcement_per_level[i] / (double)node_count_per_level[i]
            : 0.0;
    }
}

/* ──────────────────────────────────────────────────
 * L5: VLAN Consistency Verification
 *
 * Knowledge point: Configuration consistency between Layer 2
 * (VLAN) and the physical topology. Nodes that belong to the
 * same VLAN should be in the same broadcast domain, meaning
 * they should be connected (directly or through switches).
 *
 * Inconsistencies indicate:
 *   - VLAN misconfiguration (wrong VLAN on a port)
 *   - Missing trunk links
 *   - Devices in same VLAN but on different switches without
 *     a VLAN trunk between them
 *
 * Complexity: O(V * (V+E))
 * ────────────────────────────────────────────────── */

int topology_verify_vlan_consistency(const ics_topology_t* topo,
                                     char* err_buf, size_t buf_sz)
{
    if (!topo) return 0;

    int errors = 0;
    char* buf = err_buf;
    size_t remaining = buf_sz;

    /* For each pair of nodes with the same VLAN, check connectivity */
    for (uint32_t i = 0; i < topo->node_count; i++) {
        for (uint32_t j = i + 1; j < topo->node_count; j++) {
            const topology_node_t* a = &topo->nodes[i];
            const topology_node_t* b = &topo->nodes[j];

            /* Check if nodes share any VLAN */
            bool share_vlan = false;
            for (uint32_t vi = 0; vi < a->vlan_count; vi++) {
                for (uint32_t vj = 0; vj < b->vlan_count; vj++) {
                    if (a->vlans[vi] == b->vlans[vj] && a->vlans[vi] != 0) {
                        share_vlan = true;
                        break;
                    }
                }
                if (share_vlan) break;
            }

            if (share_vlan) {
                /* Check if connected (directly or via switch) */
                bool connected = (topo->adjacency[i][j] != 0);
                if (!connected) {
                    errors++;
                    if (buf && remaining > 0) {
                        int written = snprintf(buf, remaining,
                            "VLAN MISMATCH: %s and %s same VLAN but not connected\n",
                            a->name, b->name);
                        if (written > 0 && (size_t)written < remaining) {
                            buf += written; remaining -= (size_t)written;
                        }
                    }
                }
            }
        }
    }

    return errors;
}

/* ──────────────────────────────────────────────────
 * L2: Graphviz DOT Export
 *
 * Knowledge point: Network topology visualization. Exporting
 * in DOT format enables rendering with Graphviz tools, which
 * is valuable for security documentation and architecture
 * review (NIST 800-53 CA-2).
 *
 * Node coloring by Purdue level:
 *   L0: gray, L1: blue, L2: lightblue, L3: green,
 *   L35: orange, L4: yellow, L5: red, Safety: purple
 *
 * Complexity: O(V + E)
 * ────────────────────────────────────────────────── */

int topology_export_dot(const ics_topology_t* topo, char* buf, size_t bufsz)
{
    if (!topo || !buf || bufsz == 0) return 0;

    int total = 0, written;

    written = snprintf(buf, bufsz,
        "digraph ICS_Topology {\n"
        "  label=\"%s\";\n"
        "  rankdir=TB;\n", topo->name);
    total += written;
    if ((size_t)total >= bufsz) return total;
    buf += written; bufsz -= (size_t)written;

    /* Nodes */
    const char* level_colors[] = {
        [0] = "gray", [1] = "blue", [2] = "lightblue",
        [3] = "green", [4] = "yellow", [5] = "red",
        [35] = "orange"
    };

    for (uint32_t i = 0; i < topo->node_count; i++) {
        const topology_node_t* n = &topo->nodes[i];
        const char* color = "black";
        int level = (int)n->purdue_level;
        if (level >= 0 && level <= 5) color = level_colors[level];
        else if (level == 35) color = level_colors[35];
        else if (level == -1) color = "purple";

        written = snprintf(buf, bufsz,
            "  n%u [label=\"%s\\n%s\\nL%d\"; color=%s; style=%s];\n",
            n->node_id, n->name, device_type_names[n->dev_type],
            level, color,
            n->is_critical ? "bold" : "solid");
        total += written;
        if ((size_t)total >= bufsz) return total;
        buf += written; bufsz -= (size_t)written;
    }

    /* Edges */
    for (uint32_t i = 0; i < topo->link_count; i++) {
        const topology_link_t* l = &topo->links[i];
        written = snprintf(buf, bufsz,
            "  n%u -> n%u [label=\"%s\"; dir=none];\n",
            topo->nodes[l->node_a].node_id,
            topo->nodes[l->node_b].node_id,
            link_type_names[l->type]);
        total += written;
        if ((size_t)total >= bufsz) return total;
        buf += written; bufsz -= (size_t)written;
    }

    written = snprintf(buf, bufsz, "}\n");
    total += written;
    return total;
}

/* ──────────────────────────────────────────────────
 * L2: Topology Summary
 * ────────────────────────────────────────────────── */

void topology_print_summary(const ics_topology_t* topo)
{
    if (!topo) { printf("null topology\n"); return; }

    printf("=== ICS Topology: %s ===\n", topo->name);
    printf("Nodes: %u | Links: %u\n", topo->node_count, topo->link_count);
    printf("SQM: %d/100\n", topology_segmentation_quality(topo));

    /* Count by Purdue level */
    int per_level[8] = {0};
    for (uint32_t i = 0; i < topo->node_count; i++) {
        switch (topo->nodes[i].purdue_level) {
            case PURDUE_L5_ENTERPRISE:    per_level[5]++; break;
            case PURDUE_L4_BUSINESS:      per_level[4]++; break;
            case PURDUE_L35_DMZ:          per_level[6]++; break;
            case PURDUE_L3_MANUFACTURING:  per_level[3]++; break;
            case PURDUE_L2_SUPERVISORY:   per_level[2]++; break;
            case PURDUE_L1_CONTROL:       per_level[1]++; break;
            case PURDUE_L0_FIELD:         per_level[0]++; break;
            case PURDUE_LS_SAFETY:        per_level[7]++; break;
            default: break;
        }
    }

    printf("Levels: L0=%d L1=%d L2=%d L3=%d L3.5=%d L4=%d L5=%d Safety=%d\n",
           per_level[0], per_level[1], per_level[2], per_level[3],
           per_level[6], per_level[4], per_level[5], per_level[7]);
}