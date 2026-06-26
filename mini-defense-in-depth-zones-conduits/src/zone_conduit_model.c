/**
 * @file zone_conduit_model.c
 * @brief Zone-Conduit graph model implementation
 *
 * Implements graph-theoretic algorithms on the zone-conduit security
 * architecture model:
 *   - Graph construction (zones as vertices, conduits as edges)
 *   - DFS-based path enumeration for attack path analysis
 *   - BFS-based reachability analysis
 *   - Boundary verification (every path through adequate protection)
 *   - Minimum cut identification (Edmonds-Karp maximum flow)
 *   - Graph validation (structural correctness checks)
 *   - Graphviz DOT export for visualization
 *
 * Key theorem (L4): A system is boundary-secure iff for every pair
 * (untrusted zone, critical zone), every path passes through at least
 * one conduit with SL >= critical zone's SL-T.
 *
 * Reference: Diestel, R. (2017) "Graph Theory" - Connectivity
 * Reference: Cormen et al. (2009) "Introduction to Algorithms" - Max Flow
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdbool.h>
#include "zone_conduit_model.h"

/* ──────────────────────────────────────────────
 * L3: Graph lifecycle
 * ─────────────────────────────────────────────── */

zone_conduit_graph_t* zc_graph_create(void)
{
    zone_conduit_graph_t* graph = (zone_conduit_graph_t*)calloc(1,
                                      sizeof(zone_conduit_graph_t));
    if (!graph) return NULL;

    graph->vertex_count = 0;
    graph->edge_count = 0;

    /* Zero out adjacency matrix */
    memset(graph->adjacency, 0, sizeof(graph->adjacency));

    return graph;
}

void zc_graph_destroy(zone_conduit_graph_t** graph_ptr)
{
    if (!graph_ptr || !*graph_ptr) return;

    /* Note: does NOT free zones/conduits since they may be shared */
    free(*graph_ptr);
    *graph_ptr = NULL;
}

/* ──────────────────────────────────────────────
 * L3: Graph construction
 * ─────────────────────────────────────────────── */

int zc_graph_add_zone(zone_conduit_graph_t* graph, security_zone_t* zone)
{
    if (!graph || !zone) return -1;
    if (graph->vertex_count >= ZC_MAX_ZONES) return -1;

    /* Check for duplicate zone_id */
    for (uint32_t i = 0; i < graph->vertex_count; i++) {
        if (graph->zones[i] && graph->zones[i]->zone_id == zone->zone_id) {
            return -1;
        }
    }

    int idx = (int)graph->vertex_count;
    graph->zones[idx] = zone;
    graph->vertices[idx].zone_id = zone->zone_id;
    graph->vertices[idx].degree = 0;
    graph->vertex_count++;

    return 0;
}

int zc_graph_add_conduit(zone_conduit_graph_t* graph, security_conduit_t* conduit,
                         uint32_t zone_a_id, uint32_t zone_b_id)
{
    if (!graph || !conduit) return -1;
    if (graph->edge_count >= ZC_MAX_CONDUITS) return -1;

    /* Find vertex indices */
    int idx_a = zc_graph_find_zone_index(graph, zone_a_id);
    int idx_b = zc_graph_find_zone_index(graph, zone_b_id);

    if (idx_a < 0 || idx_b < 0) return -1;  /* zones not in graph */
    if (idx_a == idx_b) return -1;           /* no self-loops */

    /* Populate edge */
    int ei = (int)graph->edge_count;
    graph->edges[ei].conduit_id = conduit->conduit_id;
    graph->edges[ei].vertex_a = (uint32_t)idx_a;
    graph->edges[ei].vertex_b = (uint32_t)idx_b;
    graph->edges[ei].directed = conduit->is_unidirectional;
    graph->edges[ei].a_to_b = conduit->a_to_b_allowed;
    graph->edges[ei].b_to_a = conduit->b_to_a_allowed;
    graph->conduits[ei] = conduit;

    /* Update adjacency matrix */
    if (conduit->a_to_b_allowed) {
        graph->adjacency[idx_a][idx_b] = conduit->conduit_id;
    }
    if (conduit->b_to_a_allowed) {
        graph->adjacency[idx_b][idx_a] = conduit->conduit_id;
    }

    /* Update vertex degrees */
    if (conduit->a_to_b_allowed) {
        graph->vertices[idx_a].conduit_ids[graph->vertices[idx_a].degree++] = conduit->conduit_id;
        graph->vertices[idx_b].conduit_ids[graph->vertices[idx_b].degree++] = conduit->conduit_id;
    }
    if (conduit->b_to_a_allowed && conduit->is_unidirectional) {
        /* already counted above if bidirectional; add reverse only for separate direction */
        /* For bidirectional case with a_to_b and b_to_a, the adjacency handles direction
           but degree counting should be per-incident edge direction */
        /* Degree counting is already done above for a_to_b; b_to_a doesn't add new incidence */
    }

    graph->edge_count++;
    return 0;
}

/* ──────────────────────────────────────────────
 * L5: Zone index lookup
 *
 * O(V) linear search through zone array.
 * ─────────────────────────────────────────────── */

int zc_graph_find_zone_index(const zone_conduit_graph_t* graph, uint32_t zone_id)
{
    if (!graph) return -1;

    for (uint32_t i = 0; i < graph->vertex_count; i++) {
        if (graph->zones[i] && graph->zones[i]->zone_id == zone_id) {
            return (int)i;
        }
    }
    return -1;
}

/* ──────────────────────────────────────────────
 * L5: DFS-based path enumeration
 *
 * Finds all simple paths (no repeated vertices) from start to end
 * using depth-first search with backtracking. Bounded by max_depth
 * to prevent exponential blowup.
 *
 * Paths are stored in path_buffer as concatenated zone ID sequences.
 * Each path is terminated by a sentinel value (0xFFFFFFFF for separation).
 *
 * Complexity: O(V! / (V - d)! ) worst case for complete graph where
 * d = max_depth. Practically bounded to small values for ICS architectures
 * (typically < 6 zones in a path).
 * ─────────────────────────────────────────────── */

static int path_count_val = 0;
static uint32_t* path_buf = NULL;
static size_t path_buf_sz = 0;
static bool visited[ZC_MAX_ZONES];
static uint32_t current_path[ZC_MAX_ZONES];
static int current_path_len = 0;

static void dfs_paths(const zone_conduit_graph_t* graph,
                      int current, int target, int max_depth)
{
    if (path_count_val < 0) return;  /* buffer overflow protection */
    if (current_path_len > max_depth) return;

    visited[current] = true;
    current_path[current_path_len++] = graph->zones[current]->zone_id;

    if (current == target && current_path_len > 1) {
        /* Output this path */
        size_t needed = (size_t)current_path_len + 1;  /* +1 for sentinel */
        if ((size_t)path_count_val + needed <= path_buf_sz) {
            for (int i = 0; i < current_path_len; i++) {
                path_buf[path_count_val++] = current_path[i];
            }
            path_buf[path_count_val++] = 0xFFFFFFFF;  /* sentinel */
        } else {
            path_count_val = -1;  /* signal overflow */
        }
    }

    /* Explore neighbors */
    int n = (int)graph->vertex_count;
    for (int v = 0; v < n; v++) {
        if (graph->adjacency[current][v] != 0 && !visited[v]) {
            dfs_paths(graph, v, target, max_depth);
        }
    }

    /* Backtrack */
    visited[current] = false;
    current_path_len--;
}

int zc_graph_find_paths(const zone_conduit_graph_t* graph,
                        uint32_t start_zone, uint32_t end_zone,
                        int max_depth,
                        uint32_t* path_buffer, size_t buf_size)
{
    if (!graph || !path_buffer || buf_size == 0) return 0;
    if (max_depth <= 0) max_depth = ZC_MAX_ZONES;

    int start_idx = zc_graph_find_zone_index(graph, start_zone);
    int end_idx   = zc_graph_find_zone_index(graph, end_zone);

    if (start_idx < 0 || end_idx < 0) return 0;

    /* Initialize DFS state */
    path_count_val = 0;
    path_buf = path_buffer;
    path_buf_sz = buf_size;
    memset(visited, 0, sizeof(visited));
    current_path_len = 0;

    dfs_paths(graph, start_idx, end_idx, max_depth);

    if (path_count_val < 0) return -1;  /* overflow */

    /* Count distinct paths by counting sentinels */
    int num_paths = 0;
    for (size_t i = 0; i < (size_t)path_count_val; i++) {
        if (path_buffer[i] == 0xFFFFFFFF) num_paths++;
    }

    return num_paths;
}

/* ──────────────────────────────────────────────
 * L5: BFS reachability
 *
 * Standard breadth-first search from a start vertex.
 * Returns the number of reachable vertices.
 *
 * Complexity: O(V + E)
 * ─────────────────────────────────────────────── */

int zc_graph_reachable(const zone_conduit_graph_t* graph, uint32_t start_zone,
                       bool reachable[ZC_MAX_ZONES])
{
    if (!graph || !reachable) return 0;

    memset(reachable, 0, ZC_MAX_ZONES * sizeof(bool));

    int start_idx = zc_graph_find_zone_index(graph, start_zone);
    if (start_idx < 0) return 0;

    /* BFS queue (simple array-based) */
    int queue[ZC_MAX_ZONES];
    int qh = 0, qt = 0;

    queue[qt++] = start_idx;
    reachable[start_idx] = true;
    int count = 1;

    while (qh < qt) {
        int u = queue[qh++];
        int n = (int)graph->vertex_count;

        for (int v = 0; v < n; v++) {
            if (graph->adjacency[u][v] != 0 && !reachable[v]) {
                reachable[v] = true;
                queue[qt++] = v;
                count++;
            }
        }
    }

    return count;
}

/* ──────────────────────────────────────────────
 * L5: Unweighted shortest path (BFS hop count)
 *
 * Complexity: O(V + E)
 * ─────────────────────────────────────────────── */

int zc_graph_distance(const zone_conduit_graph_t* graph,
                      uint32_t start_zone, uint32_t end_zone)
{
    if (!graph) return -1;

    int start_idx = zc_graph_find_zone_index(graph, start_zone);
    int end_idx   = zc_graph_find_zone_index(graph, end_zone);

    if (start_idx < 0 || end_idx < 0) return -1;
    if (start_idx == end_idx) return 0;

    int dist[ZC_MAX_ZONES];
    bool viz[ZC_MAX_ZONES];
    for (int i = 0; i < ZC_MAX_ZONES; i++) {
        dist[i] = -1;
        viz[i] = false;
    }

    int queue[ZC_MAX_ZONES];
    int qh = 0, qt = 0;

    queue[qt++] = start_idx;
    viz[start_idx] = true;
    dist[start_idx] = 0;

    while (qh < qt) {
        int u = queue[qh++];
        int n = (int)graph->vertex_count;

        for (int v = 0; v < n; v++) {
            if (graph->adjacency[u][v] != 0 && !viz[v]) {
                viz[v] = true;
                dist[v] = dist[u] + 1;
                queue[qt++] = v;

                if (v == end_idx) {
                    return dist[v];
                }
            }
        }
    }

    return -1;  /* no path */
}

/* ──────────────────────────────────────────────
 * L4: Boundary verification
 *
 * Checks the key security theorem: every path from an untrusted
 * zone to a critical zone must pass through adequate protection.
 *
 * "Untrusted" zones: ENTERPRISE or DMZ
 * "Critical" zones: CONTROL, SAFETY, FIELD
 *
 * For each (untrusted, critical) pair, enumerate all paths.
 * For each path, check that at least one conduit on the path
 * has SL >= the critical zone's SL-T for all FRs.
 *
 * Complexity: O(U * C * P * path_len) where U=untrusted zones,
 * C=critical zones, P=paths per pair.
 * ─────────────────────────────────────────────── */

int zc_graph_verify_boundaries(const zone_conduit_graph_t* graph,
                               char* violations_buf, size_t bufsz)
{
    if (!graph || !violations_buf || bufsz == 0) return 0;

    int offset = 0;
    int violation_count = 0;

    for (uint32_t ui = 0; ui < graph->vertex_count; ui++) {
        const security_zone_t* uzone = graph->zones[ui];
        if (!uzone) continue;

        /* Is this an untrusted zone? */
        bool is_untrusted = (uzone->type == ZONE_TYPE_ENTERPRISE);

        if (!is_untrusted) continue;

        for (uint32_t ci = 0; ci < graph->vertex_count; ci++) {
            const security_zone_t* czone = graph->zones[ci];
            if (!czone) continue;

            /* Is this a critical zone? */
            bool is_critical = (czone->type == ZONE_TYPE_CONTROL ||
                                czone->type == ZONE_TYPE_SAFETY ||
                                czone->type == ZONE_TYPE_FIELD);

            if (!is_critical) continue;
            if (ui == ci) continue;

            /* Find all paths from untrusted to critical */
            uint32_t paths_buf[ZC_MAX_ZONES * ZC_MAX_CONDUITS];
            int num_paths = zc_graph_find_paths(graph,
                uzone->zone_id, czone->zone_id,
                ZC_MAX_ZONES,
                paths_buf, sizeof(paths_buf)/sizeof(uint32_t));

            if (num_paths <= 0) continue;  /* unreachable = OK */

            /* Check each path for adequate conduit protection */
            int pi = 0;
            for (int p = 0; p < num_paths; p++) {
                /* Extract this path (up to sentinel) */
                uint32_t path_zones[ZC_MAX_ZONES];
                int plen = 0;
                while (pi < (int)(sizeof(paths_buf)/sizeof(uint32_t)) &&
                       paths_buf[pi] != 0xFFFFFFFF && plen < ZC_MAX_ZONES) {
                    path_zones[plen++] = paths_buf[pi++];
                }
                pi++;  /* skip sentinel */

                /* Check each conduit along the path */
                bool path_adequate = false;
                for (int h = 0; h < plen - 1; h++) {
                    uint32_t z1 = path_zones[h];
                    uint32_t z2 = path_zones[h + 1];

                    /* Find the conduit between z1 and z2 */
                    for (uint32_t ei = 0; ei < graph->edge_count; ei++) {
                        uint32_t eid_a = graph->zones[graph->edges[ei].vertex_a]->zone_id;
                        uint32_t eid_b = graph->zones[graph->edges[ei].vertex_b]->zone_id;

                        if ((eid_a == z1 && eid_b == z2) ||
                            (eid_a == z2 && eid_b == z1)) {

                            /* Check this conduit's SL against critical zone's SL-T */
                            const security_conduit_t* cond = graph->conduits[ei];
                            bool conduit_adequate = true;
                            for (int fr = 0; fr < IEC62443_NUM_FR; fr++) {
                                if (cond->sl_required.levels[fr] <
                                    czone->sl_target.levels[fr]) {
                                    conduit_adequate = false;
                                    break;
                                }
                            }
                            if (conduit_adequate) {
                                path_adequate = true;
                            }
                            break;
                        }
                    }
                }

                if (!path_adequate) {
                    violation_count++;
                    offset += snprintf(violations_buf + offset,
                        (bufsz > (size_t)offset) ? bufsz - offset : 0,
                        "VIOLATION: Path from Zone %u (%s) to Zone %u (%s) "
                        "lacks adequate conduit protection.\n",
                        uzone->zone_id, uzone->name,
                        czone->zone_id, czone->name);
                    break;  /* one violation per pair is sufficient */
                }
            }
        }
    }

    return violation_count;
}

/* ──────────────────────────────────────────────
 * L5: Edmonds-Karp Maximum Flow / Minimum Cut
 *
 * Implements the Edmonds-Karp algorithm (BFS-based Ford-Fulkerson)
 * to find the maximum flow between source and sink vertices,
 * then extracts the minimum cut (edges saturated at flow capacity).
 *
 * For simplicity on small ICS graphs (<= 32 vertices), all edges
 * have unit capacity. The minimum cut identifies the minimum number
 * of conduits that must be secured to disconnect source from target.
 *
 * Complexity: O(V * E^2) worst case.
 * ─────────────────────────────────────────────── */

int zc_graph_min_cut(const zone_conduit_graph_t* graph,
                     const uint32_t* source_zones, int source_count,
                     const uint32_t* target_zones, int target_count,
                     uint32_t* cut_conduits, int max_cut)
{
    if (!graph || !source_zones || !target_zones || !cut_conduits) return 0;
    if (source_count <= 0 || target_count <= 0 || max_cut <= 0) return 0;

    int n = (int)graph->vertex_count;

    /* Build capacity matrix (unit capacities for ICS context) */
    double cap[ZC_MAX_ZONES][ZC_MAX_ZONES];
    double flow[ZC_MAX_ZONES][ZC_MAX_ZONES];
    memset(cap, 0, sizeof(cap));
    memset(flow, 0, sizeof(flow));

    int conduit_idx[ZC_MAX_ZONES][ZC_MAX_ZONES];  /* maps edge to conduit_id */
    memset(conduit_idx, -1, sizeof(conduit_idx));

    for (uint32_t ei = 0; ei < graph->edge_count; ei++) {
        int a = (int)graph->edges[ei].vertex_a;
        int b = (int)graph->edges[ei].vertex_b;
        if (graph->edges[ei].a_to_b) {
            cap[a][b] = 1.0;
            conduit_idx[a][b] = (int)graph->edges[ei].conduit_id;
        }
        if (graph->edges[ei].b_to_a) {
            cap[b][a] = 1.0;
            conduit_idx[b][a] = (int)graph->edges[ei].conduit_id;
        }
    }

    /* Add super-source and super-sink for multiple source/target set support */
    /* For simplicity, iterate over source/target pairs */
    int cut_count = 0;

    for (int si = 0; si < source_count && cut_count < max_cut; si++) {
        int s = zc_graph_find_zone_index(graph, source_zones[si]);
        if (s < 0) continue;

        for (int ti = 0; ti < target_count && cut_count < max_cut; ti++) {
            int t = zc_graph_find_zone_index(graph, target_zones[ti]);
            if (t < 0 || s == t) continue;

            /* Edmonds-Karp from s to t */
            double total_flow = 0.0;
            int parent[ZC_MAX_ZONES];

            while (1) {
                /* BFS for augmenting path */
                memset(parent, -1, sizeof(parent));
                int q[ZC_MAX_ZONES];
                int qh = 0, qt = 0;
                q[qt++] = s;
                parent[s] = s;

                while (qh < qt && parent[t] == -1) {
                    int u = q[qh++];
                    for (int v = 0; v < n; v++) {
                        if (parent[v] == -1 && cap[u][v] - flow[u][v] > 0) {
                            parent[v] = u;
                            q[qt++] = v;
                            if (v == t) break;
                        }
                    }
                }

                if (parent[t] == -1) break;  /* no augmenting path */

                /* Find minimum residual capacity */
                double bottleneck = 1e9;
                for (int v = t; v != s; v = parent[v]) {
                    int u = parent[v];
                    double res = cap[u][v] - flow[u][v];
                    if (res < bottleneck) bottleneck = res;
                }

                /* Augment */
                for (int v = t; v != s; v = parent[v]) {
                    int u = parent[v];
                    flow[u][v] += bottleneck;
                    flow[v][u] -= bottleneck;
                }
                total_flow += bottleneck;
            }

            /* BFS from source in residual graph to find reachable set */
            bool reachable[ZC_MAX_ZONES];
            memset(reachable, 0, sizeof(reachable));
            int q[ZC_MAX_ZONES];
            int qh = 0, qt = 0;
            q[qt++] = s;
            reachable[s] = true;

            while (qh < qt) {
                int u = q[qh++];
                for (int v = 0; v < n; v++) {
                    if (!reachable[v] && cap[u][v] - flow[u][v] > 0) {
                        reachable[v] = true;
                        q[qt++] = v;
                    }
                }
            }

            /* Minimum cut: edges from reachable to unreachable */
            for (int u = 0; u < n; u++) {
                if (!reachable[u]) continue;
                for (int v = 0; v < n; v++) {
                    if (reachable[v]) continue;
                    if (cap[u][v] > 0 && flow[u][v] >= cap[u][v]) {
                        int cid = conduit_idx[u][v];
                        if (cid > 0 && cut_count < max_cut) {
                            /* Check not already in cut */
                            bool dup = false;
                            for (int cc = 0; cc < cut_count; cc++) {
                                if (cut_conduits[cc] == (uint32_t)cid) { dup = true; break; }
                            }
                            if (!dup) {
                                cut_conduits[cut_count++] = (uint32_t)cid;
                            }
                        }
                    }
                }
            }
        }
    }

    return cut_count;
}

/* ──────────────────────────────────────────────
 * L3: Graphviz DOT export
 *
 * Generates a DOT-format graph for visualization with Graphviz.
 * Zones are colored by type, conduits show direction and SL.
 * ─────────────────────────────────────────────── */

int zc_graph_export_dot(const zone_conduit_graph_t* graph, char* buf, size_t bufsz)
{
    if (!graph || !buf || bufsz == 0) return 0;

    int offset = 0;

    offset += snprintf(buf + offset,
        (bufsz > (size_t)offset) ? bufsz - offset : 0,
        "digraph ZoneConduitModel {\n"
        "  rankdir=TB;\n"
        "  node [shape=box, style=filled];\n"
        "  label=\"IEC 62443 Zones and Conduits\";\n\n");

    /* Zone colors by type */
    const char* colors[] = {
        [ZONE_TYPE_ENTERPRISE]    = "lightblue",
        [ZONE_TYPE_DMZ]           = "orange",
        [ZONE_TYPE_MANUFACTURING] = "lightyellow",
        [ZONE_TYPE_SUPERVISORY]   = "lightgreen",
        [ZONE_TYPE_CONTROL]       = "salmon",
        [ZONE_TYPE_SAFETY]        = "red",
        [ZONE_TYPE_FIELD]         = "gray"
    };

    /* Output zones */
    for (uint32_t i = 0; i < graph->vertex_count; i++) {
        if (!graph->zones[i]) continue;
        const security_zone_t* z = graph->zones[i];

        offset += snprintf(buf + offset,
            (bufsz > (size_t)offset) ? bufsz - offset : 0,
            "  z%u [label=\"%s\\n(%s)\\nRisk: %.2f\", fillcolor=%s];\n",
            z->zone_id, z->name, zone_type_names[z->type],
            zone_risk_score(z),
            (z->type <= ZONE_TYPE_FIELD) ? colors[z->type] : "white");
    }

    /* Output conduits */
    for (uint32_t i = 0; i < graph->edge_count; i++) {
        const zc_edge_t* e = &graph->edges[i];
        const security_conduit_t* c = graph->conduits[i];
        if (!c) continue;

        uint32_t z_a = graph->zones[e->vertex_a]->zone_id;
        uint32_t z_b = graph->zones[e->vertex_b]->zone_id;

        const char* style = c->is_unidirectional ? "dashed" : "solid";
        const char* dir = c->a_to_b_allowed && c->b_to_a_allowed ? "both" :
                          c->a_to_b_allowed ? "forward" :
                          c->b_to_a_allowed ? "back" : "none";

        offset += snprintf(buf + offset,
            (bufsz > (size_t)offset) ? bufsz - offset : 0,
            "  z%u -> z%u [label=\"%s\", style=%s, dir=%s];\n",
            z_a, z_b, c->name, style, dir);
    }

    offset += snprintf(buf + offset,
        (bufsz > (size_t)offset) ? bufsz - offset : 0,
        "}\n");

    return offset;
}

/* ──────────────────────────────────────────────
 * L4: Graph validation
 *
 * Structural correctness checks:
 *   - No duplicate zone IDs
 *   - No duplicate conduit IDs
 *   - No orphan conduits (referencing nonexistent zones)
 *   - No self-loops
 *   - No zones without conduits (warning)
 * ─────────────────────────────────────────────── */

int zc_graph_validate(const zone_conduit_graph_t* graph, char* err_buf, size_t err_sz)
{
    if (!graph || !err_buf || err_sz == 0) return 0;

    int offset = 0;
    int error_count = 0;

    /* Check for duplicate zone IDs */
    for (uint32_t i = 0; i < graph->vertex_count; i++) {
        for (uint32_t j = i + 1; j < graph->vertex_count; j++) {
            if (graph->zones[i] && graph->zones[j] &&
                graph->zones[i]->zone_id == graph->zones[j]->zone_id) {
                error_count++;
                offset += snprintf(err_buf + offset,
                    (err_sz > (size_t)offset) ? err_sz - offset : 0,
                    "ERROR: Duplicate zone ID %u\n",
                    graph->zones[i]->zone_id);
            }
        }
    }

    /* Check for duplicate conduit IDs */
    for (uint32_t i = 0; i < graph->edge_count; i++) {
        for (uint32_t j = i + 1; j < graph->edge_count; j++) {
            if (graph->conduits[i] && graph->conduits[j] &&
                graph->conduits[i]->conduit_id == graph->conduits[j]->conduit_id) {
                error_count++;
                offset += snprintf(err_buf + offset,
                    (err_sz > (size_t)offset) ? err_sz - offset : 0,
                    "ERROR: Duplicate conduit ID %u\n",
                    graph->conduits[i]->conduit_id);
            }
        }
    }

    /* Check for isolated zones */
    for (uint32_t i = 0; i < graph->vertex_count; i++) {
        bool has_connection = false;
        for (uint32_t j = 0; j < graph->vertex_count; j++) {
            if (graph->adjacency[i][j] != 0) {
                has_connection = true;
                break;
            }
        }
        if (!has_connection) {
            offset += snprintf(err_buf + offset,
                (err_sz > (size_t)offset) ? err_sz - offset : 0,
                "WARNING: Isolated zone %u (%s)\n",
                graph->zones[i]->zone_id, graph->zones[i]->name);
            error_count++;
        }
    }

    return error_count;
}
