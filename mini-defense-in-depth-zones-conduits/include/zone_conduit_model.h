/**
 * @file zone_conduit_model.h
 * @brief Combined Zone-Conduit Graph Model for ICS security architecture
 *
 * Implements a graph-theoretic model of the security architecture where
 * zones are vertices and conduits are directed/undirected edges. This
 * enables formal analysis of attack paths, boundary verification, and
 * security property checking.
 *
 * Key theorem (L4): A system is secure only if every path from an
 * untrusted zone to a critical zone passes through at least one
 * conduit with SL >= the critical zone's SL-T.
 *
 * Reference: IEC 62443-3-2:2020 §4.4 - Zones and Conduits Model
 * Reference: Graph Theory (Diestel, 2017) - Connectivity and paths
 *
 * Knowledge Coverage:
 *   L1 (Definitions): Zone-conduit graph, adjacency, path, reachability
 *   L2 (Core Concepts): Boundary verification, data flow control
 *   L3 (Structures): Graph adjacency matrix, path enumeration
 *   L4 (Standards): IEC 62443-3-2 ZCR model validation
 *   L5 (Algorithms): Graph traversal, path finding, cut identification
 */

#ifndef ZONE_CONDUIT_MODEL_H
#define ZONE_CONDUIT_MODEL_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "security_zone.h"
#include "security_conduit.h"

/* ──────────────────────────────────────────────
 * L3: Zone-Conduit Graph
 * ─────────────────────────────────────────────── */
#define ZC_MAX_ZONES    32
#define ZC_MAX_CONDUITS  128

typedef struct {
    uint32_t    zone_id;
    uint32_t    conduit_ids[ZC_MAX_CONDUITS];
    uint32_t    degree;              /**< Number of incident conduits */
} zc_vertex_t;

typedef struct {
    uint32_t    conduit_id;
    uint32_t    vertex_a;            /**< Source vertex (zone) index */
    uint32_t    vertex_b;            /**< Destination vertex (zone) index */
    bool        directed;            /**< True if unidirectional conduit */
    bool        a_to_b;
    bool        b_to_a;
} zc_edge_t;

typedef struct {
    security_zone_t*    zones[ZC_MAX_ZONES];
    zc_vertex_t         vertices[ZC_MAX_ZONES];
    uint32_t            vertex_count;

    security_conduit_t* conduits[ZC_MAX_CONDUITS];
    zc_edge_t           edges[ZC_MAX_CONDUITS];
    uint32_t            edge_count;

    /** Adjacency matrix: adj[i][j] = conduit_id (0 if no connection) */
    uint32_t            adjacency[ZC_MAX_ZONES][ZC_MAX_ZONES];
} zone_conduit_graph_t;

/* ──────────────────────────────────────────────
 * L5: Graph Operations API
 * ─────────────────────────────────────────────── */

/**
 * @brief Create an empty zone-conduit graph.
 * @return Allocated graph, or NULL on failure.
 */
zone_conduit_graph_t* zc_graph_create(void);

/** @brief Destroy graph (does NOT free zones/conduits). */
void zc_graph_destroy(zone_conduit_graph_t** graph);

/**
 * @brief Add a zone as a vertex in the graph.
 *
 * @param graph Zone-conduit graph
 * @param zone  Zone to add (ownership remains with caller)
 * @return 0 on success, -1 if graph full.
 */
int zc_graph_add_zone(zone_conduit_graph_t* graph, security_zone_t* zone);

/**
 * @brief Add a conduit as an edge in the graph.
 *
 * Automatically updates the adjacency matrix.
 *
 * @param graph    Zone-conduit graph
 * @param conduit  Conduit to add
 * @param zone_a_id Zone ID for one endpoint
 * @param zone_b_id Zone ID for other endpoint
 * @return 0 on success, -1 if zones not found or graph full.
 */
int zc_graph_add_conduit(zone_conduit_graph_t* graph, security_conduit_t* conduit,
                         uint32_t zone_a_id, uint32_t zone_b_id);

/**
 * @brief Find all simple paths between two zones using DFS.
 *
 * Enumerates all simple (no repeated vertices) paths from source to
 * target zone through the conduit graph. Useful for attack path analysis.
 *
 * @param graph       Zone-conduit graph
 * @param start_zone  Starting zone ID
 * @param end_zone    Target zone ID
 * @param max_depth   Maximum path length (vertices)
 * @param path_buffer Output: flattened path zone IDs
 * @param buf_size    Size of path_buffer in uint32_t units
 * @return Number of paths found.
 *
 * Complexity: O(V!) worst case for complete graphs, bounded by max_depth.
 */
int zc_graph_find_paths(const zone_conduit_graph_t* graph,
                        uint32_t start_zone, uint32_t end_zone,
                        int max_depth,
                        uint32_t* path_buffer, size_t buf_size);

/**
 * @brief Verify that every path from an untrusted zone to a critical zone
 * passes through adequate protection.
 *
 * For each pair (untrusted, critical), checks if the minimum conduit SL
 * along every path meets the critical zone's SL-T.
 *
 * @param graph Zone-conduit graph
 * @param violations_buf Output: description of violations found
 * @param bufsz Buffer size
 * @return Number of boundary violations (0 means secure).
 *
 * Complexity: O(V * (V+E) * path_count)
 */
int zc_graph_verify_boundaries(const zone_conduit_graph_t* graph,
                               char* violations_buf, size_t bufsz);

/**
 * @brief Compute reachability: determine which zones are reachable
 * from a given starting zone (BFS traversal).
 *
 * @param graph      Zone-conduit graph
 * @param start_zone Starting zone ID
 * @param reachable  Output: bool array (size ZC_MAX_ZONES) with reachable flags
 * @return Number of reachable zones (including start).
 *
 * Complexity: O(V + E)
 */
int zc_graph_reachable(const zone_conduit_graph_t* graph, uint32_t start_zone,
                       bool reachable[ZC_MAX_ZONES]);

/**
 * @brief Find the minimum cut between two sets of zones.
 *
 * Identifies the minimum set of conduits that, if removed, would
 * disconnect the source zones from the target zones. This identifies
 * the most critical boundary enforcement points.
 *
 * Uses Ford-Fulkerson / Edmonds-Karp algorithm adapted for small graphs.
 *
 * @param graph       Zone-conduit graph
 * @param source_zones Array of source zone IDs
 * @param source_count Number of source zones
 * @param target_zones Array of target zone IDs
 * @param target_count Number of target zones
 * @param cut_conduits Output: conduit IDs in minimum cut
 * @param max_cut      Maximum cut size to record
 * @return Size of minimum cut.
 *
 * Complexity: O(V * E^2) using Edmonds-Karp.
 */
int zc_graph_min_cut(const zone_conduit_graph_t* graph,
                     const uint32_t* source_zones, int source_count,
                     const uint32_t* target_zones, int target_count,
                     uint32_t* cut_conduits, int max_cut);

/**
 * @brief Export the zone-conduit graph in Graphviz DOT format.
 *
 * Useful for visualization and documentation of the security architecture.
 *
 * @param graph Zone-conduit graph
 * @param buf   Output buffer for DOT content
 * @param bufsz Buffer size
 * @return Characters written.
 */
int zc_graph_export_dot(const zone_conduit_graph_t* graph, char* buf, size_t bufsz);

/**
 * @brief Validate the zone-conduit model for structural correctness.
 *
 * Checks: no duplicate zone IDs, no duplicate conduit IDs, no
 * orphan conduits (referencing nonexistent zones), no self-loops,
 * all zones have at least one conduit.
 *
 * @param graph Zone-conduit graph
 * @param err_buf Error message buffer
 * @param err_sz Error buffer size
 * @return 0 if valid, positive error count otherwise.
 */
int zc_graph_validate(const zone_conduit_graph_t* graph, char* err_buf, size_t err_sz);

/**
 * @brief Find the zone index for a given zone_id.
 *
 * @param graph   Zone-conduit graph
 * @param zone_id Zone ID to look up
 * @return Index into graph->zones[] or -1 if not found.
 *
 * Complexity: O(V)
 */
int zc_graph_find_zone_index(const zone_conduit_graph_t* graph, uint32_t zone_id);

/**
 * @brief Compute the shortest path length (hop count) between two zones.
 *
 * Uses BFS for unweighted shortest path.
 *
 * @param graph     Zone-conduit graph
 * @param start_zone Start zone ID
 * @param end_zone   End zone ID
 * @return Hop count, or -1 if no path exists.
 *
 * Complexity: O(V + E)
 */
int zc_graph_distance(const zone_conduit_graph_t* graph,
                      uint32_t start_zone, uint32_t end_zone);

#endif /* ZONE_CONDUIT_MODEL_H */
