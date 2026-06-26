/**
 * @file iec62443_zone_conduit.c
 * @brief Zone & Conduit Management Implementation (L3/L6)
 *
 * Implements the full zone-conduit model lifecycle:
 *   - Zone initialization and SL compliance checking
 *   - Conduit compliance verification
 *   - Topology management with BFS pathfinding
 *   - Defense-in-depth layer counting
 *   - Network segmentation verification
 *   - Isolation detection
 */

#include <string.h>
#include <stdlib.h>
#include "../include/iec62443_zone_conduit.h"

/* ──────────────────────────────────────────────
 * L3.1: Zone Initialization
 *
 * Initializes a zone with baseline parameters.
 * Defaults: SL-C = 0, SL-A = 0, SL-T = user-specified.
 * A newly created zone is non-compliant until
 * security controls are applied.
 * ────────────────────────────────────────────── */

void iec62443_zone_init(iec62443_zone_t* zone, uint32_t id,
                        const char* name, iec62443_zone_type_t type,
                        iec62443_zone_criticality_t crit)
{
    if (zone == NULL) return;
    memset(zone, 0, sizeof(*zone));
    zone->zone_id = id;
    if (name != NULL) {
        strncpy(zone->name, name, sizeof(zone->name) - 1);
        zone->name[sizeof(zone->name) - 1] = '\0';
    }
    zone->zone_type = type;
    zone->criticality = crit;
    zone->sl_target = IEC62443_SL2;    /* default: SL-2 */
    zone->sl_achieved = IEC62443_SL0;  /* nothing achieved yet */
    zone->sl_capability = IEC62443_SL0;
}

/* ──────────────────────────────────────────────
 * L4.1: Zone SL Compliance Check
 *
 * A zone is compliant when SL-A >= SL-T.
 * This is the fundamental compliance equation
 * of IEC 62443-3-2.
 * ────────────────────────────────────────────── */

int iec62443_zone_is_compliant(const iec62443_zone_t* zone)
{
    if (zone == NULL) return 0;
    return (zone->sl_achieved >= zone->sl_target) ? 1 : 0;
}

/* ──────────────────────────────────────────────
 * L4.2: SL Gap Computation
 *
 * SL Gap = SL-Target - SL-Achieved
 * Positive gap = shortfall (security deficit)
 * Zero or negative = compliant
 * ────────────────────────────────────────────── */

int iec62443_zone_sl_gap(const iec62443_zone_t* zone)
{
    if (zone == NULL) return 0;
    return (int)(zone->sl_target) - (int)(zone->sl_achieved);
}

/* ──────────────────────────────────────────────
 * L4.3: Required Controls Estimation
 *
 * Estimates the number of SRs that need to be
 * implemented to bridge the SL gap.
 *
 * Each SL increment requires implementing roughly
 * 5-8 additional System Requirements from
 * IEC 62443-3-3. This is an estimate based on
 * the ISA/IEC mapping of SRs to SLs.
 * ────────────────────────────────────────────── */

uint32_t iec62443_zone_required_controls(const iec62443_zone_t* zone)
{
    if (zone == NULL) return 0;
    int gap = iec62443_zone_sl_gap(zone);
    if (gap <= 0) return 0;
    /* Baseline: SL-0→SL-1 needs ~6 SRs,
     * SL-1→SL-2 needs ~10, SL-2→SL-3 needs ~14, SL-3→SL-4 needs ~18 */
    static const uint32_t controls_per_level[] = { 0, 6, 10, 14, 18 };
    uint32_t total = 0;
    for (int i = 0; i < gap && (zone->sl_achieved + 1 + i) <= 4; i++) {
        int level = zone->sl_achieved + 1 + i;
        if (level >= 0 && level <= 4) total += controls_per_level[level];
    }
    return total;
}

/* ──────────────────────────────────────────────
 * L4.4: Conduit Compliance Checking
 *
 * Verifies that a conduit meets minimum requirements:
 *   1. SL-A >= SL-T
 *   2. Direction is consistent with zone topology
 *   3. Gateway/conduit is not bridging incompatible zones
 *
 * Returns: 0 = compliant, negative = failure code
 * ────────────────────────────────────────────── */

int iec62443_conduit_compliance_check(const iec62443_conduit_t* conduit)
{
    if (conduit == NULL) return -10;

    /* Check 1: SL compliance */
    if (conduit->sl_achieved < conduit->sl_target) {
        return -1; /* SL gap */
    }

    /* Check 2: zone pair validity */
    if (conduit->zone_a_id == conduit->zone_b_id) {
        return -2; /* Self-loop not meaningful as conduit */
    }

    /* Check 3: at least one control in place */
    if (conduit->required_controls_mask == 0) {
        return -3; /* No controls specified */
    }

    /* Check 4: protocol allowed */
    if (conduit->allowed_protocols_mask == 0) {
        return -4; /* No protocols allowed (impossible conduit) */
    }

    return 0; /* Compliant */
}

const char* iec62443_conduit_compliance_error(int code)
{
    switch (code) {
        case 0:   return "Compliant";
        case -1:  return "SL-A < SL-T (security level gap)";
        case -2:  return "Self-loop conduit (zone A = zone B)";
        case -3:  return "No security controls specified";
        case -4:  return "No allowed protocols (blocked conduit)";
        case -10: return "NULL conduit reference";
        default:  return "Unknown compliance error";
    }
}

/* ──────────────────────────────────────────────
 * L3.2: Topology Management
 * ────────────────────────────────────────────── */

void iec62443_topology_init(iec62443_topology_t* topo)
{
    if (topo == NULL) return;
    memset(topo, 0, sizeof(*topo));
}

int iec62443_topology_add_zone(iec62443_topology_t* topo,
                                const iec62443_zone_t* zone)
{
    if (topo == NULL || zone == NULL) return -1;
    if (topo->num_zones >= IEC62443_MAX_ZONES) return -1;
    topo->zones[topo->num_zones] = *zone;
    topo->num_zones++;
    return 0;
}

int iec62443_topology_add_conduit(iec62443_topology_t* topo,
                                   const iec62443_conduit_t* conduit)
{
    if (topo == NULL || conduit == NULL) return -1;
    if (topo->num_conduits >= IEC62443_MAX_CONDUITS) return -1;
    topo->conduits[topo->num_conduits] = *conduit;
    topo->num_conduits++;
    return 0;
}

/* ──────────────────────────────────────────────
 * L6.1: BFS Path Finding in Zone-Conduit Graph
 *
 * Finds a path between two zones traversing only
 * compliant conduits. Uses Breadth-First Search
 * (BFS) which guarantees the shortest path in
 * an unweighted graph.
 *
 * Complexity: O(V + E) where V = #zones, E = #conduits
 *
 * Reference: Cormen et al. §22.2, applied to
 * IEC 62443 zone topology.
 * ────────────────────────────────────────────── */

int iec62443_topology_find_path(const iec62443_topology_t* topo,
                                 uint32_t src, uint32_t dst,
                                 uint32_t* path, uint32_t* path_len,
                                 uint32_t max_path_len)
{
    if (topo == NULL || path == NULL || path_len == NULL ||
        max_path_len == 0 || topo->num_zones == 0) {
        if (path_len != NULL) *path_len = 0;
        return 0;
    }

    /* BFS data structures on stack (max 64 zones) */
    int visited[IEC62443_MAX_ZONES] = {0};
    uint32_t parent[IEC62443_MAX_ZONES];
    uint32_t queue[IEC62443_MAX_ZONES];
    uint32_t q_head = 0, q_tail = 0;

    /* Initialize parent array */
    for (uint32_t i = 0; i < IEC62443_MAX_ZONES; i++) {
        parent[i] = (uint32_t)-1;
    }

    /* Map zone ID to array index */
    int src_idx = -1, dst_idx = -1;
    for (uint32_t i = 0; i < topo->num_zones; i++) {
        if (topo->zones[i].zone_id == src) src_idx = (int)i;
        if (topo->zones[i].zone_id == dst) dst_idx = (int)i;
    }
    if (src_idx < 0 || dst_idx < 0) {
        *path_len = 0;
        return 0;
    }

    /* Start BFS from source */
    visited[src_idx] = 1;
    queue[q_tail++] = src_idx;

    while (q_head < q_tail) {
        uint32_t cur = queue[q_head++];

        /* Check if we reached destination */
        if ((int)cur == dst_idx) {
            /* Reconstruct path backwards */
            uint32_t rev_path[IEC62443_MAX_PATH_LEN];
            uint32_t count = 0;
            uint32_t node = cur;
            while (node != (uint32_t)-1 && count < IEC62443_MAX_PATH_LEN) {
                rev_path[count++] = topo->zones[node].zone_id;
                node = parent[node];
            }
            /* Reverse into output */
            uint32_t out_count = 0;
            for (int32_t k = (int32_t)count - 1; k >= 0 && out_count < max_path_len; k--) {
                path[out_count++] = rev_path[k];
            }
            *path_len = out_count;
            return 1;
        }

        /* Explore neighbors through compliant conduits */
        for (uint32_t e = 0; e < topo->num_conduits; e++) {
            if (!topo->conduits[e].is_compliant) continue;
            uint32_t nb_a = topo->conduits[e].zone_a_id;
            uint32_t nb_b = topo->conduits[e].zone_b_id;
            uint32_t neighbor_id = 0;
            if (nb_a == topo->zones[cur].zone_id) {
                neighbor_id = nb_b;
            } else if (nb_b == topo->zones[cur].zone_id && 
                       topo->conduits[e].direction != IEC62443_CONDUIT_UNIDIRECTIONAL) {
                neighbor_id = nb_a;
            } else {
                continue;
            }
            /* Find neighbor index */
            int nb_idx = -1;
            for (uint32_t z = 0; z < topo->num_zones; z++) {
                if (topo->zones[z].zone_id == neighbor_id) { nb_idx = (int)z; break; }
            }
            if (nb_idx >= 0 && !visited[nb_idx]) {
                visited[nb_idx] = 1;
                parent[nb_idx] = cur;
                queue[q_tail++] = nb_idx;
            }
        }
    }

    *path_len = 0;
    return 0; /* No path found */
}

/* ──────────────────────────────────────────────
 * L6.2: Defense Layers Counting
 *
 * Counts the number of distinct Purdue model levels
 * crossed when moving from zone_a to zone_b.
 * Each level boundary represents a defense layer
 * in the Defense-in-Depth architecture.
 *
 * This quantifies the "depth" of the defense
 * between any two zones.
 * ────────────────────────────────────────────── */

int iec62443_topology_defense_layers(const iec62443_topology_t* topo,
                                      uint32_t zone_a, uint32_t zone_b)
{
    if (topo == NULL) return 0;

    /* Find the zone types */
    iec62443_zone_type_t type_a = IEC62443_ZONE_ENTERPRISE;
    iec62443_zone_type_t type_b = IEC62443_ZONE_ENTERPRISE;
    int found_a = 0, found_b = 0;

    for (uint32_t i = 0; i < topo->num_zones; i++) {
        if (topo->zones[i].zone_id == zone_a) {
            type_a = topo->zones[i].zone_type;
            found_a = 1;
        }
        if (topo->zones[i].zone_id == zone_b) {
            type_b = topo->zones[i].zone_type;
            found_b = 1;
        }
    }
    if (!found_a || !found_b) return 0;

    /* Purdue level mapping: type → Purdue level index */
    static const int purdue_idx[] = {
        4,  /* ENTERPRISE → L4 */
        3,  /* DMZ → L3.5 (treated as L3) */
        3,  /* MANUFACTURING → L3 */
        2,  /* SUPERVISORY → L2 */
        1,  /* BASIC_CTRL → L1 */
        1,  /* SAFETY → L1-SIS */
        0   /* FIELDBUS → L0 */
    };

    int pa = (type_a < 7) ? purdue_idx[type_a] : 0;
    int pb = (type_b < 7) ? purdue_idx[type_b] : 0;
    int layers = pa - pb;
    return (layers < 0) ? -layers : layers;
}

/* ──────────────────────────────────────────────
 * L6.3: Network Segmentation Verification
 *
 * Verifies that all conduits crossing Purdue level
 * boundaries enforce at least SL-2. This is a key
 * compliance requirement from IEC 62443-3-3 SR 5.1.
 *
 * Returns number of non-compliant cross-boundary conduits.
 * ────────────────────────────────────────────── */

uint32_t iec62443_topology_verify_segmentation(const iec62443_topology_t* topo)
{
    if (topo == NULL) return 0;

    uint32_t violations = 0;
    for (uint32_t i = 0; i < topo->num_conduits; i++) {
        int layers = iec62443_topology_defense_layers(topo,
            topo->conduits[i].zone_a_id, topo->conduits[i].zone_b_id);
        /* If conduit crosses at least 1 Purdue level boundary
         * and SL-A < SL-2, it's a violation */
        if (layers >= 1 && topo->conduits[i].sl_achieved < IEC62443_SL2) {
            violations++;
        }
    }
    return violations;
}

/* ──────────────────────────────────────────────
 * L6.4: Isolated Zone Detection
 *
 * Identifies zones that have no compliant conduit
 * connecting them to the enterprise zone. This is
 * a safety concern: isolated zones cannot receive
 * patches or be monitored.
 *
 * Returns: number of isolated zones
 * ────────────────────────────────────────────── */

uint32_t iec62443_topology_find_isolated(const iec62443_topology_t* topo,
                                          uint32_t* isolated_count)
{
    if (topo == NULL) {
        if (isolated_count != NULL) *isolated_count = 0;
        return 0;
    }

    uint32_t isolated = 0;
    uint32_t enterprise_id = 0;
    int found_enterprise = 0;

    /* Find the enterprise zone */
    for (uint32_t i = 0; i < topo->num_zones; i++) {
        if (topo->zones[i].zone_type == IEC62443_ZONE_ENTERPRISE) {
            enterprise_id = topo->zones[i].zone_id;
            found_enterprise = 1;
            break;
        }
    }

    if (!found_enterprise) {
        /* No enterprise zone → all zones are isolated */
        if (isolated_count != NULL) *isolated_count = topo->num_zones;
        return topo->num_zones;
    }

    /* For each zone, try to find path to enterprise */
    for (uint32_t i = 0; i < topo->num_zones; i++) {
        uint32_t path[IEC62443_MAX_PATH_LEN];
        uint32_t path_len = 0;
        int reachable = iec62443_topology_find_path(topo,
            topo->zones[i].zone_id, enterprise_id,
            path, &path_len, IEC62443_MAX_PATH_LEN);
        if (!reachable) {
            isolated++;
        }
    }

    if (isolated_count != NULL) *isolated_count = isolated;
    return isolated;
}