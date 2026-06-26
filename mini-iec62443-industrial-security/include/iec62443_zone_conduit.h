/**
 * @file iec62443_zone_conduit.h
 * @brief IEC 62443 Zone & Conduit Modeling — Inventory, Analysis, Compliance (L3/L6)
 *
 * Implements zone categorization, conduit compliance checking,
 * and the zone-conduit risk assessment workflow from
 * IEC 62443-3-2.
 *
 * Knowledge Mapping:
 *   L3 - Engineering Structures: Zone topology, conduit property matrices
 *   L4 - Engineering Laws: IEC 62443-3-2 compliance rules
 *   L6 - Canonical Problems: Network segmentation design, SL verification
 */

#ifndef IEC62443_ZONE_CONDUIT_H
#define IEC62443_ZONE_CONDUIT_H

#include "iec62443_defs.h"
#include <stdint.h>

/* ──────────────────────────────────────────────
 * 1. Asset Inventory — Items within a zone
 * ────────────────────────────────────────────── */

typedef enum {
    IEC62443_ASSET_PLC         = 0,
    IEC62443_ASSET_RTU         = 1,
    IEC62443_ASSET_DCS_CTRL    = 2,
    IEC62443_ASSET_HMI         = 3,
    IEC62443_ASSET_ENG_WS      = 4,
    IEC62443_ASSET_HISTORIAN   = 5,
    IEC62443_ASSET_SCADA_SERVER = 6,
    IEC62443_ASSET_MES_SERVER   = 7,
    IEC62443_ASSET_ERP_SERVER   = 8,
    IEC62443_ASSET_FIREWALL     = 9,
    IEC62443_ASSET_SWITCH       = 10,
    IEC62443_ASSET_SENSOR       = 11,
    IEC62443_ASSET_ACTUATOR     = 12,
    IEC62443_ASSET_SIS_LC       = 13,
    IEC62443_ASSET_NUM_TYPES    = 14
} iec62443_asset_type_t;

typedef struct {
    uint32_t asset_id;
    char tag_name[32];
    iec62443_asset_type_t type;
    uint32_t zone_id;
    char vendor[32];
    char model[48];
    char firmware_version[24];
    iec62443_sl_t sl_capability;   /**< Inherent security capability */
    int is_critical;               /**< 1 if safety/process-critical */
    int has_known_vulns;           /**< 1 if known CVEs exist */
} iec62443_asset_t;

/* ──────────────────────────────────────────────
 * 2. Zone Management — Creation, Analysis, Compliance
 * ────────────────────────────────────────────── */

/**
 * @brief Initialize a zone with baseline parameters.
 */
void iec62443_zone_init(iec62443_zone_t* zone, uint32_t id,
                        const char* name, iec62443_zone_type_t type,
                        iec62443_zone_criticality_t crit);

/**
 * @brief Determine if a zone is compliant (SL-A >= SL-T).
 * @return 1 if compliant, 0 if gap exists.
 */
int iec62443_zone_is_compliant(const iec62443_zone_t* zone);

/**
 * @brief Compute SL gap: SL-T - SL-A.
 *        Positive value indicates a shortfall.
 */
int iec62443_zone_sl_gap(const iec62443_zone_t* zone);

/**
 * @brief Estimate the number of security controls needed
 *        to bridge the SL gap, based on IEC 62443-3-3 SR count.
 */
uint32_t iec62443_zone_required_controls(const iec62443_zone_t* zone);

/* ──────────────────────────────────────────────
 * 3. Conduit Compliance Check
 *
 * A conduit is compliant if:
 *   1. SL-A >= SL-T for the conduit
 *   2. All required controls are in place
 *   3. Data flow matches allowed protocols
 *   4. Direction constraint is enforced
 * ────────────────────────────────────────────── */

/**
 * @brief Full compliance check for a conduit.
 * @return 0 = compliant, negative = specific failure code
 */
int iec62443_conduit_compliance_check(const iec62443_conduit_t* conduit);

/** Human-readable compliance failure code */
const char* iec62443_conduit_compliance_error(int code);

/* ──────────────────────────────────────────────
 * 4. Zone-Conduit Topology
 *
 * The combined graph of zones (nodes) and conduits (edges).
 * This enables path analysis and defense-in-depth verification.
 * ────────────────────────────────────────────── */

#define IEC62443_MAX_ZONES    64
#define IEC62443_MAX_CONDUITS 256
#define IEC62443_MAX_PATH_LEN 16

typedef struct {
    iec62443_zone_t zones[IEC62443_MAX_ZONES];
    uint32_t num_zones;
    iec62443_conduit_t conduits[IEC62443_MAX_CONDUITS];
    uint32_t num_conduits;
} iec62443_topology_t;

/** Initialize an empty topology */
void iec62443_topology_init(iec62443_topology_t* topo);

/** Add a zone. Returns 0 on success, -1 if full. */
int iec62443_topology_add_zone(iec62443_topology_t* topo,
                                const iec62443_zone_t* zone);

/** Add a conduit. Returns 0 on success, -1 if full. */
int iec62443_topology_add_conduit(iec62443_topology_t* topo,
                                   const iec62443_conduit_t* conduit);

/**
 * @brief Find a path between two zones through compliant conduits.
 *        Uses BFS in the zone-conduit graph to verify reachability.
 *
 * @param topo   The topology
 * @param src    Source zone ID
 * @param dst    Destination zone ID
 * @param path   Output: array of zone IDs along the path
 * @param path_len Output: length of found path
 * @return 1 if a path exists, 0 otherwise
 */
int iec62443_topology_find_path(const iec62443_topology_t* topo,
                                 uint32_t src, uint32_t dst,
                                 uint32_t* path, uint32_t* path_len,
                                 uint32_t max_path_len);

/**
 * @brief Count the number of distinct defense layers between two zones.
 *        Each purdue level boundary crossed counts as a layer.
 */
int iec62443_topology_defense_layers(const iec62443_topology_t* topo,
                                      uint32_t zone_a, uint32_t zone_b);

/**
 * @brief Verify that all conduits between different purdue levels
 *        enforce at least SL-2 security.
 * @return number of non-compliant conduits (0 = all compliant)
 */
uint32_t iec62443_topology_verify_segmentation(const iec62443_topology_t* topo);

/**
 * @brief Identify zones that are not reachable from the enterprise zone
 *        through compliant conduits (isolation verification).
 * @param isolated Output: bitmask of isolated zone IDs
 * @return number of isolated zones
 */
uint32_t iec62443_topology_find_isolated(const iec62443_topology_t* topo,
                                          uint32_t* isolated_count);

#endif /* IEC62443_ZONE_CONDUIT_H */
