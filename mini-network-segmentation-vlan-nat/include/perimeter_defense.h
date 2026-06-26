/**
 * @file perimeter_defense.h
 * @brief Perimeter Defense combining VLAN, NAT, and Firewall for ICS borders
 *
 * Implements the integrated perimeter defense model where VLAN segmentation,
 * NAT translation, and firewall rules work together to create strong
 * security boundaries between ICS network zones.
 *
 * The integrated perimeter model (L2) coordinates three mechanisms:
 *   Layer 2: VLAN isolation prevents broadcast domain leakage
 *   Layer 3: NAT hides internal addressing and restricts inbound traffic
 *   Layer 4-7: Firewall/ACL enforces application-level access control
 *
 * Key Theorem (L4): Defense in Depth for Network Perimeters.
 *   A perimeter is secure if and only if:
 *   1. VLAN isolation prevents Layer 2 bypass
 *   2. NAT prevents direct internal address exposure
 *   3. Stateful firewall enforces allow-list policy
 *   4. All three layers have consistent configuration
 *
 * Reference: NIST SP 800-82 Rev.3 Section 6.2 (ICS Network Segmentation)
 * Reference: IEC 62443-3-3 SR 5.1 (Network Segmentation) + SR 5.2 (Zone Boundary)
 * Reference: CISA CPG 2.V (Industrial Control Systems)
 *
 * Knowledge Coverage:
 *   L1 (Definitions): Perimeter, DMZ, bastion host, jump server,
 *                      data diode, unidirectional gateway
 *   L2 (Core Concepts): Defense in depth, layered perimeter,
 *                        screened subnet, dual-homed firewall
 *   L3 (Structures): Perimeter configuration, rule composition
 *   L4 (Standards): IEC 62443-3-3, NIST 800-82, NERC CIP-005
 *   L5 (Algorithms): Consistency checking, conflict detection
 */

#ifndef PERIMETER_DEFENSE_H
#define PERIMETER_DEFENSE_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "vlan_8021q.h"
#include "nat_translation.h"
#include "segmentation_policy.h"

/* ============================================================
 * L1: Perimeter Types
 * ============================================================ */
typedef enum {
    PERIMETER_IT_OT_BORDER    = 0,
    PERIMETER_DMZ             = 1,
    PERIMETER_PLANT_BOUNDARY  = 2,
    PERIMETER_CELL_AREA       = 3,
    PERIMETER_SAFETY_ZONE     = 4,
    PERIMETER_REMOTE_ACCESS   = 5,
    PERIMETER_WIRELESS_BRIDGE = 6
} perimeter_type_t;

extern const char* const perimeter_type_names[];

/* ============================================================
 * L1: Perimeter Enforcement Mechanisms
 * ============================================================ */
typedef enum {
    ENFORCE_VLAN_ONLY          = 0,
    ENFORCE_NAT_ONLY           = 1,
    ENFORCE_FIREWALL_ONLY      = 2,
    ENFORCE_VLAN_FIREWALL      = 3,
    ENFORCE_VLAN_NAT           = 4,
    ENFORCE_NAT_FIREWALL       = 5,
    ENFORCE_FULL_STACK         = 6,
    ENFORCE_DATA_DIODE         = 7,
    ENFORCE_UNIDIRECTIONAL     = 8
} enforcement_mode_t;

extern const char* const enforcement_mode_names[];

/* ============================================================
 * L1: Perimeter Zone - the boundary between two network segments
 *
 * Each perimeter zone separates exactly two segments and defines
 * which enforcement mechanisms apply at that boundary.
 *
 * Reference: IEC 62443-3-2 Section 4.4 (Conduits)
 * ============================================================ */
#define PERIMETER_NAME_MAX  64
#define PERIMETER_RULE_MAX  64

typedef struct {
    uint32_t            perimeter_id;
    char                name[PERIMETER_NAME_MAX];
    perimeter_type_t    type;
    enforcement_mode_t  enforcement;
    uint32_t            zone_a_id;
    uint32_t            zone_b_id;
    purdue_level_t      level_a;
    purdue_level_t      level_b;
    bool                is_bidirectional;
    uint16_t            vlan_boundary;
    uint32_t            nat_gateway_id;
    uint32_t            firewall_rule_base;
    bool                ids_enabled;
    bool                packet_logging;
    bool                threat_intel_feed;
} perimeter_zone_t;

/* ============================================================
 * L3: Integrated Perimeter Defense Configuration
 *
 * Defines the complete perimeter security architecture for an
 * ICS network, coordinating VLAN, NAT, firewall, and IDS/IPS
 * at every boundary between security zones.
 *
 * This is the highest-level security configuration object that
 * ties together all the individual mechanisms.
 * ============================================================ */
#define PERI_MAX_ZONES    32
#define PERI_MAX_CHECKS   256

typedef struct {
    char                name[PERIMETER_NAME_MAX];
    char                site[PERIMETER_NAME_MAX];
    perimeter_zone_t    zones[PERI_MAX_ZONES];
    uint32_t            zone_count;
    uint32_t            revision;
    bool                data_diode_for_safety;
    bool                dmz_enforced;
    bool                remote_access_vpn_enforced;
    bool                east_west_filtering;
    bool                north_south_filtering;
    double              overall_security_score;
} perimeter_config_t;

/* ============================================================
 * L2: Perimeter Defense API
 * ============================================================ */

perimeter_config_t* perimeter_create(const char* name, const char* site);
void perimeter_destroy(perimeter_config_t** config);

/**
 * Add a perimeter zone boundary between two segments.
 * Complexity: O(1)
 */
int perimeter_add_zone(perimeter_config_t* config, const perimeter_zone_t* zone);

/**
 * Set the enforcement mode for a perimeter zone.
 *
 * The enforcement mode determines which combination of VLAN, NAT,
 * and firewall is active at the boundary. Full stack (VLAN+NAT+FW)
 * is recommended for IT/OT borders and safety boundaries.
 *
 * @param config Perimeter configuration
 * @param perimeter_id Perimeter zone ID
 * @param mode Enforcement mode
 * @return 0 on success, -1 if perimeter not found.
 */
int perimeter_set_enforcement(perimeter_config_t* config,
                              uint32_t perimeter_id, enforcement_mode_t mode);

/**
 * Check consistency between VLAN configuration and perimeter zones.
 *
 * Every perimeter zone should have a corresponding VLAN boundary.
 * VLAN-only enforcement at a perimeter means the VLAN itself provides
 * the isolation. This check verifies that VLAN configurations are
 * consistent with the defined perimeter zones.
 *
 * @param config Perimeter configuration
 * @param bridge VLAN bridge to check against
 * @param issues_buf Output buffer for consistency issues
 * @param buf_sz Buffer size
 * @return Number of consistency issues found.
 */
int perimeter_check_vlan_consistency(const perimeter_config_t* config,
                                     const vlan_bridge_t* bridge,
                                     char* issues_buf, size_t buf_sz);

/**
 * Check consistency between NAT configuration and perimeter zones.
 *
 * Verifies that NAT gateways referenced in perimeter zones are
 * properly configured with the correct pool and rules for the
 * boundary they protect.
 *
 * @param config Perimeter configuration
 * @param gws Array of NAT gateway pointers
 * @param gw_count Number of gateways
 * @param issues_buf Output buffer
 * @param buf_sz Buffer size
 * @return Number of consistency issues found.
 */
int perimeter_check_nat_consistency(const perimeter_config_t* config,
                                    nat_gateway_t* const* gws,
                                    uint32_t gw_count,
                                    char* issues_buf, size_t buf_sz);

/**
 * Check consistency between firewall policy and perimeter zones.
 *
 * Verifies that every perimeter zone has corresponding firewall rules
 * that enforce the zone's boundary policy (default deny, explicit allows).
 *
 * @param config Perimeter configuration
 * @param policy Segmentation policy with rules
 * @param issues_buf Output buffer
 * @param buf_sz Buffer size
 * @return Number of consistency issues found.
 */
int perimeter_check_policy_consistency(const perimeter_config_t* config,
                                       const segmentation_policy_t* policy,
                                       char* issues_buf, size_t buf_sz);

/**
 * Run a comprehensive consistency check across all mechanisms.
 *
 * Checks that VLAN, NAT, and firewall configurations are mutually
 * consistent with the perimeter zone definitions. A common real-world
 * vulnerability is when VLAN is properly configured but NAT is not,
 * or firewall allows what VLAN blocks (configuration drift).
 *
 * @param config Perimeter configuration
 * @param bridge VLAN bridge (may be NULL)
 * @param gws NAT gateways (may be NULL, gw_count=0)
 * @param gw_count NAT gateway count
 * @param policy Segmentation policy (may be NULL)
 * @param report_buf Output buffer for full consistency report
 * @param buf_sz Buffer size
 * @return 0 if fully consistent, positive error count otherwise.
 *
 * Complexity: O(Z * (V + B + R)) where Z=zones, V=vlans,
 *             B=bindings, R=rules.
 */
int perimeter_full_consistency_check(const perimeter_config_t* config,
                                     const vlan_bridge_t* bridge,
                                     nat_gateway_t* const* gws,
                                     uint32_t gw_count,
                                     const segmentation_policy_t* policy,
                                     char* report_buf, size_t buf_sz);

/**
 * Calculate the defense-in-depth score for the perimeter.
 *
 * Score components (each 0-25, total 0-100):
 *   1. VLAN isolation completeness (25 pts): All zones have VLAN boundaries
 *   2. NAT coverage (25 pts): All external-facing zones have NAT
 *   3. Firewall rule coverage (25 pts): All inter-zone paths have explicit rules
 *   4. Layering (25 pts): Multiple mechanisms at critical boundaries
 *
 * @param config Perimeter configuration
 * @param bridge VLAN bridge
 * @param gws NAT gateways
 * @param gw_count NAT gateway count
 * @param policy Segmentation policy
 * @return Defense-in-depth score [0, 100]
 */
int perimeter_defense_score(const perimeter_config_t* config,
                            const vlan_bridge_t* bridge,
                            nat_gateway_t* const* gws,
                            uint32_t gw_count,
                            const segmentation_policy_t* policy);

/**
 * Generate a security perimeter audit report suitable for
 * NERC CIP-005 compliance documentation.
 *
 * NERC CIP-005-7 requires:
 *   - Electronic Security Perimeter (ESP) definition
 *   - All access points documented
 *   - Interactive remote access controls
 *
 * @param config Perimeter configuration
 * @param buf Output buffer for audit report
 * @param bufsz Buffer size
 * @return Characters written.
 *
 * Reference: NERC CIP-005-7 (Cyber Security - Electronic Security Perimeters)
 */
int perimeter_audit_report(const perimeter_config_t* config,
                           char* buf, size_t bufsz);

/**
 * Export perimeter configuration in human-readable table format.
 */
int perimeter_export_config(const perimeter_config_t* config,
                            char* buf, size_t bufsz);

/**
 * Print perimeter configuration summary to stdout.
 */
void perimeter_print_summary(const perimeter_config_t* config);

#endif /* PERIMETER_DEFENSE_H */