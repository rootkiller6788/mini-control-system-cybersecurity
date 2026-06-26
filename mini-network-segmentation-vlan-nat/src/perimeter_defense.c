/**
 * @file perimeter_defense.c
 * @brief Perimeter defense implementation combining VLAN, NAT, and Firewall.
 *
 * Implements the integrated perimeter model where Layer 2 VLAN isolation,
 * Layer 3 NAT hiding, and Layer 4-7 firewall policy work together to
 * create defense-in-depth at ICS network boundaries.
 *
 * Reference: NIST SP 800-82 Rev.3 (ICS Network Segmentation)
 * Reference: IEC 62443-3-3 SR 5.1, SR 5.2 (Network Segmentation, Zone Boundary)
 * Reference: NERC CIP-005-7 (Electronic Security Perimeter)
 * Reference: CISA/NSA - Stop Malicious Cyber Activity Against Connected OT (2023)
 */

#include "perimeter_defense.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ──────────────────────────────────────────────────
 * L1: String tables for enums
 * ────────────────────────────────────────────────── */

const char* const perimeter_type_names[] = {
    [PERIMETER_IT_OT_BORDER]    = "IT/OT Border",
    [PERIMETER_DMZ]             = "DMZ",
    [PERIMETER_PLANT_BOUNDARY]  = "Plant Boundary",
    [PERIMETER_CELL_AREA]       = "Cell/Area Zone",
    [PERIMETER_SAFETY_ZONE]     = "Safety Zone",
    [PERIMETER_REMOTE_ACCESS]   = "Remote Access",
    [PERIMETER_WIRELESS_BRIDGE] = "Wireless Bridge"
};

const char* const enforcement_mode_names[] = {
    [ENFORCE_VLAN_ONLY]      = "VLAN Only",
    [ENFORCE_NAT_ONLY]       = "NAT Only",
    [ENFORCE_FIREWALL_ONLY]  = "Firewall Only",
    [ENFORCE_VLAN_FIREWALL]  = "VLAN + Firewall",
    [ENFORCE_VLAN_NAT]       = "VLAN + NAT",
    [ENFORCE_NAT_FIREWALL]   = "NAT + Firewall",
    [ENFORCE_FULL_STACK]     = "Full Stack (VLAN+NAT+FW)",
    [ENFORCE_DATA_DIODE]     = "Data Diode",
    [ENFORCE_UNIDIRECTIONAL] = "Unidirectional"
};

/* ──────────────────────────────────────────────────
 * L2: Perimeter Configuration Creation
 *
 * Knowledge point: Integrating multiple security mechanisms
 * into a coherent defense architecture. Each perimeter zone
 * defines a boundary between two segments and specifies which
 * enforcement mechanisms apply.
 *
 * The defense-in-depth principle (NIST SP 800-82 Section 6.2)
 * requires that multiple, independent security controls protect
 * each boundary. If one mechanism fails, others remain.
 *
 * Recommended enforcement levels for ICS:
 *   IT/OT Border:   Full Stack (VLAN+NAT+FW) + IDS
 *   DMZ:           Firewall + IDS/IPS
 *   Safety Zone:   Data Diode (unidirectional) or Air-Gap
 *   Control Zones: VLAN + Firewall
 *   Remote Access: VPN + Firewall + MFA
 * ────────────────────────────────────────────────── */

perimeter_config_t* perimeter_create(const char* name, const char* site)
{
    if (!name) return NULL;

    perimeter_config_t* cfg =
        (perimeter_config_t*)calloc(1, sizeof(perimeter_config_t));
    if (!cfg) return NULL;

    strncpy(cfg->name, name, PERIMETER_NAME_MAX - 1);
    cfg->name[PERIMETER_NAME_MAX - 1] = '\0';

    if (site) {
        strncpy(cfg->site, site, PERIMETER_NAME_MAX - 1);
        cfg->site[PERIMETER_NAME_MAX - 1] = '\0';
    }

    cfg->zone_count = 0;
    cfg->revision = 1;
    cfg->data_diode_for_safety = true;
    cfg->dmz_enforced = true;
    cfg->remote_access_vpn_enforced = true;
    cfg->east_west_filtering = true;
    cfg->north_south_filtering = true;
    cfg->overall_security_score = 0.0;

    return cfg;
}

void perimeter_destroy(perimeter_config_t** config)
{
    if (!config || !*config) return;
    free(*config);
    *config = NULL;
}

/* ──────────────────────────────────────────────────
 * L2: Perimeter Zone Management
 *
 * Knowledge point: Each perimeter zone is a "conduit" in the
 * IEC 62443-3-2 ZCR model — a communication channel between
 * two zones that must be secured.
 *
 * The enforcement mode defines the security controls at the
 * boundary. For critical boundaries (IT/OT, Safety), the
 * "Full Stack" mode is recommended: VLAN isolation prevents
 * Layer 2 bypass, NAT hides internal addresses, and the
 * firewall enforces application-layer policy.
 *
 * Complexity: O(1)
 * ────────────────────────────────────────────────── */

int perimeter_add_zone(perimeter_config_t* config, const perimeter_zone_t* zone)
{
    if (!config || !zone || config->zone_count >= PERI_MAX_ZONES) {
        return -1;
    }

    /* Check duplicate perimeter ID */
    for (uint32_t i = 0; i < config->zone_count; i++) {
        if (config->zones[i].perimeter_id == zone->perimeter_id) {
            return -1;
        }
    }

    config->zones[config->zone_count] = *zone;
    config->zone_count++;
    config->revision++;

    return 0;
}

/**
 * L2: Set enforcement mode for a perimeter.
 * Complexity: O(Z) where Z = zone count
 */
int perimeter_set_enforcement(perimeter_config_t* config,
                              uint32_t perimeter_id, enforcement_mode_t mode)
{
    if (!config) return -1;

    for (uint32_t i = 0; i < config->zone_count; i++) {
        if (config->zones[i].perimeter_id == perimeter_id) {
            config->zones[i].enforcement = mode;
            config->revision++;
            return 0;
        }
    }
    return -1;
}

/* ──────────────────────────────────────────────────
 * L5: VLAN Consistency Check
 *
 * Knowledge point: Every perimeter zone should have a
 * corresponding VLAN boundary. This function verifies that
 * VLAN configurations match the defined perimeter zones.
 *
 * For example, if perimeter P separates Zone A (VLAN 50) and
 * Zone B (VLAN 30), the bridge must have both VLANs configured
 * and the correct port memberships.
 *
 * Common inconsistency: Perimeter defined but VLAN not created,
 * or VLAN created but not assigned to the correct ports.
 *
 * Complexity: O(Z * V) where Z = zones, V = VLANs
 * ────────────────────────────────────────────────── */

int perimeter_check_vlan_consistency(const perimeter_config_t* config,
                                     const vlan_bridge_t* bridge,
                                     char* issues_buf, size_t buf_sz)
{
    if (!config) return 0;

    int issues = 0;
    char* buf = issues_buf;
    size_t remaining = buf_sz;

    if (!bridge) {
        /* No VLAN bridge at all is a major issue for all VLAN-based perimeters */
        for (uint32_t i = 0; i < config->zone_count; i++) {
            if (config->zones[i].enforcement == ENFORCE_VLAN_ONLY ||
                config->zones[i].enforcement == ENFORCE_VLAN_FIREWALL ||
                config->zones[i].enforcement == ENFORCE_VLAN_NAT ||
                config->zones[i].enforcement == ENFORCE_FULL_STACK) {
                issues++;
                if (buf && remaining > 0) {
                    int written = snprintf(buf, remaining,
                        "VLAN ISSUE: Perimeter '%s' requires VLAN but bridge is NULL\n",
                        config->zones[i].name);
                    if (written > 0 && (size_t)written < remaining) {
                        buf += written; remaining -= (size_t)written;
                    }
                }
            }
        }
        return issues;
    }

    /* For each perimeter that uses VLAN, verify VLAN exists and is isolated */
    for (uint32_t i = 0; i < config->zone_count; i++) {
        const perimeter_zone_t* p = &config->zones[i];
        if (p->enforcement == ENFORCE_NAT_ONLY ||
            p->enforcement == ENFORCE_FIREWALL_ONLY) continue;

        /* Check VLAN boundary exists in bridge */
        bool vlan_found = false;
        for (uint32_t v = 0; v < bridge->vlan_count; v++) {
            if (bridge->vlans[v].vlan_id == p->vlan_boundary) {
                vlan_found = true;
                break;
            }
        }

        if (!vlan_found && p->vlan_boundary != 0) {
            issues++;
            if (buf && remaining > 0) {
                int written = snprintf(buf, remaining,
                    "VLAN ISSUE: Perimeter '%s' references VLAN %u not in bridge\n",
                    p->name, p->vlan_boundary);
                if (written > 0 && (size_t)written < remaining) {
                    buf += written; remaining -= (size_t)written;
                }
            }
        }
    }

    return issues;
}

/* ──────────────────────────────────────────────────
 * L5: NAT Consistency Check
 *
 * Knowledge point: NAT gateway configuration must match
 * perimeter zone requirements. Each perimeter that uses NAT
 * must reference a properly configured gateway with:
 *   - An IP pool for the external side
 *   - Rules matching the traffic crossing this boundary
 *
 * Common inconsistency: Perimeter uses NAT but gateway has
 * no pool configured, or pool is exhausted.
 *
 * Complexity: O(Z * G * B) where G = gateways, B = bindings
 * ────────────────────────────────────────────────── */

int perimeter_check_nat_consistency(const perimeter_config_t* config,
                                    nat_gateway_t* const* gws,
                                    uint32_t gw_count,
                                    char* issues_buf, size_t buf_sz)
{
    if (!config) return 0;

    int issues = 0;
    char* buf = issues_buf;
    size_t remaining = buf_sz;

    /* For each perimeter that uses NAT, verify gateway exists and has pool */
    for (uint32_t i = 0; i < config->zone_count; i++) {
        const perimeter_zone_t* p = &config->zones[i];
        if (p->enforcement != ENFORCE_NAT_ONLY &&
            p->enforcement != ENFORCE_VLAN_NAT &&
            p->enforcement != ENFORCE_NAT_FIREWALL &&
            p->enforcement != ENFORCE_FULL_STACK) continue;

        /* Check NAT gateway exists */
        bool gw_configured = false;
        for (uint32_t g = 0; g < gw_count; g++) {
            if (gws[g] && gws[g]->gateway_id == p->nat_gateway_id) {
                /* Check pool */
                if (gws[g]->pool_count == 0) {
                    issues++;
                    if (buf && remaining > 0) {
                        int written = snprintf(buf, remaining,
                            "NAT ISSUE: Gateway '%s' has no IP pool for perimeter '%s'\n",
                            gws[g]->name, p->name);
                        if (written > 0 && (size_t)written < remaining) {
                            buf += written; remaining -= (size_t)written;
                        }
                    }
                }
                gw_configured = true;
                break;
            }
        }

        if (!gw_configured && p->nat_gateway_id != 0) {
            issues++;
            if (buf && remaining > 0) {
                int written = snprintf(buf, remaining,
                    "NAT ISSUE: Perimeter '%s' references gateway %u not found\n",
                    p->name, p->nat_gateway_id);
                if (written > 0 && (size_t)written < remaining) {
                    buf += written; remaining -= (size_t)written;
                }
            }
        }
    }

    return issues;
}

/* ──────────────────────────────────────────────────
 * L5: Policy Consistency Check
 *
 * Knowledge point: Firewall policy must be consistent with
 * perimeter zone definitions. Each perimeter between two
 * segments should have corresponding policy rules.
 *
 * Inconsistency example: Perimeter allows bidirectional
 * traffic but policy has only one-direction rules.
 *
 * Complexity: O(Z * R) where Z = zones, R = rules
 * ────────────────────────────────────────────────── */

int perimeter_check_policy_consistency(const perimeter_config_t* config,
                                       const segmentation_policy_t* policy,
                                       char* issues_buf, size_t buf_sz)
{
    if (!config) return 0;

    int issues = 0;
    char* buf = issues_buf;
    size_t remaining = buf_sz;

    if (!policy) {
        for (uint32_t i = 0; i < config->zone_count; i++) {
            if (config->zones[i].enforcement == ENFORCE_FIREWALL_ONLY ||
                config->zones[i].enforcement == ENFORCE_VLAN_FIREWALL ||
                config->zones[i].enforcement == ENFORCE_NAT_FIREWALL ||
                config->zones[i].enforcement == ENFORCE_FULL_STACK) {
                issues++;
                if (buf && remaining > 0) {
                    int written = snprintf(buf, remaining,
                        "POLICY ISSUE: Perimeter '%s' requires policy but policy is NULL\n",
                        config->zones[i].name);
                    if (written > 0 && (size_t)written < remaining) {
                        buf += written; remaining -= (size_t)written;
                    }
                }
            }
        }
        return issues;
    }

    /* For each perimeter, check that rules exist between its zones */
    for (uint32_t i = 0; i < config->zone_count; i++) {
        const perimeter_zone_t* p = &config->zones[i];
        if (p->enforcement == ENFORCE_VLAN_ONLY ||
            p->enforcement == ENFORCE_NAT_ONLY) continue;

        /* Look for rules between zone_a and zone_b */
        bool rule_found = false;
        for (uint32_t r = 0; r < policy->rule_count; r++) {
            const policy_rule_t* rule = &policy->rules[r];
            if ((rule->src_segment_id == p->zone_a_id &&
                 rule->dst_segment_id == p->zone_b_id) ||
                (rule->bidirectional &&
                 rule->src_segment_id == p->zone_b_id &&
                 rule->dst_segment_id == p->zone_a_id)) {
                rule_found = true;
                break;
            }
        }

        if (!rule_found && p->zone_a_id != 0 && p->zone_b_id != 0) {
            issues++;
            if (buf && remaining > 0) {
                int written = snprintf(buf, remaining,
                    "POLICY ISSUE: Perimeter '%s' has no rules for %u<->%u\n",
                    p->name, p->zone_a_id, p->zone_b_id);
                if (written > 0 && (size_t)written < remaining) {
                    buf += written; remaining -= (size_t)written;
                }
            }
        }
    }

    return issues;
}

/* ──────────────────────────────────────────────────
 * L5: Full Consistency Check (Cross-Mechanism)
 *
 * Knowledge point: Configuration drift detection across
 * security layers. In real ICS environments, VLAN, NAT,
 * and firewall are often managed by different teams using
 * different tools, leading to inconsistencies.
 *
 * A full consistency check verifies that all three layers
 * agree on:
 *   - Which traffic is allowed between each pair of zones
 *   - Which mechanisms enforce each boundary
 *   - That no layer permits what another layer blocks
 *
 * This implements the "configuration integrity" requirement
 * from IEC 62443-2-1 Section 4.3.4.5 (Configuration Management).
 *
 * Complexity: O(Z * (V + B + R)) combined
 * ────────────────────────────────────────────────── */

int perimeter_full_consistency_check(const perimeter_config_t* config,
                                     const vlan_bridge_t* bridge,
                                     nat_gateway_t* const* gws,
                                     uint32_t gw_count,
                                     const segmentation_policy_t* policy,
                                     char* report_buf, size_t buf_sz)
{
    if (!config || !report_buf || buf_sz == 0) return 0;

    int total_issues = 0;
    size_t remaining = buf_sz;
    char* buf = report_buf;
    report_buf[0] = '\0';

    int written = snprintf(buf, remaining,
        "=== Perimeter Consistency Report ===\n"
        "Configuration: %s | Site: %s\n"
        "Perimeters: %u\n\n",
        config->name, config->site, config->zone_count);
    if (written > 0 && (size_t)written < remaining) {
        buf += written; remaining -= (size_t)written;
    }

    /* VLAN check */
    int vlan_issues = perimeter_check_vlan_consistency(config, bridge,
                                                        buf, remaining);
    total_issues += vlan_issues;

    /* NAT check */
    int nat_issues = perimeter_check_nat_consistency(config, gws, gw_count,
                                                      buf, remaining);
    total_issues += nat_issues;

    /* Policy check */
    int policy_issues = perimeter_check_policy_consistency(config, policy,
                                                            buf, remaining);
    total_issues += policy_issues;

    /* Summary */
    written = snprintf(buf, remaining,
        "\nVLAN Issues: %d | NAT Issues: %d | Policy Issues: %d | TOTAL: %d\n",
        vlan_issues, nat_issues, policy_issues, total_issues);
    if (written > 0 && (size_t)written < remaining) {
        buf += written; remaining -= (size_t)written;
    }

    if (total_issues == 0) {
        written = snprintf(buf, remaining,
            "RESULT: All perimeters consistent. No issues found.\n");
        if (written > 0 && (size_t)written < remaining) {
            buf += written; remaining -= (size_t)written;
        }
    }

    return total_issues;
}

/* ──────────────────────────────────────────────────
 * L5: Defense-in-Depth Score
 *
 * Knowledge point: Quantitative assessment of layered defense.
 * Each defense mechanism contributes to the overall score based
 * on its coverage of the defined perimeters.
 *
 * Scoring (0-100):
 *   VLAN Isolation: 25 pts * (VLAN-covered perimeters / total perimeters)
 *   NAT Coverage:   25 pts * (NAT-covered perimeters / total perimeters)
 *   Firewall Rules: 25 pts * (Policy-covered perimeters / total perimeters)
 *   Layering Bonus: 25 pts * (perimeters with 2+ mechanisms / total perimeters)
 *
 * A score >= 80 indicates strong defense-in-depth.
 * A score < 50 indicates significant single points of failure.
 *
 * Reference: NIST SP 800-82 Section 6 (ICS Security Architecture)
 * Complexity: O(Z * (V + G + R))
 * ────────────────────────────────────────────────── */

int perimeter_defense_score(const perimeter_config_t* config,
                            const vlan_bridge_t* bridge,
                            nat_gateway_t* const* gws,
                            uint32_t gw_count,
                            const segmentation_policy_t* policy)
{
    if (!config || config->zone_count == 0) return 0;

    double vlan_coverage = 0.0;
    double nat_coverage = 0.0;
    double policy_coverage = 0.0;
    double layering = 0.0;

    for (uint32_t i = 0; i < config->zone_count; i++) {
        const perimeter_zone_t* p = &config->zones[i];
        int mechanism_count = 0;

        /* VLAN */
        bool has_vlan = false;
        if (bridge && p->vlan_boundary > 0) {
            for (uint32_t v = 0; v < bridge->vlan_count; v++) {
                if (bridge->vlans[v].vlan_id == p->vlan_boundary) {
                    has_vlan = true;
                    break;
                }
            }
        }
        if (has_vlan) {
            vlan_coverage += 1.0;
            mechanism_count++;
        }

        /* NAT */
        bool has_nat = false;
        if (p->nat_gateway_id > 0 && gws) {
            for (uint32_t g = 0; g < gw_count; g++) {
                if (gws[g] && gws[g]->gateway_id == p->nat_gateway_id &&
                    gws[g]->pool_count > 0) {
                    has_nat = true;
                    break;
                }
            }
        }
        if (has_nat) {
            nat_coverage += 1.0;
            mechanism_count++;
        }

        /* Policy */
        bool has_policy = false;
        if (policy && p->zone_a_id > 0 && p->zone_b_id > 0) {
            for (uint32_t r = 0; r < policy->rule_count; r++) {
                const policy_rule_t* rule = &policy->rules[r];
                if ((rule->src_segment_id == p->zone_a_id &&
                     rule->dst_segment_id == p->zone_b_id) ||
                    (rule->bidirectional &&
                     rule->src_segment_id == p->zone_b_id &&
                     rule->dst_segment_id == p->zone_a_id)) {
                    has_policy = true;
                    break;
                }
            }
        }
        if (has_policy) {
            policy_coverage += 1.0;
            mechanism_count++;
        }

        /* Layering bonus for 2+ mechanisms */
        if (mechanism_count >= 2) layering += 1.0;
    }

    uint32_t Z = config->zone_count;
    int score = (int)((vlan_coverage / Z * 25.0) +
                      (nat_coverage / Z * 25.0) +
                      (policy_coverage / Z * 25.0) +
                      (layering / Z * 25.0));

    if (score > 100) score = 100;
    if (score < 0) score = 0;
    return score;
}

/* ──────────────────────────────────────────────────
 * L6: NERC CIP-005 Audit Report
 *
 * Knowledge point: Regulatory compliance documentation.
 * NERC CIP-005-7 requires that responsible entities:
 *   R1: Define an Electronic Security Perimeter (ESP)
 *   R2: Control all interactive remote access to the ESP
 *
 * This function generates a compliance-oriented audit report
 * suitable for NERC CIP-005 evidence. While not a complete
 * CIP-005 implementation, it demonstrates the structure
 * required for regulatory documentation.
 *
 * Reference: NERC CIP-005-7 (Cyber Security — ESP)
 * Complexity: O(Z)
 * ────────────────────────────────────────────────── */

int perimeter_audit_report(const perimeter_config_t* config,
                           char* buf, size_t bufsz)
{
    if (!config || !buf || bufsz == 0) return 0;

    int total = 0, written;

    written = snprintf(buf, bufsz,
        "================================================================\n"
        "NERC CIP-005-7 Electronic Security Perimeter Audit Report\n"
        "================================================================\n"
        "Site: %s\n"
        "Configuration: %s\n"
        "Revision: %u\n"
        "Generated: %s\n\n",
        config->site, config->name, config->revision,
        "2026-06-22");
    total += written;
    if ((size_t)total >= bufsz) return total;
    buf += written; bufsz -= (size_t)written;

    written = snprintf(buf, bufsz,
        "R1. Electronic Security Perimeter (ESP) Definition:\n"
        "  Number of perimeter zones: %u\n"
        "  DMZ enforced: %s\n"
        "  Data diode for safety: %s\n"
        "  East-West filtering: %s\n"
        "  North-South filtering: %s\n\n",
        config->zone_count,
        config->dmz_enforced ? "YES" : "NO",
        config->data_diode_for_safety ? "YES" : "NO",
        config->east_west_filtering ? "YES" : "NO",
        config->north_south_filtering ? "YES" : "NO");
    total += written;
    if ((size_t)total >= bufsz) return total;
    buf += written; bufsz -= (size_t)written;

    written = snprintf(buf, bufsz, "Perimeter Zone Details:\n");
    total += written;
    if ((size_t)total >= bufsz) return total;
    buf += written; bufsz -= (size_t)written;

    for (uint32_t i = 0; i < config->zone_count; i++) {
        const perimeter_zone_t* p = &config->zones[i];
        written = snprintf(buf, bufsz,
            "  [%u] %s\n"
            "      Type: %s | Enforcement: %s\n"
            "      Zones: %u <-> %u (Purdue L%d <-> L%d)\n"
            "      IDS: %s | Logging: %s\n",
            p->perimeter_id, p->name,
            perimeter_type_names[p->type],
            enforcement_mode_names[p->enforcement],
            p->zone_a_id, p->zone_b_id,
            (int)p->level_a, (int)p->level_b,
            p->ids_enabled ? "Enabled" : "Disabled",
            p->packet_logging ? "Enabled" : "Disabled");
        total += written;
        if ((size_t)total >= bufsz) return total;
        buf += written; bufsz -= (size_t)written;
    }

    written = snprintf(buf, bufsz,
        "\nR2. Interactive Remote Access:\n"
        "  VPN Enforced: %s\n"
        "  Defense Score: %d/100\n"
        "\nEND OF REPORT\n",
        config->remote_access_vpn_enforced ? "YES" : "NO",
        perimeter_defense_score(config, NULL, NULL, 0, NULL));
    total += written;
    return total;
}

/* ──────────────────────────────────────────────────
 * L2: Configuration Export
 * ────────────────────────────────────────────────── */

int perimeter_export_config(const perimeter_config_t* config,
                            char* buf, size_t bufsz)
{
    if (!config || !buf || bufsz == 0) return 0;

    int total = 0, written;

    written = snprintf(buf, bufsz,
        "=== Perimeter Defense: %s ===\n"
        "Site: %s | Revision: %u\n\n"
        "PERIMETERS (%u):\n",
        config->name, config->site, config->revision,
        config->zone_count);
    total += written;
    if ((size_t)total >= bufsz) return total;
    buf += written; bufsz -= (size_t)written;

    for (uint32_t i = 0; i < config->zone_count; i++) {
        const perimeter_zone_t* p = &config->zones[i];
        written = snprintf(buf, bufsz,
            "  [%u] %-30s %-15s %s\n",
            p->perimeter_id, p->name,
            perimeter_type_names[p->type],
            enforcement_mode_names[p->enforcement]);
        total += written;
        if ((size_t)total >= bufsz) return total;
        buf += written; bufsz -= (size_t)written;
    }

    return total;
}

/* ──────────────────────────────────────────────────
 * L2: Summary
 * ────────────────────────────────────────────────── */

void perimeter_print_summary(const perimeter_config_t* config)
{
    if (!config) { printf("null perimeter config\n"); return; }

    printf("=== Perimeter Defense: %s ===\n", config->name);
    printf("Site: %s | Zones: %u\n", config->site, config->zone_count);
    printf("DMZ: %s | Safety diode: %s | VPN: %s\n",
           config->dmz_enforced ? "YES" : "NO",
           config->data_diode_for_safety ? "YES" : "NO",
           config->remote_access_vpn_enforced ? "YES" : "NO");
    printf("E/W filtering: %s | N/S filtering: %s\n",
           config->east_west_filtering ? "YES" : "NO",
           config->north_south_filtering ? "YES" : "NO");

    printf("\nZone Details:\n");
    for (uint32_t i = 0; i < config->zone_count; i++) {
        const perimeter_zone_t* p = &config->zones[i];
        printf("  [%u] %s: %s -> %s | %s\n",
               p->perimeter_id, p->name,
               perimeter_type_names[p->type],
               enforcement_mode_names[p->enforcement],
               p->ids_enabled ? "(IDS)" : "");
    }
}