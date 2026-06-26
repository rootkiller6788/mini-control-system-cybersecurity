/**
 * @file security_zone.c
 * @brief IEC 62443 Security Zone implementation
 *
 * Implements the core Zone concept: lifecycle management, SL vector
 * operations, asset grouping, and compliance verification.
 *
 * Complexity bounds:
 *   zone_create/zone_destroy:          O(1) amortized (memory allocation)
 *   zone_set_sl_*:                     O(1)
 *   zone_add_asset/zone_remove_asset:  O(n) where n = asset_count (linear scan)
 *   zone_compute_sl_gap:               O(1) (7-element vector subtraction)
 *   zone_is_compliant:                 O(1)
 *   zone_risk_score:                   O(1)
 *   zone_recalculate_sl_capability:    O(n) where n = asset_count
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <math.h>
#include "security_zone.h"

/* ──────────────────────────────────────────────
 * L1: Static string tables
 * ─────────────────────────────────────────────── */

const char* const fr_names[IEC62443_NUM_FR] = {
    [FR_IAC] = "Identification & Authentication Control",
    [FR_UC]  = "Use Control",
    [FR_SI]  = "System Integrity",
    [FR_DC]  = "Data Confidentiality",
    [FR_RDF] = "Restricted Data Flow",
    [FR_TRE] = "Timely Response to Events",
    [FR_RA]  = "Resource Availability"
};

const char* const zone_type_names[] = {
    [ZONE_TYPE_ENTERPRISE]    = "Enterprise Zone (Level 4/5)",
    [ZONE_TYPE_DMZ]           = "DMZ (Demilitarized Zone)",
    [ZONE_TYPE_MANUFACTURING] = "Manufacturing Operations (Level 3)",
    [ZONE_TYPE_SUPERVISORY]   = "Supervisory Control (Level 2)",
    [ZONE_TYPE_CONTROL]       = "Process Control (Level 1)",
    [ZONE_TYPE_SAFETY]        = "Safety Instrumented System (SIS)",
    [ZONE_TYPE_FIELD]         = "Field Devices (Level 0)"
};

const char* const criticality_names[] = {
    [CRITICALITY_NEGLIGIBLE] = "Negligible",
    [CRITICALITY_LOW]        = "Low",
    [CRITICALITY_MEDIUM]     = "Medium",
    [CRITICALITY_HIGH]       = "High",
    [CRITICALITY_CRITICAL]   = "Critical"
};

/* ──────────────────────────────────────────────
 * L2: Zone lifecycle
 * ─────────────────────────────────────────────── */

security_zone_t* zone_create(const char* name, zone_type_t type, uint32_t zone_id)
{
    security_zone_t* zone = (security_zone_t*)calloc(1, sizeof(security_zone_t));
    if (!zone) {
        return NULL;  /* calloc failed */
    }

    zone->zone_id = zone_id;
    strncpy(zone->name, name, ZONE_NAME_MAX - 1);
    zone->name[ZONE_NAME_MAX - 1] = '\0';
    zone->type = type;
    zone->criticality = CRITICALITY_LOW;
    zone->parent_zone_id = 0;
    zone->exposure_score = 0.5;  /* default moderate exposure */
    zone->is_integrated = false;
    zone->asset_count = 0;

    /* Initialize all SL vectors to zero */
    memset(&zone->sl_target, 0, sizeof(sl_vector_t));
    memset(&zone->sl_achieved, 0, sizeof(sl_vector_t));
    memset(&zone->sl_capability, SL_4, sizeof(sl_vector_t));

    /* Ensure asset pointers are NULL */
    for (uint32_t i = 0; i < ZONE_MAX_ASSETS; i++) {
        zone->assets[i] = NULL;
    }

    return zone;
}

void zone_destroy(security_zone_t** zone_ptr)
{
    if (!zone_ptr || !*zone_ptr) return;

    security_zone_t* zone = *zone_ptr;

    /* Free all contained assets */
    for (uint32_t i = 0; i < zone->asset_count; i++) {
        if (zone->assets[i]) {
            free(zone->assets[i]);
            zone->assets[i] = NULL;
        }
    }

    free(zone);
    *zone_ptr = NULL;
}

/* ──────────────────────────────────────────────
 * L2: SL vector setters
 * Each validates that the security level is within range.
 * ─────────────────────────────────────────────── */

int zone_set_sl_target(security_zone_t* zone, foundational_requirement_t fr,
                       security_level_t level)
{
    if (!zone) return -1;
    if (fr < 0 || fr >= IEC62443_NUM_FR) return -1;
    if (level < SL_0 || level > SL_4) return -1;

    zone->sl_target.levels[fr] = (uint8_t)level;
    return 0;
}

int zone_set_sl_achieved(security_zone_t* zone, foundational_requirement_t fr,
                         security_level_t level)
{
    if (!zone) return -1;
    if (fr < 0 || fr >= IEC62443_NUM_FR) return -1;
    if (level < SL_0 || level > SL_4) return -1;

    zone->sl_achieved.levels[fr] = (uint8_t)level;
    return 0;
}

int zone_set_sl_capability(security_zone_t* zone, foundational_requirement_t fr,
                           security_level_t level)
{
    if (!zone) return -1;
    if (fr < 0 || fr >= IEC62443_NUM_FR) return -1;
    if (level < SL_0 || level > SL_4) return -1;

    zone->sl_capability.levels[fr] = (uint8_t)level;
    return 0;
}

/* ──────────────────────────────────────────────
 * L2: Asset management
 * ─────────────────────────────────────────────── */

int zone_add_asset(security_zone_t* zone, asset_t* asset)
{
    if (!zone || !asset) return -1;
    if (zone->asset_count >= ZONE_MAX_ASSETS) return -1;

    /* Check for duplicate asset ID */
    for (uint32_t i = 0; i < zone->asset_count; i++) {
        if (zone->assets[i] && zone->assets[i]->asset_id == asset->asset_id) {
            return -1;  /* duplicate asset */
        }
    }

    zone->assets[zone->asset_count] = asset;
    zone->asset_count++;

    /* Recalculate zone SL-C from minimum of all asset capabilities */
    zone_recalculate_sl_capability(zone);

    return 0;
}

int zone_remove_asset(security_zone_t* zone, uint32_t asset_id)
{
    if (!zone) return -1;

    int found_idx = -1;
    for (uint32_t i = 0; i < zone->asset_count; i++) {
        if (zone->assets[i] && zone->assets[i]->asset_id == asset_id) {
            found_idx = (int)i;
            break;
        }
    }

    if (found_idx < 0) return -1;  /* not found */

    free(zone->assets[found_idx]);

    /* Compact the array */
    for (uint32_t i = (uint32_t)found_idx; i < zone->asset_count - 1; i++) {
        zone->assets[i] = zone->assets[i + 1];
    }
    zone->assets[zone->asset_count - 1] = NULL;
    zone->asset_count--;

    /* Recalculate zone SL-C */
    zone_recalculate_sl_capability(zone);

    return 0;
}

/* ──────────────────────────────────────────────
 * L4: Zone SL-C recalculation
 *
 * The zone's inherent capability is limited by the LEAST capable
 * asset it contains (weakest-link principle).
 * ─────────────────────────────────────────────── */

void zone_recalculate_sl_capability(security_zone_t* zone)
{
    if (!zone) return;

    /* Start with maximum capability; reduce by assets */
    for (int fr = 0; fr < IEC62443_NUM_FR; fr++) {
        uint8_t min_cap = SL_4;  /* start at maximum */

        for (uint32_t i = 0; i < zone->asset_count; i++) {
            if (zone->assets[i]) {
                uint8_t asset_level = zone->assets[i]->sl_capability.levels[fr];
                if (asset_level < min_cap) {
                    min_cap = asset_level;
                }
            }
        }

        /* If no assets, retain current setting; otherwise use minimum */
        if (zone->asset_count > 0) {
            zone->sl_capability.levels[fr] = min_cap;
        }
    }
}

/* ──────────────────────────────────────────────
 * L4: SL Gap computation
 *
 * Gap[i] = max(0, SL-T[i] - SL-A[i])
 * Used to identify where security improvements are needed.
 * ─────────────────────────────────────────────── */

int zone_compute_sl_gap(const security_zone_t* zone, int8_t gap_out[IEC62443_NUM_FR])
{
    if (!zone || !gap_out) return -1;

    for (int i = 0; i < IEC62443_NUM_FR; i++) {
        int8_t gap = (int8_t)zone->sl_target.levels[i]
                     - (int8_t)zone->sl_achieved.levels[i];
        gap_out[i] = (gap > 0) ? gap : 0;
    }

    return 0;
}

/* ──────────────────────────────────────────────
 * L4: Zone compliance check
 *
 * Per IEC 62443-3-3: A zone is compliant when
 * SL-A[i] >= SL-T[i] for all 7 foundational requirements.
 * ─────────────────────────────────────────────── */

bool zone_is_compliant(const security_zone_t* zone)
{
    if (!zone) return false;

    for (int i = 0; i < IEC62443_NUM_FR; i++) {
        if (zone->sl_achieved.levels[i] < zone->sl_target.levels[i]) {
            return false;
        }
    }
    return true;
}

/* ──────────────────────────────────────────────
 * L5: Zone risk score computation
 *
 * Risk score combines criticality, exposure, and security gap:
 *   risk = (criticality_weight * exposure_score * gap_factor)
 *
 * criticality_weight: maps CRITICALITY_* to [0.0, 1.0]
 * exposure_score:    already in [0.0, 1.0]
 * gap_factor:        normalized max gap across FRs
 * ─────────────────────────────────────────────── */

double zone_risk_score(const security_zone_t* zone)
{
    if (!zone) return 0.0;

    /* Map criticality to weight */
    double crit_weight;
    switch (zone->criticality) {
        case CRITICALITY_NEGLIGIBLE: crit_weight = 0.0;  break;
        case CRITICALITY_LOW:        crit_weight = 0.25; break;
        case CRITICALITY_MEDIUM:     crit_weight = 0.50; break;
        case CRITICALITY_HIGH:       crit_weight = 0.75; break;
        case CRITICALITY_CRITICAL:   crit_weight = 1.0;  break;
        default:                     crit_weight = 0.25; break;
    }

    /* Compute maximum SL gap */
    int8_t gap[IEC62443_NUM_FR];
    zone_compute_sl_gap(zone, gap);

    int8_t max_gap = 0;
    for (int i = 0; i < IEC62443_NUM_FR; i++) {
        if (gap[i] > max_gap) max_gap = gap[i];
    }

    /* Normalize gap to [0, 1]: max possible gap is 4 */
    double gap_factor = (double)max_gap / 4.0;

    return crit_weight * zone->exposure_score * gap_factor;
}

/* ──────────────────────────────────────────────
 * L4: SL achievability check
 *
 * A zone's SL-T is achievable only if no FR requires a level
 * that exceeds the zone's inherent capability (SL-C).
 * ─────────────────────────────────────────────── */

bool zone_sl_achievable(const security_zone_t* zone)
{
    if (!zone) return false;

    for (int i = 0; i < IEC62443_NUM_FR; i++) {
        if (zone->sl_target.levels[i] > zone->sl_capability.levels[i]) {
            return false;  /* capability insufficient for target */
        }
    }
    return true;
}

/* ──────────────────────────────────────────────
 * L2: Zone description and reporting
 * ─────────────────────────────────────────────── */

int zone_describe(const security_zone_t* zone, char* buf, size_t bufsz)
{
    if (!zone || !buf || bufsz == 0) return 0;

    int written = snprintf(buf, bufsz,
        "Zone %u: %s\n"
        "  Type: %s\n"
        "  Criticality: %s\n"
        "  Assets: %u\n"
        "  Exposure Score: %.2f\n"
        "  SL Target:  [%u %u %u %u %u %u %u]\n"
        "  SL Achieved:[%u %u %u %u %u %u %u]\n"
        "  SL Capability:[%u %u %u %u %u %u %u]\n"
        "  Compliant: %s | Achievable: %s\n"
        "  Risk Score: %.3f\n",
        zone->zone_id,
        zone->name,
        zone_type_names[zone->type],
        criticality_names[zone->criticality],
        zone->asset_count,
        zone->exposure_score,
        zone->sl_target.levels[0], zone->sl_target.levels[1],
        zone->sl_target.levels[2], zone->sl_target.levels[3],
        zone->sl_target.levels[4], zone->sl_target.levels[5],
        zone->sl_target.levels[6],
        zone->sl_achieved.levels[0], zone->sl_achieved.levels[1],
        zone->sl_achieved.levels[2], zone->sl_achieved.levels[3],
        zone->sl_achieved.levels[4], zone->sl_achieved.levels[5],
        zone->sl_achieved.levels[6],
        zone->sl_capability.levels[0], zone->sl_capability.levels[1],
        zone->sl_capability.levels[2], zone->sl_capability.levels[3],
        zone->sl_capability.levels[4], zone->sl_capability.levels[5],
        zone->sl_capability.levels[6],
        zone_is_compliant(zone) ? "YES" : "NO",
        zone_sl_achievable(zone) ? "YES" : "NO",
        zone_risk_score(zone)
    );

    return (written < 0) ? 0 : written;
}

void zone_print_summary(const security_zone_t* zone)
{
    if (!zone) {
        printf("(null zone)\n");
        return;
    }

    char buf[1024];
    zone_describe(zone, buf, sizeof(buf));
    printf("%s", buf);
}

/* ──────────────────────────────────────────────
 * L4: Criticality to minimum SL mapping
 *
 * Per IEC 62443-3-2 guidance:
 *   Negligible → SL 0: No special protection needed
 *   Low        → SL 1: Casual/coincidental protection
 *   Medium     → SL 2: Protection against simple intentional attacks
 *   High       → SL 3: Protection against sophisticated attacks
 *   Critical   → SL 4: Protection against APT/nation-state threats
 * ─────────────────────────────────────────────── */

security_level_t zone_criticality_to_min_sl(zone_criticality_t crit)
{
    switch (crit) {
        case CRITICALITY_NEGLIGIBLE: return SL_0;
        case CRITICALITY_LOW:        return SL_1;
        case CRITICALITY_MEDIUM:     return SL_2;
        case CRITICALITY_HIGH:       return SL_3;
        case CRITICALITY_CRITICAL:   return SL_4;
        default:                     return SL_0;
    }
}
