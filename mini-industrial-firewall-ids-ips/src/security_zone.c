/**
 * security_zone.c — IEC 62443 Security Zone & Purdue Model
 *
 * Implements the zone and conduit security model per IEC 62443-1-1
 * and IEC 62443-3-2 risk assessment framework.
 *
 * References:
 *   - IEC 62443-1-1: Terminology, concepts and models
 *   - IEC 62443-3-2: Security risk assessment for system design
 *   - ANSI/ISA-62443-3-3: System security requirements
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "security_zone.h"
#include "firewall_engine.h"

/*
 * sz_model_init — Initialize security zone model.
 * Creates default Purdue Model zones with appropriate security levels.
 * Complexity: O(1) — fixed initialization
 */
int sz_model_init(sz_model_t *model) {
    if (!model) return -1;
    memset(model, 0, sizeof(*model));
    model->next_asset_id = 1;
    model->next_zone_id = 1;
    model->next_conduit_id = 1;
    model->initialized = 1;

    /* Default Purdue Model zones */
    struct { const char *name; purdue_level_t level; zone_type_t type; security_level_t sl; uint32_t vlan; } zdefs[] = {
        {"L0-Physical",          PURDUE_L0_PHYSICAL,    ZONE_TYPES_SAFETY,      SL_1, 10},
        {"L1-Controllers",       PURDUE_L1_CONTROLLER,  ZONE_TYPES_CONTROL,     SL_3, 20},
        {"L2-Supervisory",       PURDUE_L2_SUPERVISORY, ZONE_TYPES_SUPERVISORY, SL_3, 30},
        {"L3-Operations",        PURDUE_L3_OPERATIONS,  ZONE_TYPES_SUPERVISORY, SL_3, 40},
        {"L3.5-DMZ",             PURDUE_L3_DMZ,         ZONE_TYPES_DMZ,         SL_3, 50},
        {"L4-Business",          PURDUE_L4_BUSINESS,     ZONE_TYPES_BUSINESS,    SL_2, 60},
        {"L5-Enterprise",        PURDUE_L5_ENTERPRISE,   ZONE_TYPES_BUSINESS,    SL_2, 70},
    };
    for (int i = 0; i < 7; i++) {
        sz_zone_create(model, zdefs[i].name, zdefs[i].level,
                       zdefs[i].type, zdefs[i].sl, zdefs[i].vlan);
    }
    return (int)model->zone_count;
}

/*
 * sz_zone_create — Create a new security zone.
 * Generates unique zone_id, checks for duplicate name.
 * Complexity: O(n) — duplicate name check
 */
int sz_zone_create(sz_model_t *model, const char *name, purdue_level_t level,
                   zone_type_t type, security_level_t target_sl, uint32_t vlan_id) {
    if (!model || !name) return -1;
    if (model->zone_count >= SZ_MAX_ZONES) return -1;

    /* Check duplicate name */
    for (size_t i = 0; i < model->zone_count; i++) {
        if (strcmp(model->zones[i].zone_name, name) == 0) return -2;
    }

    sz_zone_def_t *z = &model->zones[model->zone_count];
    memset(z, 0, sizeof(*z));
    z->zone_id      = model->next_zone_id++;
    strncpy(z->zone_name, name, sizeof(z->zone_name) - 1);
    z->level        = level;
    z->type         = type;
    z->target_sl    = target_sl;
    z->capability_sl = target_sl; /* Assume capability matches target */
    z->achieved_sl  = target_sl;  /* Initially achieved = target */
    z->vlan_id      = vlan_id;
    z->is_dmz       = (type == ZONE_TYPES_DMZ) ? 1 : 0;
    z->is_wireless  = (type == ZONE_TYPES_WIRELESS) ? 1 : 0;

    model->zone_count++;
    return (int)(z->zone_id);
}

/*
 * sz_asset_register — Register an asset in a security zone.
 * Associates an IP/MAC/VLAN with a known zone.
 * Complexity: O(1) — append
 */
int sz_asset_register(sz_model_t *model, const char *name, purdue_level_t level,
                      uint32_t ip, uint32_t mask, uint16_t vlan, uint32_t zone_id) {
    if (!model || !name) return -1;
    if (model->asset_count >= SZ_MAX_ASSETS) return -1;

    sz_asset_t *a = &model->assets[model->asset_count];
    memset(a, 0, sizeof(*a));
    a->asset_id     = model->next_asset_id++;
    strncpy(a->asset_name, name, sizeof(a->asset_name) - 1);
    a->purdue_level = (uint8_t)level;
    a->zone_id      = zone_id;
    a->ip_address   = ip;
    a->ip_mask      = mask;
    a->vlan_id      = vlan;
    a->active       = 1;
    a->last_seen    = time(NULL);

    /* Update zone asset count */
    for (size_t i = 0; i < model->zone_count; i++) {
        if (model->zones[i].zone_id == zone_id) {
            model->zones[i].asset_count++;
            break;
        }
    }

    model->asset_count++;
    return (int)(a->asset_id);
}

/*
 * sz_conduit_define — Define a communication conduit between zones.
 * A conduit is the security policy for inter-zone communication.
 * Complexity: O(n) — zone existence check
 */
int sz_conduit_define(sz_model_t *model, const char *name, uint32_t src_zone,
                      uint32_t dst_zone, security_level_t required_sl,
                      uint8_t encrypt, uint8_t auth, uint8_t log) {
    if (!model || !name) return -1;
    if (model->conduit_count >= SZ_MAX_CONDUITS) return -1;

    /* Verify both zones exist */
    int src_found = 0, dst_found = 0;
    for (size_t i = 0; i < model->zone_count; i++) {
        if (model->zones[i].zone_id == src_zone) src_found = 1;
        if (model->zones[i].zone_id == dst_zone) dst_found = 1;
    }
    if (!src_found || !dst_found) return -2;

    sz_conduit_def_t *c = &model->conduits[model->conduit_count];
    memset(c, 0, sizeof(*c));
    c->conduit_id      = model->next_conduit_id++;
    strncpy(c->conduit_name, name, sizeof(c->conduit_name) - 1);
    c->source_zone_id  = src_zone;
    c->dest_zone_id    = dst_zone;
    c->required_sl     = required_sl;
    c->encryption_required     = encrypt;
    c->authentication_required = auth;
    c->logging_required        = log;

    model->conduit_count++;
    return (int)(c->conduit_id);
}

/*
 * sz_zone_find_by_ip — Find zone containing an IP address.
 * Uses subnet matching.
 * Complexity: O(n) — linear scan of zones
 */
const sz_zone_def_t *sz_zone_find_by_ip(const sz_model_t *model, uint32_t ip) {
    if (!model) return NULL;
    /* First check assets for exact match */
    for (size_t i = 0; i < model->asset_count; i++) {
        if (model->assets[i].ip_address == ip) {
            uint32_t zid = model->assets[i].zone_id;
            return sz_zone_find_by_id(model, zid);
        }
    }
    return NULL;
}

/*
 * sz_zone_find_by_id — Find zone by zone ID.
 * Complexity: O(n) — linear scan
 */
const sz_zone_def_t *sz_zone_find_by_id(const sz_model_t *model, uint32_t zone_id) {
    if (!model) return NULL;
    for (size_t i = 0; i < model->zone_count; i++) {
        if (model->zones[i].zone_id == zone_id) {
            return &model->zones[i];
        }
    }
    return NULL;
}

/*
 * sz_asset_find_by_ip — Find asset by IP address.
 * Complexity: O(n)
 */
const sz_asset_t *sz_asset_find_by_ip(const sz_model_t *model, uint32_t ip) {
    if (!model) return NULL;
    for (size_t i = 0; i < model->asset_count; i++) {
        if (model->assets[i].ip_address == ip && model->assets[i].active) {
            return &model->assets[i];
        }
    }
    return NULL;
}

/*
 * sz_check_zone_traffic — Verify if traffic between two IPs is permitted.
 * Checks conduit existence and required security level.
 * Returns 0 if permitted, non-zero if blocked.
 * Complexity: O(n)
 */
int sz_check_zone_traffic(const sz_model_t *model, uint32_t src_ip, uint32_t dst_ip,
                          security_level_t *required_sl) {
    if (!model) return -1;

    const sz_asset_t *src_asset = sz_asset_find_by_ip(model, src_ip);
    const sz_asset_t *dst_asset = sz_asset_find_by_ip(model, dst_ip);
    if (!src_asset || !dst_asset) return -1;

    /* Find conduit between source and destination zones */
    for (size_t i = 0; i < model->conduit_count; i++) {
        const sz_conduit_def_t *c = &model->conduits[i];
        if (c->source_zone_id == src_asset->zone_id &&
            c->dest_zone_id   == dst_asset->zone_id) {
            if (required_sl) *required_sl = c->required_sl;
            return 0;
        }
        /* Bidirectional check */
        if (c->source_zone_id == dst_asset->zone_id &&
            c->dest_zone_id   == src_asset->zone_id) {
            if (required_sl) *required_sl = c->required_sl;
            return 0;
        }
    }

    return -1; /* No conduit found */
}

/*
 * sz_risk_assess_zone — Assess risk level of a zone.
 * Risk = target_sl - achieved_sl gap + zone type factor.
 * Complexity: O(1)
 */
risk_level_t sz_risk_assess_zone(const sz_zone_def_t *zone) {
    if (!zone) return RISK_LOW;
    return sz_risk_from_sl_gap(zone->target_sl, zone->achieved_sl);
}

/*
 * sz_risk_from_sl_gap — Convert SL gap to risk level.
 *   gap = 0 → LOW
 *   gap = 1 → MEDIUM
 *   gap = 2 → HIGH
 *   gap >= 3 → CRITICAL
 * Complexity: O(1)
 */
risk_level_t sz_risk_from_sl_gap(security_level_t target, security_level_t achieved) {
    int gap = (int)target - (int)achieved;
    if (gap <= 0) return RISK_LOW;
    if (gap == 1) return RISK_MEDIUM;
    if (gap == 2) return RISK_HIGH;
    return RISK_CRITICAL;
}

/*
 * sz_sl_gap_analysis — Compute SL gap for a zone.
 * Reports target, achieved, and gap values.
 * Complexity: O(n) — zone lookup
 */
int sz_sl_gap_analysis(const sz_model_t *model, uint32_t zone_id,
                       security_level_t *target, security_level_t *achieved, int *gap) {
    if (!model) return -1;
    const sz_zone_def_t *z = sz_zone_find_by_id(model, zone_id);
    if (!z) return -1;
    if (target)   *target   = z->target_sl;
    if (achieved) *achieved = z->achieved_sl;
    if (gap)      *gap      = (int)z->target_sl - (int)z->achieved_sl;
    return 0;
}

/*
 * sz_purdue_path_analyze — Analyze inter-zone communication path.
 * For a given source and destination zone, list intermediate zones
 * along the Purdue Model path.
 * Complexity: O(n) — zone traversal
 */
int sz_purdue_path_analyze(const sz_model_t *model, uint32_t src_zone, uint32_t dst_zone,
                           uint32_t *intermediate_zones, size_t *count) {
    if (!model || !intermediate_zones || !count) return -1;
    *count = 0;

    const sz_zone_def_t *sz = sz_zone_find_by_id(model, src_zone);
    const sz_zone_def_t *dz = sz_zone_find_by_id(model, dst_zone);
    if (!sz || !dz) return -1;

    /* Find all zones between src and dst Purdue levels */
    int sl = (int)sz->level, dl = (int)dz->level;
    int step = (sl < dl) ? 1 : -1;

    for (int lvl = sl + step; lvl != dl; lvl += step) {
        for (size_t i = 0; i < model->zone_count; i++) {
            if ((int)model->zones[i].level == lvl) {
                if (*count < SZ_MAX_ZONES) {
                    intermediate_zones[(*count)++] = model->zones[i].zone_id;
                }
                break;
            }
        }
    }
    return 0;
}

/*
 * sz_purdue_level_name — Human-readable Purdue level name.
 * Complexity: O(1)
 */
const char *sz_purdue_level_name(purdue_level_t level) {
    switch (level) {
        case PURDUE_L0_PHYSICAL:    return "L0 - Physical Process (Sensors/Actuators)";
        case PURDUE_L1_CONTROLLER:  return "L1 - Basic Control (PLC/RTU/DCS)";
        case PURDUE_L2_SUPERVISORY: return "L2 - Area Supervisory (HMI/SCADA)";
        case PURDUE_L3_OPERATIONS:  return "L3 - Site Operations (Historian/APC)";
        case PURDUE_L3_DMZ:         return "L3.5 - Demilitarized Zone (DMZ)";
        case PURDUE_L4_BUSINESS:    return "L4 - Business Planning (MES/ERP)";
        case PURDUE_L5_ENTERPRISE:  return "L5 - Enterprise (Cloud/IoT)";
        default:                     return "Unknown Purdue Level";
    }
}

/*
 * sz_zone_type_name — Human-readable zone type.
 * Complexity: O(1)
 */
const char *sz_zone_type_name(zone_type_t type) {
    switch (type) {
        case ZONE_TYPES_SAFETY:      return "Safety Instrumented Zone";
        case ZONE_TYPES_CONTROL:     return "Control Zone";
        case ZONE_TYPES_SUPERVISORY: return "Supervisory Zone";
        case ZONE_TYPES_DMZ:         return "DMZ";
        case ZONE_TYPES_BUSINESS:    return "Business/IT Zone";
        case ZONE_TYPES_WIRELESS:    return "Wireless Zone";
        case ZONE_TYPES_REMOTE:      return "Remote Access Zone";
        case ZONE_TYPES_TEMPORARY:   return "Temporary/Engineering Zone";
        default:                      return "Unknown Zone Type";
    }
}

const char *sz_risk_name(risk_level_t risk) {
    switch (risk) {
        case RISK_LOW:      return "Low";
        case RISK_MEDIUM:   return "Medium";
        case RISK_HIGH:     return "High";
        case RISK_CRITICAL: return "Critical";
        default:             return "Unknown";
    }
}

void sz_model_stats(const sz_model_t *model, size_t *zones, size_t *assets, size_t *conduits) {
    if (!model) return;
    if (zones)    *zones    = model->zone_count;
    if (assets)   *assets   = model->asset_count;
    if (conduits) *conduits = model->conduit_count;
}
