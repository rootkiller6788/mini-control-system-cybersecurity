/**
 * security_zone.h — IEC 62443 Security Zone & Purdue Model Implementation
 *
 * Implements the IEC 62443 zone and conduit security model for
 * industrial automation and control systems (IACS).
 *
 * Knowledge Coverage:
 *   L1: Zone, conduit, security level (SL), Purdue Model levels 0-5
 *   L2: Defense-in-depth, segmentation, DMZ, least privilege
 *   L3: Zone membership via IP subnet, VLAN, or asset identity
 *   L4: IEC 62443-1-1 terminology, IEC 62443-3-2 risk assessment
 *   L5: Risk scoring via zone SL × conduit SL requirement
 *   L6: Purdue Model inter-level communication analysis
 *   L7: Cisco/SCALANCE VLAN-based zone segmentation
 *   L8: Dynamic zone reassignment based on behavior
 *   L9: Zero-trust architecture for OT, micro-segmentation
 */

#ifndef SECURITY_ZONE_H
#define SECURITY_ZONE_H

#include <stdint.h>
#include <stddef.h>
#include <time.h>
#include "firewall_engine.h"

/* Purdue Model levels */
typedef enum {
    PURDUE_L0_PHYSICAL     = 0,
    PURDUE_L1_CONTROLLER   = 1,
    PURDUE_L2_SUPERVISORY  = 2,
    PURDUE_L3_OPERATIONS   = 3,
    PURDUE_L3_DMZ          = 35,
    PURDUE_L4_BUSINESS     = 4,
    PURDUE_L5_ENTERPRISE   = 5
} purdue_level_t;

typedef enum {
    ZONE_TYPES_SAFETY      = 0,
    ZONE_TYPES_CONTROL     = 1,
    ZONE_TYPES_SUPERVISORY = 2,
    ZONE_TYPES_DMZ         = 3,
    ZONE_TYPES_BUSINESS    = 4,
    ZONE_TYPES_WIRELESS    = 5,
    ZONE_TYPES_REMOTE      = 6,
    ZONE_TYPES_TEMPORARY   = 7
} zone_type_t;

typedef enum {
    RISK_LOW      = 0,
    RISK_MEDIUM   = 1,
    RISK_HIGH     = 2,
    RISK_CRITICAL = 3
} risk_level_t;

typedef struct {
    uint32_t asset_id;
    char     asset_name[64];
    uint8_t  purdue_level;
    uint32_t zone_id;
    uint32_t ip_address;
    uint32_t ip_mask;
    uint8_t  mac_address[6];
    uint16_t vlan_id;
    zone_type_t zone_type;
    security_level_t target_sl;
    security_level_t achieved_sl;
    risk_level_t risk;
    time_t   last_seen;
    uint8_t  active;
} sz_asset_t;

typedef struct {
    uint32_t     zone_id;
    char         zone_name[64];
    purdue_level_t level;
    zone_type_t  type;
    security_level_t target_sl;
    security_level_t capability_sl;
    security_level_t achieved_sl;
    uint32_t     vlan_id;
    uint32_t     subnet;
    uint32_t     subnet_mask;
    size_t       asset_count;
    char         description[256];
    uint8_t      is_dmz;
    uint8_t      is_wireless;
} sz_zone_def_t;

typedef struct {
    uint32_t conduit_id;
    char     conduit_name[64];
    uint32_t source_zone_id;
    uint32_t dest_zone_id;
    security_level_t required_sl;
    risk_level_t risk;
    uint8_t  encryption_required;
    uint8_t  authentication_required;
    uint8_t  logging_required;
    uint8_t  allowed_protocols[32];
} sz_conduit_def_t;

#define SZ_MAX_ZONES    128
#define SZ_MAX_ASSETS   2048
#define SZ_MAX_CONDUITS 256

typedef struct {
    sz_zone_def_t   zones[SZ_MAX_ZONES];
    size_t          zone_count;
    sz_asset_t      assets[SZ_MAX_ASSETS];
    size_t          asset_count;
    sz_conduit_def_t conduits[SZ_MAX_CONDUITS];
    size_t          conduit_count;
    uint32_t        next_asset_id;
    uint32_t        next_zone_id;
    uint32_t        next_conduit_id;
    uint8_t         initialized;
} sz_model_t;

/* API */

int sz_model_init(sz_model_t *model);
int sz_zone_create(sz_model_t *model, const char *name, purdue_level_t level,
                   zone_type_t type, security_level_t target_sl, uint32_t vlan_id);
int sz_asset_register(sz_model_t *model, const char *name, purdue_level_t level,
                      uint32_t ip, uint32_t mask, uint16_t vlan, uint32_t zone_id);
int sz_conduit_define(sz_model_t *model, const char *name, uint32_t src_zone,
                      uint32_t dst_zone, security_level_t required_sl,
                      uint8_t encrypt, uint8_t auth, uint8_t log);
const sz_zone_def_t *sz_zone_find_by_ip(const sz_model_t *model, uint32_t ip);
const sz_zone_def_t *sz_zone_find_by_id(const sz_model_t *model, uint32_t zone_id);
const sz_asset_t *sz_asset_find_by_ip(const sz_model_t *model, uint32_t ip);
int sz_check_zone_traffic(const sz_model_t *model, uint32_t src_ip, uint32_t dst_ip,
                          security_level_t *required_sl);
risk_level_t sz_risk_assess_zone(const sz_zone_def_t *zone);
risk_level_t sz_risk_from_sl_gap(security_level_t target, security_level_t achieved);
int sz_sl_gap_analysis(const sz_model_t *model, uint32_t zone_id,
                       security_level_t *target, security_level_t *achieved, int *gap);
int sz_purdue_path_analyze(const sz_model_t *model, uint32_t src_zone, uint32_t dst_zone,
                           uint32_t *intermediate_zones, size_t *count);
const char *sz_purdue_level_name(purdue_level_t level);
const char *sz_zone_type_name(zone_type_t type);
const char *sz_risk_name(risk_level_t risk);
void sz_model_stats(const sz_model_t *model, size_t *zones, size_t *assets, size_t *conduits);

#endif /* SECURITY_ZONE_H */
