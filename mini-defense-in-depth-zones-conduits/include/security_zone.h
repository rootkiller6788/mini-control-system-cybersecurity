/**
 * @file security_zone.h
 * @brief IEC 62443 Security Zone definitions and operations
 *
 * This module implements the core Zone concept from IEC 62443-3-2 and
 * IEC 62443-3-3 standards. A security zone is a grouping of logical or
 * physical assets that share common security requirements based on
 * factors such as criticality and consequence.
 *
 * Reference: IEC 62443-3-2:2020 - Security risk assessment for system design
 * Reference: IEC 62443-3-3:2013 - System security requirements and security levels
 *
 * Knowledge Coverage:
 *   L1 (Definitions): Zone, Security Level (SL), Foundational Requirements (FR)
 *   L2 (Core Concepts): Zone segmentation, SL targeting, asset grouping
 *   L3 (Structures): SL vector algebra, zone properties
 *   L4 (Standards): IEC 62443-3-2 §4.2 ZCR, IEC 62443-3-3 §5 SL definition
 */

#ifndef SECURITY_ZONE_H
#define SECURITY_ZONE_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

/* ──────────────────────────────────────────────
 * L1: IEC 62443 Foundational Requirements (FR)
 *
 * The seven foundational requirements from IEC 62443-1-1 Section 5.2:
 *   FR 1 - Identification and Authentication Control (IAC)
 *   FR 2 - Use Control (UC)
 *   FR 3 - System Integrity (SI)
 *   FR 4 - Data Confidentiality (DC)
 *   FR 5 - Restricted Data Flow (RDF)
 *   FR 6 - Timely Response to Events (TRE)
 *   FR 7 - Resource Availability (RA)
 * ─────────────────────────────────────────────── */
#define IEC62443_NUM_FR 7

typedef enum {
    FR_IAC = 0,  /**< Identification and Authentication Control */
    FR_UC  = 1,  /**< Use Control */
    FR_SI  = 2,  /**< System Integrity */
    FR_DC  = 3,  /**< Data Confidentiality */
    FR_RDF = 4,  /**< Restricted Data Flow */
    FR_TRE = 5,  /**< Timely Response to Events */
    FR_RA  = 6   /**< Resource Availability */
} foundational_requirement_t;

/** Human-readable names for each FR (IEC 62443-1-1 Table 2) */
extern const char* const fr_names[IEC62443_NUM_FR];

/* ──────────────────────────────────────────────
 * L1: Security Level (SL) definition
 *
 * IEC 62443-3-3 defines four security levels:
 *   SL 0: No specific requirements or security protection necessary
 *   SL 1: Protection against casual or coincidental violation
 *   SL 2: Protection against intentional violation using simple means
 *         with low resources, generic skills, and low motivation
 *   SL 3: Protection against intentional violation using sophisticated
 *         means with moderate resources, IACS-specific skills, and
 *         moderate motivation
 *   SL 4: Protection against intentional violation using sophisticated
 *         means with extended resources, IACS-specific skills, and
 *         high motivation
 *
 * Reference: IEC 62443-3-3:2013 Section 5
 * ─────────────────────────────────────────────── */
typedef enum {
    SL_0 = 0,  /**< No special protection required */
    SL_1 = 1,  /**< Casual/coincidental protection */
    SL_2 = 2,  /**< Simple intentional violation protection */
    SL_3 = 3,  /**< Sophisticated intentional violation protection */
    SL_4 = 4   /**< Advanced persistent threat protection */
} security_level_t;

/**
 * @brief Security Level Vector (per IEC 62443-3-3)
 *
 * A 7-element vector representing the security level for each
 * Foundational Requirement. Three vectors are defined per zone:
 *   SL-T (Target): The desired security level
 *   SL-A (Achieved): The actual security level currently in place
 *   SL-C (Capability): The inherent security capability of components
 *
 * A zone is compliant when SL-A[i] >= SL-T[i] for all i in [0..6].
 */
typedef struct {
    uint8_t levels[IEC62443_NUM_FR];  /**< SL 0-4 per FR */
} sl_vector_t;

/* ──────────────────────────────────────────────
 * L1: Security Zone Type
 *
 * Based on Purdue Enterprise Reference Architecture (PERA)
 * and IEC 62443 zone classification.
 * ─────────────────────────────────────────────── */
typedef enum {
    ZONE_TYPE_ENTERPRISE    = 0,  /**< Level 4/5: Business/Enterprise network */
    ZONE_TYPE_DMZ           = 1,  /**< DMZ between enterprise and control */
    ZONE_TYPE_MANUFACTURING = 2,  /**< Level 3: Manufacturing operations */
    ZONE_TYPE_SUPERVISORY   = 3,  /**< Level 2: Supervisory control (HMI, SCADA) */
    ZONE_TYPE_CONTROL       = 4,  /**< Level 1: Basic/process control (PLC, RTU) */
    ZONE_TYPE_SAFETY        = 5,  /**< Safety Instrumented System zone */
    ZONE_TYPE_FIELD         = 6   /**< Level 0: Field devices, sensors, actuators */
} zone_type_t;

extern const char* const zone_type_names[];

/* ──────────────────────────────────────────────
 * L1: Zone Criticality
 *
 * Per IEC 62443-3-2, zones are assigned criticality based on
 * the potential consequence of compromise.
 * ─────────────────────────────────────────────── */
typedef enum {
    CRITICALITY_NEGLIGIBLE = 0,  /**< No operational impact */
    CRITICALITY_LOW        = 1,  /**< Minor operational impact */
    CRITICALITY_MEDIUM     = 2,  /**< Significant operational impact */
    CRITICALITY_HIGH       = 3,  /**< Major operational/safety impact */
    CRITICALITY_CRITICAL   = 4   /**< Catastrophic safety/environmental impact */
} zone_criticality_t;

extern const char* const criticality_names[];

/* ──────────────────────────────────────────────
 * L1: Asset definition
 *
 * An asset is any physical or logical entity within a zone
 * that has value to the organization and requires protection.
 * Reference: IEC 62443-3-2 Section 4.2.2
 * ─────────────────────────────────────────────── */
#define ASSET_NAME_MAX 128

typedef struct {
    uint32_t            asset_id;
    char                name[ASSET_NAME_MAX];
    zone_type_t         zone_home;
    zone_criticality_t  criticality;
    sl_vector_t         sl_capability;
    double              replacement_cost;
    bool                is_safety_related;
} asset_t;

/* ──────────────────────────────────────────────
 * L1: Security Zone
 *
 * A security zone is a grouping of assets that share common
 * security requirements. Per IEC 62443-3-2 Section 4.2.6.
 * ─────────────────────────────────────────────── */
#define ZONE_NAME_MAX 128
#define ZONE_MAX_ASSETS 256

typedef struct security_zone {
    uint32_t            zone_id;
    char                name[ZONE_NAME_MAX];
    zone_type_t         type;
    zone_criticality_t  criticality;
    sl_vector_t         sl_target;
    sl_vector_t         sl_achieved;
    sl_vector_t         sl_capability;
    asset_t*            assets[ZONE_MAX_ASSETS];
    uint32_t            asset_count;
    bool                is_integrated;
    double              exposure_score;
    uint32_t            parent_zone_id;
} security_zone_t;

/* ──────────────────────────────────────────────
 * L2: Zone operations API
 * ─────────────────────────────────────────────── */

security_zone_t* zone_create(const char* name, zone_type_t type, uint32_t zone_id);
void zone_destroy(security_zone_t** zone);
int zone_set_sl_target(security_zone_t* zone, foundational_requirement_t fr,
                       security_level_t level);
int zone_set_sl_achieved(security_zone_t* zone, foundational_requirement_t fr,
                         security_level_t level);
int zone_set_sl_capability(security_zone_t* zone, foundational_requirement_t fr,
                           security_level_t level);
int zone_add_asset(security_zone_t* zone, asset_t* asset);
int zone_remove_asset(security_zone_t* zone, uint32_t asset_id);
int zone_compute_sl_gap(const security_zone_t* zone, int8_t gap_out[IEC62443_NUM_FR]);
bool zone_is_compliant(const security_zone_t* zone);
double zone_risk_score(const security_zone_t* zone);
bool zone_sl_achievable(const security_zone_t* zone);
int zone_describe(const security_zone_t* zone, char* buf, size_t bufsz);
void zone_print_summary(const security_zone_t* zone);
security_level_t zone_criticality_to_min_sl(zone_criticality_t crit);
void zone_recalculate_sl_capability(security_zone_t* zone);

#endif /* SECURITY_ZONE_H */
