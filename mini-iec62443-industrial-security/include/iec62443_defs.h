/**
 * @file iec62443_defs.h
 * @brief IEC 62443 Industrial Security — Core Definitions (L1)
 *
 * IEC 62443 is the international standard series for Industrial Automation
 * and Control Systems (IACS) security. This header defines the foundational
 * types, enumerations, and data structures.
 *
 * Reference: IEC 62443-1-1 (Terminology, Concepts, Models)
 * Reference: IEC 62443-3-3 (System Security Requirements and Security Levels)
 *
 * Knowledge Mapping:
 *   L1 - Definitions: SL levels, zones, conduits, IACS, foundational requirements
 *   L2 - Core Concepts: Defense-in-Depth, Least Privilege, Zone-Conduit Model
 *
 * Curriculum Alignment:
 *   ISA/IEC - IEC 62443-1-1 Terminology
 *   CMU 24-677 - Industrial Control Systems Security
 *   RWTH Aachen - Industrial Control Systems Engineering
 */

#ifndef IEC62443_DEFS_H
#define IEC62443_DEFS_H

#include <stdint.h>
#include <stddef.h>
#include <time.h>

/* ──────────────────────────────────────────────
 * 1. Security Level (SL) — IEC 62443-3-3 §4
 *
 * Four security levels define the capability required to
 * breach a system. Each level subsumes all lower levels.
 * ────────────────────────────────────────────── */

typedef enum {
    IEC62443_SL0 = 0,  /**< No specific security requirements */
    IEC62443_SL1 = 1,  /**< Protection against casual violation */
    IEC62443_SL2 = 2,  /**< Protection against intentional violation, simple means */
    IEC62443_SL3 = 3,  /**< Protection against intentional violation, sophisticated */
    IEC62443_SL4 = 4,  /**< Protection against intentional violation, extended resources */
    IEC62443_SL_NUM_LEVELS = 5
} iec62443_sl_t;

const char* iec62443_sl_to_string(iec62443_sl_t sl);
iec62443_sl_t iec62443_sl_max(iec62443_sl_t a, iec62443_sl_t b);

/* ──────────────────────────────────────────────
 * 2. Foundational Requirements (FR) — IEC 62443-1-1
 * ────────────────────────────────────────────── */

typedef enum {
    IEC62443_FR_IAC = 0, /**< Identification and Authentication Control */
    IEC62443_FR_UC  = 1, /**< Use Control */
    IEC62443_FR_SI  = 2, /**< System Integrity */
    IEC62443_FR_DC  = 3, /**< Data Confidentiality */
    IEC62443_FR_RDF = 4, /**< Restricted Data Flow */
    IEC62443_FR_TRE = 5, /**< Timely Response to Events */
    IEC62443_FR_RA  = 6, /**< Resource Availability */
    IEC62443_FR_NUM = 7
} iec62443_fr_t;

typedef struct {
    iec62443_fr_t fr_id;
    const char* name;
    const char* description;
    iec62443_sl_t min_sl;
} iec62443_fr_desc_t;

const iec62443_fr_desc_t* iec62443_fr_get(iec62443_fr_t fr);

/* ──────────────────────────────────────────────
 * 3. Zone — IEC 62443-3-2 §4
 * ────────────────────────────────────────────── */

typedef enum {
    IEC62443_ZONE_UNCLASSIFIED = 0,
    IEC62443_ZONE_LOW          = 1,
    IEC62443_ZONE_MEDIUM       = 2,
    IEC62443_ZONE_HIGH         = 3,
    IEC62443_ZONE_CRITICAL     = 4
} iec62443_zone_criticality_t;

typedef enum {
    IEC62443_ZONE_ENTERPRISE   = 0,
    IEC62443_ZONE_DMZ          = 1,
    IEC62443_ZONE_MANUFACTURING = 2,
    IEC62443_ZONE_SUPERVISORY  = 3,
    IEC62443_ZONE_BASIC_CTRL   = 4,
    IEC62443_ZONE_SAFETY       = 5,
    IEC62443_ZONE_FIELDBUS     = 6,
    IEC62443_ZONE_NUM_TYPES    = 7
} iec62443_zone_type_t;

typedef struct {
    uint32_t zone_id;
    char name[64];
    iec62443_zone_type_t zone_type;
    iec62443_zone_criticality_t criticality;
    iec62443_sl_t sl_target;
    iec62443_sl_t sl_achieved;
    iec62443_sl_t sl_capability;
    uint32_t asset_count;
    double risk_score;
    uint32_t threat_count;
    uint32_t vulnerability_count;
} iec62443_zone_t;

typedef struct {
    iec62443_zone_type_t type;
    const char* name;
    const char* purdue_level;
} iec62443_zone_type_desc_t;

const iec62443_zone_type_desc_t* iec62443_zone_type_descriptor(iec62443_zone_type_t t);

/* ──────────────────────────────────────────────
 * 4. Conduit — IEC 62443-3-2 §4
 * ────────────────────────────────────────────── */

typedef enum {
    IEC62443_CONDUIT_UNIDIRECTIONAL = 0,
    IEC62443_CONDUIT_BIDIRECTIONAL  = 1,
    IEC62443_CONDUIT_BROADCAST      = 2
} iec62443_conduit_dir_t;

typedef enum {
    IEC62443_CONDUIT_PHYSICAL = 0,
    IEC62443_CONDUIT_LOGICAL  = 1
} iec62443_conduit_kind_t;

typedef struct {
    uint32_t conduit_id;
    char name[64];
    iec62443_conduit_dir_t direction;
    iec62443_conduit_kind_t kind;
    uint32_t zone_a_id;
    uint32_t zone_b_id;
    iec62443_sl_t sl_target;
    iec62443_sl_t sl_achieved;
    uint32_t allowed_protocols_mask;
    uint32_t required_controls_mask;
    int is_compliant;
} iec62443_conduit_t;

int iec62443_conduit_connects(const iec62443_conduit_t* c,
                              uint32_t zone_a, uint32_t zone_b);

/* ──────────────────────────────────────────────
 * 5. Purdue Model
 * ────────────────────────────────────────────── */

typedef enum {
    IEC62443_LEVEL_0 = 0,
    IEC62443_LEVEL_1 = 1,
    IEC62443_LEVEL_2 = 2,
    IEC62443_LEVEL_3 = 3,
    IEC62443_LEVEL_3_5 = 4,
    IEC62443_LEVEL_4 = 5,
    IEC62443_LEVEL_5 = 6
} iec62443_purdue_level_t;

const char* iec62443_purdue_level_name(iec62443_purdue_level_t lvl);

/* ──────────────────────────────────────────────
 * 6. Threat Model
 * ────────────────────────────────────────────── */

typedef enum {
    IEC62443_THREAT_INSIDER_UNINTENTIONAL = 0,
    IEC62443_THREAT_INSIDER_DISGRUNTLED   = 1,
    IEC62443_THREAT_HACKTIVIST           = 2,
    IEC62443_THREAT_CRIMINAL             = 3,
    IEC62443_THREAT_TERRORIST            = 4,
    IEC62443_THREAT_NATION_STATE         = 5,
    IEC62443_THREAT_NUM_SOURCES          = 6
} iec62443_threat_source_t;

typedef struct {
    iec62443_threat_source_t source;
    const char* label;
    iec62443_sl_t typical_sl_needed;
    double motivation;
    double resources;
} iec62443_threat_source_desc_t;

const iec62443_threat_source_desc_t* iec62443_threat_source_get(iec62443_threat_source_t s);

/* ──────────────────────────────────────────────
 * 7. Attack Consequences
 * ────────────────────────────────────────────── */

typedef struct {
    double safety_impact;
    double financial_impact_m;
    double environmental_impact;
    double reputational_impact;
    double operational_impact;
} iec62443_consequence_t;

double iec62443_consequence_score(const iec62443_consequence_t* c);

/* ──────────────────────────────────────────────
 * 8. Maturity Model — IEC 62443-2-4
 * ────────────────────────────────────────────── */

typedef enum {
    IEC62443_MATURITY_INITIAL       = 0,
    IEC62443_MATURITY_MANAGED       = 1,
    IEC62443_MATURITY_DEFINED       = 2,
    IEC62443_MATURITY_QUANTITATIVE  = 3,
    IEC62443_MATURITY_OPTIMIZING    = 4
} iec62443_maturity_level_t;

const char* iec62443_maturity_to_string(iec62443_maturity_level_t ml);

/* ──────────────────────────────────────────────
 * 9. System Requirements — IEC 62443-3-3
 * ────────────────────────────────────────────── */

typedef struct {
    uint32_t sr_id;
    iec62443_fr_t parent_fr;
    const char* short_name;
    const char* description;
    iec62443_sl_t required_sl;
    const char* rationale;
} iec62443_sr_t;

const iec62443_sr_t* iec62443_sr_get_by_index(uint32_t index);
uint32_t iec62443_sr_count(void);

#endif /* IEC62443_DEFS_H */
