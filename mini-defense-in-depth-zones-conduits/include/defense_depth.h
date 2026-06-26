/**
 * @file defense_depth.h
 * @brief Defense-in-Depth analysis for ICS security architecture
 *
 * Implements the defense-in-depth (DiD) verification framework per
 * IEC 62443-3-2 and NIST SP 800-82. Defense in depth requires
 * multiple independent layers of protection so that no single failure
 * can compromise the system.
 *
 * Six canonical layers:
 *   1. Physical security (fences, locks, guards)
 *   2. Network security (firewalls, IDS/IPS, network segmentation)
 *   3. Host security (endpoint protection, hardening, patch mgmt)
 *   4. Application security (secure coding, authentication, audit)
 *   5. Data security (encryption, integrity, backup)
 *   6. Policy/Procedure (training, incident response, access control)
 *
 * Key principle (L2): Each layer must provide INDEPENDENT protection.
 * A failure in one layer must not compromise other layers.
 *
 * Reference: IEC 62443-3-2:2020 Section 5 - Defense in Depth
 * Reference: NIST SP 800-82 Rev 2 Section 5 - ICS Security Architecture
 * Reference: ISO 27001:2022 Annex A - Information Security Controls
 *
 * Knowledge Coverage:
 *   L1 (Definitions): Defense layer, defense measure, gap analysis
 *   L2 (Core Concepts): Layered defense, independence verification
 *   L3 (Structures): Layer stack, measure taxonomy
 *   L4 (Standards): IEC 62443 DiD, NIST SP 800-82, ISO 27001
 *   L5 (Algorithms): Gap analysis, effectiveness scoring, hardening priority
 */

#ifndef DEFENSE_DEPTH_H
#define DEFENSE_DEPTH_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "security_zone.h"
#include "security_conduit.h"

/* ──────────────────────────────────────────────
 * L1: Defense-in-Depth layers
 * ─────────────────────────────────────────────── */
typedef enum {
    DEFENSE_LAYER_PHYSICAL    = 0,
    DEFENSE_LAYER_NETWORK     = 1,
    DEFENSE_LAYER_HOST        = 2,
    DEFENSE_LAYER_APPLICATION = 3,
    DEFENSE_LAYER_DATA        = 4,
    DEFENSE_LAYER_POLICY      = 5,
    DEFENSE_LAYER_COUNT       = 6
} defense_layer_t;

extern const char* const defense_layer_names[DEFENSE_LAYER_COUNT];

/* ──────────────────────────────────────────────
 * L1: Defense measure
 * ─────────────────────────────────────────────── */
#define MEASURE_NAME_MAX 128
#define MEASURE_DESC_MAX 256
#define MEASURE_REF_MAX  128

typedef struct {
    uint32_t        measure_id;
    char            name[MEASURE_NAME_MAX];
    char            description[MEASURE_DESC_MAX];
    defense_layer_t layer;
    bool            implemented;
    double          effectiveness;    /**< 0.0 (useless) - 1.0 (perfect) */
    double          cost_usd;         /**< Implementation cost */
    double          maintenance_cost_usd_year;
    uint32_t        protects_zone_id; /**< 0 if zone-independent */
    uint32_t        protects_conduit_id;
    bool            is_detective;     /**< True if detective (vs preventive) */
    bool            is_compensating;  /**< True if compensating control */
    char            iso27001_ref[MEASURE_REF_MAX]; /**< ISO 27001 Annex A ref */
    char            nist_csf_ref[MEASURE_REF_MAX]; /**< NIST CSF subcategory */
    char            iec62443_ref[MEASURE_REF_MAX]; /**< IEC 62443 RE/SR ref */
} defense_measure_t;

/* ──────────────────────────────────────────────
 * L3: Defense-in-Depth Model
 *
 * Aggregates all zones, conduits, and defense measures into a
 * comprehensive security architecture model for analysis.
 * ─────────────────────────────────────────────── */
#define MAX_ZONES      32
#define MAX_CONDUITS   64
#define MAX_MEASURES  256

typedef struct {
    security_zone_t*    zones[MAX_ZONES];
    uint32_t            zone_count;
    security_conduit_t* conduits[MAX_CONDUITS];
    uint32_t            conduit_count;
    defense_measure_t*  measures[MAX_MEASURES];
    uint32_t            measure_count;
} defense_depth_model_t;

/* ──────────────────────────────────────────────
 * L4/L5: Defense-in-Depth Analysis API
 * ─────────────────────────────────────────────── */

/**
 * @brief Create an empty defense-in-depth model.
 * @return Allocated model, or NULL on failure.
 */
defense_depth_model_t* did_model_create(void);

/** @brief Destroy model and free all contained zones, conduits, measures. */
void did_model_destroy(defense_depth_model_t** model);

/**
 * @brief Add a zone to the model.
 * @return 0 on success, -1 if model full.
 */
int did_model_add_zone(defense_depth_model_t* model, security_zone_t* zone);

/**
 * @brief Add a conduit to the model.
 * @return 0 on success, -1 if model full.
 */
int did_model_add_conduit(defense_depth_model_t* model, security_conduit_t* conduit);

/**
 * @brief Add a defense measure to the model.
 * @return 0 on success, -1 if model full.
 */
int did_model_add_measure(defense_depth_model_t* model, defense_measure_t* measure);

/**
 * @brief Perform a comprehensive gap analysis across all zones.
 *
 * For each zone, checks if SL-A >= SL-T for all FRs.
 * For each conduit, checks if security measures meet requirements.
 * Reports gaps sorted by severity.
 *
 * @param model   Defense-in-depth model
 * @param gap_buf Output buffer for gap report
 * @param bufsz   Buffer size
 * @return Number of gaps found.
 */
int did_gap_analysis(const defense_depth_model_t* model, char* gap_buf, size_t bufsz);

/**
 * @brief Verify defense-in-depth layering for a specific zone.
 *
 * Checks that the zone has adequate protection at each defense layer.
 * A zone is considered adequately defended if it has at least one
 * implemented measure per defense layer with effectiveness > 0.5.
 *
 * @param model   Defense-in-depth model
 * @param zone_id Zone to verify
 * @return Number of layers with adequate protection (0-6).
 */
int did_verify_layers(const defense_depth_model_t* model, uint32_t zone_id);

/**
 * @brief Calculate overall defense effectiveness score.
 *
 * Computes a weighted average of measure effectiveness across all zones
 * and layers. Score in [0.0, 1.0].
 *
 * Formula: E = sum(wi * ei) / sum(wi)
 * where wi is the importance weight of measure i based on protected zone
 * criticality.
 *
 * @param model Defense-in-depth model
 * @return Overall effectiveness score [0.0, 1.0].
 */
double did_effectiveness_score(const defense_depth_model_t* model);

/**
 * @brief Check independence of defense layers (no single point of failure).
 *
 * Verifies that for each zone, no single measure failure can compromise
 * all defense layers. Returns the number of layers that would survive
 * if the most critical measure fails.
 *
 * @param model   Defense-in-depth model
 * @param zone_id Zone to analyze
 * @return Number of surviving layers (0-6). >=3 is considered adequate.
 */
int did_independence_check(const defense_depth_model_t* model, uint32_t zone_id);

/**
 * @brief Recommend hardening measures ranked by cost-effectiveness.
 *
 * Identifies unimplemented measures and ranks them by
 * (effectiveness * zone_criticality) / cost.
 * Outputs the top N recommendations.
 *
 * @param model         Defense-in-depth model
 * @param recommendations Output: recommended measure IDs
 * @param max_recs      Maximum number of recommendations
 * @return Number of recommendations generated.
 */
int did_recommend_hardening(const defense_depth_model_t* model,
                            uint32_t* recommendations, int max_recs);

/**
 * @brief Verify no zone is isolated (unreachable) in the architecture.
 *
 * Checks graph connectivity: every zone must have at least one
 * conduit connecting it to another zone.
 *
 * @param model Defense-in-depth model
 * @return Number of isolated zones.
 */
int did_find_isolated_zones(const defense_depth_model_t* model);

/**
 * @brief Generate a full defense-in-depth audit report.
 *
 * @param model Defense-in-depth model
 * @param buf   Output buffer
 * @param bufsz Buffer size
 * @return Characters written.
 */
int did_audit_report(const defense_depth_model_t* model, char* buf, size_t bufsz);

/**
 * @brief Check if the architecture meets minimum NIST SP 800-82 recommendations.
 *
 * NIST SP 800-82 Section 5 recommends:
 * - Network segmentation (at least 3 zones)
 * - Demilitarized zone (DMZ) between enterprise and control
 * - Firewall at each zone boundary
 * - Unidirectional communication where possible
 *
 * @param model Defense-in-depth model
 * @return Number of NIST recommendations met (0-4).
 */
int did_nist800_82_compliance(const defense_depth_model_t* model);

/**
 * @brief Find the critical path through the zone-conduit graph.
 *
 * The critical path is the sequence of zones/conduits where a
 * compromise would cause the highest aggregate consequence.
 * Uses a variant of the longest-path algorithm on the DAG of zones.
 *
 * @param model        Defense-in-depth model
 * @param path_zones    Output: array of zone IDs on critical path
 * @param max_path_len  Maximum path length to record
 * @return Length of the critical path (number of zones).
 */
int did_find_critical_path(const defense_depth_model_t* model,
                           uint32_t* path_zones, int max_path_len);

#endif /* DEFENSE_DEPTH_H */
