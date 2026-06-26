/**
 * @file iec62443_risk.h
 * @brief IEC 62443-3-2 Risk Assessment — Qualitative & Quantitative Methods (L5)
 *
 * Implements IEC 62443-3-2 risk assessment methodology:
 *   1. Initial risk assessment (unmitigated risk)
 *   2. Risk partitioning into zones and conduits
 *   3. Detailed risk assessment per zone/conduit
 *   4. Security Level determination (SL-T)
 *
 * Reference: IEC 62443-3-2 §5, §6
 * Reference: NIST SP 800-30 (Risk Management Guide) — complementary
 *
 * Knowledge Mapping:
 *   L2 - Core Concepts: Risk = Likelihood × Impact
 *   L4 - Engineering Laws: IEC 62443-3-2 risk assessment workflow
 *   L5 - Algorithms: Qualitative (matrix), semi-quantitative, quantitative
 *
 * Curriculum Alignment:
 *   CMU 24-677 — Risk Management for Industrial Control
 *   ISA/IEC — IEC 62443-3-2 Annex B
 */

#ifndef IEC62443_RISK_H
#define IEC62443_RISK_H

#include "iec62443_defs.h"
#include <stdint.h>

/* ──────────────────────────────────────────────
 * 1. Risk Event — A single identifiable risk item
 * ────────────────────────────────────────────── */

/** Qualitative likelihood categories */
typedef enum {
    IEC62443_LIKELIHOOD_RARE       = 0,
    IEC62443_LIKELIHOOD_UNLIKELY   = 1,
    IEC62443_LIKELIHOOD_POSSIBLE   = 2,
    IEC62443_LIKELIHOOD_LIKELY     = 3,
    IEC62443_LIKELIHOOD_ALMOST_CERTAIN = 4,
    IEC62443_LIKELIHOOD_NUM         = 5
} iec62443_likelihood_t;

/** Qualitative impact categories */
typedef enum {
    IEC62443_IMPACT_NEGLIGIBLE = 0,
    IEC62443_IMPACT_MINOR      = 1,
    IEC62443_IMPACT_MODERATE   = 2,
    IEC62443_IMPACT_MAJOR      = 3,
    IEC62443_IMPACT_CATASTROPHIC = 4,
    IEC62443_IMPACT_NUM          = 5
} iec62443_impact_t;

/** Qualitative risk matrix result */
typedef enum {
    IEC62443_RISK_ACCEPTABLE    = 0,
    IEC62443_RISK_TOLERABLE     = 1,
    IEC62443_RISK_UNDESIRABLE   = 2,
    IEC62443_RISK_INTOLERABLE   = 3,
    IEC62443_RISK_NUM            = 4
} iec62443_risk_level_t;

/** Risk event structure */
typedef struct {
    uint32_t event_id;
    char description[256];
    uint32_t zone_id;             /**< Zone to which this risk belongs */
    uint32_t conduit_id;          /**< 0 if zone-level risk */
    iec62443_likelihood_t unmitigated_likelihood;
    iec62443_impact_t unmitigated_impact;
    iec62443_likelihood_t residual_likelihood;
    iec62443_impact_t residual_impact;
    iec62443_sl_t target_sl;     /**< SL required to mitigate this risk */
    double quantitative_ale;      /**< Annualized Loss Expectancy ($) */
} iec62443_risk_event_t;

/* ──────────────────────────────────────────────
 * 2. Qualitative Risk Matrix — IEC 62443-3-2 Annex B
 *
 *     Impact →
 * L   N  Mi  Mo  Ma  Ca
 * ↓
 * AC  A  A   T   UD  IT
 * L   A  T   T   UD  IT
 * P   A  T   UD  IT  IT
 * U   T  UD  UD  IT  IT
 * R   T  UD  IT  IT  IT
 *
 * A=Acceptable, T=Tolerable, UD=Undesirable, IT=Intolerable
 * ────────────────────────────────────────────── */

/**
 * @brief Look up risk level from the standard 5×5 qualitative matrix.
 */
iec62443_risk_level_t iec62443_risk_matrix_lookup(
    iec62443_likelihood_t likelihood,
    iec62443_impact_t impact);

const char* iec62443_risk_level_to_string(iec62443_risk_level_t rl);
const char* iec62443_likelihood_to_string(iec62443_likelihood_t l);
const char* iec62443_impact_to_string(iec62443_impact_t i);

/* ──────────────────────────────────────────────
 * 3. Semi-Quantitative Risk
 *
 * Maps qualitative to numeric for prioritization:
 *   Risk Score = Likelihood_Score × Impact_Score
 * ────────────────────────────────────────────── */

/**
 * @brief Compute semi-quantitative risk score [0-25].
 */
double iec62443_risk_score(iec62443_likelihood_t l, iec62443_impact_t i);

/**
 * @brief Determine target SL from risk level.
 *        Internally maps risk_level → required SL.
 */
iec62443_sl_t iec62443_risk_to_sl(iec62443_risk_level_t rl);

/* ──────────────────────────────────────────────
 * 4. Quantitative Risk Assessment (ALE-based)
 *
 * Annualized Loss Expectancy:
 *   ALE = SLE × ARO
 *   SLE = Single Loss Expectancy ($)
 *   ARO = Annualized Rate of Occurrence (events/year)
 * ────────────────────────────────────────────── */

typedef struct {
    double single_loss_expectancy; /**< SLE in dollars */
    double annual_rate_occurrence; /**< ARO: events per year */
    double ale;                    /**< Computed ALE */
} iec62443_quant_risk_t;

/**
 * @brief Compute ALE = SLE × ARO. Clamped to sane bounds.
 */
double iec62443_compute_ale(double sle, double aro);

/**
 * @brief Determine if a control is cost-justified.
 *        Control is justified if: control_cost < ALE_reduction × horizon_years
 *
 * @param ale_before  ALE before control implementation
 * @param ale_after   ALE after control implementation
 * @param control_cost Total cost of control (implementation + maintenance)
 * @param horizon_years Evaluation horizon in years
 * @return 1 if control is cost-justified, 0 otherwise
 */
int iec62443_control_cost_justified(double ale_before, double ale_after,
                                     double control_cost, double horizon_years);

/* ──────────────────────────────────────────────
 * 5. Risk Aggregation — Across Zones
 *
 * Aggregate individual risk events into a zone-level
 * risk score. Uses weighted RMS to avoid losing signal
 * from high-severity events.
 * ────────────────────────────────────────────── */

typedef struct {
    iec62443_risk_event_t* events;
    uint32_t num_events;
    uint32_t capacity;
} iec62443_risk_register_t;

/** Initialize a risk register with given capacity */
void iec62443_risk_register_init(iec62443_risk_register_t* rr, uint32_t capacity);

/** Add a risk event to the register. Returns 0 on success, -1 if full. */
int iec62443_risk_register_add(iec62443_risk_register_t* rr,
                                const iec62443_risk_event_t* event);

/** Aggregate risk score across all events. Uses RMS of per-event scores. */
double iec62443_risk_register_aggregate(const iec62443_risk_register_t* rr);

/** Count events exceeding a given risk level */
uint32_t iec62443_risk_register_count_above(const iec62443_risk_register_t* rr,
                                             iec62443_risk_level_t threshold);

/** Free risk register resources */
void iec62443_risk_register_free(iec62443_risk_register_t* rr);

/* ──────────────────────────────────────────────
 * 6. Risk Mitigation Prioritization
 *
 * Rank risks by:
 *   Priority = w1×risk_score + w2×mitigation_ease + w3×zone_criticality
 * ────────────────────────────────────────────── */

typedef struct {
    uint32_t event_id;
    double priority_score;
    iec62443_risk_level_t risk_level;
    double mitigation_cost_estimate;
    double mitigation_time_days;
} iec62443_risk_priority_t;

/**
 * @brief Rank and prioritize a set of risk events.
 *        Returns a sorted array of priorities (caller frees).
 *
 * @param rr       Risk register of events to prioritize
 * @param w_risk   Weight for risk score component
 * @param w_ease   Weight for mitigation ease (inverse of cost)
 * @param w_crit   Weight for zone criticality
 * @param n_out    Output: number of prioritized items
 * @return allocated array of prioritized items, sorted descending by priority_score
 */
iec62443_risk_priority_t* iec62443_risk_prioritize(
    const iec62443_risk_register_t* rr,
    double w_risk, double w_ease, double w_crit,
    uint32_t* n_out);

#endif /* IEC62443_RISK_H */
