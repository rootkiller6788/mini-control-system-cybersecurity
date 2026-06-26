/**
 * @file iec62443_risk.c
 * @brief IEC 62443-3-2 Risk Assessment Implementation (L5)
 *
 * Implements qualitative, semi-quantitative, and quantitative
 * risk assessment methods per IEC 62443-3-2.
 *
 * Knowledge points:
 *   1. Qualitative 5x5 risk matrix lookup
 *   2. Semi-quantitative risk scoring
 *   3. ALE-based quantitative assessment
 *   4. Cost-benefit analysis for controls
 *   5. Risk register aggregation (RMS-based)
 *   6. Risk prioritization with multi-criteria ranking
 */

#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "../include/iec62443_risk.h"

/* ──────────────────────────────────────────────
 * L5.1: Qualitative Risk Matrix (5x5)
 *
 * IEC 62443-3-2 Annex B defines a 5x5 matrix mapping
 * likelihood vs impact to risk levels:
 *
 *   Impact: N=Negligible, Mi=Minor, Mo=Moderate, Ma=Major, Ca=Catastrophic
 *   Likelihood: R=Rare, U=Unlikely, P=Possible, L=Likely, AC=Almost Certain
 *
 * Matrix cell values:
 *   A=Acceptable, T=Tolerable, UD=Undesirable, IT=Intolerable
 *
 * Stored as a row-major 2D array [likelihood][impact].
 * ────────────────────────────────────────────── */

static const iec62443_risk_level_t risk_matrix[IEC62443_LIKELIHOOD_NUM][IEC62443_IMPACT_NUM] = {
    /*           N          Mi         Mo         Ma         Ca        */
    /* Rare */ { IEC62443_RISK_ACCEPTABLE, IEC62443_RISK_ACCEPTABLE,
                 IEC62443_RISK_TOLERABLE,  IEC62443_RISK_UNDESIRABLE,
                 IEC62443_RISK_INTOLERABLE },
    /* Unlikely */ { IEC62443_RISK_ACCEPTABLE, IEC62443_RISK_TOLERABLE,
                     IEC62443_RISK_TOLERABLE,  IEC62443_RISK_UNDESIRABLE,
                     IEC62443_RISK_INTOLERABLE },
    /* Possible */ { IEC62443_RISK_ACCEPTABLE, IEC62443_RISK_TOLERABLE,
                     IEC62443_RISK_UNDESIRABLE, IEC62443_RISK_INTOLERABLE,
                     IEC62443_RISK_INTOLERABLE },
    /* Likely */ { IEC62443_RISK_TOLERABLE, IEC62443_RISK_UNDESIRABLE,
                   IEC62443_RISK_UNDESIRABLE,  IEC62443_RISK_INTOLERABLE,
                   IEC62443_RISK_INTOLERABLE },
    /* Almost Certain */ { IEC62443_RISK_TOLERABLE, IEC62443_RISK_UNDESIRABLE,
                            IEC62443_RISK_INTOLERABLE, IEC62443_RISK_INTOLERABLE,
                            IEC62443_RISK_INTOLERABLE }
};

iec62443_risk_level_t iec62443_risk_matrix_lookup(
    iec62443_likelihood_t likelihood,
    iec62443_impact_t impact)
{
    if (likelihood >= IEC62443_LIKELIHOOD_NUM ||
        impact >= IEC62443_IMPACT_NUM) {
        return IEC62443_RISK_ACCEPTABLE;
    }
    return risk_matrix[likelihood][impact];
}

/* ──────────────────────────────────────────────
 * L5.2: Semi-Quantitative Risk Score
 *
 * Maps qualitative categories to numeric scores
 * and computes Risk Score = Likelihood_Score * Impact_Score.
 * Range: [1, 25]. Thresholds align with IEC 62443-3-2 Annex B.
 * ────────────────────────────────────────────── */

static double likelihood_score(iec62443_likelihood_t l)
{
    switch (l) {
        case IEC62443_LIKELIHOOD_RARE:          return 1.0;
        case IEC62443_LIKELIHOOD_UNLIKELY:      return 2.0;
        case IEC62443_LIKELIHOOD_POSSIBLE:      return 3.0;
        case IEC62443_LIKELIHOOD_LIKELY:        return 4.0;
        case IEC62443_LIKELIHOOD_ALMOST_CERTAIN: return 5.0;
        default: return 1.0;
    }
}

static double impact_score(iec62443_impact_t i)
{
    switch (i) {
        case IEC62443_IMPACT_NEGLIGIBLE:  return 1.0;
        case IEC62443_IMPACT_MINOR:       return 2.0;
        case IEC62443_IMPACT_MODERATE:    return 3.0;
        case IEC62443_IMPACT_MAJOR:       return 4.0;
        case IEC62443_IMPACT_CATASTROPHIC: return 5.0;
        default: return 1.0;
    }
}

double iec62443_risk_score(iec62443_likelihood_t l, iec62443_impact_t i)
{
    return likelihood_score(l) * impact_score(i);
}

/* ──────────────────────────────────────────────
 * L5.3: Risk-to-SL Mapping
 *
 * Translates a qualitative risk level to the minimum
 * Security Level required to mitigate it.
 *
 * Mapping rationale:
 *   Acceptable   → SL-0 (no specific controls needed)
 *   Tolerable    → SL-1 (basic controls: passwords, logging)
 *   Undesirable  → SL-2 (network segmentation, encryption)
 *   Intolerable  → SL-3 (sophisticated controls, defense-in-depth)
 *
 * SL-4 is reserved for nation-state threat scenarios
 * determined by separate threat intelligence, not
 * directly from the risk matrix.
 * ────────────────────────────────────────────── */

iec62443_sl_t iec62443_risk_to_sl(iec62443_risk_level_t rl)
{
    switch (rl) {
        case IEC62443_RISK_ACCEPTABLE: return IEC62443_SL0;
        case IEC62443_RISK_TOLERABLE:  return IEC62443_SL1;
        case IEC62443_RISK_UNDESIRABLE: return IEC62443_SL2;
        case IEC62443_RISK_INTOLERABLE: return IEC62443_SL3;
        default: return IEC62443_SL0;
    }
}

/* ──────────────────────────────────────────────
 * L5.4: Annualized Loss Expectancy (ALE)
 *
 *  ALE = SLE * ARO
 *
 *  SLE (Single Loss Expectancy): direct + indirect
 *    costs of a single incident
 *  ARO (Annualized Rate of Occurrence): expected
 *    frequency of the incident per year
 *
 * This is the standard quantitative risk metric
 * used across NIST SP 800-30 and ISO 27005.
 * ────────────────────────────────────────────── */

double iec62443_compute_ale(double sle, double aro)
{
    /* Clamp SLE to reasonable bounds. Negative = 0.
     * Max SLE set at $1 trillion to prevent overflow. */
    if (sle < 0.0) sle = 0.0;
    if (sle > 1.0e12) sle = 1.0e12;
    if (aro < 0.0) aro = 0.0;
    if (aro > 365.0) aro = 365.0; /* Max once per day */
    return sle * aro;
}

/* ──────────────────────────────────────────────
 * L5.5: Control Cost-Benefit Analysis
 *
 * A security control is cost-justified when:
 *   (ALE_before - ALE_after) * horizon > control_cost
 *
 * This is the core economic argument for security
 * investment. The "horizon_years" parameter represents
 * the planning window (typically 3-5 years for IACS).
 *
 * Returns 1 if control is cost-justified, 0 otherwise.
 * ────────────────────────────────────────────── */

int iec62443_control_cost_justified(double ale_before, double ale_after,
                                     double control_cost, double horizon_years)
{
    if (horizon_years <= 0.0) return 0;
    if (control_cost < 0.0) return 1; /* Negative cost = profit */
    if (ale_before < ale_after) return 0; /* No reduction */
    double ale_reduction = ale_before - ale_after;
    double benefit = ale_reduction * horizon_years;
    return (benefit > control_cost) ? 1 : 0;
}

/* ──────────────────────────────────────────────
 * L5.6: Risk Register Management
 *
 * Maintains a collection of identified risk events
 * with operations for aggregation and filtering.
 * ────────────────────────────────────────────── */

void iec62443_risk_register_init(iec62443_risk_register_t* rr, uint32_t capacity)
{
    if (rr == NULL) return;
    rr->events = (iec62443_risk_event_t*)calloc(capacity, sizeof(iec62443_risk_event_t));
    rr->num_events = 0;
    rr->capacity = (rr->events != NULL) ? capacity : 0;
}

int iec62443_risk_register_add(iec62443_risk_register_t* rr,
                                const iec62443_risk_event_t* event)
{
    if (rr == NULL || event == NULL || rr->events == NULL) return -1;
    if (rr->num_events >= rr->capacity) return -1;
    rr->events[rr->num_events] = *event;
    rr->num_events++;
    return 0;
}

/* ──────────────────────────────────────────────
 * L5.7: RMS-based Risk Aggregation
 *
 * Uses Root Mean Square to aggregate individual risk
 * scores. RMS gives more weight to higher-risk items
 * than arithmetic mean would, preventing high-severity
 * events from being diluted by many low-risk items.
 *
 * For n events with individual scores s_i:
 *   aggregate = sqrt( (1/n) * sum(s_i^2) )
 *
 * If no events, returns 0.
 * ────────────────────────────────────────────── */

double iec62443_risk_register_aggregate(const iec62443_risk_register_t* rr)
{
    if (rr == NULL || rr->num_events == 0 || rr->events == NULL) return 0.0;

    double sum_sq = 0.0;
    for (uint32_t i = 0; i < rr->num_events; i++) {
        double score = iec62443_risk_score(
            rr->events[i].unmitigated_likelihood,
            rr->events[i].unmitigated_impact);
        sum_sq += score * score;
    }
    return sqrt(sum_sq / (double)rr->num_events);
}

/* ──────────────────────────────────────────────
 * L5.8: Risk Count Above Threshold
 *
 * Counts how many risk events exceed a given
 * risk level threshold. Useful for regulatory
 * reporting and management dashboards.
 * ────────────────────────────────────────────── */

uint32_t iec62443_risk_register_count_above(const iec62443_risk_register_t* rr,
                                             iec62443_risk_level_t threshold)
{
    if (rr == NULL || rr->events == NULL) return 0;
    uint32_t count = 0;
    for (uint32_t i = 0; i < rr->num_events; i++) {
        iec62443_risk_level_t rl = iec62443_risk_matrix_lookup(
            rr->events[i].unmitigated_likelihood,
            rr->events[i].unmitigated_impact);
        if (rl >= threshold) count++;
    }
    return count;
}

void iec62443_risk_register_free(iec62443_risk_register_t* rr)
{
    if (rr != NULL && rr->events != NULL) {
        free(rr->events);
        rr->events = NULL;
        rr->num_events = 0;
        rr->capacity = 0;
    }
}

/* ──────────────────────────────────────────────
 * L5.9: Risk Prioritization (Multi-Criteria)
 *
 * Prioritizes risk events using a weighted scoring
 * model across three dimensions:
 *   1. Risk severity (from the risk matrix)
 *   2. Mitigation ease (inverse of cost/time)
 *   3. Zone criticality (from zone metadata)
 *
 * Priority score:
 *   P = w_risk * risk_score/25 + w_ease * ease_factor + w_crit * criticality
 *
 * Events sorted descending by priority_score.
 * Uses simple insertion sort — adequate for typical
 * IACS risk register sizes (< 1000 events).
 * ────────────────────────────────────────────── */

iec62443_risk_priority_t* iec62443_risk_prioritize(
    const iec62443_risk_register_t* rr,
    double w_risk, double w_ease, double w_crit,
    uint32_t* n_out)
{
    if (rr == NULL || n_out == NULL || rr->num_events == 0) {
        *n_out = 0;
        return NULL;
    }

    uint32_t n = rr->num_events;
    iec62443_risk_priority_t* priorities =
        (iec62443_risk_priority_t*)calloc(n, sizeof(iec62443_risk_priority_t));
    if (priorities == NULL) {
        *n_out = 0;
        return NULL;
    }

    /* Normalize weights */
    double w_sum = w_risk + w_ease + w_crit;
    if (w_sum <= 0.0) w_sum = 1.0;
    w_risk /= w_sum;
    w_ease /= w_sum;
    w_crit /= w_sum;

    for (uint32_t i = 0; i < n; i++) {
        priorities[i].event_id = rr->events[i].event_id;
        priorities[i].risk_level = iec62443_risk_matrix_lookup(
            rr->events[i].unmitigated_likelihood,
            rr->events[i].unmitigated_impact);
        double rs = iec62443_risk_score(
            rr->events[i].unmitigated_likelihood,
            rr->events[i].unmitigated_impact);
        /* ease_factor: 1.0 = trivial, 0.0 = impossible to mitigate */
        double ease_factor = (rr->events[i].quantitative_ale < 1.0) ? 1.0 :
                             (1.0 / log10(rr->events[i].quantitative_ale + 1.0));
        if (ease_factor > 1.0) ease_factor = 1.0;
        double zone_crit = 0.5; /* default unknown */
        priorities[i].priority_score =
            w_risk * (rs / 25.0) + w_ease * ease_factor + w_crit * zone_crit;
    }

    /* Insertion sort (descending by priority_score) */
    for (uint32_t i = 1; i < n; i++) {
        iec62443_risk_priority_t key = priorities[i];
        int32_t j = (int32_t)i - 1;
        while (j >= 0 && priorities[j].priority_score < key.priority_score) {
            priorities[j + 1] = priorities[j];
            j--;
        }
        priorities[j + 1] = key;
    }

    *n_out = n;
    return priorities;
}

/* ──────────────────────────────────────────────
 * L1: String Converters for Qualitative Enums
 * ────────────────────────────────────────────── */

const char* iec62443_risk_level_to_string(iec62443_risk_level_t rl)
{
    switch (rl) {
        case IEC62443_RISK_ACCEPTABLE:  return "Acceptable";
        case IEC62443_RISK_TOLERABLE:   return "Tolerable";
        case IEC62443_RISK_UNDESIRABLE: return "Undesirable";
        case IEC62443_RISK_INTOLERABLE: return "Intolerable";
        default: return "Unknown";
    }
}

const char* iec62443_likelihood_to_string(iec62443_likelihood_t l)
{
    switch (l) {
        case IEC62443_LIKELIHOOD_RARE:          return "Rare";
        case IEC62443_LIKELIHOOD_UNLIKELY:      return "Unlikely";
        case IEC62443_LIKELIHOOD_POSSIBLE:      return "Possible";
        case IEC62443_LIKELIHOOD_LIKELY:        return "Likely";
        case IEC62443_LIKELIHOOD_ALMOST_CERTAIN: return "Almost Certain";
        default: return "Unknown";
    }
}

const char* iec62443_impact_to_string(iec62443_impact_t i)
{
    switch (i) {
        case IEC62443_IMPACT_NEGLIGIBLE:  return "Negligible";
        case IEC62443_IMPACT_MINOR:       return "Minor";
        case IEC62443_IMPACT_MODERATE:    return "Moderate";
        case IEC62443_IMPACT_MAJOR:       return "Major";
        case IEC62443_IMPACT_CATASTROPHIC: return "Catastrophic";
        default: return "Unknown";
    }
}