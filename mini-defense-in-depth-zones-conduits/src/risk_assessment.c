/**
 * @file risk_assessment.c
 * @brief IEC 62443-3-2 security risk assessment implementation
 *
 * Implements the complete risk assessment methodology:
 *   1. Threat characterization (actor, likelihood, consequence)
 *   2. Vulnerability scoring (CVSS v3.1)
 *   3. Risk calculation (risk matrix lookup)
 *   4. SL-T derivation from risk levels
 *   5. Annualized Loss Expectancy (ALE) computation
 *   6. ALARP (As Low As Reasonably Practicable) principle
 *
 * Key formulas:
 *   Risk Level = f(likelihood, consequence) via IEC 62443 risk matrix
 *   CVSS Base Score = min(Impact + Exploitability, 10)
 *     where Impact = 1 - (1-C)*(1-I)*(1-A)  [Impact Sub-Score (ISS)]
 *     and Exploitability = 8.22 * AV * AC * PR * UI
 *   ALE = SLE * ARO = (asset_value * exposure_factor) * ARO
 *
 * Reference: IEC 62443-3-2:2020 Annex A
 * Reference: CVSS v3.1 Specification Document
 * Reference: NIST SP 800-30 Rev 1 - Guide for Conducting Risk Assessments
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <math.h>
#include "risk_assessment.h"

/* ──────────────────────────────────────────────
 * L1: Static string tables
 * ─────────────────────────────────────────────── */

const char* const likelihood_names[] = {
    [LIKELIHOOD_VERY_LOW]  = "Very Low (< once per 100 years)",
    [LIKELIHOOD_LOW]       = "Low (once per 10-100 years)",
    [LIKELIHOOD_MEDIUM]    = "Medium (once per 1-10 years)",
    [LIKELIHOOD_HIGH]      = "High (once per month to 1 year)",
    [LIKELIHOOD_VERY_HIGH] = "Very High (> once per month)",
    [LIKELIHOOD_CRITICAL]  = "Critical (continuous)"
};

const char* const consequence_names[] = {
    [CONSEQUENCE_NEGLIGIBLE]   = "Negligible (no measurable impact)",
    [CONSEQUENCE_MINOR]        = "Minor (< $10K, minor disruption)",
    [CONSEQUENCE_MODERATE]     = "Moderate ($10K-$100K, noticeable impact)",
    [CONSEQUENCE_MAJOR]        = "Major ($100K-$1M, possible injury)",
    [CONSEQUENCE_SEVERE]       = "Severe ($1M-$10M, serious injury)",
    [CONSEQUENCE_CATASTROPHIC] = "Catastrophic (> $10M, possible fatality)"
};

const char* const threat_actor_names[] = {
    [THREAT_ACTOR_SCRIPT_KIDDIE]     = "Script Kiddie (low skill, public tools)",
    [THREAT_ACTOR_INSIDER_UNWITTING] = "Unwitting Insider (accidental)",
    [THREAT_ACTOR_INSIDER_MALICIOUS] = "Malicious Insider (deliberate)",
    [THREAT_ACTOR_HACKTIVIST]        = "Hacktivist (ideological)",
    [THREAT_ACTOR_CRIMINAL_GROUP]    = "Organized Criminal Group",
    [THREAT_ACTOR_TERRORIST]         = "Terrorist Organization",
    [THREAT_ACTOR_NATION_STATE]      = "Nation-State Actor (APT)"
};

const char* const risk_level_names[] = {
    [RISK_LEVEL_VERY_LOW] = "Very Low",
    [RISK_LEVEL_LOW]      = "Low",
    [RISK_LEVEL_MEDIUM]   = "Medium",
    [RISK_LEVEL_HIGH]     = "High",
    [RISK_LEVEL_CRITICAL] = "Critical",
    [RISK_LEVEL_EXTREME]  = "Extreme"
};

/* mapping from enum values to abbreviations (MUST appear before matrix) */
#define VL    RISK_LEVEL_VERY_LOW
#define LOW   RISK_LEVEL_LOW
#define MED   RISK_LEVEL_MEDIUM
#define HIGH  RISK_LEVEL_HIGH
#define CRIT  RISK_LEVEL_CRITICAL
#define EXT   RISK_LEVEL_EXTREME

/* ──────────────────────────────────────────────
 * L4: IEC 62443-3-2 Standard Risk Matrix
 *
 * 6x6 matrix: rows = likelihood (0=VL to 5=CR), cols = consequence
 * Cell values map to risk levels.
 *
 * This matrix is calibrated per IEC 62443-3-2 Annex A Table A.3.
 * Higher values = higher risk.
 * ─────────────────────────────────────────────── */

const risk_matrix_t iec62443_risk_matrix = {
    .matrix = {
        /* Consequence: NEGLI  MINOR  MODER  MAJOR  SEVERE CATAST */
        /* VL  */ { VL,    VL,    VL,    LOW,   LOW,   MED    },
        /* L   */ { VL,    VL,    LOW,   MED,   MED,   HIGH   },
        /* M   */ { VL,    LOW,   MED,   MED,   HIGH,  CRIT   },
        /* H   */ { LOW,   MED,   MED,   HIGH,  CRIT,  EXT    },
        /* VH  */ { LOW,   MED,   HIGH,  CRIT,  EXT,   EXT    },
        /* CR  */ { MED,   HIGH,  CRIT,  EXT,   EXT,   EXT    },
    }
};

/* ──────────────────────────────────────────────
 * L2: Risk Assessment lifecycle
 * ─────────────────────────────────────────────── */

risk_assessment_t* risk_assessment_create(void)
{
    risk_assessment_t* ra = (risk_assessment_t*)calloc(1, sizeof(risk_assessment_t));
    if (!ra) return NULL;

    /* Use the IEC 62443 standard risk matrix by default */
    ra->risk_matrix = iec62443_risk_matrix;
    ra->threat_count = 0;
    ra->vuln_count = 0;

    return ra;
}

void risk_assessment_destroy(risk_assessment_t** ra_ptr)
{
    if (!ra_ptr || !*ra_ptr) return;

    risk_assessment_t* ra = *ra_ptr;

    /* Free all threats */
    for (uint32_t i = 0; i < ra->threat_count; i++) {
        free(ra->threats[i]);
    }

    /* Free all vulnerabilities */
    for (uint32_t i = 0; i < ra->vuln_count; i++) {
        free(ra->vulns[i]);
    }

    free(ra);
    *ra_ptr = NULL;
}

/* ──────────────────────────────────────────────
 * L2: Threat and vulnerability management
 * ─────────────────────────────────────────────── */

int risk_assessment_add_threat(risk_assessment_t* ra, threat_t* threat)
{
    if (!ra || !threat) return -1;
    if (ra->threat_count >= MAX_THREATS) return -1;

    /* Check for duplicate threat_id */
    for (uint32_t i = 0; i < ra->threat_count; i++) {
        if (ra->threats[i]->threat_id == threat->threat_id) return -1;
    }

    ra->threats[ra->threat_count] = threat;
    ra->threat_count++;
    return 0;
}

int risk_assessment_add_vuln(risk_assessment_t* ra, vulnerability_t* vuln)
{
    if (!ra || !vuln) return -1;
    if (ra->vuln_count >= MAX_VULNS) return -1;

    /* Check for duplicate vuln_id */
    for (uint32_t i = 0; i < ra->vuln_count; i++) {
        if (ra->vulns[i]->vuln_id == vuln->vuln_id) return -1;
    }

    ra->vulns[ra->vuln_count] = vuln;
    ra->vuln_count++;
    return 0;
}

/* ──────────────────────────────────────────────
 * L4: Risk level calculation via matrix lookup
 *
 * Maps a (likelihood, consequence) pair to a risk level using
 * the IEC 62443-3-2 risk matrix. This is the foundational risk
 * assessment operation per the standard.
 *
 * Complexity: O(1)
 * ─────────────────────────────────────────────── */

risk_level_t risk_calculate_level(const risk_assessment_t* ra,
                                  likelihood_level_t likelihood,
                                  consequence_level_t consequence)
{
    if (!ra) return RISK_LEVEL_VERY_LOW;

    /* Validate indices */
    if (likelihood > LIKELIHOOD_CRITICAL) likelihood = LIKELIHOOD_CRITICAL;
    if (consequence > CONSEQUENCE_CATASTROPHIC) consequence = CONSEQUENCE_CATASTROPHIC;

    return ra->risk_matrix.matrix[likelihood][consequence];
}

/* ──────────────────────────────────────────────
 * L5: Risk level to SL-T mapping
 *
 * Per IEC 62443-3-2 Table 8:
 *   Very Low → SL 0  (no specific requirements)
 *   Low      → SL 1  (casual protection)
 *   Medium   → SL 2  (intentional simple attacks)
 *   High     → SL 3  (sophisticated attacks)
 *   Critical → SL 4  (advanced persistent threats)
 *   Extreme  → SL 4  (maximum protection)
 *
 * Returns a uniform SL-T vector where all 7 FRs share the
 * same security level. This is a conservative approach;
 * differentiated FRs would be assigned in detailed assessment.
 * ─────────────────────────────────────────────── */

sl_vector_t risk_to_sl_target(risk_level_t rl)
{
    sl_vector_t vec;
    memset(&vec, 0, sizeof(sl_vector_t));

    security_level_t sl;
    switch (rl) {
        case RISK_LEVEL_VERY_LOW: sl = SL_0; break;
        case RISK_LEVEL_LOW:      sl = SL_1; break;
        case RISK_LEVEL_MEDIUM:   sl = SL_2; break;
        case RISK_LEVEL_HIGH:     sl = SL_3; break;
        case RISK_LEVEL_CRITICAL:
        case RISK_LEVEL_EXTREME:  sl = SL_4; break;
        default:                  sl = SL_0; break;
    }

    for (int i = 0; i < IEC62443_NUM_FR; i++) {
        vec.levels[i] = (uint8_t)sl;
    }

    return vec;
}

/* ──────────────────────────────────────────────
 * L5: Zone-specific risk aggregation
 *
 * Finds the maximum risk level across all threats targeting
 * a specific zone. This is a conservative (worst-case) approach
 * per IEC 62443-3-2 Section 5.4.
 * ─────────────────────────────────────────────── */

risk_level_t risk_for_zone(const risk_assessment_t* ra, uint32_t zone_id)
{
    if (!ra) return RISK_LEVEL_VERY_LOW;

    risk_level_t max_risk = RISK_LEVEL_VERY_LOW;

    for (uint32_t i = 0; i < ra->threat_count; i++) {
        const threat_t* t = ra->threats[i];
        if (!t) continue;

        /* Check if threat targets this zone */
        if (t->target_zone_id == zone_id || t->source_zone_id == zone_id) {
            risk_level_t rl = risk_calculate_level(ra, t->likelihood, t->consequence);
            if (rl > max_risk) {
                max_risk = rl;
            }
        }
    }

    return max_risk;
}

/* ──────────────────────────────────────────────
 * L5: CVSS v3.1 Base Score Computation
 *
 * Implements the CVSS v3.1 base score formula from FIRST.org.
 *
 * Impact Sub-Score (ISS):
 *   ISS = 1 - (1 - C) * (1 - I) * (1 - A)
 *
 * Impact:
 *   If Scope is Unchanged: Impact = 6.42 * ISS
 *   If Scope is Changed:   Impact = 7.52 * (ISS - 0.029) - 3.25 * (ISS - 0.02)^15
 *
 * Exploitability:
 *   Exploitability = 8.22 * AV * AC * PR * UI
 *
 * Base Score:
 *   If Impact <= 0: 0
 *   If Scope Unchanged: Roundup(min(Impact + Exploitability, 10))
 *   If Scope Changed:   Roundup(min(1.08 * (Impact + Exploitability), 10))
 *
 * Note: This implementation assumes Scope Unchanged for simplicity.
 *
 * CVSS vector string format: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
 * ─────────────────────────────────────────────── */

double cvss_v3_base_score(double av, double ac, double pr, double ui,
                          double c, double i, double a)
{
    /* Validate all parameters are in [0, 1] */
    #define CLAMP01(x) ((x) < 0.0 ? 0.0 : ((x) > 1.0 ? 1.0 : (x)))
    av = CLAMP01(av);
    ac = CLAMP01(ac);
    pr = CLAMP01(pr);
    ui = CLAMP01(ui);
    c  = CLAMP01(c);
    i  = CLAMP01(i);
    a  = CLAMP01(a);
    #undef CLAMP01

    /* Step 1: Compute Impact Sub-Score (ISS) */
    double iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a);

    /* Step 2: Compute Impact (assuming Scope Unchanged) */
    double impact = 6.42 * iss;

    /* Step 3: Compute Exploitability */
    double exploitability = 8.22 * av * ac * pr * ui;

    /* Step 4: Compute Base Score */
    double base_score;
    if (impact <= 0.0) {
        base_score = 0.0;
    } else {
        base_score = impact + exploitability;
        if (base_score > 10.0) base_score = 10.0;
    }

    /* Step 5: Round up to 1 decimal place per CVSS spec */
    base_score = ceil(base_score * 10.0) / 10.0;

    return base_score;
}

/* ──────────────────────────────────────────────
 * L5: Annualized Loss Expectancy (ALE)
 *
 * Standard risk quantification formula from FAIR and NIST SP 800-30:
 *
 *   SLE = Asset Value × Exposure Factor
 *   ALE = SLE × ARO
 *
 * where:
 *   - Asset Value: Total value of the asset in USD
 *   - Exposure Factor: Fraction of asset value lost per incident [0,1]
 *   - ARO: Annualized Rate of Occurrence (expected incidents per year)
 *
 * Example: A $1M asset with 50% exposure, threatened twice per year
 *   SLE = $1M × 0.5 = $500K
 *   ALE = $500K × 2 = $1M/year
 *
 * Complexity: O(1)
 * ─────────────────────────────────────────────── */

double risk_annualized_loss_expectancy(double asset_value,
                                       double exposure_factor,
                                       double aro)
{
    if (asset_value < 0.0) asset_value = 0.0;
    if (exposure_factor < 0.0) exposure_factor = 0.0;
    if (exposure_factor > 1.0) exposure_factor = 1.0;
    if (aro < 0.0) aro = 0.0;

    double sle = asset_value * exposure_factor;
    return sle * aro;
}

/* ──────────────────────────────────────────────
 * L5: ALARP (As Low As Reasonably Practicable) principle
 *
 * From IEC 62443 and UK HSE framework: risk is considered ALARP
 * (tolerable) when the cost of further reduction is grossly
 * disproportionate to the benefit.
 *
 * Disproportion factor (DF):
 *   - Very Low/Low risk:     DF = 1  (cost > benefit → tolerate)
 *   - Medium risk:           DF = 2  (cost > 2× benefit → tolerate)
 *   - High/Critical/Extreme: DF = 5  (cost > 5× benefit → tolerate)
 *   - For safety-related:    DF = 10 (extreme caution)
 *
 * ALARP holds when: cost_to_fix > DF * annual_benefit
 * ─────────────────────────────────────────────── */

bool risk_is_alarp(risk_level_t rl, double cost_to_fix, double annual_benefit)
{
    if (cost_to_fix < 0.0 || annual_benefit < 0.0) return false;

    /* Determine disproportionality factor */
    double df;
    switch (rl) {
        case RISK_LEVEL_VERY_LOW:
        case RISK_LEVEL_LOW:
            df = 1.0;
            break;
        case RISK_LEVEL_MEDIUM:
            df = 2.0;
            break;
        case RISK_LEVEL_HIGH:
        case RISK_LEVEL_CRITICAL:
        case RISK_LEVEL_EXTREME:
            df = 5.0;
            break;
        default:
            df = 2.0;
            break;
    }

    /* ALARP: cost of fixing outweighs benefit */
    return (cost_to_fix > df * annual_benefit);
}

/* ──────────────────────────────────────────────
 * L2: Risk assessment reporting
 * ─────────────────────────────────────────────── */

int risk_assessment_report(const risk_assessment_t* ra, char* buf, size_t bufsz)
{
    if (!ra || !buf || bufsz == 0) return 0;

    int offset = 0;

    offset += snprintf(buf + offset, (bufsz > (size_t)offset) ? bufsz - offset : 0,
        "=== IEC 62443-3-2 Risk Assessment Report ===\n"
        "Threats: %u | Vulnerabilities: %u\n\n",
        ra->threat_count, ra->vuln_count);

    /* Summarize threats per zone */
    offset += snprintf(buf + offset, (bufsz > (size_t)offset) ? bufsz - offset : 0,
        "--- Threats by Zone ---\n");

    for (uint32_t i = 0; i < ra->threat_count; i++) {
        const threat_t* t = ra->threats[i];
        if (!t) continue;

        risk_level_t rl = risk_calculate_level(ra, t->likelihood, t->consequence);

        offset += snprintf(buf + offset,
            (bufsz > (size_t)offset) ? bufsz - offset : 0,
            "  T%u: %s -> Zone %u | Actor: %s | Risk: %s\n",
            t->threat_id, t->name, t->target_zone_id,
            threat_actor_names[t->actor_type], risk_level_names[rl]);
    }

    /* Summarize vulnerabilities */
    offset += snprintf(buf + offset, (bufsz > (size_t)offset) ? bufsz - offset : 0,
        "\n--- Vulnerabilities ---\n");

    for (uint32_t i = 0; i < ra->vuln_count; i++) {
        const vulnerability_t* v = ra->vulns[i];
        if (!v) continue;

        offset += snprintf(buf + offset,
            (bufsz > (size_t)offset) ? bufsz - offset : 0,
            "  V%u: %s (CVSS %.1f) - %s\n",
            v->vuln_id, v->cve_id, v->cvss_base_score, v->description);
    }

    return offset;
}
