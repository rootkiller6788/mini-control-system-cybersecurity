/**
 * @file risk_assessment.h
 * @brief IEC 62443-3-2 Security Risk Assessment structures and algorithms
 *
 * Implements the risk assessment methodology from IEC 62443-3-2 Annex A.
 * The core framework: identify threats, assess likelihood and consequence,
 * determine required security level (SL-T), and select countermeasures.
 *
 * Key formula (L4): Risk = Likelihood × Consequence
 * SL-T mapping (L5): Risk score → Security Level vector
 *
 * Reference: IEC 62443-3-2:2020 Annex A - Risk assessment methodology
 * Reference: NIST SP 800-82 Rev 2 - Guide to ICS Security
 * Reference: CVSS v3.1 - Common Vulnerability Scoring System
 *
 * Knowledge Coverage:
 *   L1 (Definitions): Threat, Vulnerability, Risk, Likelihood, Consequence
 *   L2 (Core Concepts): Risk-based SL assignment, ALARP principle
 *   L3 (Structures): Risk matrix, threat-vulnerability mapping
 *   L4 (Standards): IEC 62443-3-2 Annex A, NIST SP 800-82
 *   L5 (Algorithms): Risk calculation, SL-T derivation, CVSS scoring
 */

#ifndef RISK_ASSESSMENT_H
#define RISK_ASSESSMENT_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "security_zone.h"

/* ──────────────────────────────────────────────
 * L1: Likelihood scale (IEC 62443-3-2 Annex A Table A.1)
 * ─────────────────────────────────────────────── */
typedef enum {
    LIKELIHOOD_VERY_LOW      = 0,  /**< < once per 100 years */
    LIKELIHOOD_LOW           = 1,  /**< once per 10-100 years */
    LIKELIHOOD_MEDIUM        = 2,  /**< once per 1-10 years */
    LIKELIHOOD_HIGH          = 3,  /**< once per month to 1 year */
    LIKELIHOOD_VERY_HIGH     = 4,  /**< > once per month */
    LIKELIHOOD_CRITICAL      = 5   /**< continuous / ongoing */
} likelihood_level_t;

extern const char* const likelihood_names[];

/* ──────────────────────────────────────────────
 * L1: Consequence scale (IEC 62443-3-2 Annex A Table A.2)
 * ─────────────────────────────────────────────── */
typedef enum {
    CONSEQUENCE_NEGLIGIBLE   = 0,  /**< No measurable impact */
    CONSEQUENCE_MINOR        = 1,  /**< Minor operational disruption, < $10K */
    CONSEQUENCE_MODERATE     = 2,  /**< Moderate impact, $10K-$100K */
    CONSEQUENCE_MAJOR        = 3,  /**< Major impact, $100K-$1M, possible injury */
    CONSEQUENCE_SEVERE       = 4,  /**< Severe impact, $1M-$10M, serious injury */
    CONSEQUENCE_CATASTROPHIC = 5   /**< Catastrophic, > $10M, fatality possible */
} consequence_level_t;

extern const char* const consequence_names[];

/* ──────────────────────────────────────────────
 * L1: Threat Actor (IEC 62443 threat taxonomy)
 * ─────────────────────────────────────────────── */
typedef enum {
    THREAT_ACTOR_SCRIPT_KIDDIE    = 0,  /**< Low skill, publicly available tools */
    THREAT_ACTOR_INSIDER_UNWITTING = 1, /**< Accidental insider */
    THREAT_ACTOR_INSIDER_MALICIOUS = 2, /**< Deliberate insider threat */
    THREAT_ACTOR_HACKTIVIST       = 3,  /**< Ideologically motivated */
    THREAT_ACTOR_CRIMINAL_GROUP   = 4,  /**< Organized crime, financial motive */
    THREAT_ACTOR_TERRORIST        = 5,  /**< Terrorist organization */
    THREAT_ACTOR_NATION_STATE     = 6   /**< State-sponsored APT */
} threat_actor_t;

extern const char* const threat_actor_names[];

/* ──────────────────────────────────────────────
 * L1: Threat definition
 *
 * A threat is any potential cause of an unwanted incident that may
 * result in harm to a system or organization.
 * Reference: IEC 62443-3-2 Section 4.2.3
 * ─────────────────────────────────────────────── */
#define THREAT_NAME_MAX 128
#define THREAT_DESC_MAX 512

typedef struct {
    uint32_t            threat_id;
    char                name[THREAT_NAME_MAX];
    char                description[THREAT_DESC_MAX];
    threat_actor_t      actor_type;
    likelihood_level_t  likelihood;
    consequence_level_t consequence;
    uint32_t            source_zone_id;
    uint32_t            target_zone_id;
    bool                is_targeted;       /**< True if directed at specific org */
    bool                requires_physical; /**< True if needs physical access */
    bool                is_insider;        /**< True if insider threat */
    double              annualized_rate;   /**< Expected occurrences per year */
} threat_t;

/* ──────────────────────────────────────────────
 * L1: Vulnerability definition (CVSS-aligned)
 * ─────────────────────────────────────────────── */
#define VULN_CVE_MAX   32
#define VULN_DESC_MAX  256
#define VULN_REMED_MAX 256

typedef enum {
    VULN_SEVERITY_NONE     = 0,
    VULN_SEVERITY_LOW      = 1,
    VULN_SEVERITY_MEDIUM   = 2,
    VULN_SEVERITY_HIGH     = 3,
    VULN_SEVERITY_CRITICAL = 4
} vuln_severity_t;

typedef struct {
    uint32_t    vuln_id;
    char        cve_id[VULN_CVE_MAX];
    char        description[VULN_DESC_MAX];
    double      cvss_base_score;       /**< CVSS v3.1 base score 0.0-10.0 */
    vuln_severity_t severity;
    double      exploitability_score;  /**< CVSS exploitability sub-score */
    double      impact_score;          /**< CVSS impact sub-score */
    uint32_t    affected_asset_id;
    char        remediation[VULN_REMED_MAX];
    bool        has_exploit_public;
    bool        is_remotely_exploitable;
} vulnerability_t;

/* ──────────────────────────────────────────────
 * L1: Risk assessment result
 * ─────────────────────────────────────────────── */
typedef enum {
    RISK_LEVEL_VERY_LOW  = 0,
    RISK_LEVEL_LOW       = 1,
    RISK_LEVEL_MEDIUM    = 2,
    RISK_LEVEL_HIGH      = 3,
    RISK_LEVEL_CRITICAL  = 4,
    RISK_LEVEL_EXTREME   = 5
} risk_level_t;

extern const char* const risk_level_names[];

/* ──────────────────────────────────────────────
 * L3: Risk Matrix (IEC 62443-3-2 Annex A Table A.3)
 *
 * 6x6 matrix: likelyhood (rows) × consequence (columns)
 * ─────────────────────────────────────────────── */
#define RISK_MATRIX_SIZE 6

typedef struct {
    risk_level_t matrix[RISK_MATRIX_SIZE][RISK_MATRIX_SIZE];
} risk_matrix_t;

/**
 * @brief IEC 62443-3-2 standard risk matrix.
 * Initialized with the standard risk levels from Annex A.
 */
extern const risk_matrix_t iec62443_risk_matrix;

/* ──────────────────────────────────────────────
 * L5: Risk Assessment Engine
 * ─────────────────────────────────────────────── */
#define MAX_THREATS 64
#define MAX_VULNS  128

typedef struct {
    threat_t*       threats[MAX_THREATS];
    uint32_t        threat_count;
    vulnerability_t* vulns[MAX_VULNS];
    uint32_t        vuln_count;
    risk_matrix_t   risk_matrix;
} risk_assessment_t;

/* ──────────────────────────────────────────────
 * L4/L5: Risk Assessment API
 * ─────────────────────────────────────────────── */

/**
 * @brief Initialize a risk assessment session.
 * @return Allocated risk_assessment_t, or NULL on failure.
 */
risk_assessment_t* risk_assessment_create(void);

/** @brief Destroy risk assessment and free all associated threats/vulns. */
void risk_assessment_destroy(risk_assessment_t** ra);

/**
 * @brief Add a threat to the assessment.
 * @return 0 on success, -1 if table full.
 */
int risk_assessment_add_threat(risk_assessment_t* ra, threat_t* threat);

/**
 * @brief Add a vulnerability to the assessment.
 * @return 0 on success, -1 if table full.
 */
int risk_assessment_add_vuln(risk_assessment_t* ra, vulnerability_t* vuln);

/**
 * @brief Calculate risk level from likelihood and consequence.
 *
 * Uses the IEC 62443-3-2 risk matrix lookup.
 * Formula (L4): risk_level = matrix[likelihood][consequence]
 *
 * @param ra          Risk assessment (provides matrix)
 * @param likelihood  Threat likelihood
 * @param consequence Threat consequence
 * @return Risk level from VERY_LOW to EXTREME.
 */
risk_level_t risk_calculate_level(const risk_assessment_t* ra,
                                  likelihood_level_t likelihood,
                                  consequence_level_t consequence);

/**
 * @brief Map a risk level to the minimum required security level vector (SL-T).
 *
 * Per IEC 62443-3-2 Table 8:
 *   Very Low → SL 0,  Low → SL 1,  Medium → SL 2,
 *   High → SL 3,     Critical/Extreme → SL 4
 *
 * @param risk_level Assessed risk level
 * @return sl_vector_t with uniform SL for all FRs.
 */
sl_vector_t risk_to_sl_target(risk_level_t rl);

/**
 * @brief Calculate the aggregate risk for a specific zone.
 *
 * Aggregates all threats targeting the zone and returns the
 * worst-case risk level (maximum across all threats).
 *
 * @param ra      Risk assessment
 * @param zone_id Zone to evaluate
 * @return Maximum risk level for any threat affecting the zone.
 */
risk_level_t risk_for_zone(const risk_assessment_t* ra, uint32_t zone_id);

/**
 * @brief Compute the CVSS v3.1 base score components.
 *
 * Implements the CVSS v3.1 base score formula:
 *   Impact = 1 - (1-C)*(1-I)*(1-A)
 *   Exploitability = 8.22 * AV * AC * PR * UI
 *   BaseScore = (Impact <= 0) ? 0 : min(Impact + Exploitability, 10)
 *
 * @param av Attack Vector (0.20=Physical, 0.40=Local, 0.62=Adjacent, 0.85=Network)
 * @param ac Attack Complexity (0.44=High, 0.77=Low)
 * @param pr Privileges Required (0.27=High, 0.62=Low if scope changed)
 * @param ui User Interaction (0.62=None, 0.85=Required)
 * @param c  Confidentiality impact (0.0=None, 0.22=Low, 0.56=High)
 * @param i  Integrity impact (0.0=None, 0.22=Low, 0.56=High)
 * @param a  Availability impact (0.0=None, 0.22=Low, 0.56=High)
 * @return CVSS base score in [0.0, 10.0].
 */
double cvss_v3_base_score(double av, double ac, double pr, double ui,
                          double c, double i, double a);

/**
 * @brief Compute the annualized loss expectancy (ALE).
 *
 * ALE = SLE × ARO
 * where SLE (Single Loss Expectancy) = asset_value × exposure_factor
 * and ARO (Annualized Rate of Occurrence) = threat frequency per year.
 *
 * @param asset_value     Value of the asset in USD
 * @param exposure_factor Fraction of asset value lost per incident [0.0, 1.0]
 * @param aro             Annualized rate of occurrence
 * @return ALE in USD/year.
 */
double risk_annualized_loss_expectancy(double asset_value,
                                       double exposure_factor,
                                       double aro);

/**
 * @brief Determine if risk is within ALARP (As Low As Reasonably Practicable).
 *
 * ALARP principle: risk is tolerable if the cost of further reduction
 * is grossly disproportionate to the benefit gained.
 *
 * @param rl           Current risk level
 * @param cost_to_fix  Cost of additional countermeasures (USD)
 * @param annual_benefit Annual risk reduction benefit (USD)
 * @return true if risk is ALARP (no further action required).
 */
bool risk_is_alarp(risk_level_t rl, double cost_to_fix, double annual_benefit);

/**
 * @brief Generate a risk assessment summary report string.
 *
 * @param ra    Risk assessment
 * @param buf   Output buffer
 * @param bufsz Buffer size
 * @return Characters written.
 */
int risk_assessment_report(const risk_assessment_t* ra, char* buf, size_t bufsz);

#endif /* RISK_ASSESSMENT_H */
