/**
 * @file ir_anomaly_detection.h
 * @brief ML-inspired anomaly detection for ICS incident response triggering.
 *
 * Implements statistical and machine-learning-inspired anomaly detection
 * methods for triggering incident response in ICS environments. These
 * methods analyze process data, network flows, and system logs to detect
 * deviations that may indicate a security incident.
 *
 * @knowledge L8 Advanced Topics: ML-based anomaly detection for IR,
 *          Bayesian change-point detection, time-varying threshold adaptation,
 *          stochastic process monitoring, fuzzy logic alert correlation
 *
 * Key methods:
 *   1. Bayesian change-point detection ? detects shifts in process variable distributions
 *   2. Exponentially Weighted Moving Average (EWMA) ? adaptive threshold for time-varying signals
 *   3. Markov-blanket feature selection ? identifies most predictive variables for incident detection
 *   4. Fuzzy inference system ? correlates multiple weak signals into a unified alert score
 *   5. Monte Carlo simulation ? estimates false-positive rates for alert thresholds
 *
 * ICS-specific considerations:
 *   - Process variables have strong autocorrelation (unlike IT network data)
 *   - Seasonal patterns (shift changes, batch cycles) must be modeled
 *   - False positives in ICS trigger expensive IR processes
 *   - Real-time constraints: detection latency < 1 second for safety-critical loops
 *
 * References:
 *   - Adams & MacKay (2007), "Bayesian Online Changepoint Detection", arXiv:0710.3742
 *   - Montgomery (2019), "Introduction to Statistical Quality Control", 8th Ed.
 *   - Zadeh (1965), "Fuzzy Sets", Information and Control, 8(3):338-353
 *   - Pearl (1988), "Probabilistic Reasoning in Intelligent Systems" (Markov blankets)
 *   - Metropolis & Ulam (1949), "The Monte Carlo Method", JASA 44(247):335-341
 *   - Chandola, Banerjee, Kumar (2009), "Anomaly Detection: A Survey", ACM Computing Surveys
 */

#ifndef IR_ANOMALY_DETECTION_H
#define IR_ANOMALY_DETECTION_H

#include "ir_types.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* L8: Bayesian change-point detection state */
typedef struct {
    double  run_length_prob[256];   /* Posterior probability of run length r_t */
    int     max_run_length;         /* Maximum tracked run length */
    double  hazard_rate;            /* Constant hazard rate h (prior probability of change) */
    double  mu_prior;               /* Prior mean for observation distribution */
    double  tau_prior;              /* Prior precision (1/variance) */
    double  current_mean;           /* Running posterior mean estimate */
    double  current_var;            /* Running posterior variance estimate */
    double  change_point_prob;      /* Current probability that a change occurred */
    int     observations_processed; /* Number of observations processed */
    double  detection_threshold;    /* Threshold for triggering incident alert */
} BayesianChangePoint;

/* L8: EWMA adaptive threshold for time-varying signals */
typedef struct {
    double  lambda;              /* Smoothing factor lambda in (0, 1] */
    double  ewma_stat;           /* Current EWMA statistic */
    double  ewma_var;            /* Current EWMA variance estimate */
    double  baseline_mean;       /* Long-term baseline mean */
    double  baseline_std;        /* Long-term baseline standard deviation */
    double  upper_control_limit; /* UCL = baseline + L * sigma_ewma */
    double  lower_control_limit; /* LCL = baseline - L * sigma_ewma */
    double  L;                   /* Control limit width multiplier (typical: 2.7-3.0) */
    int     consecutive_alarms;  /* Consecutive points beyond limits */
    int     alarm_threshold;     /* Number of consecutive alarms to trigger IR */
} EwmaDetector;

/* L8: Fuzzy membership function types */
typedef enum {
    FUZZY_TRIANGULAR  = 0,
    FUZZY_TRAPEZOIDAL = 1,
    FUZZY_GAUSSIAN    = 2,
    FUZZY_SIGMOID     = 3
} FuzzyMembershipType;

/* L8: Fuzzy variable ? represents a linguistic variable for alert correlation */
typedef struct {
    char     name[64];                /* Variable name (e.g., "cpu_spike", "net_anomaly") */
    double   value;                   /* Current crisp input value */
    double   low_threshold;           /* Threshold for "low" membership */
    double   medium_threshold;        /* Threshold for "medium" membership */
    double   high_threshold;          /* Threshold for "high" membership */
    double   membership_low;          /* Computed membership in "low" set */
    double   membership_medium;       /* Computed membership in "medium" set */
    double   membership_high;         /* Computed membership in "high" set */
    double   weight;                  /* Importance weight [0,1] in rule base */
    FuzzyMembershipType mf_type;      /* Membership function shape */
} FuzzyVariable;

/* L8: Fuzzy rule ? IF-THEN rule for alert correlation */
typedef struct {
    char     antecedent[256];         /* Rule antecedent description */
    char     consequent[128];         /* Rule consequent (alert level) */
    double   firing_strength;         /* Computed rule firing strength [0,1] */
    double   rule_weight;             /* Rule weight / certainty factor */
} FuzzyRule;

/* L8: Fuzzy inference system for multi-signal alert correlation */
typedef struct {
    FuzzyVariable *variables;
    int            variable_count;
    FuzzyRule     *rules;
    int            rule_count;
    double         aggregated_alert_score;  /* [0,1] final alert score */
    IrSeverity     recommended_severity;    /* Mapped IR severity */
} FuzzyAlertSystem;

/* L8: Markov blanket feature selector for incident detection */
typedef struct {
    char     feature_names[32][64];        /* Feature variable names */
    double   mutual_information[32];       /* MI with target (incident/no-incident) */
    double   conditional_mi[32][32];       /* Conditional MI between features */
    int      selected_features[32];        /* Indices of selected features */
    int      selected_count;              /* Number of selected features */
    int      total_features;              /* Total features evaluated */
    double   selection_threshold;         /* MI threshold for feature inclusion */
} MarkovBlanketSelector;

/* L8: Monte Carlo false-positive rate estimator */
typedef struct {
    int      num_simulations;          /* Number of Monte Carlo trials */
    int      false_positives;          /* Count of false positives */
    double   false_positive_rate;      /* Estimated FPR */
    double   fpr_confidence_95[2];     /* 95% confidence interval [lower, upper] */
    double   detection_threshold;      /* Threshold being evaluated */
    double   baseline_rate;            /* Baseline incident rate */
} MonteCarloFpr;

/* --- L8 API: Bayesian Change-Point Detection --- */

/**
 * Initialize Bayesian change-point detector with prior parameters.
 *
 * Algorithm (Adams & MacKay 2007):
 *   P(r_t | x_{1:t}) ? P(x_t | r_t, x_{1:t-1}) * P(r_t | x_{1:t-1})
 *
 * where r_t is the run length (time since last change point).
 * The hazard rate h controls prior belief about change frequency.
 *
 * @param hazard_rate  Prior probability of change at each step (typical: 1/100 to 1/1000)
 * @param mu_prior     Prior mean of observations under no-change hypothesis
 * @param tau_prior    Prior precision (1/variance)
 * @param threshold    Probability above which to trigger incident alert
 */
int ir_bayesian_changepoint_init(BayesianChangePoint *bcp, double hazard_rate,
     double mu_prior, double tau_prior, double threshold);

/**
 * Process a new observation and update change-point probabilities.
 * Returns 1 if change_point_prob exceeds detection_threshold.
 */
int ir_bayesian_changepoint_update(BayesianChangePoint *bcp, double observation);

/**
 * Reset the detector state (e.g., after incident resolved).
 */
int ir_bayesian_changepoint_reset(BayesianChangePoint *bcp);

/* --- L8 API: EWMA Adaptive Threshold --- */

/**
 * Initialize EWMA detector for time-varying process monitoring.
 *
 * The EWMA statistic: z_t = lambda * x_t + (1-lambda) * z_{t-1}
 * Control limits: UCL/LCL = baseline ? L * sigma * sqrt(lambda/(2-lambda))
 *
 * @param lambda   Smoothing factor (smaller = smoother, typical: 0.05-0.25)
 * @param L        Control limit width (typical: 2.7 for 3-sigma equivalent)
 * @param baseline_mean  Long-term process mean
 * @param baseline_std   Long-term process standard deviation
 */
int ir_ewma_init(EwmaDetector *ewma, double lambda, double L,
     double baseline_mean, double baseline_std);

/**
 * Process a new observation through the EWMA detector.
 * Returns 1 if consecutive_alarms >= alarm_threshold.
 */
int ir_ewma_update(EwmaDetector *ewma, double observation);

/**
 * Adapt the baseline to handle time-varying process behavior.
 * Uses exponential forgetting to gradually update baseline estimates.
 */
int ir_ewma_adapt_baseline(EwmaDetector *ewma, double new_observation,
     double adaptation_rate);

/* --- L8 API: Fuzzy Alert Correlation --- */

/**
 * Initialize a fuzzy inference system for correlating multiple alert signals.
 */
int ir_fuzzy_system_init(FuzzyAlertSystem *fas, int max_variables, int max_rules);

/**
 * Add a fuzzy variable to the system.
 */
int ir_fuzzy_add_variable(FuzzyAlertSystem *fas, const char *name,
     double low_thresh, double med_thresh, double high_thresh,
     double weight, FuzzyMembershipType mf_type);

/**
 * Add a fuzzy rule to the system.
 */
int ir_fuzzy_add_rule(FuzzyAlertSystem *fas, const char *antecedent,
     const char *consequent, double rule_weight);

/**
 * Compute membership degrees for all variables based on current values.
 * Uses triangular membership functions (default) or Gaussian.
 */
int ir_fuzzy_fuzzify(FuzzyAlertSystem *fas);

/**
 * Evaluate all rules and compute firing strengths.
 */
int ir_fuzzy_evaluate_rules(FuzzyAlertSystem *fas);

/**
 * Defuzzify using center-of-gravity method to produce aggregate alert score.
 * Maps the aggregated score to an IrSeverity level.
 */
int ir_fuzzy_defuzzify(FuzzyAlertSystem *fas);

/**
 * Free resources allocated by the fuzzy system.
 */
void ir_fuzzy_system_free(FuzzyAlertSystem *fas);

/* --- L8 API: Markov Blanket Feature Selection --- */

/**
 * Initialize the Markov blanket feature selector.
 * Uses mutual information to identify the minimal set of features
 * that make the target (incident/no-incident) conditionally independent
 * of all other features.
 *
 * The Markov blanket of target T is the minimal set MB such that:
 *   P(T | MB, X\MB) = P(T | MB)
 */
int ir_markov_blanket_init(MarkovBlanketSelector *mbs, int total_features,
     double selection_threshold);

/**
 * Set mutual information between a feature and the incident target.
 */
int ir_markov_blanket_set_mi(MarkovBlanketSelector *mbs, int feature_idx,
     const char *name, double mi_with_target);

/**
 * Set conditional mutual information between two features.
 */
int ir_markov_blanket_set_cmi(MarkovBlanketSelector *mbs, int fi, int fj,
     double cmi);

/**
 * Run the feature selection algorithm.
 * Iteratively adds features with MI above threshold, then prunes
 * features that are rendered redundant by the Markov blanket.
 */
int ir_markov_blanket_select(MarkovBlanketSelector *mbs);

/* --- L8 API: Monte Carlo FPR Estimation --- */

/**
 * Initialize Monte Carlo false-positive rate estimator.
 *
 * Uses Monte Carlo simulation to estimate the false-positive rate
 * of an anomaly detection system by generating synthetic normal data
 * and counting threshold exceedances.
 *
 * @param num_simulations  Number of Monte Carlo trials
 * @param threshold        Detection threshold to evaluate
 * @param baseline_rate    Expected baseline incident rate
 */
int ir_monte_carlo_fpr_init(MonteCarloFpr *mc, int num_simulations,
     double threshold, double baseline_rate);

/**
 * Run the Monte Carlo simulation.
 * Generates synthetic observations from the null distribution and
 * counts how many exceed the detection threshold.
 *
 * Uses the Balanced Bootstrap method for robust confidence intervals.
 */
int ir_monte_carlo_fpr_run(MonteCarloFpr *mc, const double *historical_data,
     int data_length);

/**
 * Generate a detection performance report.
 */
int ir_anomaly_detection_report(const BayesianChangePoint *bcp,
     const EwmaDetector *ewma, const FuzzyAlertSystem *fas,
     const MonteCarloFpr *mc, char *report, size_t max_len);

#ifdef __cplusplus
}
#endif

#endif /* IR_ANOMALY_DETECTION_H */
