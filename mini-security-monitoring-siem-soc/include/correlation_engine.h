/**
 * @file correlation_engine.h
 * @brief Event Correlation Engine for ICS/OT SIEM — L5/L6
 *
 * Implements rule-based and statistical event correlation
 * for detecting multi-stage attacks and patterns in ICS
 * environments. Supports both real-time streaming correlation
 * and historical batch analysis.
 *
 * References:
 *   - MITRE ATT&CK for ICS: Correlation of TTPs
 *   - NIST SP 800-92: Log correlation techniques
 *   - IEC 62443-3-3: SR 6.1 Audit and accountability
 *
 * Knowledge Mapping:
 *   L5 - Algorithms: Rule matching, sliding window, statistical baseline
 *   L6 - Canonical Problems: Brute-force detection, lateral movement
 */

#ifndef CORRELATION_ENGINE_H
#define CORRELATION_ENGINE_H

#include "siem_defs.h"

/* ──────────────────────────────────────────────────
 * Correlation Engine Configuration
 * ────────────────────────────────────────────────── */
#define SIEM_MAX_CORRELATION_RULES   32
#define SIEM_MAX_RULE_CONDITIONS     8
#define SIEM_MAX_RULE_NAME_LEN       128
#define SIEM_MAX_RULE_DESC_LEN       512
#define SIEM_MAX_EVENT_WINDOW        128
#define SIEM_MAX_CONDITION_PATTERN   256

/* ──────────────────────────────────────────────────
 * Correlation Rule Operator Types (L5)
 *
 * Defines comparison operators for rule conditions.
 * ────────────────────────────────────────────────── */
typedef enum {
    SIEM_OP_EQUALS       = 0,
    SIEM_OP_NOT_EQUALS   = 1,
    SIEM_OP_GREATER_THAN = 2,
    SIEM_OP_LESS_THAN    = 3,
    SIEM_OP_CONTAINS     = 4,
    SIEM_OP_STARTS_WITH  = 5,
    SIEM_OP_REGEX_MATCH  = 6,
    SIEM_OP_IN_LIST      = 7,
    SIEM_OP_NUM          = 8
} siem_rule_op_t;

const char* siem_rule_op_name(siem_rule_op_t op);

/* ──────────────────────────────────────────────────
 * Correlation Rule Condition (L5)
 *
 * A single condition within a correlation rule.
 * Evaluated against siem_event_t fields.
 * ────────────────────────────────────────────────── */
typedef enum {
    SIEM_FIELD_SRC_IP     = 0,
    SIEM_FIELD_DST_IP     = 1,
    SIEM_FIELD_SRC_PORT   = 2,
    SIEM_FIELD_DST_PORT   = 3,
    SIEM_FIELD_USERNAME   = 4,
    SIEM_FIELD_HOSTNAME   = 5,
    SIEM_FIELD_SEVERITY   = 6,
    SIEM_FIELD_SOURCE_TYPE = 7,
    SIEM_FIELD_TACTIC     = 8,
    SIEM_FIELD_TECHNIQUE  = 9,
    SIEM_FIELD_SOURCE_ZONE = 10,
    SIEM_FIELD_DEST_ZONE  = 11,
    SIEM_FIELD_EVENT_CODE = 12,
    SIEM_FIELD_PROCESS    = 13,
    SIEM_FIELD_MESSAGE    = 14,
    SIEM_FIELD_ANOMALY    = 15,
    SIEM_FIELD_NUM        = 16
} siem_rule_field_t;

const char* siem_rule_field_name(siem_rule_field_t f);

typedef struct {
    siem_rule_field_t  field;          /**< Event field to evaluate */
    siem_rule_op_t     op;             /**< Comparison operator */
    char               value[SIEM_MAX_CONDITION_PATTERN]; /**< Value to compare */
    double             numeric_value;  /**< Numeric comparison value */
    int                negate;         /**< Negate condition result */
} siem_rule_condition_t;

/* ──────────────────────────────────────────────────
 * Correlation Rule (L5)
 *
 * A rule matches a set of conditions over a time window.
 * When triggered, it generates an alert with configurable
 * severity, priority, and other metadata.
 *
 * Rule types:
 *   - Single-event: Match on a single event
 *   - Multi-event: Match N events matching criteria
 *   - Sequence: Match events in temporal order
 *   - Threshold: Match when count exceeds threshold in window
 * ────────────────────────────────────────────────── */
typedef enum {
    SIEM_RULE_SINGLE     = 0,  /**< Match single event */
    SIEM_RULE_COUNT      = 1,  /**< N events in window */
    SIEM_RULE_SEQUENCE   = 2,  /**< Ordered sequence */
    SIEM_RULE_THRESHOLD  = 3,  /**< Count > threshold */
    SIEM_RULE_COMPOSITE  = 4,  /**< Logical combination */
    SIEM_RULE_BASELINE   = 5,  /**< Deviation from baseline */
    SIEM_RULE_NUM_TYPES  = 6
} siem_rule_type_t;

const char* siem_rule_type_name(siem_rule_type_t t);

typedef struct {
    uint64_t              rule_id;
    char                  name[SIEM_MAX_RULE_NAME_LEN];
    char                  description[SIEM_MAX_RULE_DESC_LEN];
    siem_rule_type_t      type;
    int                   enabled;
    siem_priority_t       alert_priority;
    siem_severity_t       alert_severity;
    siem_tactic_t         mapped_tactic;
    siem_technique_t      mapped_technique;
    uint32_t              condition_count;
    siem_rule_condition_t conditions[SIEM_MAX_RULE_CONDITIONS];
    uint32_t              window_seconds;    /**< Sliding window for count/threshold */
    uint32_t              threshold_count;   /**< For threshold/count rules */
    uint32_t              sequence_order;    /**< For sequence rules (0-based step) */
    double                baseline_mean;     /**< For baseline rules */
    double                baseline_stddev;   /**< For baseline rules */
    double                deviation_sigma;   /**< Sigma multiplier for baseline */
    uint64_t              match_count;       /**< Lifetime matches (stats) */
    time_t                last_match_time;   /**< Last time this rule matched */
} siem_correlation_rule_t;

/** Initialize a correlation rule to defaults */
void siem_correlation_rule_init(siem_correlation_rule_t* rule);

/** Add a condition to a correlation rule */
int siem_correlation_rule_add_condition(siem_correlation_rule_t* rule,
                                         siem_rule_field_t field,
                                         siem_rule_op_t op,
                                         const char* value);

/* ──────────────────────────────────────────────────
 * Event Window (L5)
 *
 * A sliding time window that holds recent events
 * for correlation analysis. Supports querying by
 * time range and field matching.
 * ────────────────────────────────────────────────── */
typedef struct {
    siem_event_t   events[SIEM_MAX_EVENT_WINDOW];
    uint32_t       head;          /**< Write position */
    uint32_t       count;         /**< Current count in window */
    time_t         window_start;  /**< Start of current window */
    uint32_t       window_size_sec; /**< Window duration in seconds */
} siem_event_window_t;

/** Initialize an empty event window */
void siem_event_window_init(siem_event_window_t* win, uint32_t window_sec);

/** Push an event into the sliding window */
void siem_event_window_push(siem_event_window_t* win, const siem_event_t* evt);

/**
 * @brief Count events in window matching a field condition.
 *
 * @return Number of matching events
 */
uint32_t siem_event_window_count_match(const siem_event_window_t* win,
                                        siem_rule_field_t field,
                                        siem_rule_op_t op,
                                        const char* value);

/**
 * @brief Check if a sequence of field values exists in order.
 *
 * @param values Array of string values (ordered)
 * @param count Number of values in sequence
 * @return 1 if sequence found, 0 otherwise
 */
int siem_event_window_check_sequence(const siem_event_window_t* win,
                                      siem_rule_field_t field,
                                      const char** values,
                                      uint32_t count);

/* ──────────────────────────────────────────────────
 * Correlation Engine (L5)
 *
 * Main correlation engine that loads rules, ingests
 * events, and generates alerts based on rule matches.
 * ────────────────────────────────────────────────── */
typedef struct {
    siem_correlation_rule_t rules[SIEM_MAX_CORRELATION_RULES];
    uint32_t                rule_count;
    siem_event_window_t     window;
    uint64_t                total_events_processed;
    uint64_t                total_alerts_generated;
    uint64_t                total_rules_matched;
    /** Per-rule hit counters for statistics */
    uint64_t                rule_hits[SIEM_MAX_CORRELATION_RULES];
    time_t                  engine_start_time;
    int                     running;
} siem_correlation_engine_t;

/** Initialize the correlation engine */
void siem_correlation_engine_init(siem_correlation_engine_t* eng,
                                   uint32_t window_size_sec);

/**
 * @brief Load a correlation rule into the engine.
 * @return rule_id on success, -1 on failure
 */
int siem_correlation_engine_load_rule(siem_correlation_engine_t* eng,
                                       const siem_correlation_rule_t* rule);

/**
 * @brief Process an event through all loaded rules.
 *
 * Evaluates the event against each enabled rule.
 * Generates alerts for matching rules. Populates
 * alerts array up to max_alerts.
 *
 * @return Number of alerts generated for this event
 */
uint32_t siem_correlation_engine_process(siem_correlation_engine_t* eng,
                                          const siem_event_t* evt,
                                          siem_alert_t* alerts,
                                          uint32_t max_alerts);

/**
 * @brief Periodic housekeeping: expire old window entries,
 * recompute baselines, flush stale state.
 */
void siem_correlation_engine_housekeep(siem_correlation_engine_t* eng);

/* ──────────────────────────────────────────────────
 * Statistical Anomaly Detection (L5/L8)
 *
 * Simple statistical methods for detecting anomalies
 * in event streams without predefined rules.
 * ────────────────────────────────────────────────── */

/**
 * @brief Compute Z-score of a value against a baseline.
 *
 * z = (value - mean) / stddev
 * Anomalous if |z| > threshold (typically 3.0)
 */
double siem_z_score(double value, double mean, double stddev);

/**
 * @brief Update exponential moving average and standard deviation.
 *
 * EMA:      mean_new = alpha * value + (1-alpha) * mean_old
 * EMVar:    var_new = alpha * (value - mean_old)^2 + (1-alpha) * var_old
 *           std_new = sqrt(var_new)
 */
void siem_update_baseline(double* mean, double* stddev,
                           double value, double alpha);

/**
 * @brief Compute Modified Z-score using Median Absolute Deviation (MAD).
 *
 * Mi = 0.6745 * (xi - median) / MAD
 * Robust to outliers. Flags if |Mi| > 3.5 (Iglewicz & Hoaglin, 1993).
 */
double siem_modified_z_score(double value,
                              const double* data, uint32_t n);

/**
 * @brief Simple CUSUM (Cumulative Sum) change-point detection.
 *
 * S_n = max(0, S_{n-1} + (x_n - mu_0) - k)
 * Alarms when S_n > h.
 *
 * @param cusum_state  Pointer to current CUSUM accumulator
 * @param value        New observation
 * @param target_mean  Expected mean (mu_0)
 * @param k            Allowable slack parameter
 * @param h            Decision threshold
 * @return 1 if alarm, 0 if normal
 */
int siem_cusum_detect(double* cusum_state, double value,
                       double target_mean, double k, double h);

/**
 * @brief Compute inter-arrival time statistics.
 *
 * For detecting scans, brute-force, or DoS patterns.
 * Returns coefficient of variation (stddev/mean) of
 * recent inter-arrival times. Low CV suggests automated
 * (scripted) behavior.
 */
double siem_inter_arrival_cv(const time_t* timestamps, uint32_t n);

#endif /* CORRELATION_ENGINE_H */
