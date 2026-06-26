/**
 * @file soc_metrics.h
 * @brief SOC Metrics, KPIs, and Compliance Reporting — L3/L7
 *
 * Defines and computes key performance indicators for
 * Security Operations Centers in ICS environments.
 * Implements metrics frameworks aligned with IEC 62443-2-1
 * and NIST CSF for OT security operations.
 *
 * References:
 *   - NIST Cybersecurity Framework: Protect, Detect, Respond, Recover
 *   - IEC 62443-2-1: IACS Security Program
 *   - FIRST CVSS v3.1: Vulnerability scoring
 *   - SANS SOC Maturity Model
 *
 * Knowledge Mapping:
 *   L3 - Engineering Structures: KPI data model, dashboard widgets
 *   L5 - Algorithms: Time-weighted averages, rolling windows
 *   L7 - Industrial Applications: ICS-specific SOC metrics
 */

#ifndef SOC_METRICS_H
#define SOC_METRICS_H

#include "siem_defs.h"
#include "alert_manager.h"
#include "incident_response.h"

/* ──────────────────────────────────────────────────
 * SOC Maturity Model (L2/L7)
 *
 * Based on SOC-CMM (SOC Capability Maturity Model)
 * and adapted for ICS/OT environments.
 * ────────────────────────────────────────────────── */
typedef enum {
    SOC_MM_INITIAL        = 0,  /**< Ad-hoc, no formal processes */
    SOC_MM_REPEATABLE     = 1,  /**< Basic processes defined */
    SOC_MM_DEFINED        = 2,  /**< Standardized processes */
    SOC_MM_MANAGED        = 3,  /**< Measured and controlled */
    SOC_MM_OPTIMIZING     = 4   /**< Continuous improvement */
} soc_maturity_level_t;

const char* soc_maturity_level_name(soc_maturity_level_t lvl);

/* ──────────────────────────────────────────────────
 * Detection Metrics (L5)
 *
 * Core SOC detection performance metrics.
 * ────────────────────────────────────────────────── */
typedef struct {
    uint64_t    total_events_analyzed;
    uint64_t    total_alerts_generated;
    uint64_t    true_positives;
    uint64_t    false_positives;
    uint64_t    true_negatives;
    uint64_t    false_negatives;
    uint64_t    incidents_detected;
    uint64_t    incidents_missed;
    double      precision;          /**< TP / (TP + FP) */
    double      recall;             /**< TP / (TP + FN) */
    double      f1_score;           /**< 2 * P * R / (P + R) */
    double      false_positive_rate; /**< FP / (FP + TN) */
    double      detection_coverage; /**< Incidents detected / total */
} siem_detection_metrics_t;

/** Compute detection metrics from raw counts */
void siem_compute_detection_metrics(siem_detection_metrics_t* m);

/* ──────────────────────────────────────────────────
 * Response Metrics (L5)
 *
 * Key response-time SLAs for SOC operations.
 * ────────────────────────────────────────────────── */
typedef struct {
    double      mttd_sec;           /**< Mean Time to Detect */
    double      mttr_sec;           /**< Mean Time to Respond */
    double      mttc_sec;           /**< Mean Time to Contain */
    double      mtte_sec;           /**< Mean Time to Eradicate */
    double      mttrecover_sec;     /**< Mean Time to Recover */
    double      p5_ttd_sec;         /**< 5th percentile TTD */
    double      p95_ttd_sec;        /**< 95th percentile TTD */
    double      median_ttd_sec;     /**< Median TTD */
    uint32_t    sla_breaches;       /**< Count of SLA breaches */
    double      sla_compliance_pct; /**< % alerts within SLA */
} siem_response_metrics_t;

/* ──────────────────────────────────────────────────
 * SOC Dashboard Metrics (L3/L7)
 *
 * Complete set of SOC performance metrics for
 * daily/weekly/monthly dashboards.
 * ────────────────────────────────────────────────── */
typedef struct {
    /** Volume metrics */
    double      eps_avg;                /**< Average events/sec */
    uint64_t    events_per_day;         /**< Total daily events */
    uint64_t    alerts_per_day;         /**< Total daily alerts */
    double      gb_per_day;             /**< Daily log volume */

    /** Workload metrics */
    uint32_t    alerts_per_analyst;     /**< Average alerts/analyst */
    uint32_t    open_alert_count;       /**< Currently open alerts */
    uint32_t    stale_alert_count;      /**< Open > 7 days */
    uint32_t    escalated_count;        /**< Alerts escalated to T2/T3 */

    /** Resolution metrics */
    double      avg_triage_time_sec;    /**< Avg time to first triage */
    double      avg_resolution_time_sec; /**< Avg time to resolution */
    double      avg_containment_time_sec; /**< Avg time to containment */
    uint32_t    incidents_open;         /**< Currently open incidents */
    uint32_t    incidents_this_week;    /**< Incidents this week */

    /** Quality metrics */
    double      false_positive_pct;     /**< % alerts that are FP */
    double      detection_rate;         /**< Incidents found vs estimated */
    double      analyst_utilization;    /**< % time on active work */

    /** Compliance */
    uint32_t    sla_breach_count_24h;   /**< SLA breaches last 24h */
    double      sla_compliance_pct;     /**< Overall SLA compliance */
    int         regulatory_reportable;  /**< 1 if reportable incidents exist */

    /** Maturity */
    soc_maturity_level_t maturity_level;
    double      maturity_score;         /**< [0,5] quantitative maturity */

    /** Trend indicators */
    double      alert_trend;            /**< +/- % change from last period */
    double      incident_trend;         /**< +/- % change from last period */
    double      eps_trend;              /**< +/- % change from last period */
} soc_dashboard_t;

/** Compute dashboard metrics from underlying data */
void soc_dashboard_compute(soc_dashboard_t* dash,
                            const siem_alert_manager_t* alert_mgr,
                            const siem_ir_manager_t* ir_mgr,
                            double current_eps,
                            uint64_t events_per_day,
                            uint32_t active_analysts);

/* ──────────────────────────────────────────────────
 * Compliance Reporting (L7)
 *
 * Generates compliance reports for various standards.
 * ────────────────────────────────────────────────── */
typedef enum {
    SIEM_COMPLIANCE_IEC62443 = 0,
    SIEM_COMPLIANCE_NIST_CSF = 1,
    SIEM_COMPLIANCE_ISO27001  = 2,
    SIEM_COMPLIANCE_NERC_CIP  = 3,  /**< North American Electric */
    SIEM_COMPLIANCE_CFATS     = 4,  /**< Chemical Facility */
    SIEM_COMPLIANCE_NUM       = 5
} siem_compliance_standard_t;

const char* siem_compliance_standard_name(siem_compliance_standard_t s);

/**
 * @brief Generate a compliance summary for a standard.
 *
 * Evaluates coverage of required controls and produces
 * a pass/fail/compliance percentage.
 *
 * @param buffer  Output buffer for summary text
 * @param buf_len Buffer length
 * @return Compliance percentage [0,100], -1 on error
 */
double siem_compliance_summary(siem_compliance_standard_t standard,
                                char* buffer, size_t buf_len);

/* ──────────────────────────────────────────────────
 * Rolling Window Statistics (L5)
 *
 * For trend analysis over configurable time windows.
 * ────────────────────────────────────────────────── */
#define SIEM_MAX_WINDOW_SAMPLES  168  /**< 7 days of hourly samples */

typedef struct {
    double      samples[SIEM_MAX_WINDOW_SAMPLES];
    uint32_t    head;
    uint32_t    count;
    uint32_t    capacity;
    double      sum;
    double      mean;
    double      m2;             /**< For Welford's online variance */
} siem_rolling_window_t;

/** Initialize a rolling window */
void siem_rolling_window_init(siem_rolling_window_t* rw, uint32_t capacity);

/** Push a new value into the rolling window */
void siem_rolling_window_push(siem_rolling_window_t* rw, double value);

/** Get current rolling mean */
double siem_rolling_window_mean(const siem_rolling_window_t* rw);

/** Get current rolling standard deviation */
double siem_rolling_window_stddev(const siem_rolling_window_t* rw);

/** Get current rolling minimum value */
double siem_rolling_window_min(const siem_rolling_window_t* rw);

/** Get current rolling maximum value */
double siem_rolling_window_max(const siem_rolling_window_t* rw);

/** Compute trend: percent change from previous period */
double siem_rolling_window_trend(const siem_rolling_window_t* rw,
                                  uint32_t period_samples);

/* ──────────────────────────────────────────────────
 * SOC Efficiency Metrics (L5/L8)
 * ────────────────────────────────────────────────── */

/**
 * @brief Compute Alert Fatigue Index (AFI).
 *
 * AFI = (false_positives / total_alerts) * (alerts_per_analyst / 100)
 * Range [0,1]. AFI > 0.5 indicates significant alert fatigue risk.
 */
double siem_alert_fatigue_index(double fp_rate,
                                 uint32_t alerts_per_analyst);

/**
 * @brief Compute SOC Efficiency Ratio.
 *
 * Efficiency = (true_positives * avg_severity) / (analyst_hours * cost_per_hour)
 * Measures value extracted per analyst hour.
 */
double siem_soc_efficiency_ratio(uint64_t true_positives,
                                  double avg_severity,
                                  double analyst_hours,
                                  double cost_per_hour);

/**
 * @brief Estimate required SOC staffing.
 *
 * analysts_needed = ceil(events_per_day / events_per_analyst *
 *                         alerts_per_event * triage_time_hours / shift_hours)
 */
uint32_t siem_estimate_staffing(uint64_t events_per_day,
                                 double alert_rate,
                                 double avg_triage_hours,
                                 double shift_hours);

#endif /* SOC_METRICS_H */
