/**
 * @file alert_manager.h
 * @brief Alert Management for ICS/OT SIEM — L3/L5/L6
 *
 * Manages the full alert lifecycle: creation, triage,
 * escalation, coalescence, deduplication, and closure.
 * Implements the SOC alert pipeline and supports
 * SLA tracking for alerts based on priority.
 *
 * References:
 *   - NIST SP 800-61 Rev.2: Incident Handling Guide
 *   - IEC 62443-2-1: Security Program Requirements for IACS
 *   - ISO 27035: Information Security Incident Management
 *
 * Knowledge Mapping:
 *   L3 - Engineering Structures: Alert pipeline, coalescence
 *   L5 - Algorithms: Deduplication, severity aggregation
 *   L6 - Canonical Problems: Alert fatigue reduction
 */

#ifndef ALERT_MANAGER_H
#define ALERT_MANAGER_H

#include "siem_defs.h"

/* ──────────────────────────────────────────────────
 * Alert Manager Configuration
 * ────────────────────────────────────────────────── */
#define SIEM_MAX_ALERTS          128
#define SIEM_MAX_ALERT_QUEUE     256
#define SIEM_MAX_NOTES_LEN       512
#define SIEM_MAX_ASSIGNEE_NAME   64

/* ──────────────────────────────────────────────────
 * SLA Definitions (L4)
 *
 * Maximum resolution times per priority per IEC 62443-2-1
 * and industry best practices for ICS SOC.
 * ────────────────────────────────────────────────── */
#define SIEM_SLA_CRITICAL_MINUTES  60     /**< 1 hour */
#define SIEM_SLA_HIGH_MINUTES      240    /**< 4 hours */
#define SIEM_SLA_MEDIUM_MINUTES    1440   /**< 24 hours */
#define SIEM_SLA_LOW_MINUTES       10080  /**< 7 days */

/** Get SLA minutes for a given priority */
uint32_t siem_sla_minutes(siem_priority_t p);

/** Check if an alert is within SLA */
int siem_alert_within_sla(const siem_alert_t* alert, time_t now);

/** Get minutes remaining until SLA breach (negative = breached) */
int64_t siem_alert_sla_remaining(const siem_alert_t* alert, time_t now);

/* ──────────────────────────────────────────────────
 * SOC Analyst (L3)
 * ────────────────────────────────────────────────── */
typedef enum {
    SIEM_TIER_1 = 0,  /**< Triage analyst */
    SIEM_TIER_2 = 1,  /**< Incident responder */
    SIEM_TIER_3 = 2,  /**< Threat hunter / IR lead */
    SIEM_TIER_4 = 3   /**< SOC manager */
} siem_analyst_tier_t;

const char* siem_analyst_tier_name(siem_analyst_tier_t t);

typedef struct {
    uint32_t            analyst_id;
    char                name[SIEM_MAX_ASSIGNEE_NAME];
    siem_analyst_tier_t tier;
    uint32_t            active_alerts;
    uint32_t            max_concurrent;
    int                 on_shift;
    time_t              shift_start;
    time_t              shift_end;
} siem_analyst_t;

/* ──────────────────────────────────────────────────
 * Alert Deduplication (L5)
 *
 * Prevents alert storms by coalescing similar alerts
 * generated within a time window. Uses fuzzy matching
 * on alert fields.
 * ────────────────────────────────────────────────── */
#define SIEM_DEDUP_WINDOW_SEC  300     /**< 5 minutes */
#define SIEM_DEDUP_MAX_GROUP    32

typedef struct {
    uint64_t      group_id;
    uint64_t      representative_alert_id;
    uint32_t      alert_count;
    siem_tactic_t tactic;
    siem_technique_t technique;
    uint32_t      source_zone;
    time_t        first_time;
    time_t        last_time;
    siem_severity_t max_severity;
    double        max_confidence;
} siem_alert_group_t;

/* ──────────────────────────────────────────────────
 * Alert Manager (L3/L5)
 *
 * Central manager for the entire alert subsystem.
 * ────────────────────────────────────────────────── */
typedef struct {
    siem_alert_t        alerts[SIEM_MAX_ALERTS];
    uint32_t            alert_count;
    uint64_t            next_alert_id;
    siem_analyst_t      analysts[16];
    uint32_t            analyst_count;
    siem_alert_group_t  dedup_groups[SIEM_DEDUP_MAX_GROUP];
    uint32_t            dedup_group_count;
    uint64_t            total_alerts_created;
    uint64_t            total_alerts_coalesced;
    uint64_t            total_false_positives;
    double              avg_triage_time_sec;
    time_t              manager_start_time;
} siem_alert_manager_t;

/** Initialize the alert manager */
void siem_alert_manager_init(siem_alert_manager_t* mgr);

/**
 * @brief Create a new alert in the system.
 * @return alert index, or -1 if full
 */
int siem_alert_manager_create(siem_alert_manager_t* mgr,
                               const siem_alert_t* template_alert);

/**
 * @brief Attempt deduplication: check if new alert matches
 * an existing alert group. If so, coalesce and return group.
 *
 * @return group_id if coalesced, 0 if new unique alert
 */
uint64_t siem_alert_manager_dedup(siem_alert_manager_t* mgr,
                                   const siem_alert_t* alert);

/**
 * @brief Find an alert by ID.
 * @return Pointer or NULL
 */
siem_alert_t* siem_alert_manager_find(siem_alert_manager_t* mgr,
                                       uint64_t alert_id);

/**
 * @brief Update alert state with transition validation.
 * @return 0 on success, -1 on invalid transition
 */
int siem_alert_manager_update_state(siem_alert_manager_t* mgr,
                                     uint64_t alert_id,
                                     siem_alert_state_t new_state);

/**
 * @brief Assign an alert to an analyst.
 * @return 0 on success, -1 on analyst overload or not found
 */
int siem_alert_manager_assign(siem_alert_manager_t* mgr,
                               uint64_t alert_id,
                               uint32_t analyst_id);

/**
 * @brief Compute aggregate alert statistics.
 *
 * Fills in counts per severity, per state, per priority,
 * average time-to-triage, SLA compliance percentage.
 */
typedef struct {
    uint32_t count_by_severity[SIEM_SEV_NUM];
    uint32_t count_by_state[SIEM_ALERT_NUM_STATES];
    uint32_t count_by_priority[SIEM_PRIORITY_NUM];
    uint32_t count_open;
    uint32_t count_closed;
    uint32_t count_false_pos;
    uint32_t count_sla_breached;
    double   pct_sla_compliant;
    double   avg_time_to_triage_sec;
    double   avg_time_to_resolve_sec;
    double   false_positive_rate;
    uint32_t alerts_last_24h;
} siem_alert_stats_t;

void siem_alert_manager_get_stats(const siem_alert_manager_t* mgr,
                                   siem_alert_stats_t* stats);

/**
 * @brief Register an analyst with the alert manager.
 * @return analyst_id, -1 on full
 */
int siem_alert_manager_register_analyst(siem_alert_manager_t* mgr,
                                         const char* name,
                                         siem_analyst_tier_t tier,
                                         uint32_t max_concurrent);

/**
 * @brief Compute composite risk score for an alert.
 *
 * risk = severity_weight * priority_weight * confidence * zone_criticality
 * where weights are from IEC 62443-3-2 risk matrix.
 */
double siem_alert_compute_risk(const siem_alert_t* alert,
                                uint32_t zone_criticality);

/**
 * @brief Generate human-readable alert summary.
 * Writes to buffer, returns buffer pointer.
 */
const char* siem_alert_summary(const siem_alert_t* alert,
                                char* buffer, size_t buf_len);

#endif /* ALERT_MANAGER_H */
