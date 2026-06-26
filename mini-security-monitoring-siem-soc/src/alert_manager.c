/**
 * @file alert_manager.c
 * @brief Alert Management Implementation — L3/L5/L6
 *
 * Manages the full alert lifecycle in the ICS SOC:
 * creation, deduplication, assignment, state transitions,
 * and SLA tracking.
 *
 * Knowledge points:
 *   L3 - Alert pipeline architecture
 *   L5 - Alert deduplication via fuzzy matching
 *   L5 - Risk score computation
 *   L6 - Alert fatigue reduction, SLA compliance
 */
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include "../include/alert_manager.h"

/* ──────────────────────────────────────────────────
 * SLA Definitions
 * ────────────────────────────────────────────────── */
uint32_t siem_sla_minutes(siem_priority_t p)
{
    switch (p) {
        case SIEM_PRIORITY_CRITICAL: return SIEM_SLA_CRITICAL_MINUTES;
        case SIEM_PRIORITY_HIGH:     return SIEM_SLA_HIGH_MINUTES;
        case SIEM_PRIORITY_MEDIUM:   return SIEM_SLA_MEDIUM_MINUTES;
        case SIEM_PRIORITY_LOW:      return SIEM_SLA_LOW_MINUTES;
        default: return SIEM_SLA_LOW_MINUTES;
    }
}

int siem_alert_within_sla(const siem_alert_t* alert, time_t now)
{
    if (alert == NULL) return 0;
    if (alert->state == SIEM_ALERT_CLOSED || alert->state == SIEM_ALERT_FALSE_POS) {
        return 1; /* Resolved alerts are always within SLA */
    }
    uint32_t sla_min = siem_sla_minutes(alert->priority);
    time_t age_sec = now - alert->created_time;
    return (age_sec <= (time_t)(sla_min * 60)) ? 1 : 0;
}

int64_t siem_alert_sla_remaining(const siem_alert_t* alert, time_t now)
{
    if (alert == NULL) return 0;
    uint32_t sla_min = siem_sla_minutes(alert->priority);
    time_t deadline = alert->created_time + (time_t)(sla_min * 60);
    return (int64_t)(deadline - now);  /* Negative = breached */
}

/* ──────────────────────────────────────────────────
 * Analyst Tier Names
 * ────────────────────────────────────────────────── */
const char* siem_analyst_tier_name(siem_analyst_tier_t t)
{
    switch (t) {
        case SIEM_TIER_1: return "Tier 1 - Triage";
        case SIEM_TIER_2: return "Tier 2 - Incident Responder";
        case SIEM_TIER_3: return "Tier 3 - Threat Hunter";
        case SIEM_TIER_4: return "Tier 4 - SOC Manager";
        default: return "Unknown";
    }
}

/* ──────────────────────────────────────────────────
 * L3: Alert Manager Initialization
 * ────────────────────────────────────────────────── */
void siem_alert_manager_init(siem_alert_manager_t* mgr)
{
    if (mgr == NULL) return;
    memset(mgr, 0, sizeof(*mgr));
    mgr->next_alert_id = 1;
    mgr->manager_start_time = time(NULL);
}

/* ──────────────────────────────────────────────────
 * L3: Create Alert
 *
 * Allocates a new alert slot and initializes it
 * from a template. Returns the alert index.
 * ────────────────────────────────────────────────── */
int siem_alert_manager_create(siem_alert_manager_t* mgr,
                               const siem_alert_t* template_alert)
{
    if (mgr == NULL || template_alert == NULL) return -1;
    if (mgr->alert_count >= SIEM_MAX_ALERTS) return -1;

    uint32_t idx = mgr->alert_count;
    mgr->alerts[idx] = *template_alert;
    mgr->alerts[idx].alert_id = mgr->next_alert_id++;
    mgr->alerts[idx].created_time = time(NULL);
    mgr->alerts[idx].last_updated = mgr->alerts[idx].created_time;
    mgr->alerts[idx].state = SIEM_ALERT_NEW;
    mgr->alert_count++;
    mgr->total_alerts_created++;

    return (int)idx;
}

/* ──────────────────────────────────────────────────
 * L5: Alert Deduplication
 *
 * Checks if a new alert is similar to an existing
 * alert group within the deduplication time window.
 * Uses fuzzy matching on tactic, technique, zone,
 * and source IP.
 *
 * Grouping criteria:
 *   - Same primary tactic AND technique
 *   - Same source zone
 *   - Within DEDUP_WINDOW_SEC of first alert in group
 *
 * @return group_id if coalesced (non-zero), 0 if unique
 * ────────────────────────────────────────────────── */
uint64_t siem_alert_manager_dedup(siem_alert_manager_t* mgr,
                                   const siem_alert_t* alert)
{
    if (mgr == NULL || alert == NULL) return 0;

    time_t now = time(NULL);

    /* Check each existing dedup group */
    for (uint32_t i = 0; i < mgr->dedup_group_count; i++) {
        siem_alert_group_t* grp = &mgr->dedup_groups[i];

        /* Time window check */
        if ((now - grp->first_time) > SIEM_DEDUP_WINDOW_SEC) continue;

        /* Match on tactic + technique + zone */
        if (grp->tactic == alert->primary_tactic &&
            grp->technique == alert->primary_technique &&
            grp->source_zone == alert->source_zone) {

            /* Coalesce into existing group */
            grp->alert_count++;
            grp->last_time = now;
            if (alert->max_severity > grp->max_severity) {
                grp->max_severity = alert->max_severity;
            }
            if (alert->confidence > grp->max_confidence) {
                grp->max_confidence = alert->confidence;
            }
            mgr->total_alerts_coalesced++;
            return grp->group_id;
        }
    }

    /* Create new group */
    if (mgr->dedup_group_count >= SIEM_DEDUP_MAX_GROUP) {
        return 0;  /* Too many groups, treat as unique */
    }

    uint32_t gi = mgr->dedup_group_count;
    siem_alert_group_t* grp = &mgr->dedup_groups[gi];
    grp->group_id = (uint64_t)(gi + 1);
    grp->representative_alert_id = alert->alert_id;
    grp->alert_count = 1;
    grp->tactic = alert->primary_tactic;
    grp->technique = alert->primary_technique;
    grp->source_zone = alert->source_zone;
    grp->first_time = now;
    grp->last_time = now;
    grp->max_severity = alert->max_severity;
    grp->max_confidence = alert->confidence;
    mgr->dedup_group_count++;

    return grp->group_id;
}

/* ──────────────────────────────────────────────────
 * L3: Find Alert by ID
 * ────────────────────────────────────────────────── */
siem_alert_t* siem_alert_manager_find(siem_alert_manager_t* mgr,
                                       uint64_t alert_id)
{
    if (mgr == NULL) return NULL;
    for (uint32_t i = 0; i < mgr->alert_count; i++) {
        if (mgr->alerts[i].alert_id == alert_id) {
            return &mgr->alerts[i];
        }
    }
    return NULL;
}

/* ──────────────────────────────────────────────────
 * L3: Update Alert State
 *
 * Delegates to siem_alert_transition with validation.
 * ────────────────────────────────────────────────── */
int siem_alert_manager_update_state(siem_alert_manager_t* mgr,
                                     uint64_t alert_id,
                                     siem_alert_state_t new_state)
{
    if (mgr == NULL) return -1;
    siem_alert_t* alert = siem_alert_manager_find(mgr, alert_id);
    if (alert == NULL) return -1;

    int result = siem_alert_transition(alert, new_state);
    if (result == 0) {
        /* Track false positives */
        if (new_state == SIEM_ALERT_FALSE_POS) {
            mgr->total_false_positives++;
        }
    }
    return result;
}

/* ──────────────────────────────────────────────────
 * L3: Assign Alert to Analyst
 *
 * Validates that the analyst exists, is on shift,
 * and hasn't exceeded their concurrent alert cap.
 * ────────────────────────────────────────────────── */
int siem_alert_manager_assign(siem_alert_manager_t* mgr,
                               uint64_t alert_id,
                               uint32_t analyst_id)
{
    if (mgr == NULL) return -1;

    siem_alert_t* alert = siem_alert_manager_find(mgr, alert_id);
    if (alert == NULL) return -1;

    /* Find analyst */
    siem_analyst_t* analyst = NULL;
    for (uint32_t i = 0; i < mgr->analyst_count; i++) {
        if (mgr->analysts[i].analyst_id == analyst_id) {
            analyst = &mgr->analysts[i];
            break;
        }
    }
    if (analyst == NULL) return -1;
    if (!analyst->on_shift) return -1;
    if (analyst->active_alerts >= analyst->max_concurrent) return -1;

    alert->assignee_id = analyst_id;
    analyst->active_alerts++;
    alert->last_updated = time(NULL);

    return 0;
}

/* ──────────────────────────────────────────────────
 * L5: Alert Statistics
 *
 * Computes comprehensive alert statistics for
 * dashboards and reporting.
 * ────────────────────────────────────────────────── */
void siem_alert_manager_get_stats(const siem_alert_manager_t* mgr,
                                   siem_alert_stats_t* stats)
{
    if (mgr == NULL || stats == NULL) return;
    memset(stats, 0, sizeof(*stats));

    time_t now = time(NULL);
    double total_triage_time = 0.0;
    uint32_t triaged_count = 0;
    double total_resolve_time = 0.0;
    uint32_t resolved_count = 0;

    for (uint32_t i = 0; i < mgr->alert_count; i++) {
        const siem_alert_t* a = &mgr->alerts[i];

        /* Counts by dimension */
        if (a->max_severity < SIEM_SEV_NUM) {
            stats->count_by_severity[a->max_severity]++;
        }
        if (a->state < SIEM_ALERT_NUM_STATES) {
            stats->count_by_state[a->state]++;
        }
        if (a->priority < SIEM_PRIORITY_NUM) {
            stats->count_by_priority[a->priority]++;
        }

        /* Open/Closed counts */
        if (a->state != SIEM_ALERT_CLOSED && a->state != SIEM_ALERT_FALSE_POS) {
            stats->count_open++;
            /* SLA check */
            if (!siem_alert_within_sla(a, now)) {
                stats->count_sla_breached++;
            }
        } else {
            stats->count_closed++;
            if (a->state == SIEM_ALERT_FALSE_POS) {
                stats->count_false_pos++;
            }
        }

        /* Triage time: time from creation to first triage */
        if ((a->state >= SIEM_ALERT_TRIAGING || a->state >= SIEM_ALERT_INVESTIGATING)
            && a->state != SIEM_ALERT_FALSE_POS) {
            double triage_time = difftime(a->last_updated, a->created_time);
            if (triage_time > 0) {
                total_triage_time += triage_time;
                triaged_count++;
            }
        }

        /* Resolution time */
        if (a->state == SIEM_ALERT_RESOLVED || a->state == SIEM_ALERT_CLOSED) {
            double resolve_time = difftime(a->resolved_time > 0 ?
                a->resolved_time : a->last_updated, a->created_time);
            if (resolve_time > 0) {
                total_resolve_time += resolve_time;
                resolved_count++;
            }
        }

        /* Last 24 hours */
        if ((now - a->created_time) <= 86400) {
            stats->alerts_last_24h++;
        }
    }

    /* Derived metrics */
    stats->avg_time_to_triage_sec = triaged_count > 0
        ? total_triage_time / triaged_count : 0.0;
    stats->avg_time_to_resolve_sec = resolved_count > 0
        ? total_resolve_time / resolved_count : 0.0;

    uint32_t total_closed = stats->count_closed;
    stats->false_positive_rate = total_closed > 0
        ? (double)stats->count_false_pos / (double)total_closed : 0.0;

    uint32_t total_open = stats->count_open;
    stats->pct_sla_compliant = total_open > 0
        ? (1.0 - (double)stats->count_sla_breached / (double)total_open) * 100.0
        : 100.0;
}

/* ──────────────────────────────────────────────────
 * L3: Register Analyst
 *
 * Adds an analyst to the SOC roster.
 * ────────────────────────────────────────────────── */
int siem_alert_manager_register_analyst(siem_alert_manager_t* mgr,
                                         const char* name,
                                         siem_analyst_tier_t tier,
                                         uint32_t max_concurrent)
{
    if (mgr == NULL || name == NULL) return -1;
    if (mgr->analyst_count >= 16) return -1;

    siem_analyst_t* a = &mgr->analysts[mgr->analyst_count];
    memset(a, 0, sizeof(*a));
    a->analyst_id = mgr->analyst_count + 1;
    strncpy(a->name, name, SIEM_MAX_ASSIGNEE_NAME - 1);
    a->tier = tier;
    a->max_concurrent = max_concurrent;
    a->on_shift = 0;
    mgr->analyst_count++;

    return (int)a->analyst_id;
}

/* ──────────────────────────────────────────────────
 * L5: Alert Risk Score Computation
 *
 * risk = severity_factor * priority_factor * confidence
 *         * zone_criticality_factor
 *
 * Where each factor is normalized to [0,1]:
 *   severity_factor = (severity + 1) / 8
 *   priority_factor = (priority + 1) / 4
 *   zone_criticality_factor = (criticality + 1) / 5
 *
 * Reference: IEC 62443-3-2 risk assessment methodology.
 * ────────────────────────────────────────────────── */
double siem_alert_compute_risk(const siem_alert_t* alert,
                                uint32_t zone_criticality)
{
    if (alert == NULL) return 0.0;

    double sev_f = (double)(alert->max_severity + 1) / (double)SIEM_SEV_NUM;
    double pri_f = (double)(alert->priority + 1) / (double)SIEM_PRIORITY_NUM;
    double zone_f = (double)(zone_criticality + 1) / 5.0;

    return sev_f * pri_f * zone_f * fmax(alert->confidence, 0.01);
}

/* ──────────────────────────────────────────────────
 * L3: Alert Summary Generation
 *
 * Produces a human-readable single-line summary
 * of the alert for use in dashboards and notifications.
 * ────────────────────────────────────────────────── */
const char* siem_alert_summary(const siem_alert_t* alert,
                                char* buffer, size_t buf_len)
{
    if (alert == NULL || buffer == NULL || buf_len == 0) return "";

    snprintf(buffer, buf_len,
             "[#%lu] %s | %s | %s | %s | State: %s | Confidence: %.0f%% | Risk: %.2f",
             (unsigned long)alert->alert_id,
             siem_priority_name(alert->priority),
             siem_severity_name(alert->max_severity),
             siem_tactic_name(alert->primary_tactic),
             alert->title,
             siem_alert_state_name(alert->state),
             alert->confidence * 100.0,
             alert->risk_score);
    buffer[buf_len - 1] = '\0';
    return buffer;
}
