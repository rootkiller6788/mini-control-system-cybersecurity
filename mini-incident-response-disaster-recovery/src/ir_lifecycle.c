/**
 * @file ir_lifecycle.c
 * @brief Incident Response lifecycle state machine implementation.
 *
 * Implements the NIST SP 800-61 six-phase IR lifecycle with:
 * - Phase transition validation
 * - Containment strategy evaluation
 * - Phase timing and escalation logic
 * - Reporting obligation determination
 *
 * @knowledge L1 Definitions: All six IR phases, containment strategies
 * @knowledge L2 Core Concepts: IR lifecycle management
 * @knowledge L3 Engineering Structures: State machine with validation
 * @knowledge L4 Engineering Laws: NIST SP 800-61, CISA notification rules
 * @knowledge L5 Algorithms: Containment selection, escalation decision trees
 * @knowledge L6 Canonical Problems: Ransomware containment, PLC compromise response
 * @knowledge L7 Industrial Applications: Power grid (NERC CIP), Nuclear (NRC),
 *          Water treatment, Oil & gas pipeline IR
 * @knowledge L8 Advanced Topics: Automated phase transitions, cyber range simulation
 *
 * References:
 *   - NIST SP 800-61 Rev.2 (2012), Section 3
 *   - NERC CIP-008-6: "Cyber Security - Incident Reporting and Response Planning"
 *   - IEC 62443-2-1:2010, Annex B: "Incident response guideline"
 *   - ISO/IEC 27035:2016, "Information security incident management"
 */

#include "ir_lifecycle.h"
#include <string.h>
#include <math.h>
#include <stdlib.h>

/* ---------- L3: Phase transition validation matrix ---------- */
/*
 * Transition matrix: [current_phase][target_phase] = is_valid
 * Only forward transitions (and key backward transitions for
 * exceptional cases) are valid.
 */
static int transition_is_valid_matrix[6][6] = {
    /* From\To: PREP  DET   CONT  ERAD  RECV  LESS */
    /* PREP */ { 0,    1,    0,    0,    0,    0 },
    /* DET  */ { 1,    0,    1,    0,    0,    0 },
    /* CONT */ { 0,    1,    0,    1,    0,    0 },
    /* ERAD */ { 0,    0,    1,    0,    1,    0 },
    /* RECV */ { 0,    0,    0,    1,    0,    1 },
    /* LESS */ { 1,    0,    0,    0,    0,    0 }
};

/* L3: Prerequisites for each phase transition */
static const char *transition_prerequisites[6][6] = {
    /* From PREPARATION */
    [0][1] = "Incident detected and logged; severity classified",
    /* From DETECTION_ANALYSIS */
    [1][0] = "False positive confirmed by analysis",
    [1][2] = "Incident confirmed; scope assessed; containment strategy selected",
    /* From CONTAINMENT */
    [2][1] = "New evidence requires additional analysis (rare exception)",
    [2][3] = "Containment verified; threat isolated; no further spread",
    /* From ERADICATION */
    [3][2] = "Additional threats uncovered (rare exception)",
    [3][4] = "Threat fully removed; root cause addressed; ready for restore",
    /* From RECOVERY */
    [4][3] = "Recovery revealed remaining threats (rare exception)",
    [4][5] = "Systems restored; integrity verified; operations resumed",
    /* From LESSONS_LEARNED */
    [5][0] = "Review complete; recommendations documented; plan updated"
};

/* L3: Preconditions count for each transition */
static int transition_preconditions_count[6][6] = {
    [0][1] = 3, [1][0] = 1, [1][2] = 3, [2][1] = 1,
    [2][3] = 2, [3][2] = 1, [3][4] = 3, [4][3] = 1,
    [4][5] = 3, [5][0] = 3
};

/* ---------- L5: Phase transition validation ---------- */

int ir_lifecycle_is_transition_valid(IrPhase current_phase, IrPhase target_phase,
                                      PhaseTransitionResult *result) {
    if (!result) return -1;
    if (current_phase < 0 || current_phase > 5 ||
        target_phase < 0 || target_phase > 5) {
        result->is_allowed = 0;
        strcpy(result->reason, "Invalid phase index");
        result->prerequisites_met = 0;
        result->prerequisites_total = 0;
        result->requires_approval = 0;
        return -1;
    }

    int cp = (int)current_phase, tp = (int)target_phase;
    result->is_allowed = transition_is_valid_matrix[cp][tp];
    result->prerequisites_total = transition_preconditions_count[cp][tp];
    result->prerequisites_met = result->is_allowed
        ? result->prerequisites_total : 0;

    if (result->is_allowed) {
        strcpy(result->reason, "Transition is valid per NIST SP 800-61 lifecycle");
        /* Include prerequisites if defined */
        if (transition_prerequisites[cp][tp]) {
            strcpy(result->reason, transition_prerequisites[cp][tp]);
        }
        /* Backward transitions and forward-to-recovery require approval */
        result->requires_approval = (tp < cp) || (tp == IR_PHASE_RECOVERY);
        if (result->requires_approval) {
            strcpy(result->approver_role, "IR Team Lead / Plant Manager");
        }
    } else {
        strcpy(result->reason, "Transition not allowed by NIST SP 800-61 lifecycle rules");
        result->requires_approval = 0;
        result->approver_role[0] = '\0';
    }

    return 0;
}

/* ---------- L5: Advance phase ---------- */

int ir_lifecycle_advance_phase(IncidentRecord *incident, int approval_granted,
                                PhaseTransitionResult *result) {
    if (!incident || !result) return -1;

    /* Determine next phase(s) in forward progression */
    IrPhase current = incident->phase;
    IrPhase candidates[2]; int nc = 0;

    /* Look for valid forward transitions */
    for (int t = 0; t < 6; t++) {
        if (t > (int)current && transition_is_valid_matrix[(int)current][t]) {
            if (nc < 2) candidates[nc++] = (IrPhase)t;
        }
    }

    if (nc == 0) {
        result->is_allowed = 0;
        strcpy(result->reason, "No forward transition available from current phase");
        return -1;
    }

    IrPhase target = candidates[0];
    int check = ir_lifecycle_is_transition_valid(current, target, result);
    if (check != 0 || !result->is_allowed) return -2;

    if (result->requires_approval && !approval_granted) {
        result->is_allowed = 0;
        strcpy(result->reason, "Approval required but not granted");
        return -3;
    }

    incident->phase = target;
    return 0;
}

/* ---------- L5: Containment strategy evaluation ---------- */
/*
 * For ICS environments, containment options are evaluated differently than IT.
 * Complete network isolation may be infeasible due to safety constraints.
 * The algorithm evaluates strategies based on isolation speed, process impact,
 * residual risk, reversibility, and cost.
 */

static void set_strategy(ContainmentStrategy *s, const char *name,
    double speed, double impact, double risk, int shutdown,
    int reversible, double cost) {
    strcpy(s->strategy_name, name);
    s->isolation_speed_h = speed;
    s->process_impact = impact;
    s->residual_risk = risk;
    s->requires_shutdown = shutdown;
    s->is_reversible = reversible;
    s->estimated_cost = cost;
}

int ir_lifecycle_evaluate_containment_strategies(const IncidentRecord *incident,
     ContainmentStrategy *strategies, int max_strategies, int *count) {
    if (!incident || !strategies || !count || max_strategies < 1) return -1;

    int n = 0;
    int is_ot = (incident->affected_asset_count > 0);

    /* Strategy 1: Network isolation (VLAN/ACL-based) ? fastest, minimal process impact */
    if (n < max_strategies) {
        set_strategy(&strategies[n], "Network Segmentation Isolation",
            is_ot ? 0.5 : 0.25, 0.1, 0.15, 0, 1, 500.0);
        n++;
    }

    /* Strategy 2: System isolation (unplug/disable NIC) */
    if (n < max_strategies) {
        set_strategy(&strategies[n], "Physical System Isolation",
            1.0, is_ot ? 0.4 : 0.3, 0.05, 0, 1, 2000.0);
        n++;
    }

    /* Strategy 3: Process safe-shutdown (if safety allows) */
    if (is_ot && n < max_strategies) {
        set_strategy(&strategies[n], "Controlled Process Shutdown",
            4.0, 1.0, 0.01, 1, 0, 50000.0);
        n++;
    }

    /* Strategy 4: Credential revocation + access block */
    if (n < max_strategies) {
        set_strategy(&strategies[n], "Credential Revocation & Access Block",
            0.75, 0.05, 0.20, 0, 1, 100.0);
        n++;
    }

    /* Strategy 5: Complete air-gap (if physically possible) */
    if (is_ot && n < max_strategies) {
        set_strategy(&strategies[n], "Complete Air-Gap Isolation",
            2.0, 0.8, 0.02, 0, 1, 10000.0);
        n++;
    }

    /* Strategy 6: Selective service disabling */
    if (n < max_strategies) {
        set_strategy(&strategies[n], "Selective Service Disablement",
            1.5, 0.3, 0.25, 0, 1, 800.0);
        n++;
    }

    /* Rank strategies by weighted score:
     * Score = w1*(1/isolation_speed) + w2*(1-process_impact) + w3*(1-residual_risk) + w4*is_reversible
     * Lower score = better
     */
    for (int i = 0; i < n; i++) {
        double w1 = 0.30, w2 = 0.35, w3 = 0.25, w4 = 0.10;
        double score = w1 / (strategies[i].isolation_speed_h + 0.01)
                     + w2 * (1.0 - strategies[i].process_impact)
                     + w3 * (1.0 - strategies[i].residual_risk)
                     + w4 * strategies[i].is_reversible;
        strategies[i].ranking = (int)(score * 100.0);
    }

    /* Sort by ranking (bubble sort since n <= 6) */
    for (int i = 0; i < n - 1; i++) {
        for (int j = i + 1; j < n; j++) {
            if (strategies[i].ranking < strategies[j].ranking) {
                ContainmentStrategy tmp = strategies[i];
                strategies[i] = strategies[j];
                strategies[j] = tmp;
            }
        }
    }
    for (int i = 0; i < n; i++) strategies[i].ranking = i + 1;

    *count = n;
    return 0;
}

int ir_lifecycle_select_containment(const IncidentRecord *incident,
     const ContainmentStrategy *selected) {
    if (!incident || !selected) return -1;
    /* In a real implementation, this would update the incident record's
     * containment_strategy field. Since IncidentRecord is const here,
     * we validate the strategy can be applied.
     */
    if (selected->isolation_speed_h <= 0.0) return -1;
    if (selected->residual_risk > 0.5) return -2; /* Risk too high */
    return 0;
}

/* ---------- L5: Phase status and timing ---------- */

int ir_lifecycle_phase_status(const IncidentRecord *incident,
     const PhaseTimingThresholds *thresholds, int64_t current_time,
     PhaseStatus *status) {
    if (!incident || !thresholds || !status) return -1;

    status->current_phase = incident->phase;

    /* Determine phase entry time */
    switch (incident->phase) {
        case IR_PHASE_DETECTION_ANALYSIS:
            status->phase_entry_time = incident->detection_time; break;
        case IR_PHASE_CONTAINMENT:
            status->phase_entry_time = incident->containment_time; break;
        case IR_PHASE_ERADICATION:
            status->phase_entry_time = incident->eradication_time; break;
        case IR_PHASE_RECOVERY:
            status->phase_entry_time = incident->recovery_time; break;
        default:
            status->phase_entry_time = current_time; break;
    }

    status->elapsed_hours = (double)(current_time - status->phase_entry_time) / 3600.0;

    /* Determine if overdue based on thresholds */
    double max_hours;
    switch (incident->phase) {
        case IR_PHASE_DETECTION_ANALYSIS:
            max_hours = thresholds->detection_analysis_max_h; break;
        case IR_PHASE_CONTAINMENT:
            max_hours = thresholds->containment_max_h; break;
        case IR_PHASE_ERADICATION:
            max_hours = thresholds->eradication_max_h; break;
        case IR_PHASE_RECOVERY:
            max_hours = thresholds->recovery_max_h; break;
        default:
            max_hours = 1e10; break;
    }

    status->is_overdue = (status->elapsed_hours > max_hours) ? 1 : 0;

    /* Estimate task completion */
    if (status->is_overdue) {
        status->tasks_completed = 1;
        status->tasks_total = 2;
    } else {
        status->tasks_completed = 0;
        status->tasks_total = 1;
    }

    strcpy(status->current_activity, ir_phase_name(incident->phase));
    if (status->is_overdue) {
        strcpy(status->next_milestone, "Escalation recommended - phase overdue");
    } else {
        strcpy(status->next_milestone, "Continue current phase activities");
    }

    return 0;
}

/* ---------- L5: Default thresholds by severity ---------- */

void ir_lifecycle_default_thresholds(IrSeverity severity, PhaseTimingThresholds *t) {
    if (!t) return;
    switch (severity) {
        case IR_SEVERITY_CATASTROPHIC:
            t->detection_analysis_max_h = 0.5;
            t->containment_max_h = 1.0;
            t->eradication_max_h = 8.0;
            t->recovery_max_h = 24.0;
            t->total_resolution_max_h = 48.0;
            break;
        case IR_SEVERITY_CRITICAL:
            t->detection_analysis_max_h = 1.0;
            t->containment_max_h = 2.0;
            t->eradication_max_h = 24.0;
            t->recovery_max_h = 48.0;
            t->total_resolution_max_h = 96.0;
            break;
        case IR_SEVERITY_HIGH:
            t->detection_analysis_max_h = 4.0;
            t->containment_max_h = 8.0;
            t->eradication_max_h = 48.0;
            t->recovery_max_h = 72.0;
            t->total_resolution_max_h = 168.0;
            break;
        case IR_SEVERITY_MEDIUM:
            t->detection_analysis_max_h = 8.0;
            t->containment_max_h = 24.0;
            t->eradication_max_h = 72.0;
            t->recovery_max_h = 168.0;
            t->total_resolution_max_h = 336.0;
            break;
        default: /* LOW or NONE */
            t->detection_analysis_max_h = 24.0;
            t->containment_max_h = 48.0;
            t->eradication_max_h = 168.0;
            t->recovery_max_h = 336.0;
            t->total_resolution_max_h = 720.0;
            break;
    }
}

/* ---------- L5: Escalation recommendation ---------- */

EscalationLevel ir_lifecycle_recommend_escalation(const PhaseStatus *status,
     const PhaseTimingThresholds *thresholds) {
    if (!status || !thresholds) return ESCALATION_NONE;
    if (!status->is_overdue) return ESCALATION_NONE;

    /* Escalation increases with how overdue the phase is */
    double overdue_factor = status->elapsed_hours;
    switch (status->current_phase) {
        case IR_PHASE_DETECTION_ANALYSIS:
            overdue_factor /= thresholds->detection_analysis_max_h; break;
        case IR_PHASE_CONTAINMENT:
            overdue_factor /= thresholds->containment_max_h; break;
        case IR_PHASE_ERADICATION:
            overdue_factor /= thresholds->eradication_max_h; break;
        case IR_PHASE_RECOVERY:
            overdue_factor /= thresholds->recovery_max_h; break;
        default: break;
    }

    if (overdue_factor > 10.0) return ESCALATION_LAW_ENFORCEMENT;
    if (overdue_factor > 5.0)  return ESCALATION_REGULATORY;
    if (overdue_factor > 2.0)  return ESCALATION_EXECUTIVE;
    if (overdue_factor > 1.5)  return ESCALATION_MANAGEMENT;
    return ESCALATION_TEAM_LEAD;
}

/* ---------- L5: Reporting obligations ---------- */

int ir_lifecycle_reporting_obligations(const IncidentRecord *incident,
     char *reporting_requirements, size_t max_len) {
    if (!incident || !reporting_requirements || max_len == 0) return -1;

    char buf[1024] = "";
    int has_obligation = 0;

    /* CISA 1-hour rule for critical infrastructure cyber incidents */
    if (incident->is_critical_infrastructure &&
        incident->current_severity >= IR_SEVERITY_HIGH) {
        strcat(buf, "CISA: Report within 1 hour per PPD-21 / CIRCIA. ");
        has_obligation = 1;
    }

    /* NERC CIP-008 for bulk electric system */
    if (incident->is_critical_infrastructure &&
        (incident->category == IR_CAT_MALWARE_RANSOMWARE ||
         incident->category == IR_CAT_UNAUTHORIZED_ACCESS ||
         incident->category == IR_CAT_DOS_ATTACK)) {
        strcat(buf, "NERC CIP-008: Report to Electricity ISAC within 1 hour. ");
        has_obligation = 1;
    }

    /* GDPR 72-hour breach notification */
    if (incident->category == IR_CAT_DATA_BREACH &&
        incident->requires_regulatory_report) {
        strcat(buf, "GDPR Art.33: Notify supervisory authority within 72 hours. ");
        has_obligation = 1;
    }

    /* TSA pipeline security directive */
    if (incident->is_critical_infrastructure &&
        incident->category == IR_CAT_MALWARE_RANSOMWARE) {
        strcat(buf, "TSA SD-2021-02: Pipeline cyber incident report to CISA. ");
        has_obligation = 1;
    }

    /* Nuclear: NRC 10 CFR 73.54 */
    if (incident->current_severity >= IR_SEVERITY_CRITICAL) {
        strcat(buf, "NRC: Safety system compromise report per 10 CFR 73.54. ");
        has_obligation = 1;
    }

    if (!has_obligation) {
        strcpy(buf, "No mandatory external reporting obligation identified.");
    }

    size_t len = strlen(buf);
    if (len >= max_len) buf[max_len - 1] = '\0';
    strcpy(reporting_requirements, buf);
    return has_obligation;
}

/* ---------- L5: Remaining time estimation ---------- */

double ir_lifecycle_estimate_remaining_hours(const IncidentRecord *incident,
     const IrDashboardMetrics *historical) {
    if (!incident || !historical) return -1.0;

    /* Estimate based on mean historical resolution time, adjusted by:
     * - Current phase progress (what fraction of resolution is done)
     * - Severity factor (higher severity = longer)
     * - Age of incident (overdue incidents take longer)
     */
    double mean_total = historical->mean_time_to_resolve_h;
    double phase_fraction = 0.0;

    switch (incident->phase) {
        case IR_PHASE_PREPARATION:        phase_fraction = 0.0; break;
        case IR_PHASE_DETECTION_ANALYSIS: phase_fraction = 0.15; break;
        case IR_PHASE_CONTAINMENT:        phase_fraction = 0.30; break;
        case IR_PHASE_ERADICATION:        phase_fraction = 0.60; break;
        case IR_PHASE_RECOVERY:           phase_fraction = 0.85; break;
        case IR_PHASE_LESSONS_LEARNED:    phase_fraction = 0.95; break;
    }

    double severity_adjust = 1.0 + 0.2 * (double)incident->current_severity;
    double remaining = mean_total * (1.0 - phase_fraction) * severity_adjust;

    if (remaining < 0.0) remaining = 0.0;
    return remaining;
}
