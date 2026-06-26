/**
 * @file ir_lifecycle.h
 * @brief Incident Response lifecycle state machine and phase management.
 *
 * Implements the six-phase IR lifecycle from NIST SP 800-61 Rev.2,
 * adapted for industrial control systems with phase timing requirements,
 * transition validation, and decision-support functions.
 *
 * @knowledge L1 Definitions: IR phases, state transitions
 * @knowledge L2 Core Concepts: IR lifecycle management, containment strategies
 * @knowledge L3 Engineering Structures: State machine, phase timing
 * @knowledge L5 Algorithms: Phase transition decision logic, containment selection
 *
 * References:
 *   - NIST SP 800-61 Rev.2, Section 3: "Handling an Incident"
 *   - IEC 62443-2-1, Section 4.3: "Incident response planning"
 *   - ICS-CERT IR-FY16-001, "Incident Response Guide"
 */

#ifndef IR_LIFECYCLE_H
#define IR_LIFECYCLE_H

#include "ir_types.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* L2: Phase timing thresholds (hours from detection).
 * These are maximum recommended durations per phase.
 * Industries with tighter safety requirements (nuclear, chemical)
 * should use more aggressive (shorter) thresholds.
 */
typedef struct {
    double detection_analysis_max_h;  /* Max hours for detection/analysis (default: 4.0) */
    double containment_max_h;         /* Max hours for containment (default: 8.0) */
    double eradication_max_h;         /* Max hours for eradication (default: 48.0) */
    double recovery_max_h;            /* Max hours for recovery (default: 72.0) */
    double total_resolution_max_h;    /* Max hours total from detection to closure (default: 168.0) */
} PhaseTimingThresholds;

/* L2: Phase transition validation result */
typedef struct {
    int    is_allowed;            /* 1 if transition is valid */
    char   reason[256];           /* Reason for allowing or denying the transition */
    int    prerequisites_met;     /* Count of prerequisites met */
    int    prerequisites_total;   /* Total prerequisites for this transition */
    int    requires_approval;     /* 1 if management approval is needed */
    char   approver_role[64];     /* Role that must approve */
} PhaseTransitionResult;

/* L2: Containment strategy evaluation */
typedef struct {
    char   strategy_name[128];     /* Name of containment strategy */
    double isolation_speed_h;      /* Time to implement [hours] */
    double process_impact;         /* Impact on process [0.0=none, 1.0=full shutdown] */
    double residual_risk;          /* Risk remaining after containment [0.0-1.0] */
    int    requires_shutdown;      /* 1 if requires process shutdown */
    int    is_reversible;          /* 1 if containment can be undone */
    double estimated_cost;         /* Estimated cost of this strategy [USD] */
    int    ranking;                /* 1=best, higher=worse */
} ContainmentStrategy;

/* L2: Phase status report */
typedef struct {
    IrPhase   current_phase;
    int64_t   phase_entry_time;
    double    elapsed_hours;
    int       is_overdue;
    int       tasks_completed;
    int       tasks_total;
    char      current_activity[256];
    char      next_milestone[256];
} PhaseStatus;

/* --- API: Phase Transitions --- */

/*
 * Check if a transition from current_phase to target_phase is valid
 * per NIST SP 800-61 lifecycle rules. The lifecycle follows a strict
 * forward progression; backward transitions (e.g., Recovery back to
 * Containment) are only allowed in exceptional circumstances.
 *
 * Valid transitions:
 *   PREPARATION -> DETECTION_ANALYSIS  (incident detected)
 *   DETECTION_ANALYSIS -> CONTAINMENT  (incident confirmed, containment needed)
 *   DETECTION_ANALYSIS -> PREPARATION  (false positive)
 *   CONTAINMENT -> ERADICATION         (containment complete)
 *   CONTAINMENT -> DETECTION_ANALYSIS  (further investigation needed, rare)
 *   ERADICATION -> RECOVERY            (threat removed, verified)
 *   ERADICATION -> CONTAINMENT         (additional threats found, rare)
 *   RECOVERY -> LESSONS_LEARNED        (systems restored, verified)
 *   RECOVERY -> ERADICATION            (recovery revealed remaining threats, rare)
 *   LESSONS_LEARNED -> PREPARATION     (cycle complete)
 */
int ir_lifecycle_is_transition_valid(IrPhase current_phase, IrPhase target_phase,
                                      PhaseTransitionResult *result);

/*
 * Attempt to advance the incident to the next phase.
 * Returns 0 on success, -1 if no valid forward transition exists,
 * -2 if prerequisites not met, -3 if approval required and not granted.
 */
int ir_lifecycle_advance_phase(IncidentRecord *incident, int approval_granted,
                                PhaseTransitionResult *result);

/*
 * Determine the containment strategy based on incident characteristics.
 * Evaluates multiple strategies (network isolation, system isolation,
 * process safe-shutdown, etc.) and ranks them by suitability.
 */
int ir_lifecycle_evaluate_containment_strategies(const IncidentRecord *incident,
     ContainmentStrategy *strategies, int max_strategies, int *count);

/*
 * Select and record the containment strategy on the incident record.
 */
int ir_lifecycle_select_containment(const IncidentRecord *incident,
     const ContainmentStrategy *selected);

/*
 * Compute phase timing metrics and check if the current phase has exceeded
 * its maximum allowed duration.
 */
int ir_lifecycle_phase_status(const IncidentRecord *incident,
     const PhaseTimingThresholds *thresholds, int64_t current_time,
     PhaseStatus *status);

/*
 * Generate default phase timing thresholds based on incident severity.
 * More severe incidents get tighter (shorter) thresholds.
 * This reflects the urgency gradient in ICS: safety-critical incidents
 * must be resolved faster.
 */
void ir_lifecycle_default_thresholds(IrSeverity severity, PhaseTimingThresholds *thresholds);

/*
 * Determine whether escalation is needed based on elapsed time versus
 * phase timing thresholds.
 * Returns the recommended escalation level (0 = none needed).
 */
EscalationLevel ir_lifecycle_recommend_escalation(const PhaseStatus *status,
     const PhaseTimingThresholds *thresholds);

/*
 * Check if the incident requires external reporting based on category,
 * severity, and regulatory triggers (US-CERT 1-hour rule for critical
 * infrastructure, GDPR 72-hour rule for personal data breaches, etc.).
 */
int ir_lifecycle_reporting_obligations(const IncidentRecord *incident,
     char *reporting_requirements, size_t max_len);

/*
 * Estimate the remaining time to incident closure based on current phase
 * and historical data for similar incidents.
 */
double ir_lifecycle_estimate_remaining_hours(const IncidentRecord *incident,
     const IrDashboardMetrics *historical);

#ifdef __cplusplus
}
#endif

#endif /* IR_LIFECYCLE_H */
