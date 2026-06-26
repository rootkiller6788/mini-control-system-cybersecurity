/**
 * @file dr_execution.h
 * @brief Disaster Recovery execution: failover, system restoration, validation.
 *
 * Implements the execution phase of disaster recovery: runbook execution,
 * automated failover orchestration, system restoration from backups,
 * integrity verification, and post-recovery validation testing.
 *
 * @knowledge L1 Definitions: Failover types, restore procedures, validation
 * @knowledge L2 Core Concepts: Recovery orchestration, dependency ordering
 * @knowledge L3 Engineering Structures: Runbook execution engine
 * @knowledge L5 Algorithms: Dependency-aware recovery ordering, integrity
 *          verification, automated failover decision
 *
 * References:
 *   - NIST SP 800-34 Rev.1, Section 3.4: "IS Contingency Plan Execution"
 *   - ISO 27031:2011, "ICT readiness for business continuity"
 *   - IEC 62443-2-1:2010, Section 4.3.4.6: "System backup and recovery"
 *   - AWS Well-Architected Framework: Reliability Pillar (DR patterns)
 */

#ifndef DR_EXECUTION_H
#define DR_EXECUTION_H

#include "ir_types.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* L2: Recovery execution status */
typedef enum {
    RECOVERY_NOT_STARTED = 0,
    RECOVERY_IN_PROGRESS = 1,
    RECOVERY_STEP_COMPLETE = 2,
    RECOVERY_VALIDATING = 3,
    RECOVERY_COMPLETE = 4,
    RECOVERY_FAILED = 5,
    RECOVERY_ROLLED_BACK = 6
} RecoveryStatus;

/* L2: Recovery step execution record */
typedef struct {
    int            step_number;
    RecoveryStatus status;
    int64_t        start_time;
    int64_t        end_time;
    double         elapsed_minutes;
    double         budgeted_minutes;
    int            is_over_budget;
    int            verification_passed;
    char           error_message[256];
    int            retry_count;
} RecoveryStepResult;

/* L2: Recovery execution journal */
typedef struct {
    char                runbook_id[48];
    RecoveryStepResult *step_results;
    int                 step_count;
    int                 current_step;
    RecoveryStatus      overall_status;
    int64_t             execution_start_time;
    double              total_elapsed_hours;
    double              rto_achieved_hours;
    double              rpo_achieved_hours;
    int                 rto_met;
    int                 rpo_met;
    int                 verification_passed;
    char                verification_notes[512];
} RecoveryJournal;

/* L2: Failover decision context */
typedef struct {
    char    primary_system[128];
    char    secondary_system[128];
    DrTier  tier;
    int     primary_health_score;     /* 0=dead, 100=fully healthy */
    int     secondary_health_score;
    double  data_lag_seconds;         /* Replication lag */
    double  max_acceptable_lag_sec;   /* Maximum lag for safe failover */
    int     is_automatic_failover;    /* 1 if system can auto-failover */
    int     requires_manual_approval; /* 1 if human approval needed */
    double  estimated_failover_time_m;/* Time to complete failover */
    double  risk_of_data_loss;        /* [0.0-1.0] risk of data loss */
} FailoverDecision;

/* L2: Service dependency graph node */
typedef struct {
    char     service_name[128];
    int      dependency_indices[16];
    int      dependency_count;
    int      is_recovered;
    int      is_critical;
    double   recovery_time_h;
    int      recovery_order;   /* Computed: 0=first, N=last */
} ServiceNode;

/* L2: Recovery orchestration plan */
typedef struct {
    ServiceNode *services;
    int          service_count;
    int          critical_path_length;  /* Longest dependency chain */
    double       estimated_total_time;  /* Total recovery time along critical path */
    int         *recovery_order;        /* Array of service indices in recovery order */
} RecoveryOrchestration;

/* L5: DR Execution API */

/*
 * Execute a runbook step and record the result.
 * For automated steps, simulates execution by recording timing.
 * Returns 0 on success, -1 on failure.
 */
int dr_runbook_execute_step(DrRunbookStep *step, RecoveryStepResult *result,
     int64_t start_time);

/*
 * Execute an entire runbook from start to finish.
 * Steps are executed sequentially. On verification failure,
 * executes the rollback step if specified.
 *
 * The runbook executor implements:
 *   1. Sequential step execution
 *   2. Per-step verification
 *   3. Automatic rollback on failure
 *   4. RTO/RPO tracking
 *   5. Journal recording for audit
 */
int dr_runbook_execute(DrRunbook *runbook, RecoveryJournal *journal);

/*
 * Verify that a recovery step was successful based on its criteria.
 * Returns 1 if criteria met, 0 if not.
 */
int dr_runbook_verify_step(const DrRunbookStep *step, const RecoveryStepResult *result);

/*
 * Compute the total estimated RTO for a runbook by summing step durations.
 * Accounts for parallel execution where applicable.
 */
double dr_runbook_estimate_rto(const DrRunbook *runbook);

/* L5: Failover Management */

/*
 * Evaluate whether failover should proceed based on:
 * - Primary system health score
 * - Secondary system readiness
 * - Data replication lag
 * - Risk of data loss
 *
 * Decision matrix:
 *   Primary health < 20 AND secondary health > 80 AND lag < max: PROCEED
 *   Primary health < 50 AND secondary health > 60 AND lag < max*0.5: RECOMMEND
 *   Primary health >= 50: HOLD (primary may recover)
 *   Secondary health < 50: HOLD (secondary not ready)
 *   Lag > max_acceptable: HOLD (data loss risk too high)
 */
int dr_evaluate_failover(const FailoverDecision *context, int *should_failover,
     char *recommendation, size_t max_len);

/*
 * Estimate the cost of a failover operation including:
 * - Planned downtime cost
 * - Data loss cost (if any)
 * - Failback cost after primary restoration
 */
double dr_estimate_failover_cost(const FailoverDecision *context,
     double hourly_downtime_cost);

/*
 * Calculate data loss exposure for a failover scenario.
 * data_loss = replication_lag * data_rate_gb_per_hour
 */
double dr_data_loss_exposure_gb(double replication_lag_seconds,
     double data_rate_gb_per_hour);

/* L5: Recovery Orchestration */

/*
 * Build a dependency graph of services and compute the optimal
 * recovery order using topological sort with critical path analysis.
 *
 * Services with no dependencies recover first. Services that are
 * prerequisites for critical services get priority. The critical
 * path determines the minimum achievable RTO.
 */
int dr_build_recovery_order(ServiceNode *services, int service_count,
     RecoveryOrchestration *orchestration);

/*
 * Validate that a recovery order satisfies all dependency constraints.
 * Returns 0 if valid, -1 if a dependency is violated.
 */
int dr_validate_recovery_order(const RecoveryOrchestration *orchestration);

/*
 * Compute the critical path in the recovery dependency graph.
 * The critical path is the longest chain of sequential dependencies,
 * which determines the minimum achievable RTO.
 *
 * Algorithm: Dynamic programming on DAG
 *   For each node: critical_path_length(node) = recovery_time(node) +
 *     max(critical_path_length(child) for child in dependencies)
 */
double dr_compute_critical_path(const ServiceNode *services, int service_count,
     int *critical_path_nodes, int *critical_path_length);

/* L5: Post-Recovery Validation */

/*
 * Validate that all recovered systems meet operational requirements.
 * Checks:
 *   - Service health checks (network reachability, port listening)
 *   - Data integrity (checksums, record counts)
 *   - Process connectivity (PLC comms, OPC UA, Modbus)
 *   - Safety system integrity (SIS bypass status, alarm functionality)
 *   - Performance benchmarks (response time within SLA)
 */
int dr_validate_recovery(const ServiceNode *services, int service_count,
     double acceptance_threshold, int *all_passed, char *validation_report,
     size_t max_len);

/*
 * Run a specific validation test on a recovered service.
 * Returns a score [0.0-1.0] indicating validation success.
 */
double dr_validate_service(const ServiceNode *service);

/*
 * Perform an integrity check on restored data.
 * Compares checksums/hashes of restored data against expected values.
 */
int dr_verify_data_integrity(const char *restored_path, const char *expected_hash,
     int *integrity_ok);

/*
 * Generate a post-recovery validation report suitable for
 * management sign-off and regulatory audit.
 */
int dr_generate_validation_report(const RecoveryJournal *journal,
     const RecoveryOrchestration *orchestration, char *report, size_t max_len);

#ifdef __cplusplus
}
#endif

#endif /* DR_EXECUTION_H */
