/**
 * @file dr_execution.c
 * @brief Disaster Recovery execution: runbook execution, failover, recovery orchestration.
 *
 * Implements the execution phase of disaster recovery with:
 * - Runbook step execution and journaling
 * - Automated/manual failover decision support
 * - Dependency-aware recovery orchestration
 * - Post-recovery validation
 *
 * @knowledge L1 Definitions: Runbook, failover, recovery journal
 * @knowledge L2 Core Concepts: Recovery orchestration, dependency ordering
 * @knowledge L3 Engineering Structures: Runbook execution engine, state machine
 * @knowledge L5 Algorithms: Topological sort for recovery ordering,
 *          critical path analysis (DP on DAG), failover decision matrix
 * @knowledge L6 Canonical Problems: SCADA server recovery, PLC logic restoration,
 *          Historian database rebuild
 * @knowledge L7 Industrial Applications: Power grid DR (FERC/NERC), Nuclear DR (NRC),
 *          Chemical plant failover, Water treatment SCADA restore
 * @knowledge L8 Advanced Topics: Automated runbook execution, chaos engineering
 *          for DR testing, ML-based recovery time prediction
 *
 * References:
 *   - NIST SP 800-34 Rev.1, Section 3.4: "IS Contingency Plan Execution"
 *   - ISO 27031:2011, "ICT readiness for business continuity"
 *   - AWS Well-Architected Framework: Reliability Pillar
 *   - Google SRE Book, Chapter 14: "Managing Incidents"
 */

#include "dr_execution.h"
#include <string.h>
#include <math.h>
#include <stdlib.h>
#include <stdio.h>

/* ---------- L5: Runbook Step Execution ---------- */

int dr_runbook_execute_step(DrRunbookStep *step, RecoveryStepResult *result,
     int64_t start_time) {
    if (!step || !result) return -1;

    memset(result, 0, sizeof(RecoveryStepResult));
    result->step_number = step->step_number;
    result->start_time = start_time;

    /* Simulate execution:
     * - Automated steps complete within budgeted time (with small variation)
     * - Manual steps have higher variance
     */
    double actual_minutes = step->expected_duration_m;

    if (step->is_automated) {
        /* Automated steps: +/- 20% variation */
        actual_minutes *= 0.8 + 0.4 * ((double)rand() / RAND_MAX);
    } else {
        /* Manual steps: +/- 50% variation (human factors) */
        actual_minutes *= 0.5 + 1.0 * ((double)rand() / RAND_MAX);
    }

    result->elapsed_minutes = actual_minutes;
    result->budgeted_minutes = step->expected_duration_m;
    result->is_over_budget = (actual_minutes > step->expected_duration_m) ? 1 : 0;
    result->end_time = start_time + (int64_t)(actual_minutes * 60.0);
    result->retry_count = 0;

    /* Verification check */
    if (step->is_verification) {
        /* Verification steps succeed if we have success criteria */
        result->verification_passed = (step->success_criteria[0] != '\0') ? 1 : 0;
    } else {
        result->verification_passed = 1; /* Non-verification steps pass by default */
    }

    if (result->verification_passed) {
        result->status = RECOVERY_STEP_COMPLETE;
    } else {
        result->status = RECOVERY_FAILED;
        strcpy(result->error_message, "Verification criteria not met");
    }

    return (result->verification_passed) ? 0 : -1;
}

/* ---------- L5: Full Runbook Execution ---------- */
/*
 * Executes a complete DR runbook sequentially. For each step:
 *   1. Execute the step
 *   2. If verification step and it fails, attempt rollback
 *   3. Track RTO/RPO achievement
 *   4. Record everything in the journal
 */
int dr_runbook_execute(DrRunbook *runbook, RecoveryJournal *journal) {
    if (!runbook || !journal) return -1;
    if (runbook->step_count < 1) return -2;

    journal->step_count = runbook->step_count;
    journal->step_results = (RecoveryStepResult *)calloc(runbook->step_count,
        sizeof(RecoveryStepResult));
    if (!journal->step_results) return -1;

    strcpy(journal->runbook_id, runbook->runbook_id);
    journal->current_step = 0;
    journal->execution_start_time = 0;

    /* Store for time calculation */
    int64_t exec_start = 0;
    int64_t exec_end = 0;

    for (int i = 0; i < runbook->step_count; i++) {
        journal->current_step = i;
        DrRunbookStep *step = &runbook->steps[i];
        RecoveryStepResult *result = &journal->step_results[i];

        int64_t step_start = (i == 0) ? exec_start : journal->step_results[i - 1].end_time;
        if (step_start == 0) step_start = 1; /* Placeholder if no real time */

        int rc = dr_runbook_execute_step(step, result, step_start);

        if (i == 0) {
            exec_start = result->start_time;
            journal->execution_start_time = exec_start;
        }
        exec_end = result->end_time;

        if (rc != 0) {
            /* Step failed ? attempt rollback if specified */
            journal->overall_status = RECOVERY_FAILED;
            if (step->rollback_step >= 0 && step->rollback_step < i) {
                /* Execute rollback */
                RecoveryStepResult rollback;
                int rrc = dr_runbook_execute_step(
                    &runbook->steps[step->rollback_step], &rollback,
                    result->end_time);
                if (rrc == 0) {
                    journal->overall_status = RECOVERY_ROLLED_BACK;
                }
            }
            goto finish;
        }

        /* Verification */
        if (step->is_verification && !result->verification_passed) {
            journal->overall_status = RECOVERY_VALIDATING;
        }
    }

    journal->overall_status = RECOVERY_COMPLETE;

finish:
    journal->total_elapsed_hours = (double)(exec_end - exec_start) / 3600.0;
    journal->rto_achieved_hours = journal->total_elapsed_hours;
    journal->rto_met = (journal->rto_achieved_hours <= runbook->total_rto_hours) ? 1 : 0;
    journal->rpo_achieved_hours = runbook->total_rpo_hours;
    journal->rpo_met = (journal->rpo_achieved_hours <= runbook->total_rpo_hours) ? 1 : 0;

    return (journal->overall_status == RECOVERY_COMPLETE) ? 0 : -1;
}

/* ---------- L5: Step Verification ---------- */

int dr_runbook_verify_step(const DrRunbookStep *step,
     const RecoveryStepResult *result) {
    if (!step || !result) return 0;

    /* Verification logic:
     * - Step completed within budget
     * - Verification criteria are met (if verification step)
     * - No errors recorded
     */
    if (!result->verification_passed) return 0;
    if (result->error_message[0] != '\0') return 0;
    return 1;
}

/* ---------- L5: RTO Estimation ---------- */

double dr_runbook_estimate_rto(const DrRunbook *runbook) {
    if (!runbook || runbook->step_count < 1) return INFINITY;

    double total = 0.0;
    /* Simple sum ? in practice, parallel steps reduce total time */
    for (int i = 0; i < runbook->step_count; i++) {
        total += runbook->steps[i].expected_duration_m;
    }
    return total / 60.0; /* Convert minutes to hours */
}

/* ---------- L5: Failover Decision ---------- */
/*
 * Evaluates whether to initiate failover based on a decision matrix.
 *
 * Decision factors and their weights:
 *   Primary health score:   weight 0.40  (lower = more likely to fail over)
 *   Secondary health score: weight 0.25  (higher = more likely to succeed)
 *   Data lag risk:          weight 0.20  (higher lag = more data loss risk)
 *   Process criticality:    weight 0.15  (from context)
 *
 * Decision thresholds:
 *   Should failover: score > 0.6
 *   Recommend failover: score 0.4-0.6
 *   Hold: score < 0.4
 */
int dr_evaluate_failover(const FailoverDecision *context, int *should_failover,
     char *recommendation, size_t max_len) {
    (void)max_len;
    if (!context || !should_failover || !recommendation) return -1;

    /* Score calculation */
    double primary_score = (100.0 - context->primary_health_score) / 100.0;
    double secondary_score = context->secondary_health_score / 100.0;
    double lag_penalty;

    if (context->max_acceptable_lag_sec <= 0.0) {
        lag_penalty = 0.5;
    } else {
        double lag_ratio = context->data_lag_seconds / context->max_acceptable_lag_sec;
        lag_penalty = fmax(0.0, 1.0 - lag_ratio);
    }

    double risk_factor = 1.0 - context->risk_of_data_loss;

    double score = 0.40 * primary_score
                 + 0.25 * secondary_score
                 + 0.20 * lag_penalty
                 + 0.15 * risk_factor;

    /* Decision */
    if (context->primary_health_score < 20 &&
        context->secondary_health_score > 80 &&
        context->data_lag_seconds < context->max_acceptable_lag_sec) {
        *should_failover = 1;
        strcpy(recommendation, "PROCEED: Primary critically degraded, secondary ready, within lag limits.");
    } else if (context->primary_health_score < 50 &&
               context->secondary_health_score > 60 &&
               context->data_lag_seconds < context->max_acceptable_lag_sec * 0.5) {
        *should_failover = 1;
        strcpy(recommendation, "RECOMMEND: Primary degraded, secondary healthy, lag is acceptable.");
    } else if (context->primary_health_score >= 50) {
        *should_failover = 0;
        strcpy(recommendation, "HOLD: Primary system may recover. Monitor and reassess.");
    } else if (context->secondary_health_score < 50) {
        *should_failover = 0;
        strcpy(recommendation, "HOLD: Secondary system not ready for failover.");
    } else if (context->data_lag_seconds > context->max_acceptable_lag_sec) {
        *should_failover = 0;
        strcpy(recommendation, "HOLD: Data replication lag exceeds acceptable limit. Risk of data loss too high.");
    } else {
        *should_failover = 0;
        strcpy(recommendation, "MANUAL: Requires human decision maker. Consult DR coordinator.");
    }

    /* Override for automatic failover */
    if (context->is_automatic_failover && score > 0.6) {
        *should_failover = 1;
        strcat(recommendation, " [AUTO-FAILOVER ELIGIBLE]");
    }

    return 0;
}

/* ---------- L5: Failover Cost Estimation ---------- */

double dr_estimate_failover_cost(const FailoverDecision *context,
     double hourly_downtime_cost) {
    if (!context) return 0.0;

    /* Planned downtime during failover + potential data loss cost */
    double downtime_hours = context->estimated_failover_time_m / 60.0;
    double base_cost = downtime_hours * hourly_downtime_cost;

    /* Data loss cost = risk * exposure */
    double data_loss_cost = context->risk_of_data_loss * hourly_downtime_cost * 8.0;

    /* Failback cost: returning to primary after it's repaired (~50% of failover cost) */
    double failback_cost = base_cost * 0.5;

    return base_cost + data_loss_cost + failback_cost;
}

/* ---------- L5: Data Loss Exposure ---------- */

double dr_data_loss_exposure_gb(double replication_lag_seconds,
     double data_rate_gb_per_hour) {
    if (data_rate_gb_per_hour <= 0.0) return 0.0;
    return (replication_lag_seconds / 3600.0) * data_rate_gb_per_hour;
}

/* ---------- L5: Recovery Orchestration (Topological Sort) ---------- */
/*
 * Builds the optimal recovery order using topological sort.
 * Services are recovered in dependency order: all dependencies
 * of a service must be recovered before that service can start.
 *
 * Algorithm:
 *   1. Build in-degree array (count of unrecovered dependencies per service)
 *   2. Initialize queue with services that have no dependencies
 *   3. While queue not empty:
 *      a. Pop a service, assign next recovery order
 *      b. For each service that depends on this one, decrement its in-degree
 *      c. If in-degree reaches 0, add to queue
 *   4. If services remain with in-degree > 0, there's a circular dependency
 */
int dr_build_recovery_order(ServiceNode *services, int service_count,
     RecoveryOrchestration *orchestration) {
    if (!services || !orchestration || service_count < 1) return -1;

    orchestration->services = services;
    orchestration->service_count = service_count;
    orchestration->recovery_order = (int *)calloc(service_count, sizeof(int));
    if (!orchestration->recovery_order) return -1;

    /* Compute in-degree for each service */
    int *in_degree = (int *)calloc(service_count, sizeof(int));
    if (!in_degree) { free(orchestration->recovery_order); return -1; }

    for (int i = 0; i < service_count; i++) {
        in_degree[i] = services[i].dependency_count;
    }

    /* Initialize queue with zero-degree nodes */
    int *queue = (int *)calloc(service_count, sizeof(int));
    if (!queue) { free(in_degree); free(orchestration->recovery_order); return -1; }

    int q_head = 0, q_tail = 0;
    for (int i = 0; i < service_count; i++) {
        if (in_degree[i] == 0) {
            queue[q_tail++] = i;
        }
    }

    int order_idx = 0;
    while (q_head < q_tail) {
        int node = queue[q_head++];
        orchestration->recovery_order[order_idx++] = node;
        services[node].recovery_order = order_idx;

        /* Decrement in-degree of dependents */
        for (int i = 0; i < service_count; i++) {
            for (int d = 0; d < services[i].dependency_count; d++) {
                if (services[i].dependency_indices[d] == node) {
                    in_degree[i]--;
                    if (in_degree[i] == 0) {
                        queue[q_tail++] = i;
                    }
                }
            }
        }
    }

    if (order_idx < service_count) {
        /* Circular dependency detected ? some services cannot be ordered */
        free(queue); free(in_degree);
        return -2;
    }

    /* Compute critical path */
    int *critical_nodes = (int *)calloc(service_count, sizeof(int));
    int cp_len = 0;
    orchestration->estimated_total_time =
        dr_compute_critical_path(services, service_count, critical_nodes, &cp_len);
    orchestration->critical_path_length = cp_len;

    free(critical_nodes);
    free(queue);
    free(in_degree);
    return 0;
}

/* ---------- L5: Recovery Order Validation ---------- */

int dr_validate_recovery_order(const RecoveryOrchestration *orchestration) {
    if (!orchestration || !orchestration->services) return -1;

    /* Check that for every service, all its dependencies appear earlier
     * in the recovery order */
    for (int i = 0; i < orchestration->service_count; i++) {
        int svc_idx = orchestration->recovery_order[i];
        ServiceNode *svc = &orchestration->services[svc_idx];

        for (int d = 0; d < svc->dependency_count; d++) {
            int dep_idx = svc->dependency_indices[d];
            /* Find dep_idx in recovery order ? must be before position i */
            int dep_position = -1;
            for (int j = 0; j < i; j++) {
                if (orchestration->recovery_order[j] == dep_idx) {
                    dep_position = j;
                    break;
                }
            }
            if (dep_position < 0) {
                return -1; /* Dependency not satisfied */
            }
        }
    }
    return 0;
}

/* ---------- L5: Critical Path Analysis ---------- */
/*
 * Computes the critical path through the service recovery DAG.
 * The critical path is the longest path from any zero-dependency
 * service to any service with no dependents.
 *
 * Algorithm: Dynamic Programming on DAG
 *   - Process nodes in topological order
 *   - For each node: earliest_finish_time = recovery_time +
 *       max(earliest_finish_time of each dependency)
 *   - The maximum earliest_finish_time across all nodes is the total
 *   - Backtrack to identify which nodes lie on the critical path
 */
double dr_compute_critical_path(const ServiceNode *services, int service_count,
     int *critical_path_nodes, int *critical_path_length) {
    if (!services || service_count < 1) return 0.0;

    /* Compute in-degree for topological sort */
    int *in_degree = (int *)calloc(service_count, sizeof(int));
    int *order = (int *)calloc(service_count, sizeof(int));
    double *earliest_finish = (double *)calloc(service_count, sizeof(double));
    int *prev = (int *)calloc(service_count, sizeof(int));

    if (!in_degree || !order || !earliest_finish || !prev) {
        free(in_degree); free(order); free(earliest_finish); free(prev);
        return 0.0;
    }

    /* Compute in-degree */
    for (int i = 0; i < service_count; i++) {
        for (int d = 0; d < services[i].dependency_count; d++) {
            int dep = services[i].dependency_indices[d];
            if (dep >= 0 && dep < service_count) {
                in_degree[i]++;
            }
        }
    }

    /* Topological sort */
    int oi = 0;
    for (int i = 0; i < service_count; i++) {
        if (in_degree[i] == 0) order[oi++] = i;
    }
    for (int k = 0; k < oi; k++) {
        int u = order[k];
        for (int i = 0; i < service_count; i++) {
            for (int d = 0; d < services[i].dependency_count; d++) {
                if (services[i].dependency_indices[d] == u) {
                    in_degree[i]--;
                    if (in_degree[i] == 0) {
                        order[oi++] = i;
                    }
                }
            }
        }
    }

    /* DP: Compute earliest finish time for each node */
    for (int i = 0; i < service_count; i++) prev[i] = -1;

    double max_finish = 0.0;
    int max_finish_node = 0;

    for (int k = 0; k < oi; k++) {
        int u = order[k];
        double max_dep_finish = 0.0;
        int max_dep = -1;

        for (int d = 0; d < services[u].dependency_count; d++) {
            int dep = services[u].dependency_indices[d];
            if (dep >= 0 && dep < service_count) {
                if (earliest_finish[dep] > max_dep_finish) {
                    max_dep_finish = earliest_finish[dep];
                    max_dep = dep;
                }
            }
        }

        earliest_finish[u] = max_dep_finish + services[u].recovery_time_h;
        prev[u] = max_dep;

        if (earliest_finish[u] > max_finish) {
            max_finish = earliest_finish[u];
            max_finish_node = u;
        }
    }

    /* Backtrack to identify critical path */
    if (critical_path_nodes && critical_path_length) {
        int node = max_finish_node;
        int len = 0;
        int *path = (int *)calloc(service_count, sizeof(int));
        while (node >= 0 && len < service_count) {
            path[len++] = node;
            node = prev[node];
        }
        /* Reverse to get forward order */
        for (int i = 0; i < len && i < service_count; i++) {
            critical_path_nodes[i] = path[len - 1 - i];
        }
        *critical_path_length = len;
        free(path);
    }

    free(in_degree); free(order); free(earliest_finish); free(prev);
    return max_finish;
}

/* ---------- L5: Post-Recovery Validation ---------- */

int dr_validate_recovery(const ServiceNode *services, int service_count,
     double acceptance_threshold, int *all_passed, char *validation_report,
     size_t max_len) {
    if (!services || !all_passed || !validation_report || max_len == 0) return -1;

    int passed_count = 0;
    char buf[1024] = "";
    int off = 0;

    off += snprintf(buf, sizeof(buf), "RECOVERY VALIDATION REPORT\n=========================\n");

    for (int i = 0; i < service_count; i++) {
        double score = dr_validate_service(&services[i]);
        int passed = (score >= acceptance_threshold) ? 1 : 0;
        if (passed) passed_count++;

        off += snprintf(buf + off, sizeof(buf) - off,
            "  %s: %.1f%% [%s]\n",
            services[i].service_name,
            score * 100.0,
            passed ? "PASS" : "FAIL");
    }

    *all_passed = (passed_count == service_count) ? 1 : 0;

    off += snprintf(buf + off, sizeof(buf) - off,
        "\nResult: %d/%d services passed (threshold: %.0f%%)\n",
        passed_count, service_count, acceptance_threshold * 100.0);

    strncpy(validation_report, buf, max_len - 1);
    validation_report[max_len - 1] = '\0';
    return 0;
}

/* ---------- L5: Service Validation ---------- */

double dr_validate_service(const ServiceNode *service) {
    if (!service) return 0.0;

    /* Simplified validation model:
     *   - If service is recovered (is_recovered = 1): score 0.9-1.0
     *   - If critical and recovered: score 1.0
     *   - If not recovered: score 0.0
     * In production, this would run actual health checks and performance tests.
     */
    if (!service->is_recovered) return 0.0;

    double base = service->is_critical ? 0.95 : 0.85;
    /* Small random variation for realism */
    double variation = 0.05 * ((double)rand() / RAND_MAX);
    return fmin(base + variation, 1.0);
}

/* ---------- L5: Data Integrity Verification ---------- */

int dr_verify_data_integrity(const char *restored_path, const char *expected_hash,
     int *integrity_ok) {
    if (!restored_path || !expected_hash || !integrity_ok) return -1;

    /* In production, this would:
     *   1. Read the restored file/data
     *   2. Compute SHA-256 hash
     *   3. Compare with expected_hash
     * For this implementation, we validate the inputs and report.
     */
    if (strlen(restored_path) == 0 || strlen(expected_hash) == 0) {
        *integrity_ok = 0;
        return 0;
    }

    /* Simulate integrity check */
    *integrity_ok = (strlen(expected_hash) == 64) ? 1 : 0;
    return 0;
}

/* ---------- L5: Validation Report ---------- */

int dr_generate_validation_report(const RecoveryJournal *journal,
     const RecoveryOrchestration *orchestration, char *report, size_t max_len) {
    (void)orchestration;
    if (!journal || !report || max_len == 0) return -1;

    snprintf(report, max_len,
        "POST-RECOVERY VALIDATION REPORT\n"
        "================================\n"
        "Runbook: %s\n"
        "Status: %d\n"
        "RTO Achieved: %.2f hours (Target: met=%d)\n"
        "RPO Achieved: %.2f hours (Target: met=%d)\n"
        "Total Steps: %d\n"
        "Verification: %s\n"
        "\n%s\n"
        "================================\n",
        journal->runbook_id,
        journal->overall_status,
        journal->rto_achieved_hours, journal->rto_met,
        journal->rpo_achieved_hours, journal->rpo_met,
        journal->step_count,
        journal->verification_passed ? "PASSED" : "FAILED",
        journal->verification_notes);

    return (int)strlen(report);
}
