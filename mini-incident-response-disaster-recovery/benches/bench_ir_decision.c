/**
 * benches/bench_ir_decision.c -- Performance benchmarks for IR/DR decision functions.
 *
 * Benchmarks the core algorithmic functions under load to ensure
 * they meet real-time ICS performance requirements.
 *
 * Key performance targets:
 *   - Escalation decision: < 1 ?s (must run on every SIEM alert)
 *   - Phase transition validation: < 10 ?s
 *   - Containment strategy ranking: < 100 ?s (6 strategies)
 *   - Bayesian change-point update: < 50 ?s (per observation)
 *   - Trust score assessment: < 10 ?s (per access request)
 *   - Audit chain append: < 100 ?s (per IR action)
 */

#include "../include/ir_types.h"
#include "../include/ir_lifecycle.h"
#include "../include/ir_anomaly_detection.h"
#include "../include/ir_zero_trust.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

static double bench_iterations = 100000;
static double ns_per_iter;

static double now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

#define BENCH(name, code) do { \
    double t0 = now_ns(); \
    for (int _i = 0; _i < (int)bench_iterations; _i++) { code; } \
    double t1 = now_ns(); \
    ns_per_iter = (t1 - t0) / bench_iterations; \
    printf("  %-45s %8.1f ns/op  %s\n", name, ns_per_iter, \
        ns_per_iter < 1000 ? "?" : ns_per_iter < 10000 ? "?" : "?"); \
} while(0)

int main(void) {
    printf("\n");
    printf("??????????????????????????????????????????????????????????\n");
    printf("  IR/DR DECISION FUNCTION PERFORMANCE BENCHMARKS\n");
    printf("  Iterations per test: %.0f\n", bench_iterations);
    printf("??????????????????????????????????????????????????????????\n\n");

    /* Setup test data */
    IncidentRecord ir = {0};
    strcpy(ir.incident_id, "IR-BENCH-0001");
    ir.category = IR_CAT_MALWARE_RANSOMWARE;
    ir.initial_severity = IR_SEVERITY_CRITICAL;
    ir.current_severity = IR_SEVERITY_CRITICAL;
    ir.phase = IR_PHASE_DETECTION_ANALYSIS;
    ir.detection_time = 1719100800;
    strcpy(ir.affected_system, "SCADA-Primary");
    ir.affected_asset_count = 5;
    ir.is_critical_infrastructure = 1;

    PhaseTransitionResult result;
    PhaseTimingThresholds thresholds;
    PhaseStatus status;
    char buf[256];

    printf("?? IR Lifecycle Benchmarks ??\n");
    BENCH("Severity notification deadline",
        ir_severity_notification_deadline(IR_SEVERITY_CRITICAL));

    BENCH("Phase transition validation",
        ir_lifecycle_is_transition_valid(IR_PHASE_DETECTION_ANALYSIS,
            IR_PHASE_CONTAINMENT, &result));

    BENCH("Default phase thresholds",
        ir_lifecycle_default_thresholds(IR_SEVERITY_CRITICAL, &thresholds));

    BENCH("Escalation recommendation",
        { status.current_phase = IR_PHASE_CONTAINMENT;
          status.elapsed_hours = ir_severity_notification_deadline(IR_SEVERITY_CRITICAL) + 0.5;
          status.is_overdue = 1;
          (void)ir_lifecycle_recommend_escalation(&status, &thresholds); });

    BENCH("Reporting obligations",
        ir_lifecycle_reporting_obligations(&ir, buf, sizeof(buf)));

    BENCH("Incident record validation",
        ir_validate_incident_record(&ir));

    BENCH("BIA composite risk score",
        { BiaAsset a = {0}; a.safety_impact = 0.8;
          bia_composite_risk_score(&a); });

    BENCH("DR tier for targets",
        dr_tier_for_targets(2.0, 0.5));

    printf("\n?? Anomaly Detection Benchmarks ??\n");
    BayesianChangePoint bcp;
    ir_bayesian_changepoint_init(&bcp, 0.01, 100.0, 0.1, 0.3);
    EwmaDetector ewma;
    ir_ewma_init(&ewma, 0.1, 2.7, 100.0, 5.0);

    BENCH("Bayesian change-point update",
        ir_bayesian_changepoint_update(&bcp, 105.0));

    BENCH("EWMA update",
        ir_ewma_update(&ewma, 105.0));

    BENCH("EWMA baseline adaptation",
        ir_ewma_adapt_baseline(&ewma, 105.0, 0.05));

    printf("\n?? Zero-Trust Benchmarks ??\n");
    ZeroTrustScore score = {0};
    score.identity_trust = 80.0;
    score.device_trust = 75.0;
    score.behavioral_trust = 70.0;
    score.contextual_trust = 85.0;

    ZeroTrustIrSession zt_session;
    ir_zta_session_init(&zt_session, ZTA_ADVANCED);

    BENCH("Trust score assessment",
        ir_zta_assess_trust(&score));

    BENCH("Audit chain append",
        ir_zta_append_audit_entry(&zt_session, "bench-user",
            "Benchmark action: containment verification", 1719100900));

    BENCH("Audit chain verify (3 entries)",
        { zt_session.audit_chain_length = 3;
          ir_zta_verify_audit_chain(&zt_session); });

    BENCH("ZTA maturity index compute",
        { zt_session.trust_score_count = 5;
          ir_zta_compute_maturity_index(&zt_session); });

    ir_zta_session_free(&zt_session);

    printf("\n??????????????????????????????????????????????????????????\n");
    printf("  All benchmarks complete. Target: < 100 ?s for real-time IR.\n");
    printf("  ? = meets target   ? = borderline   ? = exceeds target\n");
    printf("??????????????????????????????????????????????????????????\n");

    return 0;
}
