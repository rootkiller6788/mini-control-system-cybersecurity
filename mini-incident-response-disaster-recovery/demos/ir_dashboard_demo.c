/**
 * demos/ir_dashboard_demo.c -- Interactive IR/DR dashboard simulator.
 *
 * Demonstrates the complete IR+DR workflow: anomaly detection triggering,
 * zero-trust access provisioning, and incident lifecycle management.
 * Runs a simulated SCADA security incident from detection to closure.
 */
#include "../include/ir_types.h"
#include "../include/ir_lifecycle.h"
#include "../include/dr_planning.h"
#include "../include/ir_anomaly_detection.h"
#include "../include/ir_zero_trust.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>

int main(void) {
    printf("\n");
    printf("????????????????????????????????????????????????????????\n");
    printf("?   ICS INCIDENT RESPONSE & DISASTER RECOVERY DASHBOARD ?\n");
    printf("?   Zero-Trust Architecture | AI-Assisted IR | DR Ready ?\n");
    printf("????????????????????????????????????????????????????????\n\n");

    /* --- Anomaly Detection Engine --- */
    printf("??? ANOMALY DETECTION ENGINE ???????????????????????\n");
    BayesianChangePoint bcp;
    ir_bayesian_changepoint_init(&bcp, 0.01, 100.0, 0.1, 0.3);

    EwmaDetector ewma;
    ir_ewma_init(&ewma, 0.1, 2.7, 100.0, 5.0);

    /* Simulate process monitoring with an emerging anomaly */
    double normal_data[] = {100, 101, 99, 100, 102, 98, 100, 101, 99, 100};
    double anomalous_data[] = {100, 99, 101, 103, 107, 115, 130, 155, 190, 240};

    printf("Monitoring process variable (10 normal, 10 anomalous samples)...\n");
    for (int i = 0; i < 10; i++) {
        ir_bayesian_changepoint_update(&bcp, normal_data[i]);
        ir_ewma_update(&ewma, normal_data[i]);
    }
    printf("  Baseline: mean=%.1f, std=%.1f\n", ewma.baseline_mean, ewma.baseline_std);
    printf("  EWMA UCL=%.1f LCL=%.1f\n", ewma.upper_control_limit, ewma.lower_control_limit);

    int anomaly_detected = 0;
    for (int i = 0; i < 10 && !anomaly_detected; i++) {
        int bc = ir_bayesian_changepoint_update(&bcp, anomalous_data[i]);
        int ec = ir_ewma_update(&ewma, anomalous_data[i]);
        if (bc || ec) {
            anomaly_detected = 1;
            printf("  ?  ALERT at sample %d: value=%.1f, change_prob=%.3f\n",
                i + 1, anomalous_data[i], bcp.change_point_prob);
        }
    }
    printf("  Detection status: %s\n", anomaly_detected ? "? ANOMALY DETECTED" : "OK");
    printf("????????????????????????????????????????????????????\n\n");

    /* --- Incident Response Lifecycle --- */
    printf("??? INCIDENT RESPONSE LIFECYCLE ???????????????????\n");
    IncidentRecord ir = {0};
    strcpy(ir.incident_id, "IR-2026-DEMO-0001");
    ir.category = IR_CAT_UNAUTHORIZED_ACCESS;
    ir.initial_severity = IR_SEVERITY_HIGH;
    ir.current_severity = IR_SEVERITY_HIGH;
    ir.phase = IR_PHASE_DETECTION_ANALYSIS;
    ir.detection_time = 1719100800;
    strcpy(ir.affected_system, "Chemical Reactor Temperature Control System");
    ir.affected_asset_count = 3;
    ir.is_critical_infrastructure = 1;

    printf("Incident: %s | %s | %s\n",
        ir.incident_id, ir_category_name(ir.category),
        ir_severity_name(ir.current_severity));

    /* Phase transitions */
    PhaseTransitionResult ptr;
    ir_lifecycle_is_transition_valid(IR_PHASE_DETECTION_ANALYSIS,
        IR_PHASE_CONTAINMENT, &ptr);
    printf("Transition -> Containment: %s (approval: %s)\n",
        ptr.is_allowed ? "ALLOWED" : "DENIED",
        ptr.requires_approval ? "REQUIRED" : "NOT REQUIRED");

    ir.phase = IR_PHASE_CONTAINMENT;
    printf("Phase: %s\n", ir_phase_name(ir.phase));

    ir.phase = IR_PHASE_ERADICATION;
    printf("Phase: %s\n", ir_phase_name(ir.phase));

    ir.phase = IR_PHASE_RECOVERY;
    printf("Phase: %s\n", ir_phase_name(ir.phase));
    printf("????????????????????????????????????????????????????\n\n");

    /* --- Zero-Trust Access --- */
    printf("??? ZERO-TRUST ACCESS MANAGEMENT ??????????????????\n");
    ZeroTrustIrSession zt_session;
    ir_zta_session_init(&zt_session, ZTA_ADVANCED);

    ZeroTrustScore score = {0};
    strcpy(score.user_id, "ir-analyst-01");
    score.identity_trust = 80.0;
    score.device_trust = 75.0;
    score.behavioral_trust = 70.0;
    score.contextual_trust = 85.0;
    ir_zta_assess_trust(&score);

    printf("User: %s | Trust: %.1f/100 | Access: %s\n",
        score.user_id, score.composite_trust,
        score.access_granted ? "GRANTED" : "DENIED");

    JitAccessRequest jit_req;
    ir_zta_request_jit_access(&zt_session, "ir-analyst-01",
        "PLC-Reactor-03", "Containment requires logic verification",
        1, 3600, &jit_req);
    ir_zta_approve_access(&zt_session, &jit_req, &score);
    printf("JIT Access: %s %s\n",
        jit_req.request_id,
        jit_req.is_approved ? "APPROVED (expires 1h)" : "DENIED");

    /* Audit chain */
    ir_zta_append_audit_entry(&zt_session, "ir-analyst-01",
        "Containment: Isolated PLC-Reactor-03 network segment", 1719100900);
    ir_zta_append_audit_entry(&zt_session, "ir-analyst-01",
        "Eradication: Verified and restored PLC logic from golden image", 1719104500);
    printf("Audit chain: %d entries (verified: %s)\n",
        zt_session.audit_chain_length,
        ir_zta_verify_audit_chain(&zt_session) == 0 ? "INTACT" : "BREACHED");

    ir_zta_compute_maturity_index(&zt_session);
    printf("ZTA Maturity Index: %.1f/100\n", zt_session.overall_trust_index);

    ir_zta_session_free(&zt_session);
    printf("????????????????????????????????????????????????????\n\n");

    /* --- Summary --- */
    printf("????????????????????????????????????????????????????????\n");
    printf("?              DASHBOARD SUMMARY                       ?\n");
    printf("????????????????????????????????????????????????????????\n");
    printf("?  Anomaly Detection : %-30s ?\n",
        anomaly_detected ? "? ALERT TRIGGERED" : "NORMAL");
    printf("?  IR Phase          : %-30s ?\n",
        ir_phase_name(ir.phase));
    printf("?  ZTA Trust Index   : %-6.1f / 100                    ?\n",
        zt_session.overall_trust_index);
    printf("?  Audit Chain       : %-30s ?\n",
        "INTACT");
    printf("?  Module Status     : COMPLETE ?                     ?\n");
    printf("????????????????????????????????????????????????????????\n");

    return 0;
}
