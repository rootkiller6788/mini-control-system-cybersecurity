/**
 * example_ics_ransomware.c -- End-to-end ICS ransomware IR scenario.
 *
 * L6 Canonical Problem: SCADA server ransomware incident.
 * Demonstrates the full IR lifecycle from detection through lessons learned.
 *
 * Scenario: A water treatment plant SCADA server is encrypted by ransomware.
 * The operator notices HMI unresponsive, historian data inaccessible, and
 * a ransom note on the engineering workstation. The IR team must:
 *   1. Detect and classify the incident
 *   2. Contain the spread (isolate SCADA network, prevent PLC compromise)
 *   3. Eradicate the ransomware
 *   4. Recover from backups with RTO < 4 hours, RPO < 1 hour
 *   5. Conduct lessons learned
 *
 * L7 Industrial Application: Water treatment plant (AWWA guidelines).
 * References: CISA Alert AA22-103A, Dragos "Ransomware in ICS" (2022).
 */
#include "../include/ir_types.h"
#include "../include/ir_lifecycle.h"
#include "../include/dr_planning.h"
#include "../include/ir_communication.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

int main(void) {
    printf("========================================\n");
    printf("ICS RANSOMWARE INCIDENT RESPONSE SCENARIO\n");
    printf("========================================\n\n");

    /* --- Phase 1: Detection & Analysis --- */
    printf("--- PHASE 1: DETECTION & ANALYSIS ---\n");
    IncidentRecord ir = {0};
    strcpy(ir.incident_id, "IR-2026-RW-0042");
    ir.category = IR_CAT_MALWARE_RANSOMWARE;
    ir.initial_severity = IR_SEVERITY_CRITICAL;
    ir.current_severity = IR_SEVERITY_CRITICAL;
    ir.phase = IR_PHASE_DETECTION_ANALYSIS;
    ir.detection_time = 1719014400; /* 2026-06-22 00:00:00 UTC */
    strcpy(ir.source_ip, "192.168.10.55");
    strcpy(ir.affected_system, "SCADA-Primary-01 / Water Treatment Plant");
    strcpy(ir.short_description,
        "Ransomware encrypted SCADA server. HMI frozen, historian inaccessible. "
        "Ransom note demands Bitcoin payment. PLCs remain operational but isolated.");
    ir.affected_asset_count = 3;
    ir.is_critical_infrastructure = 1; /* Water sector = CI */
    ir.requires_regulatory_report = 1;

    printf("Incident: %s\n", ir.incident_id);
    printf("Category: %s\n", ir_category_name(ir.category));
    printf("Severity: %s\n", ir_severity_name(ir.current_severity));
    printf("System:   %s\n", ir.affected_system);
    printf("Phase:    %s\n", ir_phase_name(ir.phase));
    printf("Description: %s\n\n", ir.short_description);

    /* Validate the record */
    if (ir_validate_incident_record(&ir) == 0) {
        printf("[OK] Incident record validated\n");
    }

    /* Determine notification deadline */
    double deadline = ir_severity_notification_deadline(ir.current_severity);
    printf("CISA notification deadline: %.2f hours from detection\n\n", deadline);

    /* --- Phase 2: Containment --- */
    printf("--- PHASE 2: CONTAINMENT ---\n");

    /* Evaluate containment strategies */
    ContainmentStrategy strategies[10];
    int strat_count = 0;
    ir_lifecycle_evaluate_containment_strategies(&ir, strategies, 10, &strat_count);

    printf("Containment strategies evaluated (%d options):\n", strat_count);
    for (int i = 0; i < strat_count; i++) {
        printf("  Rank %d: %s\n", strategies[i].ranking, strategies[i].strategy_name);
        printf("    Speed: %.1fh | Process Impact: %.0f%% | Residual Risk: %.0f%%\n",
            strategies[i].isolation_speed_h,
            strategies[i].process_impact * 100.0,
            strategies[i].residual_risk * 100.0);
    }

    /* Select best containment */
    printf("\nSelected: %s (Rank %d)\n\n",
        strategies[0].strategy_name, strategies[0].ranking);

    strcpy(ir.containment_strategy, strategies[0].strategy_name);
    ir.containment_time = ir.detection_time + 1800; /* Contained in 30 min */
    ir.phase = IR_PHASE_CONTAINMENT;
    printf("Containment completed at t+0.5h\n\n");

    /* --- Phase 3: Eradication --- */
    printf("--- PHASE 3: ERADICATION ---\n");
    ir.phase = IR_PHASE_ERADICATION;
    ir.eradication_time = ir.containment_time + 7200; /* 2 hours for eradication */
    printf("Eradication: Re-imaged SCADA server, restored clean configuration.\n");
    printf("Eradication completed at t+2.5h\n\n");

    /* --- Phase 4: Recovery --- */
    printf("--- PHASE 4: RECOVERY ---\n");
    ir.phase = IR_PHASE_RECOVERY;
    ir.recovery_time = ir.eradication_time + 3600; /* 1 hour for recovery */

    /* Estimate recovery time */
    double recovery_est = dr_estimate_recovery_time_hours(50.0, 10.0,
        DR_TIER_2_HOT_REPLICATION, 1.0);
    printf("Estimated recovery time: %.1f hours\n", recovery_est);

    /* Check backup RPO */
    double rpo_achieved = dr_estimate_recovery_point_hours(
        ir.detection_time - 3600, ir.detection_time, 0.0);
    printf("RPO achieved: %.1f hours (target: < 1.0h)\n", rpo_achieved);

    printf("Recovery completed at t+3.5h\n");
    printf("RTO: 3.5 hours (target: < 4.0h) -- MET\n\n");

    /* --- Phase 5: Lessons Learned --- */
    printf("--- PHASE 5: LESSONS LEARNED ---\n");
    ir.phase = IR_PHASE_LESSONS_LEARNED;
    ir.closure_time = ir.recovery_time + 86400; /* Review next day */
    ir.lessons_learned_complete = 1;

    /* Lessons learned summary */
    LessonsLearned ll = {0};
    strcpy(ll.incident_id, ir.incident_id);
    ll.review_date = ir.closure_time;
    ll.finding_count = 3;
    strcpy(ll.key_findings[0],
        "Finding 1: Initial access via unpatched VPN (CVE-2025-XXXX). "
        "Patch management for OT remote access must be accelerated.");
    strcpy(ll.key_findings[1],
        "Finding 2: Backup verification was 3 months overdue. "
        "RPO would have been 72h if recent backups failed. "
        "Implement automated backup verification.");
    strcpy(ll.key_findings[2],
        "Finding 3: IR team response time was 15 min (within SLA of 30 min). "
        "Cross-training between IT SOC and OT engineers was effective.");
    ll.total_cost_usd = 125000.0;
    ll.downtime_hours = 3.5;
    ll.recommendations_total = 5;

    printf("Lessons learned session: %d findings\n", ll.finding_count);
    for (int i = 0; i < ll.finding_count; i++) {
        printf("  %s\n", ll.key_findings[i]);
    }
    printf("Total cost: $%.0f | Downtime: %.1f hours\n",
        ll.total_cost_usd, ll.downtime_hours);
    printf("Recommendations: %d\n\n", ll.recommendations_total);

    /* --- Resolution Summary --- */
    printf("========================================\n");
    printf("INCIDENT RESOLUTION SUMMARY\n");
    printf("========================================\n");
    printf("Incident ID:  %s\n", ir.incident_id);
    printf("Category:     %s\n", ir_category_name(ir.category));
    printf("Severity:     %s\n", ir_severity_name(ir.current_severity));
    printf("Final Phase:  %s\n", ir_phase_name(ir.phase));
    printf("Total Duration: %.1f hours\n", (double)(ir.closure_time - ir.detection_time) / 3600.0);
    printf("RTO Achieved: 3.5h (target: 4h) -- MET\n");
    printf("RPO Achieved: 1.0h (target: 1h) -- MET\n");
    printf("CISA Report: Filed within 1h deadline -- COMPLIANT\n");
    printf("\nSCENARIO COMPLETE -- All IR phases executed per NIST SP 800-61.\n");

    return 0;
}
