/**
 * example_disaster_recovery.c -- Full DR scenario with runbook execution.
 *
 * L6 Canonical Problem: SCADA server total loss disaster recovery.
 * Demonstrates BIA-backed DR planning, runbook execution,
 * backup restoration, and post-recovery validation.
 *
 * Scenario: A fire in the SCADA server room destroys primary servers.
 * DR plan is activated: failover to warm backup site in a different
 * building. This example runs through the entire DR process.
 *
 * L7 Industrial Applications: Power substation DR (NERC CIP-009),
 *   Nuclear plant I&C DR (NRC), Chemical plant DCS DR.
 * L8 Advanced Topics: Chaos engineering, automated recovery orchestration.
 */
#include "../include/ir_types.h"
#include "../include/dr_planning.h"
#include "../include/dr_execution.h"
#include "../include/ir_communication.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>

int main(void) {
    printf("=============================================\n");
    printf("DISASTER RECOVERY SCENARIO ? SCADA ROOM FIRE\n");
    printf("=============================================\n\n");

    /* --- BIA: Identify Critical Systems --- */
    printf("--- BUSINESS IMPACT ANALYSIS ---\n");

    BiaAsset assets[4] = {0};

    /* SCADA Primary */
    strcpy(assets[0].asset_id, "SCADA-PRIMARY");
    strcpy(assets[0].asset_name, "Primary SCADA Server");
    assets[0].criticality_rank = 1;
    assets[0].safety_impact = 0.9;
    assets[0].financial_impact = 100000.0;  /* $100k/hr downtime */
    assets[0].recovery_metrics.rto_hours = 2.0;
    assets[0].recovery_metrics.rpo_hours = 0.5;

    /* Historian */
    strcpy(assets[1].asset_id, "HISTORIAN-DB");
    strcpy(assets[1].asset_name, "Process Historian Database");
    assets[1].criticality_rank = 2;
    assets[1].safety_impact = 0.3;
    assets[1].financial_impact = 20000.0;
    assets[1].recovery_metrics.rto_hours = 8.0;
    assets[1].recovery_metrics.rpo_hours = 4.0;

    /* Engineering Workstation */
    strcpy(assets[2].asset_id, "ENG-WS-PRIMARY");
    strcpy(assets[2].asset_name, "Primary Engineering Workstation");
    assets[2].criticality_rank = 3;
    assets[2].safety_impact = 0.4;
    assets[2].financial_impact = 5000.0;
    assets[2].recovery_metrics.rto_hours = 24.0;
    assets[2].recovery_metrics.rpo_hours = 12.0;

    /* Operator HMI */
    strcpy(assets[3].asset_id, "HMI-STATION-01");
    strcpy(assets[3].asset_name, "Operator HMI Station 01");
    assets[3].criticality_rank = 3;
    assets[3].safety_impact = 0.5;
    assets[3].financial_impact = 3000.0;
    assets[3].recovery_metrics.rto_hours = 8.0;
    assets[3].recovery_metrics.rpo_hours = 4.0;

    BiaResult bia;
    dr_bia_analyze(assets, 4, &bia);
    printf("Assets analyzed: %d\n", bia.asset_count);
    printf("Critical assets: %d\n", bia.critical_asset_count);
    printf("Facility risk score: %.2f\n", bia.facility_risk_score);
    printf("Worst-case downtime cost: $%.0f/hour\n", bia.worst_case_downtime_cost);
    printf("Recommended RTO: %.1f hours\n", bia.recommended_rto_hours);
    printf("Recommended RPO: %.1f hours\n", bia.recommended_rpo_hours);
    printf("Minimum DR tier: %s\n\n", dr_tier_name(bia.minimum_tier));

    /* --- Rank assets by risk for recovery priority --- */
    printf("--- RECOVERY PRIORITY (Risk-Ranked) ---\n");
    int rankings[4];
    dr_bia_rank_by_risk(assets, 4, rankings);
    for (int i = 0; i < 4; i++) {
        printf("  Priority %d: %s (risk: %.2f)\n",
            i + 1, assets[rankings[i]].asset_name,
            bia_composite_risk_score(&assets[rankings[i]]));
    }
    printf("\n");

    /* --- DR Strategy Selection --- */
    printf("--- DR STRATEGY SELECTION ---\n");

    DrStrategyAlternative strategies[3] = {0};
    strcpy(strategies[0].strategy_name, "Tier 2 ? Hot Replication to Offsite DC");
    strategies[0].tier = DR_TIER_2_HOT_REPLICATION;
    strategies[0].initial_cost_usd = 250000.0;
    strategies[0].annual_cost_usd = 75000.0;
    strategies[0].expected_rto_hours = 1.5;
    strategies[0].expected_rpo_hours = 0.5;
    strategies[0].annual_loss_expectancy = 150000.0;
    strategies[0].meets_requirements = 1;

    strcpy(strategies[1].strategy_name, "Tier 1 ? Warm Backup Site (Same City)");
    strategies[1].tier = DR_TIER_1_WARM_BACKUP;
    strategies[1].initial_cost_usd = 100000.0;
    strategies[1].annual_cost_usd = 30000.0;
    strategies[1].expected_rto_hours = 4.0;
    strategies[1].expected_rpo_hours = 8.0;
    strategies[1].annual_loss_expectancy = 150000.0;
    strategies[1].meets_requirements = 0;

    strcpy(strategies[2].strategy_name, "Tier 3 ? Active/Active Across Two Sites");
    strategies[2].tier = DR_TIER_3_ACTIVE_ACTIVE;
    strategies[2].initial_cost_usd = 500000.0;
    strategies[2].annual_cost_usd = 150000.0;
    strategies[2].expected_rto_hours = 0.1;
    strategies[2].expected_rpo_hours = 0.0167;
    strategies[2].annual_loss_expectancy = 50000.0;
    strategies[2].meets_requirements = 1;

    int best_idx;
    dr_evaluate_strategies(strategies, 3, bia.recommended_rto_hours,
        bia.recommended_rpo_hours, &best_idx);
    printf("Selected: %s (meets RTO/RPO: %s)\n",
        strategies[best_idx].strategy_name,
        strategies[best_idx].meets_requirements ? "YES" : "NO");
    printf("  RTO: %.1fh (required: %.1fh)\n",
        strategies[best_idx].expected_rto_hours, bia.recommended_rto_hours);
    printf("  RPO: %.2fh (required: %.1fh)\n\n",
        strategies[best_idx].expected_rpo_hours, bia.recommended_rpo_hours);

    /* --- Runbook Construction --- */
    printf("--- DR RUNBOOK EXECUTION ---\n");

    DrRunbookStep steps[6] = {0};
    steps[0].step_number = 1;
    strcpy(steps[0].action, "Declare disaster and activate Emergency Operations Center");
    strcpy(steps[0].responsible_role, "Plant Manager");
    steps[0].expected_duration_m = 15.0;
    strcpy(steps[0].success_criteria, "EOC activated, all team leads notified");

    steps[1].step_number = 2;
    strcpy(steps[1].action, "Initiate failover to DR site (activate DR SCADA server)");
    strcpy(steps[1].responsible_role, "OT Infrastructure Lead");
    steps[1].expected_duration_m = 30.0;
    steps[1].is_automated = 1;
    strcpy(steps[1].automation_script, "/scripts/dr_failover_scada.sh");

    steps[2].step_number = 3;
    strcpy(steps[2].action, "Restore historian database from latest verified backup");
    strcpy(steps[2].responsible_role, "Data Management Lead");
    steps[2].expected_duration_m = 45.0;
    strcpy(steps[2].success_criteria, "Historian online, last 1h data recovered");

    steps[3].step_number = 4;
    strcpy(steps[3].action, "Verify PLC connectivity from DR SCADA (Modbus/OPC UA)");
    strcpy(steps[3].responsible_role, "OT Network Engineer");
    steps[3].expected_duration_m = 20.0;
    steps[3].is_verification = 1;
    strcpy(steps[3].success_criteria, "All 24 PLCs reachable, read/write verified");

    steps[4].step_number = 5;
    strcpy(steps[4].action, "Restore operator HMI sessions and alarm configuration");
    strcpy(steps[4].responsible_role, "HMI/SCADA Engineer");
    steps[4].expected_duration_m = 25.0;

    steps[5].step_number = 6;
    strcpy(steps[5].action, "Full system validation: end-to-end process control test");
    strcpy(steps[5].responsible_role, "Operations Lead");
    steps[5].expected_duration_m = 30.0;
    steps[5].is_verification = 1;
    strcpy(steps[5].success_criteria,
        "All control loops operational, process returned to safe state");

    DrRunbook runbook = {0};
    strcpy(runbook.runbook_id, "DR-SCADA-FIRE-001");
    strcpy(runbook.scenario, "SCADA Server Room Fire ? Total Loss");
    strcpy(runbook.system, "Water Treatment SCADA System");
    runbook.tier = DR_TIER_2_HOT_REPLICATION;
    runbook.steps = steps;
    runbook.step_count = 6;
    runbook.total_rto_hours = 2.0;
    runbook.total_rpo_hours = 0.5;

    /* Estimate RTO */
    double est_rto = dr_runbook_estimate_rto(&runbook);
    printf("Runbook: %s\n", runbook.runbook_id);
    printf("Steps: %d\n", runbook.step_count);
    printf("Estimated RTO: %.1f hours\n", est_rto);
    printf("Target RTO: %.1f hours\n\n", runbook.total_rto_hours);

    /* Execute runbook (simulated) */
    RecoveryJournal journal;
    int execute_rc = dr_runbook_execute(&runbook, &journal);
    printf("Execution result: %s\n",
        execute_rc == 0 ? "SUCCESS" : "RECOVERY COMPLETE WITH NOTES");
    printf("RTO achieved: %.1f hours (target: %.1fh) -- %s\n",
        journal.rto_achieved_hours, runbook.total_rto_hours,
        journal.rto_met ? "MET" : "NOT MET");

    /* Post-Recovery Validation */
    printf("\n--- POST-RECOVERY VALIDATION ---\n");
    char validation_report[1024];
    int all_passed = 0;

    ServiceNode services[4] = {0};
    strcpy(services[0].service_name, "SCADA Server"); services[0].is_recovered = 1; services[0].is_critical = 1;
    strcpy(services[1].service_name, "Historian DB");  services[1].is_recovered = 1; services[1].is_critical = 0;
    strcpy(services[2].service_name, "Operator HMI");  services[2].is_recovered = 1; services[2].is_critical = 0;
    strcpy(services[3].service_name, "Alarm System");  services[3].is_recovered = 1; services[3].is_critical = 1;

    dr_validate_recovery(services, 4, 0.7, &all_passed, validation_report, sizeof(validation_report));
    printf("%s\n", validation_report);

    /* Verification report */
    char verify_report[1024];
    dr_generate_validation_report(&journal, NULL, verify_report, sizeof(verify_report));
    printf("%s\n", verify_report);

    printf("=============================================\n");
    printf("DISASTER RECOVERY SCENARIO COMPLETE\n");
    printf("=============================================\n");

    return 0;
}
