/** test_dr_planning.c -- Unit tests for DR planning functions */
#include "../include/ir_types.h"
#include "../include/dr_planning.h"
#include <stdio.h>
#include <assert.h>
#include <string.h>
#include <math.h>

static int test_count = 0, pass_count = 0;
#define TEST(name) do { test_count++; printf("  %s... ", name); } while(0)
#define PASS() do { pass_count++; printf("PASS\n"); } while(0)
#define FAIL(msg) do { printf("FAIL: %s\n", msg); } while(0)

static void test_bia_analyze(void) {
    TEST("BIA analysis");
    BiaAsset assets[3] = {0};
    strcpy(assets[0].asset_id, "SCADA-001");
    assets[0].criticality_rank = 1;
    assets[0].safety_impact = 0.9;
    assets[0].financial_impact = 50000.0;
    assets[0].recovery_metrics.rto_hours = 1.0;
    assets[0].recovery_metrics.rpo_hours = 0.5;

    strcpy(assets[1].asset_id, "HMI-002");
    assets[1].criticality_rank = 2;
    assets[1].safety_impact = 0.5;
    assets[1].financial_impact = 20000.0;
    assets[1].recovery_metrics.rto_hours = 4.0;
    assets[1].recovery_metrics.rpo_hours = 2.0;

    strcpy(assets[2].asset_id, "HIST-003");
    assets[2].criticality_rank = 4;
    assets[2].safety_impact = 0.1;
    assets[2].financial_impact = 5000.0;
    assets[2].recovery_metrics.rto_hours = 24.0;
    assets[2].recovery_metrics.rpo_hours = 8.0;

    BiaResult result;
    int rc = dr_bia_analyze(assets, 3, &result);
    assert(rc == 0);
    assert(result.critical_asset_count == 2);
    assert(result.recommended_rto_hours == 1.0);
    assert(result.facility_risk_score > 0.0);
    PASS();
}

static void test_bia_rank_by_risk(void) {
    TEST("BIA risk ranking");
    BiaAsset assets[3] = {0};
    strcpy(assets[0].asset_id, "A"); assets[0].safety_impact = 0.9;
    strcpy(assets[1].asset_id, "B"); assets[1].safety_impact = 0.3;
    strcpy(assets[2].asset_id, "C"); assets[2].safety_impact = 0.6;

    int rankings[3];
    dr_bia_rank_by_risk(assets, 3, rankings);
    /* First ranked should be the highest safety impact */
    assert(rankings[0] == 0); /* Asset A (0.9 safety) */
    PASS();
}

static void test_downtime_cost(void) {
    TEST("Downtime cost calculation");
    double cost = dr_downtime_cost(10000.0, 2.0);
    assert(cost == 20000.0);

    /* Extended downtime should have penalty */
    double cost_48h = dr_downtime_cost(10000.0, 48.0);
    assert(cost_48h > 10000.0 * 48.0);
    PASS();
}

static void test_ale_calculation(void) {
    TEST("ALE calculation");
    double ale = dr_calculate_ale(500000.0, 5.0);
    assert(fabs(ale - 100000.0) < 1.0);
    PASS();
}

static void test_dr_strategies(void) {
    TEST("DR strategy evaluation");
    DrStrategyAlternative alts[2] = {0};
    strcpy(alts[0].strategy_name, "Hot Standby");
    alts[0].tier = DR_TIER_2_HOT_REPLICATION;
    alts[0].initial_cost_usd = 100000.0;
    alts[0].annual_cost_usd = 20000.0;
    alts[0].expected_rto_hours = 2.0;
    alts[0].expected_rpo_hours = 1.0;
    alts[0].annual_loss_expectancy = 50000.0;
    alts[0].meets_requirements = 1;

    strcpy(alts[1].strategy_name, "Cold Standby");
    alts[1].tier = DR_TIER_0_COLD_NO_DATA;
    alts[1].initial_cost_usd = 10000.0;
    alts[1].annual_cost_usd = 5000.0;
    alts[1].expected_rto_hours = 72.0;
    alts[1].expected_rpo_hours = 48.0;
    alts[1].annual_loss_expectancy = 50000.0;
    alts[1].meets_requirements = 0;

    int best = -1;
    dr_evaluate_strategies(alts, 2, 4.0, 2.0, &best);
    assert(best == 0); /* Hot standby meets requirements */
    PASS();
}

static void test_backup_schedule(void) {
    TEST("Backup schedule design");
    BiaAsset assets[2] = {0};
    strcpy(assets[0].asset_id, "SCADA"); assets[0].criticality_rank = 1;
    strcpy(assets[1].asset_id, "HMI");   assets[1].criticality_rank = 4;

    BackupSchedule schedule;
    int rc = dr_design_backup_schedule(assets, 2, 24.0, 100.0, &schedule);
    assert(rc == 0);
    assert(schedule.entry_count == 2);
    assert(schedule.entries[0].is_encrypted == 1);
    PASS();
}

static void test_recovery_time_estimate(void) {
    TEST("Recovery time estimation");
    double time = dr_estimate_recovery_time_hours(100.0, 1.0,
        DR_TIER_2_HOT_REPLICATION, 2.0);
    assert(time > 0.0);
    /* Hot replication should be faster than cold */
    double cold = dr_estimate_recovery_time_hours(100.0, 1.0,
        DR_TIER_0_COLD_NO_DATA, 2.0);
    assert(cold > time);
    PASS();
}

static void test_dr_test_evaluation(void) {
    TEST("DR test evaluation");
    double score = dr_evaluate_test_results(2.0, 1.0, 4.0, 2.0);
    assert(score == 1.0); /* Both within targets */

    double partial = dr_evaluate_test_results(6.0, 3.0, 4.0, 2.0);
    assert(partial > 0.0 && partial < 1.0);
    PASS();
}

static void test_test_interval(void) {
    TEST("DR test interval by tier");
    assert(dr_next_test_interval_days(DR_TIER_4_ZERO_DATA_LOSS) == 30);
    assert(dr_next_test_interval_days(DR_TIER_3_ACTIVE_ACTIVE) == 90);
    assert(dr_next_test_interval_days(DR_TIER_0_COLD_NO_DATA) == 365);
    PASS();
}

int main(void) {
    printf("=== DR Planning Tests ===\n");
    test_bia_analyze();
    test_bia_rank_by_risk();
    test_downtime_cost();
    test_ale_calculation();
    test_dr_strategies();
    test_backup_schedule();
    test_recovery_time_estimate();
    test_dr_test_evaluation();
    test_test_interval();
    printf("\n%d/%d tests passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
