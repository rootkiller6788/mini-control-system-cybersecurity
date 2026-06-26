/** test_ir_lifecycle.c -- Unit tests for IR lifecycle and types */
#include "../include/ir_types.h"
#include "../include/ir_lifecycle.h"
#include <stdio.h>
#include <assert.h>
#include <string.h>

static int test_count = 0, pass_count = 0;
#define TEST(name) do { test_count++; printf("  %s... ", name); } while(0)
#define PASS() do { pass_count++; printf("PASS\n"); } while(0)
#define FAIL(msg) do { printf("FAIL: %s\n", msg); } while(0)

static void test_enum_conversions(void) {
    TEST("Enum to string conversions");
    assert(strcmp(ir_severity_name(IR_SEVERITY_CRITICAL), "Critical") == 0);
    assert(strcmp(ir_category_name(IR_CAT_MALWARE_RANSOMWARE), "Malware/Ransomware") == 0);
    assert(strcmp(ir_phase_name(IR_PHASE_CONTAINMENT), "Containment") == 0);
    assert(strcmp(dr_tier_name(DR_TIER_2_HOT_REPLICATION), "Tier 2 - Hot Replication") == 0);
    assert(strcmp(escalation_level_name(ESCALATION_REGULATORY), "Regulatory") == 0);
    PASS();
}

static void test_notification_deadlines(void) {
    TEST("Notification deadlines by severity");
    assert(ir_severity_notification_deadline(IR_SEVERITY_CRITICAL) == 1.0);
    assert(ir_severity_notification_deadline(IR_SEVERITY_CATASTROPHIC) == 0.25);
    assert(ir_severity_notification_deadline(IR_SEVERITY_LOW) == 24.0);
    PASS();
}

static void test_playbook_mapping(void) {
    TEST("Playbook mapping by category");
    char playbook[48];
    int rc = ir_category_recommended_playbook(IR_CAT_MALWARE_RANSOMWARE, playbook, sizeof(playbook));
    assert(rc == 0);
    assert(strcmp(playbook, "PB-MAL-001") == 0);
    rc = ir_category_recommended_playbook(IR_CAT_DOS_ATTACK, playbook, sizeof(playbook));
    assert(rc == 0);
    assert(strcmp(playbook, "PB-DOS-001") == 0);
    PASS();
}

static void test_validate_incident(void) {
    TEST("Incident record validation");
    IncidentRecord ir = {0};
    strcpy(ir.incident_id, "IR-2026-0001");
    ir.category = IR_CAT_MALWARE_RANSOMWARE;
    ir.initial_severity = IR_SEVERITY_HIGH;
    ir.current_severity = IR_SEVERITY_HIGH;
    ir.phase = IR_PHASE_DETECTION_ANALYSIS;
    ir.detection_time = 1000;
    strcpy(ir.affected_system, "SCADA-Primary");
    assert(ir_validate_incident_record(&ir) == 0);

    /* Invalid: missing incident ID */
    IncidentRecord bad = ir;
    bad.incident_id[0] = '\0';
    assert(ir_validate_incident_record(&bad) != 0);
    PASS();
}

static void test_chain_of_custody(void) {
    TEST("Chain of custody validation");
    EvidenceItem ev = {0};
    strcpy(ev.evidence_id, "EVD-001");
    strcpy(ev.collector_name, "Alice");
    ev.collection_time = 1000;
    assert(ir_validate_chain_of_custody(&ev) == 0);

    /* Add a custody transfer */
    ev.custody_transfer_times[0] = 2000;
    strcpy(ev.custody_transfer_to[0], "Bob");
    ev.chain_of_custody_count = 1;
    assert(ir_validate_chain_of_custody(&ev) == 0);

    /* Invalid: transfer before collection */
    ev.custody_transfer_times[0] = 500;
    assert(ir_validate_chain_of_custody(&ev) != 0);
    PASS();
}

static void test_bia_risk_score(void) {
    TEST("BIA composite risk score");
    BiaAsset asset = {0};
    asset.safety_impact = 0.8;
    asset.environmental_impact = 0.3;
    asset.financial_impact = 500000.0;
    asset.regulatory_impact = 0.5;
    asset.reputational_impact = 0.4;
    double score = bia_composite_risk_score(&asset);
    assert(score > 0.0 && score <= 1.0);
    /* Safety-heavy asset should have high risk */
    assert(score > 0.3);
    PASS();
}

static void test_dr_tier_determination(void) {
    TEST("DR tier for RTO/RPO targets");
    assert(dr_tier_for_targets(0.01, 0.0) == DR_TIER_4_ZERO_DATA_LOSS);
    assert(dr_tier_for_targets(0.2, 0.01) == DR_TIER_3_ACTIVE_ACTIVE);
    assert(dr_tier_for_targets(3.0, 2.0) == DR_TIER_2_HOT_REPLICATION);
    assert(dr_tier_for_targets(24.0, 12.0) == DR_TIER_1_WARM_BACKUP);
    assert(dr_tier_for_targets(100.0, 50.0) == DR_TIER_0_COLD_NO_DATA);
    PASS();
}

static void test_phase_transitions(void) {
    TEST("Phase transition validation");
    PhaseTransitionResult result;
    /* Valid forward: preparation -> detection_analysis */
    int rc = ir_lifecycle_is_transition_valid(IR_PHASE_PREPARATION,
        IR_PHASE_DETECTION_ANALYSIS, &result);
    assert(rc == 0);
    assert(result.is_allowed == 1);

    /* Invalid: skip containment */
    rc = ir_lifecycle_is_transition_valid(IR_PHASE_DETECTION_ANALYSIS,
        IR_PHASE_ERADICATION, &result);
    assert(rc == 0);
    assert(result.is_allowed == 0);
    PASS();
}

static void test_containment_strategies(void) {
    TEST("Containment strategy evaluation");
    IncidentRecord ir = {0};
    strcpy(ir.incident_id, "IR-2026-01");
    ir.category = IR_CAT_MALWARE_RANSOMWARE;
    ir.affected_asset_count = 5;
    ContainmentStrategy strategies[10];
    int count = 0;
    int rc = ir_lifecycle_evaluate_containment_strategies(&ir, strategies, 10, &count);
    assert(rc == 0);
    assert(count > 0 && count <= 10);
    /* First strategy should be highest ranked (ranking = 1) */
    assert(strategies[0].ranking == 1);
    PASS();
}

static void test_default_thresholds(void) {
    TEST("Default phase timing thresholds");
    PhaseTimingThresholds t;
    ir_lifecycle_default_thresholds(IR_SEVERITY_CRITICAL, &t);
    assert(t.detection_analysis_max_h == 1.0);
    assert(t.containment_max_h == 2.0);
    assert(t.total_resolution_max_h == 96.0);

    ir_lifecycle_default_thresholds(IR_SEVERITY_LOW, &t);
    assert(t.detection_analysis_max_h == 24.0);
    assert(t.total_resolution_max_h == 720.0);
    PASS();
}

static void test_reporting_obligations(void) {
    TEST("Reporting obligations determination");
    IncidentRecord ir = {0};
    strcpy(ir.incident_id, "IR-CI-001");
    ir.category = IR_CAT_MALWARE_RANSOMWARE;
    ir.current_severity = IR_SEVERITY_HIGH;
    ir.is_critical_infrastructure = 1;
    ir.requires_regulatory_report = 1;

    char reqs[1024];
    int rc = ir_lifecycle_reporting_obligations(&ir, reqs, sizeof(reqs));
    assert(rc == 1);
    assert(strstr(reqs, "CISA") != NULL);
    PASS();
}

int main(void) {
    printf("=== IR Lifecycle & Types Tests ===\n");
    test_enum_conversions();
    test_notification_deadlines();
    test_playbook_mapping();
    test_validate_incident();
    test_chain_of_custody();
    test_bia_risk_score();
    test_dr_tier_determination();
    test_phase_transitions();
    test_containment_strategies();
    test_default_thresholds();
    test_reporting_obligations();
    printf("\n%d/%d tests passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
