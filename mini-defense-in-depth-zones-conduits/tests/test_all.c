/**
 * @file test_all.c
 * @brief Comprehensive test suite for IEC 62443 zones and conduits module
 *
 * Tests cover all core APIs with assert-based verification.
 * Each test validates a specific knowledge point from L1-L5.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <math.h>
#include "security_zone.h"
#include "security_conduit.h"
#include "risk_assessment.h"
#include "defense_depth.h"
#include "zone_conduit_model.h"
#include "ics_security_standard.h"

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) do { printf("  TEST: %s ... ", name); } while(0)
#define PASS() do { printf("PASS\n"); tests_passed++; } while(0)
#define FAIL(msg) do { printf("FAIL: %s\n", msg); tests_failed++; } while(0)
#define ASSERT_EQ(a, b, msg) do { if ((a) != (b)) { FAIL(msg); return; } } while(0)
#define ASSERT_TRUE(cond, msg) do { if (!(cond)) { FAIL(msg); return; } } while(0)
#define ASSERT_DOUBLE_EQ(a, b, eps, msg) do { if (fabs((a)-(b)) > (eps)) { FAIL(msg); return; } } while(0)

static void test_zone_create_destroy(void) {
    TEST("zone_create and zone_destroy");
    security_zone_t* z = zone_create("TestZone", ZONE_TYPE_CONTROL, 1);
    ASSERT_TRUE(z != NULL, "zone_create returned NULL");
    ASSERT_EQ(z->zone_id, 1, "zone_id not set");
    ASSERT_TRUE(strcmp(z->name, "TestZone") == 0, "name not set");
    ASSERT_EQ(z->type, ZONE_TYPE_CONTROL, "type not set");
    ASSERT_EQ(z->asset_count, 0, "asset_count not zero");
    zone_destroy(&z);
    ASSERT_TRUE(z == NULL, "zone_destroy did not null pointer");
    PASS();
}

static void test_sl_vector_operations(void) {
    TEST("SL vector set and gap computation");
    security_zone_t* z = zone_create("SLTest", ZONE_TYPE_CONTROL, 2);
    ASSERT_TRUE(z != NULL, "create failed");
    zone_set_sl_target(z, FR_IAC, SL_3);
    zone_set_sl_target(z, FR_UC, SL_2);
    zone_set_sl_achieved(z, FR_IAC, SL_2);
    zone_set_sl_achieved(z, FR_UC, SL_2);
    ASSERT_EQ(z->sl_target.levels[FR_IAC], 3, "SL-T IAC not set");
    ASSERT_EQ(z->sl_achieved.levels[FR_IAC], 2, "SL-A IAC not set");
    int8_t gap[IEC62443_NUM_FR];
    zone_compute_sl_gap(z, gap);
    ASSERT_EQ(gap[FR_IAC], 1, "gap should be 1 (target=3, achieved=2)");
    ASSERT_EQ(gap[FR_UC], 0, "gap should be 0 (target=2, achieved=2)");
    zone_destroy(&z);
    PASS();
}

static void test_zone_compliance(void) {
    TEST("zone_is_compliant");
    security_zone_t* z = zone_create("ComplianceTest", ZONE_TYPE_CONTROL, 3);
    for (int i = 0; i < IEC62443_NUM_FR; i++) {
        zone_set_sl_target(z, (foundational_requirement_t)i, SL_2);
        zone_set_sl_achieved(z, (foundational_requirement_t)i, SL_2);
    }
    ASSERT_TRUE(zone_is_compliant(z), "should be compliant");
    zone_set_sl_achieved(z, FR_IAC, SL_1);
    ASSERT_TRUE(!zone_is_compliant(z), "should not be compliant");
    zone_destroy(&z);
    PASS();
}

static void test_zone_achievability(void) {
    TEST("zone_sl_achievable");
    security_zone_t* z = zone_create("AchievableTest", ZONE_TYPE_CONTROL, 4);
    zone_set_sl_capability(z, FR_IAC, SL_3);
    zone_set_sl_target(z, FR_IAC, SL_2);
    ASSERT_TRUE(zone_sl_achievable(z), "SL-C=3, SL-T=2 should be achievable");
    zone_set_sl_target(z, FR_IAC, SL_4);
    ASSERT_TRUE(!zone_sl_achievable(z), "SL-C=3, SL-T=4 should not be achievable");
    zone_destroy(&z);
    PASS();
}

static void test_asset_management(void) {
    TEST("zone_add_asset and zone_remove_asset");
    security_zone_t* z = zone_create("AssetZone", ZONE_TYPE_FIELD, 5);
    asset_t* a1 = (asset_t*)calloc(1, sizeof(asset_t));
    a1->asset_id = 100;
    strncpy(a1->name, "Temperature Sensor T-101", ASSET_NAME_MAX);
    a1->criticality = CRITICALITY_HIGH;
    a1->sl_capability.levels[FR_IAC] = SL_1;
    a1->sl_capability.levels[FR_UC] = SL_2;
    asset_t* a2 = (asset_t*)calloc(1, sizeof(asset_t));
    a2->asset_id = 101;
    strncpy(a2->name, "Pressure Transmitter P-202", ASSET_NAME_MAX);
    a2->criticality = CRITICALITY_MEDIUM;
    a2->sl_capability.levels[FR_IAC] = SL_2;
    a2->sl_capability.levels[FR_UC] = SL_3;
    ASSERT_EQ(zone_add_asset(z, a1), 0, "add a1 failed");
    ASSERT_EQ(zone_add_asset(z, a2), 0, "add a2 failed");
    ASSERT_EQ(z->asset_count, 2, "asset_count should be 2");
    ASSERT_EQ(z->sl_capability.levels[FR_IAC], 1, "SL-C IAC should be min(1,2)=1");
    ASSERT_EQ(z->sl_capability.levels[FR_UC], 2, "SL-C UC should be min(2,3)=2");
    ASSERT_EQ(zone_remove_asset(z, 100), 0, "remove a1 failed");
    ASSERT_EQ(z->asset_count, 1, "asset_count should be 1");
    zone_destroy(&z);
    PASS();
}

static void test_zone_risk_score(void) {
    TEST("zone_risk_score");
    security_zone_t* z = zone_create("RiskZone", ZONE_TYPE_CONTROL, 6);
    z->criticality = CRITICALITY_CRITICAL;
    z->exposure_score = 1.0;
    zone_set_sl_target(z, FR_IAC, SL_4);
    zone_set_sl_achieved(z, FR_IAC, SL_0);
    double risk = zone_risk_score(z);
    ASSERT_TRUE(risk > 0.5, "high risk zone should have risk > 0.5");
    zone_set_sl_achieved(z, FR_IAC, SL_4);
    risk = zone_risk_score(z);
    ASSERT_DOUBLE_EQ(risk, 0.0, 0.001, "compliant zone should have risk 0");
    zone_destroy(&z);
    PASS();
}

static void test_conduit_create_destroy(void) {
    TEST("conduit_create and conduit_destroy");
    security_conduit_t* c = conduit_create("MainConduit", CONDUIT_TYPE_NETWORK, 1, 10, 20);
    ASSERT_TRUE(c != NULL, "conduit_create returned NULL");
    ASSERT_EQ(c->zone_a_id, 10, "zone_a not set");
    ASSERT_EQ(c->zone_b_id, 20, "zone_b not set");
    ASSERT_TRUE(c->a_to_b_allowed, "default a_to_b should be true");
    conduit_destroy(&c);
    ASSERT_TRUE(c == NULL, "destroy did not null pointer");
    PASS();
}

static void test_conduit_flow_rules(void) {
    TEST("conduit flow rule enforcement");
    security_conduit_t* c = conduit_create("FlowConduit", CONDUIT_TYPE_FIELDBUS, 2, 1, 2);
    flow_rule_t rule;
    memset(&rule, 0, sizeof(rule));
    rule.rule_id = 1;
    rule.action = FLOW_ALLOW;
    rule.filter_mask = FILTER_BY_PROTOCOL;
    rule.protocol = PROTO_MODBUS_TCP;
    ASSERT_EQ(conduit_add_flow_rule(c, &rule), 0, "add rule failed");
    ASSERT_TRUE(conduit_check_traffic(c, PROTO_MODBUS_TCP, 502, true),
                "Modbus TCP should be allowed");
    conduit_destroy(&c);
    PASS();
}

static void test_conduit_directionality(void) {
    TEST("conduit_set_direction (data diode)");
    security_conduit_t* c = conduit_create("Diode", CONDUIT_TYPE_UNIDIRECTIONAL, 3, 1, 2);
    conduit_set_direction(c, true, false);
    ASSERT_TRUE(c->is_unidirectional, "should be unidirectional");
    ASSERT_TRUE(!conduit_check_traffic(c, PROTO_MODBUS_TCP, 502, false),
                "B->A should be denied");
    conduit_destroy(&c);
    PASS();
}

static void test_risk_assessment(void) {
    TEST("risk_assessment with IEC 62443 risk matrix");
    risk_assessment_t* ra = risk_assessment_create();
    ASSERT_TRUE(ra != NULL, "create failed");
    risk_level_t rl = risk_calculate_level(ra, LIKELIHOOD_HIGH, CONSEQUENCE_MAJOR);
    ASSERT_TRUE(rl >= RISK_LEVEL_HIGH, "High likelihood + Major consequence should be High risk");
    rl = risk_calculate_level(ra, LIKELIHOOD_VERY_LOW, CONSEQUENCE_NEGLIGIBLE);
    ASSERT_EQ(rl, RISK_LEVEL_VERY_LOW, "VL+Negligible should be Very Low");
    rl = risk_calculate_level(ra, LIKELIHOOD_CRITICAL, CONSEQUENCE_CATASTROPHIC);
    ASSERT_EQ(rl, RISK_LEVEL_EXTREME, "Critical+Catastrophic should be Extreme");
    sl_vector_t sl = risk_to_sl_target(RISK_LEVEL_HIGH);
    ASSERT_EQ(sl.levels[0], 3, "High risk should give SL 3");
    risk_assessment_destroy(&ra);
    PASS();
}

static void test_cvss_base_score(void) {
    TEST("CVSS v3.1 base score computation");
    double score = cvss_v3_base_score(0.85, 0.77, 0.85, 0.85, 0.56, 0.56, 0.56);
    ASSERT_TRUE(score >= 9.0, "EternalBlue-class vuln should score >= 9.0");
    score = cvss_v3_base_score(0.20, 0.44, 0.62, 0.62, 0.22, 0.0, 0.0);
    ASSERT_TRUE(score < 6.0, "Low severity should score < 6.0");
    PASS();
}

static void test_ale_computation(void) {
    TEST("Annualized Loss Expectancy");
    double ale = risk_annualized_loss_expectancy(1000000.0, 0.5, 2.0);
    ASSERT_DOUBLE_EQ(ale, 1000000.0, 0.01, "ALE = 1M * 0.5 * 2 = 1M");
    ale = risk_annualized_loss_expectancy(100000.0, 0.0, 100.0);
    ASSERT_DOUBLE_EQ(ale, 0.0, 0.01, "Zero exposure = zero loss");
    PASS();
}

static void test_alarp(void) {
    TEST("ALARP principle");
    ASSERT_TRUE(risk_is_alarp(RISK_LEVEL_LOW, 100000.0, 50000.0), "should be ALARP");
    ASSERT_TRUE(!risk_is_alarp(RISK_LEVEL_CRITICAL, 100000.0, 50000.0), "not ALARP");
    PASS();
}

static void test_zone_conduit_graph(void) {
    TEST("zone_conduit_graph construction and traversal");
    zone_conduit_graph_t* g = zc_graph_create();
    ASSERT_TRUE(g != NULL, "create failed");
    security_zone_t* z1 = zone_create("Enterprise", ZONE_TYPE_ENTERPRISE, 1);
    security_zone_t* z2 = zone_create("DMZ", ZONE_TYPE_DMZ, 2);
    security_zone_t* z3 = zone_create("Control", ZONE_TYPE_CONTROL, 3);
    security_zone_t* z4 = zone_create("Field", ZONE_TYPE_FIELD, 4);
    ASSERT_EQ(zc_graph_add_zone(g, z1), 0, "add z1 failed");
    ASSERT_EQ(zc_graph_add_zone(g, z2), 0, "add z2 failed");
    ASSERT_EQ(zc_graph_add_zone(g, z3), 0, "add z3 failed");
    ASSERT_EQ(zc_graph_add_zone(g, z4), 0, "add z4 failed");
    security_conduit_t* c1 = conduit_create("Ent-DMZ", CONDUIT_TYPE_NETWORK, 1, 1, 2);
    security_conduit_t* c2 = conduit_create("DMZ-Ctrl", CONDUIT_TYPE_NETWORK, 2, 2, 3);
    security_conduit_t* c3 = conduit_create("Ctrl-Field", CONDUIT_TYPE_FIELDBUS, 3, 3, 4);
    ASSERT_EQ(zc_graph_add_conduit(g, c1, 1, 2), 0, "add c1 failed");
    ASSERT_EQ(zc_graph_add_conduit(g, c2, 2, 3), 0, "add c2 failed");
    ASSERT_EQ(zc_graph_add_conduit(g, c3, 3, 4), 0, "add c3 failed");
    int d = zc_graph_distance(g, 1, 4);
    ASSERT_EQ(d, 3, "distance enterprise->field should be 3");
    bool reachable[ZC_MAX_ZONES];
    int count = zc_graph_reachable(g, 1, reachable);
    ASSERT_EQ(count, 4, "all zones reachable from enterprise");
    char err_buf[512];
    int errs = zc_graph_validate(g, err_buf, sizeof(err_buf));
    ASSERT_EQ(errs, 0, "graph should be valid");
    zc_graph_destroy(&g);
    zone_destroy(&z1); zone_destroy(&z2); zone_destroy(&z3); zone_destroy(&z4);
    conduit_destroy(&c1); conduit_destroy(&c2); conduit_destroy(&c3);
    PASS();
}

static void test_defense_in_depth(void) {
    TEST("defense_in_depth model and gap analysis");
    defense_depth_model_t* m = did_model_create();
    ASSERT_TRUE(m != NULL, "create failed");
    security_zone_t* z1 = zone_create("Enterprise", ZONE_TYPE_ENTERPRISE, 1);
    security_zone_t* z2 = zone_create("Control", ZONE_TYPE_CONTROL, 2);
    z2->criticality = CRITICALITY_CRITICAL;
    zone_set_sl_target(z2, FR_IAC, SL_3);
    zone_set_sl_achieved(z2, FR_IAC, SL_2);
    ASSERT_EQ(did_model_add_zone(m, z1), 0, "add z1");
    ASSERT_EQ(did_model_add_zone(m, z2), 0, "add z2");
    security_conduit_t* c = conduit_create("Link", CONDUIT_TYPE_NETWORK, 1, 1, 2);
    ASSERT_EQ(did_model_add_conduit(m, c), 0, "add conduit");
    defense_measure_t* dm1 = (defense_measure_t*)calloc(1, sizeof(defense_measure_t));
    dm1->measure_id = 1;
    strncpy(dm1->name, "Firewall", MEASURE_NAME_MAX);
    dm1->layer = DEFENSE_LAYER_NETWORK;
    dm1->implemented = true;
    dm1->effectiveness = 0.85;
    dm1->protects_zone_id = 2;
    ASSERT_EQ(did_model_add_measure(m, dm1), 0, "add dm1");
    char gap_buf[2048];
    int gaps = did_gap_analysis(m, gap_buf, sizeof(gap_buf));
    ASSERT_EQ(gaps, 1, "1 gap (FR_IAC)");
    int layers = did_verify_layers(m, 2);
    ASSERT_EQ(layers, 1, "zone 2 has 1 layer protected");
    int isolated = did_find_isolated_zones(m);
    ASSERT_EQ(isolated, 0, "no isolated zones");
    did_model_destroy(&m);
    PASS();
}

static void test_standards_compliance(void) {
    TEST("IEC 62443 standards compliance");
    char buf[256];
    int len = iec62443_sl_describe(FR_IAC, SL_2, buf, sizeof(buf));
    ASSERT_TRUE(len > 0, "SL description should produce output");
    char iec_ref[32];
    int rc = nist_csf_to_iec62443("PR.AC", "PR.AC-3", iec_ref, sizeof(iec_ref));
    ASSERT_EQ(rc, 0, "NIST CSF mapping should succeed");
    ASSERT_TRUE(strcmp(iec_ref, "SR 1.3") == 0, "PR.AC-3 -> SR 1.3");
    rc = iso27001_to_iec62443("A.8.21", iec_ref, sizeof(iec_ref));
    ASSERT_EQ(rc, 0, "ISO 27001 mapping should succeed");
    compliance_score_t score;
    rc = iec62443_compliance_score(80, 10, 10, 100, &score);
    ASSERT_EQ(rc, 0, "compliance scoring should succeed");
    ASSERT_TRUE(score.compliance_pct > 80.0, "compliance > 80%");
    len = iec62443_maturity_describe(3.5, buf, sizeof(buf));
    ASSERT_TRUE(len > 0, "maturity description should work");
    PASS();
}

static void test_critical_path_and_nist(void) {
    TEST("critical_path_analysis and NIST 800-82");
    defense_depth_model_t* m = did_model_create();
    security_zone_t* z1 = zone_create("Enterprise", ZONE_TYPE_ENTERPRISE, 1);
    security_zone_t* z2 = zone_create("DMZ", ZONE_TYPE_DMZ, 2);
    security_zone_t* z3 = zone_create("Control", ZONE_TYPE_CONTROL, 3);
    z1->criticality = CRITICALITY_LOW;
    z2->criticality = CRITICALITY_MEDIUM;
    z3->criticality = CRITICALITY_CRITICAL;
    did_model_add_zone(m, z1); did_model_add_zone(m, z2); did_model_add_zone(m, z3);
    security_conduit_t *c1, *c2;
    c1 = conduit_create("Ent-DMZ", CONDUIT_TYPE_NETWORK, 1, 1, 2);
    c2 = conduit_create("DMZ-Ctrl", CONDUIT_TYPE_NETWORK, 2, 2, 3);
    did_model_add_conduit(m, c1); did_model_add_conduit(m, c2);
    uint32_t path[8];
    int plen = did_find_critical_path(m, path, 8);
    ASSERT_TRUE(plen >= 3, "critical path >= 3 zones");
    int nist = did_nist800_82_compliance(m);
    ASSERT_TRUE(nist >= 2, "should meet at least 2 NIST recommendations");
    did_model_destroy(&m);
    PASS();
}

int main(void) {
    printf("=== IEC 62443 Zones & Conduits Test Suite ===\n\n");
    test_zone_create_destroy();
    test_sl_vector_operations();
    test_zone_compliance();
    test_zone_achievability();
    test_asset_management();
    test_zone_risk_score();
    test_conduit_create_destroy();
    test_conduit_flow_rules();
    test_conduit_directionality();
    test_risk_assessment();
    test_cvss_base_score();
    test_ale_computation();
    test_alarp();
    test_zone_conduit_graph();
    test_defense_in_depth();
    test_standards_compliance();
    test_critical_path_and_nist();
    printf("\n=== Results: %d passed, %d failed ===\n", tests_passed, tests_failed);
    return tests_failed > 0 ? 1 : 0;
}
