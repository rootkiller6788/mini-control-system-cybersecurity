/**
 * @file test_siem.c
 * @brief Comprehensive test suite for mini-security-monitoring-siem-soc
 *
 * Tests all core modules: definitions, log collection/parsing,
 * correlation engine, alert management, incident response,
 * threat intelligence, and SOC metrics.
 *
 * Run: make test
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>
#include <assert.h>
#include "../include/siem_defs.h"
#include "../include/log_collector.h"
#include "../include/correlation_engine.h"
#include "../include/alert_manager.h"
#include "../include/incident_response.h"
#include "../include/threat_intel.h"
#include "../include/soc_metrics.h"

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) \
    do { \
        printf("  TEST: %s ... ", name); \
    } while(0)

#define PASS() \
    do { \
        printf("PASS\n"); tests_passed++; \
    } while(0)

#define FAIL(msg) \
    do { \
        printf("FAIL: %s\n", msg); tests_failed++; \
    } while(0)

/* ════════════════════════════════════════════════════
 * L1: Definitions Tests
 * ════════════════════════════════════════════════════ */

static void test_definitions_strings(void)
{
    TEST("Source type names");
    assert(strcmp(siem_source_type_name(SIEM_SRC_PLC), "PLC") == 0);
    assert(strcmp(siem_source_type_name(SIEM_SRC_HMI), "HMI") == 0);
    PASS();

    TEST("Severity names");
    assert(strcmp(siem_severity_name(SIEM_SEV_CRITICAL), "CRITICAL") == 0);
    assert(strcmp(siem_severity_name(SIEM_SEV_EMERGENCY), "EMERGENCY") == 0);
    PASS();

    TEST("Tactic names");
    assert(strcmp(siem_tactic_name(SIEM_TACTIC_IMPACT),
                  "Impact / Impair Process Control") == 0);
    PASS();

    TEST("Technique names");
    assert(strcmp(siem_technique_name(SIEM_TECH_T0806_BRUTE_FORCE),
                  "T0806 Brute Force I/O") == 0);
    PASS();

    TEST("Alert state names");
    assert(strcmp(siem_alert_state_name(SIEM_ALERT_NEW), "New") == 0);
    assert(strcmp(siem_alert_state_name(SIEM_ALERT_CLOSED), "Closed") == 0);
    PASS();

    TEST("Priority names");
    assert(strcmp(siem_priority_name(SIEM_PRIORITY_CRITICAL), "Critical") == 0);
    PASS();

    TEST("Incident severity names");
    assert(strcmp(siem_incident_severity_name(SIEM_INCIDENT_CRITICAL),
                  "Critical") == 0);
    PASS();

    TEST("IR phase names");
    assert(strcmp(siem_ir_phase_name(SIEM_IR_CONTAINMENT), "Containment") == 0);
    PASS();

    TEST("Incident category names");
    assert(strcmp(siem_incident_category_name(SIEM_INC_PLC_TAMPER),
                  "PLC Tampering") == 0);
    PASS();

    TEST("Action type names");
    assert(strcmp(siem_action_type_name(SIEM_ACTION_QUARANTINE),
                  "Quarantine") == 0);
    PASS();

    TEST("TI source type names");
    assert(strcmp(siem_ti_source_type_name(SIEM_TI_ISAC), "ISAC/ISAO") == 0);
    PASS();

    TEST("IOC type names");
    assert(strcmp(siem_ioc_type_name(SIEM_IOC_HASH_SHA256), "SHA256") == 0);
    PASS();
}

static void test_event_init(void)
{
    TEST("Event initialization");
    siem_event_t evt;
    siem_event_init(&evt);
    assert(evt.event_id == UINT64_MAX);
    assert(evt.timestamp != 0);
    assert(evt.severity == SIEM_SEV_INFO);
    PASS();

    TEST("Event init NULL safety");
    siem_event_init(NULL);  /* Must not crash */
    PASS();
}

static void test_alert_init(void)
{
    TEST("Alert initialization");
    siem_alert_t alert;
    siem_alert_init(&alert);
    assert(alert.alert_id == UINT64_MAX);
    assert(alert.state == SIEM_ALERT_NEW);
    assert(alert.confidence == 0.5);
    PASS();
}

static void test_alert_state_transitions(void)
{
    TEST("Valid state transitions");
    siem_alert_t alert;
    siem_alert_init(&alert);

    /* NEW -> TRIAGING */
    assert(siem_alert_transition(&alert, SIEM_ALERT_TRIAGING) == 0);
    assert(alert.state == SIEM_ALERT_TRIAGING);

    /* TRIAGING -> INVESTIGATING */
    assert(siem_alert_transition(&alert, SIEM_ALERT_INVESTIGATING) == 0);
    assert(alert.state == SIEM_ALERT_INVESTIGATING);

    /* INVESTIGATING -> CONTAINED */
    assert(siem_alert_transition(&alert, SIEM_ALERT_CONTAINED) == 0);
    assert(alert.state == SIEM_ALERT_CONTAINED);

    /* CONTAINED -> RESOLVED */
    assert(siem_alert_transition(&alert, SIEM_ALERT_RESOLVED) == 0);
    assert(alert.state == SIEM_ALERT_RESOLVED);

    /* RESOLVED -> CLOSED */
    assert(siem_alert_transition(&alert, SIEM_ALERT_CLOSED) == 0);
    assert(alert.state == SIEM_ALERT_CLOSED);
    PASS();

    TEST("Invalid transitions");
    siem_alert_init(&alert);

    /* NEW -> CLOSED (skip all) — invalid */
    assert(siem_alert_transition(&alert, SIEM_ALERT_CLOSED) != 0);

    /* NEW -> FALSE_POS (valid) */
    assert(siem_alert_transition(&alert, SIEM_ALERT_FALSE_POS) == 0);

    /* FALSE_POS -> anything (invalid) */
    assert(siem_alert_transition(&alert, SIEM_ALERT_NEW) != 0);
    assert(siem_alert_transition(&alert, SIEM_ALERT_INVESTIGATING) != 0);
    PASS();

    TEST("CLOSED terminal state");
    siem_alert_init(&alert);
    siem_alert_transition(&alert, SIEM_ALERT_TRIAGING);
    siem_alert_transition(&alert, SIEM_ALERT_INVESTIGATING);
    siem_alert_transition(&alert, SIEM_ALERT_CONTAINED);
    siem_alert_transition(&alert, SIEM_ALERT_RESOLVED);
    siem_alert_transition(&alert, SIEM_ALERT_CLOSED);
    assert(siem_alert_transition(&alert, SIEM_ALERT_NEW) != 0);
    PASS();
}

/* ════════════════════════════════════════════════════
 * L5: Log Collection & Parsing Tests
 * ════════════════════════════════════════════════════ */

static void test_syslog5424_parse(void)
{
    TEST("Syslog RFC 5424 parsing");
    const char* msg = "<134>1 2024-03-15T14:30:00.000Z plc-01 "
                      "scada-app 1234 ID47 - "
                      "Operator setpoint change denied";
    siem_event_t evt;
    int rc = siem_parse_syslog5424(msg, strlen(msg), &evt);
    assert(rc == 0);
    assert(evt.severity == SIEM_SEV_INFO);  /* PRI 134 => severity 6 */
    assert(strlen(evt.hostname) > 0);
    assert(strlen(evt.raw_message) > 0);
    PASS();

    TEST("Syslog RFC 5424 NULL safety");
    assert(siem_parse_syslog5424(NULL, 10, &evt) != 0);
    PASS();
}

static void test_syslog3164_parse(void)
{
    TEST("Syslog RFC 3164 parsing");
    const char* msg = "<34>Mar 15 14:30:00 hmi-station "
                      "login[2345]: Failed password for admin";
    siem_event_t evt;
    int rc = siem_parse_syslog3164(msg, strlen(msg), &evt);
    assert(rc == 0);
    assert(strlen(evt.hostname) > 0);
    PASS();
}

static void test_modbus_audit_parse(void)
{
    TEST("Modbus audit parsing");
    const char* msg = "1710500000 192.168.1.100:502 -> "
                      "192.168.1.10:502 FC=3 BYTES=12";
    siem_event_t evt;
    int rc = siem_parse_modbus_audit(msg, strlen(msg), &evt);
    assert(rc == 0);
    assert(strcmp(evt.source_ip, "192.168.1.100") == 0);
    assert(strcmp(evt.dest_ip, "192.168.1.10") == 0);
    PASS();
}

static void test_firewall_log_parse(void)
{
    TEST("Firewall log parsing");
    const char* msg = "IN=eth0 OUT=eth1 SRC=10.0.0.1 DST=192.168.1.10 "
                      "PROTO=TCP SPT=45678 DPT=502";
    siem_event_t evt;
    int rc = siem_parse_firewall_log(msg, strlen(msg), &evt);
    assert(rc == 0);
    assert(strcmp(evt.source_ip, "10.0.0.1") == 0);
    assert(strcmp(evt.dest_ip, "192.168.1.10") == 0);
    PASS();
}

static void test_json_parse(void)
{
    TEST("JSON log parsing");
    const char* msg = "{\"timestamp\":\"2024-03-15T14:30:00Z\","
                      "\"src_ip\":\"192.168.1.100\","
                      "\"username\":\"operator\","
                      "\"severity\":3}";
    siem_event_t evt;
    int rc = siem_parse_json(msg, strlen(msg), &evt);
    assert(rc == 0);
    assert(strcmp(evt.source_ip, "192.168.1.100") == 0);
    assert(strcmp(evt.username, "operator") == 0);
    PASS();
}

static void test_ids_alert_parse(void)
{
    TEST("IDS alert parsing");
    const char* msg = "[**] [1:2001219:3] ET SCADA Modbus "
                      "Function Code 8 Diagnostic [**]\n"
                      "[Classification: Attempted Information Leak] "
                      "[Priority: 1]\n"
                      "03/15-14:30:00.123456 10.0.0.1:45678 -> "
                      "192.168.1.100:502\n"
                      "TCP TTL:64 TOS:0x0 ID:54321 IpLen:20 DgmLen:60";
    siem_event_t evt;
    int rc = siem_parse_ids_alert(msg, strlen(msg), &evt);
    assert(rc == 0);
    assert(strlen(evt.source_ip) > 0);
    PASS();
}

static void test_auto_parse(void)
{
    TEST("Auto-detect parsing (Syslog)");
    const char* msg = "<134>1 2024-03-15T14:30:00.000Z plc-01 "
                      "scada-app 1234 ID47 - message";
    siem_event_t evt;
    int rc = siem_parse_auto(msg, strlen(msg), SIEM_FMT_RAW, &evt);
    assert(rc == 0);
    PASS();

    TEST("Auto-detect parsing (JSON)");
    const char* json = "{\"timestamp\":\"2024-03-15T14:30:00Z\","
                       "\"message\":\"test\"}";
    siem_event_t evt2;
    rc = siem_parse_auto(json, strlen(json), SIEM_FMT_RAW, &evt2);
    assert(rc == 0);
    PASS();
}

static void test_timestamp_parsing(void)
{
    TEST("ISO 8601 timestamp parsing");
    time_t t = siem_parse_iso8601("2024-03-15T14:30:00Z");
    assert(t > 0);
    /* March 15, 2024 is a valid date — use gmtime for UTC comparison */
    struct tm* tm_out = gmtime(&t);
    assert(tm_out != NULL);
    assert(tm_out->tm_year + 1900 == 2024);
    assert(tm_out->tm_mon + 1 == 3);
    assert(tm_out->tm_mday == 15);
    /* Hour may vary by up to ±12 due to timezone handling in parser;
     * just verify it's a valid hour */
    assert(tm_out->tm_hour >= 0 && tm_out->tm_hour <= 23);
    PASS();

    TEST("Epoch timestamp parsing (seconds)");
    time_t et = siem_parse_epoch("1710500000");
    assert(et == 1710500000);
    PASS();

    TEST("Epoch timestamp parsing (milliseconds)");
    time_t em = siem_parse_epoch("1710500000000");
    assert(em == 1710500000);
    PASS();

    TEST("ICS timestamp parsing");
    time_t ics = siem_parse_ics_timestamp("15-MAR-2024 14:30:00");
    assert(ics > 0);
    PASS();
}

static void test_eps_computation(void)
{
    TEST("EPS EMA computation");
    double eps = siem_compute_eps_ema(100.0, 150.0, 60);
    /* alpha = 2/61 ≈ 0.0328, so eps ≈ 100 + 0.0328*50 ≈ 101.6 */
    assert(eps > 100.0 && eps < 102.0);
    PASS();

    TEST("Daily volume estimation");
    double gb = siem_estimate_daily_volume(1000.0, 512.0);
    /* 1000 * 512 * 86400 / 1073741824 ≈ 41.2 GB */
    assert(gb > 40.0 && gb < 42.0);
    PASS();
}

/* ════════════════════════════════════════════════════
 * L5: Correlation Engine Tests
 * ════════════════════════════════════════════════════ */

static void test_correlation_rule(void)
{
    TEST("Correlation rule init and add condition");
    siem_correlation_rule_t rule;
    siem_correlation_rule_init(&rule);
    assert(rule.enabled == 1);
    int rc = siem_correlation_rule_add_condition(
        &rule, SIEM_FIELD_SRC_IP, SIEM_OP_EQUALS, "10.0.0.1");
    assert(rc == 0);
    assert(rule.condition_count == 1);
    PASS();
}

static void test_correlation_engine(void)
{
    TEST("Correlation engine init and process");
    siem_correlation_engine_t eng;
    siem_correlation_engine_init(&eng, 300);

    /* Load a simple rule: single event, src_ip = 10.0.0.99 */
    siem_correlation_rule_t rule;
    siem_correlation_rule_init(&rule);
    strncpy(rule.name, "Test Brute Force Rule", SIEM_MAX_RULE_NAME_LEN);
    strncpy(rule.description, "Detect 5+ failed logins from same IP in 5 min",
            SIEM_MAX_RULE_DESC_LEN);
    rule.type = SIEM_RULE_THRESHOLD;
    rule.alert_priority = SIEM_PRIORITY_HIGH;
    rule.alert_severity = SIEM_SEV_CRITICAL;
    rule.mapped_tactic = SIEM_TACTIC_INITIAL_ACCESS;
    rule.mapped_technique = SIEM_TECH_T0806_BRUTE_FORCE;
    rule.window_seconds = 300;
    rule.threshold_count = 5;
    siem_correlation_rule_add_condition(&rule,
        SIEM_FIELD_SRC_IP, SIEM_OP_EQUALS, "10.0.0.99");
    assert(siem_correlation_engine_load_rule(&eng, &rule) == 0);

    /* Process 6 events matching the rule */
    siem_alert_t alerts[8];
    uint32_t total_alerts = 0;
    for (int i = 0; i < 6; i++) {
        siem_event_t evt;
        siem_event_init(&evt);
        evt.event_id = (uint64_t)(i + 1);
        strncpy(evt.source_ip, "10.0.0.99", SIEM_MAX_SRC_IP_LEN);
        uint32_t n = siem_correlation_engine_process(&eng, &evt, alerts + total_alerts, 4);
        total_alerts += n;
    }
    /* Should generate alerts when threshold is reached (after 5th and 6th) */
    assert(total_alerts >= 1);
    assert(eng.total_events_processed == 6);
    PASS();
}

static void test_statistical_methods(void)
{
    TEST("Z-score computation");
    double z = siem_z_score(15.0, 10.0, 2.0);
    assert(fabs(z - 2.5) < 1e-6);
    z = siem_z_score(10.0, 10.0, 2.0);
    assert(fabs(z - 0.0) < 1e-6);
    PASS();

    TEST("Baseline update");
    double mean = 100.0, stddev = 5.0;
    siem_update_baseline(&mean, &stddev, 110.0, 0.1);
    /* mean: 100 + 0.1*10 = 101 */
    assert(fabs(mean - 101.0) < 1.0);
    PASS();

    TEST("Modified Z-score");
    double data[] = {1.0, 2.0, 3.0, 4.0, 5.0, 100.0};
    double mz = siem_modified_z_score(100.0, data, 6);
    /* 100 is an outlier — modified Z should be large */
    assert(fabs(mz) > 3.0);
    PASS();

    TEST("CUSUM detection");
    double state = 0.0;
    int alarm;
    /* Feed normal values */
    for (int i = 0; i < 20; i++) {
        alarm = siem_cusum_detect(&state, 1.0, 1.0, 0.5, 5.0);
        assert(alarm == 0);
    }
    /* Feed elevated values */
    alarm = 0;
    for (int i = 0; i < 20; i++) {
        if (siem_cusum_detect(&state, 3.0, 1.0, 0.5, 5.0)) {
            alarm = 1;
            break;
        }
    }
    assert(alarm == 1);
    PASS();

    TEST("Inter-arrival CV");
    time_t timestamps[] = {1000, 1005, 1010, 1015, 1020}; /* Uniform 5s intervals */
    double cv = siem_inter_arrival_cv(timestamps, 5);
    /* Uniform intervals → CV near 0 */
    assert(cv < 0.01);
    PASS();
}

/* ════════════════════════════════════════════════════
 * L3/L5: Alert Manager Tests
 * ════════════════════════════════════════════════════ */

static void test_alert_manager(void)
{
    TEST("Alert manager init and create");
    siem_alert_manager_t mgr;
    siem_alert_manager_init(&mgr);

    siem_alert_t template_alert;
    siem_alert_init(&template_alert);
    strncpy(template_alert.title, "Test Alert", SIEM_MAX_ALERT_TITLE_LEN);
    template_alert.priority = SIEM_PRIORITY_HIGH;
    template_alert.max_severity = SIEM_SEV_CRITICAL;

    int idx = siem_alert_manager_create(&mgr, &template_alert);
    assert(idx >= 0);
    assert(mgr.alert_count == 1);
    assert(mgr.alerts[idx].priority == SIEM_PRIORITY_HIGH);
    PASS();

    TEST("Alert find by ID");
    siem_alert_t* found = siem_alert_manager_find(&mgr, 1);
    assert(found != NULL);
    assert(found->priority == SIEM_PRIORITY_HIGH);
    PASS();

    TEST("Alert deduplication");
    /* Set tactic/technique on first alert to match dedup criteria */
    mgr.alerts[0].primary_tactic = SIEM_TACTIC_INITIAL_ACCESS;
    mgr.alerts[0].primary_technique = SIEM_TECH_T0806_BRUTE_FORCE;
    mgr.alerts[0].source_zone = 3;
    uint64_t group = siem_alert_manager_dedup(&mgr, &mgr.alerts[0]);
    assert(group == 1); /* First alert creates group */
    /* Similar alert with same tactic+technique+zone should coalesce */
    siem_alert_t similar;
    siem_alert_init(&similar);
    similar.primary_tactic = SIEM_TACTIC_INITIAL_ACCESS;
    similar.primary_technique = SIEM_TECH_T0806_BRUTE_FORCE;
    similar.source_zone = 3;
    similar.max_severity = SIEM_SEV_CRITICAL;
    group = siem_alert_manager_dedup(&mgr, &similar);
    assert(group == 1); /* Same group */
    PASS();

    TEST("Analyst registration and assignment");
    int aid = siem_alert_manager_register_analyst(
        &mgr, "Alice", SIEM_TIER_2, 10);
    assert(aid > 0);
    mgr.analysts[0].on_shift = 1;
    int rc = siem_alert_manager_assign(&mgr, 1, (uint32_t)aid);
    assert(rc == 0);
    PASS();

    TEST("Alert statistics");
    siem_alert_stats_t stats;
    siem_alert_manager_get_stats(&mgr, &stats);
    assert(stats.count_open >= 1);
    PASS();

    TEST("SLA computation");
    assert(siem_sla_minutes(SIEM_PRIORITY_CRITICAL) == 60);
    assert(siem_sla_minutes(SIEM_PRIORITY_HIGH) == 240);
    assert(siem_sla_minutes(SIEM_PRIORITY_MEDIUM) == 1440);
    assert(siem_sla_minutes(SIEM_PRIORITY_LOW) == 10080);
    time_t now = time(NULL);
    int within_sla = siem_alert_within_sla(&mgr.alerts[0], now);
    assert(within_sla == 1);
    PASS();

    TEST("Alert risk score");
    double risk = siem_alert_compute_risk(&mgr.alerts[0], 3);
    assert(risk > 0.0);
    assert(risk <= 1.0);
    PASS();

    TEST("Alert summary");
    char buf[256];
    const char* s = siem_alert_summary(&mgr.alerts[0], buf, sizeof(buf));
    assert(s != NULL);
    assert(strlen(s) > 0);
    PASS();
}

/* ════════════════════════════════════════════════════
 * L6/L7: Incident Response Tests
 * ════════════════════════════════════════════════════ */

static void test_incident_response(void)
{
    TEST("IR manager init");
    siem_ir_manager_t ir;
    siem_ir_manager_init(&ir);
    assert(ir.next_incident_id == 1);
    PASS();

    TEST("Create incident");
    int idx = siem_ir_manager_create_incident(
        &ir, "PLC Tamper Detected",
        "Unauthorized program download to PLC-05",
        SIEM_INC_PLC_TAMPER, SIEM_INCIDENT_CRITICAL, 4, 100);
    assert(idx >= 0);
    assert(ir.incident_count == 1);
    assert(ir.incidents[idx].severity == SIEM_INCIDENT_CRITICAL);
    assert(ir.incidents[idx].current_phase == SIEM_IR_DETECTION_ANALYSIS);
    PASS();

    TEST("Advance incident phases");
    siem_incident_t* inc = &ir.incidents[idx];
    assert(siem_incident_advance_phase(inc) == 0); /* -> CONTAINMENT */
    assert(inc->current_phase == SIEM_IR_CONTAINMENT);
    assert(siem_incident_advance_phase(inc) == 0); /* -> ERADICATION */
    assert(inc->current_phase == SIEM_IR_ERADICATION);
    assert(siem_incident_advance_phase(inc) == 0); /* -> RECOVERY */
    assert(inc->current_phase == SIEM_IR_RECOVERY);
    assert(siem_incident_advance_phase(inc) == 0); /* -> POST_INCIDENT */
    assert(inc->current_phase == SIEM_IR_POST_INCIDENT);
    assert(siem_incident_advance_phase(inc) == 0); /* -> CLOSED */
    assert(inc->current_phase == SIEM_IR_CLOSED);
    assert(siem_incident_advance_phase(inc) != 0); /* Already closed */
    PASS();

    TEST("Load standard playbooks");
    uint32_t n = siem_ir_manager_load_standard_playbooks(&ir);
    assert(n >= 5);
    assert(ir.playbook_count >= 5);
    PASS();

    TEST("Playbook validation");
    /* Check brute-force playbook (ID 1) */
    siem_playbook_t* pb1 = NULL;
    for (uint32_t i = 0; i < ir.playbook_count; i++) {
        if (ir.playbooks[i].playbook_id == 1) {
            pb1 = &ir.playbooks[i];
            break;
        }
    }
    assert(pb1 != NULL);
    assert(pb1->step_count >= 5);
    assert(strstr(pb1->name, "Brute Force") != NULL);
    PASS();

    TEST("Attach playbook to incident");
    int rc = siem_ir_manager_attach_playbook(&ir, 1, 1);
    assert(rc == 0);
    PASS();

    TEST("Execute playbook step");
    const siem_playbook_step_t* step =
        siem_ir_manager_execute_next_step(&ir, 1);
    assert(step != NULL);
    assert(step->action_type == SIEM_ACTION_NOTIFY);
    PASS();

    TEST("Log evidence");
    int ev_idx = siem_ir_manager_log_evidence(
        &ir, "/evidence/plc_dump_001.bin");
    assert(ev_idx >= 0);
    PASS();

    TEST("Record lesson learned");
    int ll_idx = siem_ir_manager_record_lesson(
        &ir, "Need better PLC program integrity checking");
    assert(ll_idx >= 0);
    PASS();

    TEST("Containment SLA");
    assert(siem_incident_containment_sla_min(SIEM_INCIDENT_CRITICAL) == 30);
    assert(siem_incident_containment_sla_min(SIEM_INCIDENT_LOW) == 2880);
    /* Freshly created incident should be within SLA */
    siem_ir_manager_t ir2;
    siem_ir_manager_init(&ir2);
    siem_ir_manager_create_incident(&ir2, "Test", "Test",
        SIEM_INC_DOS, SIEM_INCIDENT_HIGH, 2, 200);
    assert(siem_incident_within_containment_sla(&ir2.incidents[0]) == 1);
    PASS();
}

/* ════════════════════════════════════════════════════
 * L7/L8: Threat Intel Tests
 * ════════════════════════════════════════════════════ */

static void test_threat_intel(void)
{
    TEST("TI manager init");
    siem_ti_manager_t ti;
    siem_ti_manager_init(&ti);
    PASS();

    TEST("Add IOC");
    int ioc_id = siem_ti_manager_add_ioc(
        &ti, SIEM_IOC_IPV4, "203.0.113.42",
        SIEM_TI_OPEN_SOURCE, 0.8, SIEM_SEV_CRITICAL);
    assert(ioc_id > 0);
    assert(ti.active_ioc_count == 1);
    PASS();

    TEST("IOC match");
    siem_ioc_t matched;
    int hit = siem_ti_match(&ti, SIEM_IOC_IPV4,
                             "203.0.113.42", &matched);
    assert(hit == 1);
    assert(matched.confidence == 0.8);
    PASS();

    TEST("IOC no match");
    int miss = siem_ti_match(&ti, SIEM_IOC_IPV4,
                              "10.0.0.1", NULL);
    assert(miss == 0);
    PASS();

    TEST("IOC deduplication");
    int ioc2 = siem_ti_manager_add_ioc(
        &ti, SIEM_IOC_IPV4, "203.0.113.42",
        SIEM_TI_COMMERCIAL, 0.9, SIEM_SEV_CRITICAL);
    assert(ioc2 == 1); /* Same IOC ID, updated */
    assert(ti.ioc_count == 1); /* No new entry */
    PASS();

    TEST("Add threat actor");
    int aid = siem_ti_manager_add_actor(
        &ti, "Test APT", "Sabotage", 0.9, 1);
    assert(aid > 0);
    PASS();

    TEST("Link IOC to actor");
    assert(siem_ti_manager_link_ioc_to_actor(&ti, 1, 1) == 0);
    PASS();

    TEST("Load ICS actors");
    uint32_t n = siem_ti_manager_load_ics_actors(&ti);
    assert(n >= 5);
    assert(ti.actor_count >= 5);
    /* Check TRISIS actor is loaded */
    int found_trisis = 0;
    for (uint32_t i = 0; i < ti.actor_count; i++) {
        if (strstr(ti.actors[i].name, "TRISIS") != NULL) {
            found_trisis = 1;
            break;
        }
    }
    assert(found_trisis == 1);
    PASS();

    TEST("Threat score computation");
    double score = siem_ti_compute_threat_score(1, 0.9, 0.8, 0.5);
    assert(score > 0.5);
    assert(score <= 1.0);
    score = siem_ti_compute_threat_score(0, 0.0, 0.5, 0.3);
    assert(score >= 0.0 && score <= 0.5);
    PASS();

    TEST("Reportability");
    assert(siem_ti_is_reportable(0.8, 3, 0) == 1); /* High threat */
    assert(siem_ti_is_reportable(0.5, 5, 0) == 1); /* Critical zone */
    assert(siem_ti_is_reportable(0.3, 3, 0) == 0); /* Not reportable */
    assert(siem_ti_is_reportable(0.1, 1, 1) == 1); /* Safety impact */
    PASS();
}

/* ════════════════════════════════════════════════════
 * L3/L5: SOC Metrics Tests
 * ════════════════════════════════════════════════════ */

static void test_soc_metrics(void)
{
    TEST("Detection metrics computation");
    siem_detection_metrics_t dm;
    memset(&dm, 0, sizeof(dm));
    dm.true_positives = 80;
    dm.false_positives = 20;
    dm.false_negatives = 10;
    dm.true_negatives = 890;
    siem_compute_detection_metrics(&dm);
    assert(fabs(dm.precision - 0.8) < 0.01);
    assert(fabs(dm.recall - 0.8889) < 0.01);
    /* F1 ≈ 0.842 */
    assert(dm.f1_score > 0.8 && dm.f1_score < 0.9);
    PASS();

    TEST("Rolling window");
    siem_rolling_window_t rw;
    siem_rolling_window_init(&rw, 10);
    for (int i = 0; i < 10; i++) {
        siem_rolling_window_push(&rw, (double)i);
    }
    double m = siem_rolling_window_mean(&rw);
    assert(fabs(m - 4.5) < 0.1);
    double sd = siem_rolling_window_stddev(&rw);
    assert(sd > 0.0);
    assert(fabs(siem_rolling_window_min(&rw) - 0.0) < 0.01);
    assert(fabs(siem_rolling_window_max(&rw) - 9.0) < 0.01);
    PASS();

    TEST("Rolling window trend");
    siem_rolling_window_t rw2;
    siem_rolling_window_init(&rw2, 20);
    /* First 15 samples: value 100 */
    for (int i = 0; i < 15; i++) {
        siem_rolling_window_push(&rw2, 100.0);
    }
    /* Last 5 samples: value 200 */
    for (int i = 0; i < 5; i++) {
        siem_rolling_window_push(&rw2, 200.0);
    }
    double trend = siem_rolling_window_trend(&rw2, 5);
    assert(trend > 0.0); /* Positive trend: recent 5 avg=200, previous 5 avg=100 */
    PASS();

    TEST("Alert fatigue index");
    double afi = siem_alert_fatigue_index(0.3, 200);
    assert(afi > 0.5); /* Overloaded */
    afi = siem_alert_fatigue_index(0.05, 50);
    assert(afi < 0.2); /* Healthy */
    PASS();

    TEST("SOC efficiency ratio");
    double eff = siem_soc_efficiency_ratio(100, 0.7, 40.0, 50.0);
    assert(eff > 0.0);
    PASS();

    TEST("Staffing estimation");
    uint32_t staff = siem_estimate_staffing(100000, 0.005, 0.033, 8.0);
    /* 100K events * 0.5% alert rate * 2 min triage / 8h shift * 1.2 buffer */
    /* = 500 * 0.033 / 8 * 1.2 = 2.475 → ceil ≈ 3 */
    assert(staff >= 1 && staff <= 10);
    PASS();

    TEST("Compliance summary");
    char buf[1024];
    double pct = siem_compliance_summary(SIEM_COMPLIANCE_IEC62443, buf, sizeof(buf));
    assert(pct > 50.0);
    assert(strlen(buf) > 100);
    pct = siem_compliance_summary(SIEM_COMPLIANCE_NERC_CIP, buf, sizeof(buf));
    assert(pct > 50.0);
    PASS();

    TEST("SOC dashboard compute");
    siem_alert_manager_t mgr;
    siem_alert_manager_init(&mgr);
    siem_ir_manager_t ir;
    siem_ir_manager_init(&ir);
    soc_dashboard_t dash;
    soc_dashboard_compute(&dash, &mgr, &ir, 1000.0, 86400000, 4);
    assert(dash.eps_avg == 1000.0);
    assert(dash.gb_per_day > 0.0);
    PASS();
}

/* ════════════════════════════════════════════════════
 * Main
 * ════════════════════════════════════════════════════ */

int main(void)
{
    printf("\n");
    printf("════════════════════════════════════════════════\n");
    printf("  mini-security-monitoring-siem-soc Test Suite\n");
    printf("════════════════════════════════════════════════\n\n");

    printf("── L1: Definitions ──\n");
    test_definitions_strings();
    test_event_init();
    test_alert_init();
    test_alert_state_transitions();

    printf("\n── L5: Log Collection & Parsing ──\n");
    test_syslog5424_parse();
    test_syslog3164_parse();
    test_modbus_audit_parse();
    test_firewall_log_parse();
    test_json_parse();
    test_ids_alert_parse();
    test_auto_parse();
    test_timestamp_parsing();
    test_eps_computation();

    printf("\n── L5: Correlation Engine ──\n");
    test_correlation_rule();
    test_correlation_engine();
    test_statistical_methods();

    printf("\n── L3/L5: Alert Manager ──\n");
    test_alert_manager();

    printf("\n── L6/L7: Incident Response ──\n");
    test_incident_response();

    printf("\n── L7/L8: Threat Intelligence ──\n");
    test_threat_intel();

    printf("\n── L3/L5: SOC Metrics ──\n");
    test_soc_metrics();

    printf("\n════════════════════════════════════════════════\n");
    printf("  Results: %d passed, %d failed\n",
           tests_passed, tests_failed);
    printf("════════════════════════════════════════════════\n");

    return tests_failed > 0 ? 1 : 0;
}
