/**
 * @file example_bruteforce_detection.c
 * @brief Example: Brute-Force Attack Detection on ICS HMI — L6
 *
 * Demonstrates the SIEM's capability to detect brute-force
 * login attacks against ICS HMIs and Engineering Workstations.
 *
 * Scenario:
 *   An attacker on IP 10.0.0.99 attempts to brute-force
 *   operator credentials on HMI-01. After 5 failed login
 *   attempts within 5 minutes, the SIEM raises an alert
 *   and triggers the brute-force incident response playbook.
 *
 * MITRE ATT&CK for ICS:
 *   T0806 Brute Force I/O
 *   Tactic: Initial Access
 *
 * Run: make examples
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include "../include/siem_defs.h"
#include "../include/log_collector.h"
#include "../include/correlation_engine.h"
#include "../include/alert_manager.h"
#include "../include/incident_response.h"

int main(void)
{
    printf("═════════════════════════════════════════════════════\n");
    printf("  SIEM Brute-Force Detection Demo\n");
    printf("  MITRE ATT&CK: T0806 Brute Force I/O\n");
    printf("═════════════════════════════════════════════════════\n\n");

    /* Initialize subsystems */
    siem_log_collector_t collector;
    siem_log_collector_init(&collector);

    siem_correlation_engine_t engine;
    siem_correlation_engine_init(&engine, 300); /* 5-min window */

    siem_alert_manager_t alert_mgr;
    siem_alert_manager_init(&alert_mgr);

    siem_ir_manager_t ir;
    siem_ir_manager_init(&ir);
    siem_ir_manager_load_standard_playbooks(&ir);

    /* Register log sources */
    siem_log_collector_register_source(&collector,
        SIEM_SRC_HMI, SIEM_FMT_SYSLOG_RFC3164, 3,
        "HMI-01", "192.168.1.50", 514);

    siem_log_collector_register_source(&collector,
        SIEM_SRC_DOMAIN_CTRL, SIEM_FMT_WINDOWS_EVT, 4,
        "DC-01", "192.168.1.10", 0);

    /* ── Load Brute-Force Detection Rule ── */
    siem_correlation_rule_t bf_rule;
    siem_correlation_rule_init(&bf_rule);
    strncpy(bf_rule.name, "ICS HMI Brute-Force Login", SIEM_MAX_RULE_NAME_LEN);
    strncpy(bf_rule.description,
        "Detects 5+ failed login attempts from same source IP "
        "within 5 minutes on HMI/EWS interfaces.",
        SIEM_MAX_RULE_DESC_LEN);
    bf_rule.type = SIEM_RULE_THRESHOLD;
    bf_rule.alert_priority = SIEM_PRIORITY_HIGH;
    bf_rule.alert_severity = SIEM_SEV_CRITICAL;
    bf_rule.mapped_tactic = SIEM_TACTIC_INITIAL_ACCESS;
    bf_rule.mapped_technique = SIEM_TECH_T0806_BRUTE_FORCE;
    bf_rule.window_seconds = 300;
    bf_rule.threshold_count = 5;
    siem_correlation_rule_add_condition(&bf_rule,
        SIEM_FIELD_SRC_IP, SIEM_OP_EQUALS, "10.0.0.99");
    siem_correlation_rule_add_condition(&bf_rule,
        SIEM_FIELD_MESSAGE, SIEM_OP_CONTAINS, "failed");

    siem_correlation_engine_load_rule(&engine, &bf_rule);
    printf("[+] Loaded rule: %s\n\n", bf_rule.name);

    /* ── Simulate Failed Login Events ── */
    printf("Simulating brute-force attack from 10.0.0.99...\n\n");

    const char* login_msgs[] = {
        "Failed password for admin from 10.0.0.99 port 45678",
        "Failed password for operator from 10.0.0.99 port 45679",
        "Failed password for engineer from 10.0.0.99 port 45680",
        "Failed password for admin from 10.0.0.99 port 45681",
        "Failed password for admin from 10.0.0.99 port 45682",
        "Failed password for operator from 10.0.0.99 port 45683",
    };

    int total_alerts = 0;
    siem_alert_t alerts[16];

    for (int i = 0; i < 6; i++) {
        siem_event_t evt;
        siem_event_init(&evt);
        evt.event_id = (uint64_t)(100 + i);
        evt.source_type = SIEM_SRC_HMI;
        strncpy(evt.source_ip, "10.0.0.99", SIEM_MAX_SRC_IP_LEN);
        strncpy(evt.dest_ip, "192.168.1.50", SIEM_MAX_DST_IP_LEN);
        strncpy(evt.hostname, "HMI-01", SIEM_MAX_HOSTNAME_LEN);
        strncpy(evt.raw_message, login_msgs[i], SIEM_MAX_MESSAGE_LEN - 1);
        evt.raw_message[SIEM_MAX_MESSAGE_LEN - 1] = '\0';
        evt.severity = SIEM_SEV_WARNING;
        evt.source_zone = 3;

        /* Parse and process */
        siem_event_t parsed;
        siem_parse_syslog3164(login_msgs[i], strlen(login_msgs[i]), &parsed);
        parsed.event_id = evt.event_id;

        printf("  Event %d: %s\n", i + 1, login_msgs[i]);

        uint32_t n = siem_correlation_engine_process(
            &engine, &parsed, alerts + total_alerts,
            (uint32_t)(16 - total_alerts));

        if (n > 0) {
            printf("    >> ALERT: Rule matched! Threshold reached.\n");
            for (uint32_t j = 0; j < n && total_alerts < 16; j++) {
                siem_alert_manager_create(&alert_mgr,
                    &alerts[total_alerts]);
                total_alerts++;
            }
        }
    }

    printf("\n── Results ──\n");
    printf("  Total events processed: %lu\n",
           (unsigned long)engine.total_events_processed);
    printf("  Total alerts generated: %d\n", total_alerts);
    printf("  Detection status: %s\n\n",
           total_alerts > 0 ? "ATTACK DETECTED" : "CLEAN");

    /* ── Incident Response ── */
    if (total_alerts > 0) {
        printf("── Incident Response ──\n");
        int inc_idx = siem_ir_manager_create_incident(
            &ir,
            "Brute-Force Attack on HMI-01",
            "Repeated failed login attempts from 10.0.0.99 "
            "targeting HMI-01 operator accounts.",
            SIEM_INC_UNAUTHORIZED, SIEM_INCIDENT_HIGH,
            3, alerts[0].alert_id);

        printf("  Incident #%lu created: %s\n",
               (unsigned long)ir.incidents[inc_idx].incident_id,
               ir.incidents[inc_idx].title);

        /* Attach brute-force playbook */
        siem_ir_manager_attach_playbook(&ir,
            ir.incidents[inc_idx].incident_id, 1);

        printf("  Attached playbook: ICS Brute Force Response\n");

        /* Execute first 3 steps */
        for (int step = 0; step < 3; step++) {
            const siem_playbook_step_t* s =
                siem_ir_manager_execute_next_step(
                    &ir, ir.incidents[inc_idx].incident_id);
            if (s) {
                printf("  Step %d: %s [%s]\n",
                       s->step_number, s->description,
                       siem_action_type_name(s->action_type));
            }
        }

        /* Record lesson learned */
        siem_ir_manager_record_lesson(&ir,
            "Implement account lockout after 3 failed attempts on all HMIs");
        printf("\n  Lessons learned recorded.\n");
    }

    printf("\n═════════════════════════════════════════════════════\n");
    printf("  Demo complete. SIEM processed %lu events.\n",
           (unsigned long)engine.total_events_processed);
    printf("═════════════════════════════════════════════════════\n");

    return 0;
}
