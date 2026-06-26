/**
 * @file example_plc_unauthorized.c
 * @brief Example: Unauthorized PLC Access Detection — L6/L7
 *
 * Demonstrates SIEM detection of unauthorized PLC program
 * download attempts — a classic ICS attack pattern seen in
 * TRITON/TRISIS and Stuxnet-style attacks.
 *
 * Scenario:
 *   A user on an engineering workstation (EWS-03) attempts
 *   to download a program to Safety PLC SIS-01 without
 *   proper authorization. The SIEM detects this as a
 *   potential integrity compromise.
 *
 * MITRE ATT&CK for ICS:
 *   T0843 Program Download
 *   T0866 Modify Program
 *   Tactic: Execution / Impact
 *
 * Reference: TRITON attack (2017) — unauthorized SIS
 * program modification at a Saudi petrochemical plant.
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
#include "../include/threat_intel.h"

int main(void)
{
    printf("═════════════════════════════════════════════════════\n");
    printf("  SIEM PLC Unauthorized Access Detection Demo\n");
    printf("  TRITON/TRISIS Scenario — MITRE T0843 Program Download\n");
    printf("═════════════════════════════════════════════════════\n\n");

    /* Initialize subsystems */
    siem_log_collector_t collector;
    siem_log_collector_init(&collector);

    siem_correlation_engine_t engine;
    siem_correlation_engine_init(&engine, 600); /* 10-min window */

    siem_alert_manager_t alert_mgr;
    siem_alert_manager_init(&alert_mgr);

    siem_ir_manager_t ir;
    siem_ir_manager_init(&ir);
    siem_ir_manager_load_standard_playbooks(&ir);

    siem_ti_manager_t ti;
    siem_ti_manager_init(&ti);
    siem_ti_manager_load_ics_actors(&ti);
    printf("[+] Loaded %u ICS threat actor profiles\n", ti.actor_count);

    /* Register log sources */
    siem_log_collector_register_source(&collector,
        SIEM_SRC_PLC, SIEM_FMT_MODBUS_AUDIT, 4,
        "SIS-01", "192.168.2.100", 502);
    siem_log_collector_register_source(&collector,
        SIEM_SRC_EWS, SIEM_FMT_SYSLOG_RFC5424, 3,
        "EWS-03", "192.168.1.30", 514);

    /* ── Load PLC Unauthorized Access Detection Rule ── */
    siem_correlation_rule_t plc_rule;
    siem_correlation_rule_init(&plc_rule);
    strncpy(plc_rule.name, "PLC Unauthorized Program Download",
            SIEM_MAX_RULE_NAME_LEN);
    strncpy(plc_rule.description,
        "Detects unauthorized PLC program download or firmware "
        "modification attempts. Triggers on any FC=0x2B (Write File Record) "
        "or FC=0x18 (Write Multiple Registers) to safety PLC addresses.",
        SIEM_MAX_RULE_DESC_LEN);
    plc_rule.type = SIEM_RULE_SINGLE;
    plc_rule.alert_priority = SIEM_PRIORITY_CRITICAL;
    plc_rule.alert_severity = SIEM_SEV_EMERGENCY;
    plc_rule.mapped_tactic = SIEM_TACTIC_IMPACT;
    plc_rule.mapped_technique = SIEM_TECH_T0843_PROGRAM_DOWNLOAD;
    siem_correlation_rule_add_condition(&plc_rule,
        SIEM_FIELD_DST_IP, SIEM_OP_STARTS_WITH, "192.168.2");
    siem_correlation_rule_add_condition(&plc_rule,
        SIEM_FIELD_MESSAGE, SIEM_OP_CONTAINS, "WRITE");

    siem_correlation_engine_load_rule(&engine, &plc_rule);
    printf("[+] Loaded rule: %s\n\n", plc_rule.name);

    /* Register known-malicious IPs as IOCs */
    siem_ti_manager_add_ioc(&ti, SIEM_IOC_IPV4, "10.0.0.200",
        SIEM_TI_ISAC, 0.95, SIEM_SEV_CRITICAL);
    siem_ti_manager_add_ioc(&ti, SIEM_IOC_HASH_SHA256,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        SIEM_TI_OPEN_SOURCE, 0.75, SIEM_SEV_ERROR);
    printf("[+] Loaded %u IOCs\n\n", ti.ioc_count);

    /* ── Simulate Normal Operations ── */
    printf("── Normal Operations ──\n");
    const char* normal_msgs[] = {
        "192.168.1.20:45678 -> 192.168.2.100:502 FC=3 BYTES=12",
        "192.168.1.20:45680 -> 192.168.2.101:502 FC=1 BYTES=8",
        "192.168.1.21:50001 -> 192.168.2.100:502 FC=6 BYTES=10",
    };

    for (int i = 0; i < 3; i++) {
        siem_event_t evt;
        siem_event_init(&evt);
        evt.event_id = (uint64_t)(200 + i);
        siem_parse_modbus_audit(normal_msgs[i], strlen(normal_msgs[i]), &evt);
        evt.event_id = (uint64_t)(200 + i);

        siem_alert_t dummy[4];
        uint32_t n = siem_correlation_engine_process(&engine, &evt, dummy, 4);
        printf("  Event %d: %-50s → %s alerts\n",
               i + 1, normal_msgs[i], n == 0 ? "0" : "ALERT!");
    }

    /* ── Simulate Unauthorized PLC Write ── */
    printf("\n── Attack: Unauthorized PLC Program Download ──\n");
    const char* attack_msgs[] = {
        /* EWS-03 writes to SIS-01 safety PLC */
        "192.168.1.30:51234 -> 192.168.2.100:502 FC=WRITE_FILE BYTES=4096",
        /* Unauthorized firmware module write */
        "192.168.1.30:51235 -> 192.168.2.100:502 FC=WRITE_MULTIPLE BYTES=8192",
    };

    int total_alerts = 0;
    siem_alert_t alerts[8];
    int attack_detected = 0;

    for (int i = 0; i < 2; i++) {
        siem_event_t evt;
        siem_event_init(&evt);
        evt.event_id = (uint64_t)(300 + i);
        siem_parse_modbus_audit(attack_msgs[i], strlen(attack_msgs[i]), &evt);
        evt.event_id = (uint64_t)(300 + i);
        evt.source_zone = 3;
        evt.dest_zone = 4;

        /* Check against threat intel */
        siem_ioc_t matched;
        if (siem_ti_match(&ti, SIEM_IOC_IPV4, evt.source_ip, &matched)) {
            printf("  [!] IOC match: source IP %s matches known threat (%.0f%% confidence)\n",
                   evt.source_ip, matched.confidence * 100.0);
        }

        uint32_t n = siem_correlation_engine_process(
            &engine, &evt, alerts + total_alerts, 4);

        if (n > 0) {
            printf("  >> CRITICAL ALERT: Unauthorized PLC write detected!\n");
            attack_detected = 1;
            for (uint32_t j = 0; j < n && total_alerts < 8; j++) {
                siem_alert_manager_create(&alert_mgr, &alerts[total_alerts]);
                total_alerts++;
            }
        }
        printf("  Event: %s\n", attack_msgs[i]);
    }

    /* ── Results ── */
    printf("\n── Detection Results ──\n");
    printf("  Events processed: %lu\n",
           (unsigned long)engine.total_events_processed);
    printf("  Alerts generated: %d\n", total_alerts);
    printf("  IOC matches: %lu\n",
           (unsigned long)ti.total_ioc_matches);
    printf("  Attack detected: %s\n\n",
           attack_detected ? "YES — TRITON-style attack pattern" : "NO");

    /* ── Incident Response ── */
    if (attack_detected) {
        printf("── Incident Response — PLC Tamper Playbook ──\n");

        int inc_idx = siem_ir_manager_create_incident(
            &ir,
            "Unauthorized Safety PLC Program Download — SIS-01",
            "EWS-03 (192.168.1.30) initiated unauthorized WRITE_FILE "
            "operation to Safety PLC SIS-01 (192.168.2.100). "
            "This matches TRITON/TRISIS attack patterns (MITRE T0843).",
            SIEM_INC_PLC_TAMPER, SIEM_INCIDENT_CRITICAL,
            4, alerts[0].alert_id);

        printf("  Incident #%lu created: TRITON-style PLC tamper\n",
               (unsigned long)ir.incidents[inc_idx].incident_id);

        siem_ir_manager_attach_playbook(&ir,
            ir.incidents[inc_idx].incident_id, 2);
        printf("  Attached playbook: PLC Unauthorized Access\n");

        /* Execute containment steps */
        for (int step = 0; step < 4; step++) {
            const siem_playbook_step_t* s =
                siem_ir_manager_execute_next_step(
                    &ir, ir.incidents[inc_idx].incident_id);
            if (s) {
                const char* safety_tag = s->safety_critical ? " [SAFETY-CRITICAL]" : "";
                printf("  Step %d: %s [%s]%s\n",
                       s->step_number, s->description,
                       siem_action_type_name(s->action_type), safety_tag);
            }
        }

        /* Record lessons */
        siem_ir_manager_record_lesson(&ir,
            "Safety PLCs must require dual-authorization for program downloads");
        siem_ir_manager_record_lesson(&ir,
            "Implement network whitelist: only authorized EWS IPs can write to PLCs");
    }

    printf("\n═════════════════════════════════════════════════════\n");
    printf("  Demo complete.\n");
    printf("  Reference: TRITON attack (2017) — "
           "https://attack.mitre.org/groups/G0087/\n");
    printf("═════════════════════════════════════════════════════\n");

    return 0;
}
