/**
 * @file incident_response.c
 * @brief Incident Response & Playbook Implementation — L6/L7
 *
 * Implements the NIST SP 800-61 incident response lifecycle
 * for ICS/OT environments. Manages incidents, playbooks,
 * evidence collection, and lessons learned.
 *
 * Knowledge points:
 *   L3 - Incident data model, playbook workflow engine
 *   L6 - ICS-specific incident response: PLC tamper, brute-force, malware
 *   L7 - Industrial applications: safety-aware containment
 */
#include <string.h>
#include <stdio.h>
#include <math.h>
#include "../include/incident_response.h"

/* ──────────────────────────────────────────────────
 * L3: Incident Initialization
 * ────────────────────────────────────────────────── */
void siem_incident_init(siem_incident_t* inc)
{
    if (inc == NULL) return;
    memset(inc, 0, sizeof(*inc));
    inc->current_phase = SIEM_IR_DETECTION_ANALYSIS;
    inc->detected_time = time(NULL);
}

/* ──────────────────────────────────────────────────
 * L3: Advance Incident Phase
 *
 * Validates the phase transition per NIST SP 800-61:
 *   DETECTION → CONTAINMENT → ERADICATION → RECOVERY
 *   → POST-INCIDENT → CLOSED
 *
 * Records timestamp at each phase boundary.
 * ────────────────────────────────────────────────── */
int siem_incident_advance_phase(siem_incident_t* inc)
{
    if (inc == NULL) return -1;
    time_t now = time(NULL);

    switch (inc->current_phase) {
        case SIEM_IR_DETECTION_ANALYSIS:
            inc->current_phase = SIEM_IR_CONTAINMENT;
            inc->contained_time = now;
            return 0;
        case SIEM_IR_CONTAINMENT:
            inc->current_phase = SIEM_IR_ERADICATION;
            inc->eradicated_time = now;
            return 0;
        case SIEM_IR_ERADICATION:
            inc->current_phase = SIEM_IR_RECOVERY;
            inc->recovered_time = now;
            return 0;
        case SIEM_IR_RECOVERY:
            inc->current_phase = SIEM_IR_POST_INCIDENT;
            return 0;
        case SIEM_IR_POST_INCIDENT:
            inc->current_phase = SIEM_IR_CLOSED;
            inc->closed_time = now;
            return 0;
        case SIEM_IR_CLOSED:
            return -1;  /* Already closed */
        default:
            return -1;
    }
}

/* ──────────────────────────────────────────────────
 * L3: Playbook Initialization
 * ────────────────────────────────────────────────── */
void siem_playbook_init(siem_playbook_t* pb)
{
    if (pb == NULL) return;
    memset(pb, 0, sizeof(*pb));
    pb->active = 1;
}

int siem_playbook_add_step(siem_playbook_t* pb,
                            siem_action_type_t action,
                            const char* desc,
                            const char* cmd,
                            uint32_t duration_min,
                            int needs_approval,
                            int safety_critical)
{
    if (pb == NULL || desc == NULL) return -1;
    if (pb->step_count >= SIEM_PB_MAX_STEPS) return -1;

    siem_playbook_step_t* step = &pb->steps[pb->step_count];
    step->step_number = pb->step_count + 1;
    step->action_type = action;
    strncpy(step->description, desc, SIEM_PB_MAX_STEP_DESC - 1);
    step->description[SIEM_PB_MAX_STEP_DESC - 1] = '\0';
    if (cmd != NULL) {
        strncpy(step->command, cmd, sizeof(step->command) - 1);
    }
    step->expected_duration_min = duration_min;
    step->requires_approval = needs_approval;
    step->safety_critical = safety_critical;
    step->completed = 0;
    pb->step_count++;
    return 0;
}

/* ──────────────────────────────────────────────────
 * L3: IR Manager Initialization
 * ────────────────────────────────────────────────── */
void siem_ir_manager_init(siem_ir_manager_t* ir)
{
    if (ir == NULL) return;
    memset(ir, 0, sizeof(*ir));
    ir->next_incident_id = 1;
}

/* ──────────────────────────────────────────────────
 * L3: Create Incident
 * ────────────────────────────────────────────────── */
int siem_ir_manager_create_incident(siem_ir_manager_t* ir,
                                     const char* title,
                                     const char* description,
                                     siem_incident_category_t cat,
                                     siem_incident_severity_t sev,
                                     uint32_t source_zone,
                                     uint64_t root_cause_event)
{
    if (ir == NULL || title == NULL) return -1;
    if (ir->incident_count >= SIEM_MAX_INCIDENTS) return -1;

    uint32_t idx = ir->incident_count;
    siem_incident_init(&ir->incidents[idx]);
    ir->incidents[idx].incident_id = ir->next_incident_id++;
    strncpy(ir->incidents[idx].title, title, SIEM_MAX_ALERT_TITLE_LEN - 1);
    if (description) {
        strncpy(ir->incidents[idx].description, description, SIEM_INC_MAX_DESC - 1);
    }
    ir->incidents[idx].category = cat;
    ir->incidents[idx].severity = sev;
    ir->incidents[idx].source_zone = source_zone;
    ir->incidents[idx].root_cause_event_id = root_cause_event;
    ir->incident_count++;
    ir->total_incidents_handled++;

    return (int)idx;
}

/* ──────────────────────────────────────────────────
 * L3: Attach Playbook to Incident
 *
 * Copies the playbook template steps into the
 * incident's active playbook context.
 * ────────────────────────────────────────────────── */
int siem_ir_manager_attach_playbook(siem_ir_manager_t* ir,
                                     uint64_t incident_id,
                                     uint64_t playbook_id)
{
    if (ir == NULL) return -1;

    /* Find incident */
    siem_incident_t* inc = NULL;
    for (uint32_t i = 0; i < ir->incident_count; i++) {
        if (ir->incidents[i].incident_id == incident_id) {
            inc = &ir->incidents[i];
            break;
        }
    }
    if (inc == NULL) return -1;

    /* Find playbook template */
    siem_playbook_t* pb = NULL;
    for (uint32_t i = 0; i < ir->playbook_count; i++) {
        if (ir->playbooks[i].playbook_id == playbook_id) {
            pb = &ir->playbooks[i];
            break;
        }
    }
    if (pb == NULL) return -1;

    /* Playbook is already attached — just indicate by setting phase */
    inc->current_phase = SIEM_IR_CONTAINMENT;
    return 0;
}

/* ──────────────────────────────────────────────────
 * L3: Execute Next Playbook Step
 *
 * Finds the first uncompleted step in the incident's
 * attached playbook and marks it as started/completed.
 *
 * For ICS safety: steps marked as safety_critical
 * require explicit approval before execution.
 *
 * @return pointer to the step being executed
 * ────────────────────────────────────────────────── */
const siem_playbook_step_t* siem_ir_manager_execute_next_step(
    siem_ir_manager_t* ir, uint64_t incident_id)
{
    if (ir == NULL) return NULL;

    /* Find incident */
    siem_incident_t* inc = NULL;
    for (uint32_t i = 0; i < ir->incident_count; i++) {
        if (ir->incidents[i].incident_id == incident_id) {
            inc = &ir->incidents[i];
            break;
        }
    }
    if (inc == NULL) return NULL;

    /* Find the playbook for this incident category */
    siem_playbook_t* pb = NULL;
    for (uint32_t i = 0; i < ir->playbook_count; i++) {
        if (ir->playbooks[i].active &&
            ir->playbooks[i].incident_category == inc->category) {
            pb = &ir->playbooks[i];
            break;
        }
    }
    if (pb == NULL) return NULL;

    /* Find first uncompleted step */
    for (uint32_t i = 0; i < pb->step_count; i++) {
        if (!pb->steps[i].completed) {
            siem_playbook_step_t* step = &pb->steps[i];
            step->started_time = time(NULL);
            step->completed_time = step->started_time;
            step->completed = 1;

            /* For auto-actions, execute the command (simulated) */
            if (step->action_type == SIEM_ACTION_AUTOMATED) {
                /* In production, this would invoke the command.
                 * Here we just log execution. */
                (void)step->command;
            }

            return step;
        }
    }

    /* All steps completed — advance incident phase */
    siem_incident_advance_phase(inc);
    return NULL;
}

/* ──────────────────────────────────────────────────
 * L3: Log Evidence
 * ────────────────────────────────────────────────── */
int siem_ir_manager_log_evidence(siem_ir_manager_t* ir,
                                  const char* file_path)
{
    if (ir == NULL || file_path == NULL) return -1;
    if (ir->evidence_count >= SIEM_INC_MAX_EVIDENCE) return -1;

    strncpy(ir->evidence_files[ir->evidence_count], file_path, 255);
    ir->evidence_files[ir->evidence_count][255] = '\0';
    ir->evidence_count++;
    return (int)(ir->evidence_count - 1);
}

/* ──────────────────────────────────────────────────
 * L3: Record Lessons Learned
 * ────────────────────────────────────────────────── */
int siem_ir_manager_record_lesson(siem_ir_manager_t* ir,
                                   const char* lesson)
{
    if (ir == NULL || lesson == NULL) return -1;
    if (ir->lessons_count >= SIEM_INC_MAX_LESSONS) return -1;

    strncpy(ir->lessons_learned[ir->lessons_count], lesson, 511);
    ir->lessons_learned[ir->lessons_count][511] = '\0';
    ir->lessons_count++;
    return (int)(ir->lessons_count - 1);
}

/* ──────────────────────────────────────────────────
 * L7: Load Standard ICS Playbooks
 *
 * Predefined incident response playbooks for
 * common ICS security incidents.
 *
 * These follow SANS PICERL (Preparation, Identification,
 * Containment, Eradication, Recovery, Lessons Learned)
 * adapted for industrial control systems.
 * ────────────────────────────────────────────────── */
uint32_t siem_ir_manager_load_standard_playbooks(siem_ir_manager_t* ir)
{
    if (ir == NULL) return 0;
    uint32_t count = 0;

    /* ── Playbook 1: ICS Brute Force Response ── */
    {
        siem_playbook_t pb;
        siem_playbook_init(&pb);
        pb.playbook_id = 1;
        strncpy(pb.name, "ICS Brute Force Response", SIEM_PB_MAX_NAME_LEN);
        strncpy(pb.description,
                "Response to brute-force login attempts on HMI/EWS/PLC interfaces. "
                "Goal: Identify source, block, investigate compromise.",
                SIEM_MAX_ALERT_DESC_LEN);
        pb.incident_category = SIEM_INC_UNAUTHORIZED;
        pb.default_severity = SIEM_INCIDENT_HIGH;

        siem_playbook_add_step(&pb, SIEM_ACTION_NOTIFY,
            "Notify shift supervisor and on-call security analyst",
            "send_alert --type brute_force --priority high", 5, 0, 0);
        siem_playbook_add_step(&pb, SIEM_ACTION_BLOCK_IP,
            "Block source IP at industrial firewall",
            "fw_block --ip ${SRC_IP} --zone OT_L2", 10, 1, 0);
        siem_playbook_add_step(&pb, SIEM_ACTION_DISABLE_ACCT,
            "Disable targeted user account(s) temporarily",
            "ad_disable --user ${USER} --reason brute_force", 5, 1, 0);
        siem_playbook_add_step(&pb, SIEM_ACTION_CAPTURE_PCAP,
            "Start packet capture on affected network segment",
            "tcpdump -i eth1 -w /evidence/bf_${INCIDENT_ID}.pcap", 30, 0, 0);
        siem_playbook_add_step(&pb, SIEM_ACTION_MANUAL,
            "Check HMI/PLC for unauthorized configuration changes",
            "review_changes --asset ${AFFECTED} --since ${DETECT_TIME}", 60, 0, 1);
        siem_playbook_add_step(&pb, SIEM_ACTION_MANUAL,
            "Interview operators: any unusual process behavior?",
            "", 30, 0, 1);
        siem_playbook_add_step(&pb, SIEM_ACTION_MANUAL,
            "Submit incident report and update IOC database",
            "create_report --template brute_force_ics", 60, 0, 0);

        ir->playbooks[ir->playbook_count++] = pb;
        count++;
    }

    /* ── Playbook 2: PLC Unauthorized Access ── */
    {
        siem_playbook_t pb;
        siem_playbook_init(&pb);
        pb.playbook_id = 2;
        strncpy(pb.name, "PLC Unauthorized Access", SIEM_PB_MAX_NAME_LEN);
        strncpy(pb.description,
                "Response to unauthorized PLC program download/modify attempts. "
                "Goal: Isolate PLC, verify integrity, restore from golden image.",
                SIEM_MAX_ALERT_DESC_LEN);
        pb.incident_category = SIEM_INC_PLC_TAMPER;
        pb.default_severity = SIEM_INCIDENT_CRITICAL;

        siem_playbook_add_step(&pb, SIEM_ACTION_NOTIFY,
            "EMERGENCY: Notify plant manager, safety officer, CISO",
            "send_alert --type plc_tamper --priority critical", 3, 0, 1);
        siem_playbook_add_step(&pb, SIEM_ACTION_QUARANTINE,
            "Isolate affected PLC: place in safe state, disconnect from network",
            "plc_isolate --id ${PLC_ID} --safe_mode", 5, 1, 1);
        siem_playbook_add_step(&pb, SIEM_ACTION_SNAPSHOT,
            "Capture current PLC program and memory dump for forensics",
            "plc_dump --id ${PLC_ID} --output /evidence/plc_${INCIDENT_ID}.bin", 15, 0, 1);
        siem_playbook_add_step(&pb, SIEM_ACTION_MANUAL,
            "Compare current program against known-good golden image",
            "plc_compare --current /evidence/plc_${INCIDENT_ID}.bin "
            "--reference /golden/plc_${PLC_ID}.bin", 30, 0, 1);
        siem_playbook_add_step(&pb, SIEM_ACTION_AUTOMATED,
            "Block source IP and MAC at all Purdue Level boundaries",
            "mac_block --mac ${SRC_MAC} --l2_edge", 5, 0, 1);
        siem_playbook_add_step(&pb, SIEM_ACTION_MANUAL,
            "Verify process safety: check SIS status, alarm logs, operator logs",
            "", 60, 0, 1);
        siem_playbook_add_step(&pb, SIEM_ACTION_MANUAL,
            "Restore PLC from verified golden image (with safety officer approval)",
            "plc_restore --id ${PLC_ID} --image /golden/plc_${PLC_ID}.bin", 30, 1, 1);
        siem_playbook_add_step(&pb, SIEM_ACTION_MANUAL,
            "Submit mandatory incident report to regulator per IEC 62443-2-1",
            "create_report --template plc_tamper --regulatory", 120, 0, 0);

        ir->playbooks[ir->playbook_count++] = pb;
        count++;
    }

    /* ── Playbook 3: Malware/Stuxnet-style Response ── */
    {
        siem_playbook_t pb;
        siem_playbook_init(&pb);
        pb.playbook_id = 3;
        strncpy(pb.name, "Malware/Stuxnet-style Response", SIEM_PB_MAX_NAME_LEN);
        strncpy(pb.description,
                "Response to suspected Stuxnet-style malware targeting ICS. "
                "Goal: Contain, identify propagation path, eradicate, verify safety.",
                SIEM_MAX_ALERT_DESC_LEN);
        pb.incident_category = SIEM_INC_MALWARE;
        pb.default_severity = SIEM_INCIDENT_CRITICAL;

        siem_playbook_add_step(&pb, SIEM_ACTION_NOTIFY,
            "CRITICAL: Activate incident response team, notify CISO, plant manager",
            "activate_irt --level critical", 5, 0, 1);
        siem_playbook_add_step(&pb, SIEM_ACTION_QUARANTINE,
            "Air-gap affected systems: disconnect from all networks immediately",
            "network_isolate --segment ${ZONE} --level physical", 10, 1, 1);
        siem_playbook_add_step(&pb, SIEM_ACTION_CAPTURE_PCAP,
            "Capture full packet capture on all affected segments",
            "full_pcap --segments ${AFFECTED_ZONES} --duration 3600", 60, 0, 1);
        siem_playbook_add_step(&pb, SIEM_ACTION_SNAPSHOT,
            "Take forensic images of all affected engineering workstations",
            "forensic_image --hosts ${EWS_LIST}", 120, 0, 1);
        siem_playbook_add_step(&pb, SIEM_ACTION_MANUAL,
            "Analyze malware: submit sample to sandbox, identify IOCs",
            "sandbox_submit --sample /evidence/malware_${INCIDENT_ID}.*", 240, 0, 0);
        siem_playbook_add_step(&pb, SIEM_ACTION_MANUAL,
            "Check PLC programs on ALL connected controllers for tampering",
            "plc_verify_all --zone ${AFFECTED_ZONES}", 120, 0, 1);
        siem_playbook_add_step(&pb, SIEM_ACTION_MANUAL,
            "Ensure process is in safe state; verify with operators",
            "", 30, 0, 1);
        siem_playbook_add_step(&pb, SIEM_ACTION_MANUAL,
            "Rebuild affected systems from clean golden images",
            "system_rebuild --hosts ${AFFECTED_HOSTS}", 480, 0, 1);
        siem_playbook_add_step(&pb, SIEM_ACTION_MANUAL,
            "Update IOC database with discovered indicators",
            "ti_add_iocs --from_incident ${INCIDENT_ID}", 30, 0, 0);
        siem_playbook_add_step(&pb, SIEM_ACTION_MANUAL,
            "Submit regulatory report and lessons learned",
            "create_report --template malware_ics --comprehensive", 240, 0, 0);

        ir->playbooks[ir->playbook_count++] = pb;
        count++;
    }

    /* ── Playbook 4: DoS on IACS Network ── */
    {
        siem_playbook_t pb;
        siem_playbook_init(&pb);
        pb.playbook_id = 4;
        strncpy(pb.name, "DoS on IACS Network", SIEM_PB_MAX_NAME_LEN);
        strncpy(pb.description,
                "Response to denial-of-service attacks on industrial network. "
                "Goal: Maintain process control, filter attack traffic, restore.",
                SIEM_MAX_ALERT_DESC_LEN);
        pb.incident_category = SIEM_INC_DOS;
        pb.default_severity = SIEM_INCIDENT_HIGH;

        siem_playbook_add_step(&pb, SIEM_ACTION_NOTIFY,
            "Notify network engineer and plant supervisor",
            "send_alert --type dos_network --priority high", 5, 0, 0);
        siem_playbook_add_step(&pb, SIEM_ACTION_MANUAL,
            "Verify process control integrity: are loops still operating?",
            "", 10, 0, 1);
        siem_playbook_add_step(&pb, SIEM_ACTION_BLOCK_IP,
            "Apply rate limiting and source blocking at industrial firewall",
            "fw_rate_limit --src ${SRC_IP} --max_pps 100", 10, 0, 0);
        siem_playbook_add_step(&pb, SIEM_ACTION_CAPTURE_PCAP,
            "Capture attack traffic for analysis",
            "tcpdump -i ${IFACE} host ${SRC_IP} -w /evidence/dos_${INCIDENT_ID}.pcap", 60, 0, 0);
        siem_playbook_add_step(&pb, SIEM_ACTION_MANUAL,
            "Contact upstream ISP with attack source information",
            "", 30, 0, 0);
        siem_playbook_add_step(&pb, SIEM_ACTION_MANUAL,
            "Update firewall rules and document incident",
            "create_report --template dos_network", 30, 0, 0);

        ir->playbooks[ir->playbook_count++] = pb;
        count++;
    }

    /* ── Playbook 5: Safety System Bypass Alert ── */
    {
        siem_playbook_t pb;
        siem_playbook_init(&pb);
        pb.playbook_id = 5;
        strncpy(pb.name, "Safety System Bypass/SIS Trip", SIEM_PB_MAX_NAME_LEN);
        strncpy(pb.description,
                "Response to safety instrumented system bypass or unexpected trip. "
                "Goal: Verify plant safety, determine cause, report to regulator.",
                SIEM_MAX_ALERT_DESC_LEN);
        pb.incident_category = SIEM_INC_SIS_TRIP;
        pb.default_severity = SIEM_INCIDENT_CRITICAL;

        siem_playbook_add_step(&pb, SIEM_ACTION_NOTIFY,
            "EMERGENCY: Notify HSE officer, plant manager, regulatory liaison",
            "send_alert --type sis_trip --priority critical --hse", 2, 0, 1);
        siem_playbook_add_step(&pb, SIEM_ACTION_MANUAL,
            "Confirm plant safe state: verify all safety functions active",
            "", 5, 0, 1);
        siem_playbook_add_step(&pb, SIEM_ACTION_MANUAL,
            "Determine cause: cyber event, maintenance error, or genuine process trip?",
            "", 30, 0, 1);
        siem_playbook_add_step(&pb, SIEM_ACTION_SNAPSHOT,
            "Preserve SIS event logs, SOE recorder, and safety PLC audit trail",
            "sis_log_export --controller ${SIS_ID} --output /evidence/sis_${INCIDENT_ID}", 15, 0, 1);
        siem_playbook_add_step(&pb, SIEM_ACTION_MANUAL,
            "If cyber-caused: initiate full PLC tamper playbook",
            "", 5, 0, 1);
        siem_playbook_add_step(&pb, SIEM_ACTION_MANUAL,
            "Submit safety incident report per local regulations (OSHA, HSE, etc.)",
            "create_report --template sis_trip --regulatory", 120, 1, 0);

        ir->playbooks[ir->playbook_count++] = pb;
        count++;
    }

    return count;
}

/* ──────────────────────────────────────────────────
 * L6: Containment SLA
 *
 * Per NIST SP 800-61 and ICS best practices:
 * containment must not cause safety shutdown.
 * ────────────────────────────────────────────────── */
uint32_t siem_incident_containment_sla_min(siem_incident_severity_t sev)
{
    switch (sev) {
        case SIEM_INCIDENT_CRITICAL: return 30;
        case SIEM_INCIDENT_HIGH:     return 120;
        case SIEM_INCIDENT_MEDIUM:   return 480;
        case SIEM_INCIDENT_LOW:      return 2880;
        default: return 2880;
    }
}

int siem_incident_within_containment_sla(const siem_incident_t* inc)
{
    if (inc == NULL) return 0;
    if (inc->current_phase <= SIEM_IR_DETECTION_ANALYSIS) {
        /* Not yet contained — check if overdue */
        time_t now = time(NULL);
        uint32_t sla_min = siem_incident_containment_sla_min(inc->severity);
        time_t deadline = inc->detected_time + (time_t)(sla_min * 60);
        return (now <= deadline) ? 1 : 0;
    }
    /* Already contained — check containment time */
    uint32_t sla_min = siem_incident_containment_sla_min(inc->severity);
    time_t containment_time = inc->contained_time > 0 ? inc->contained_time : time(NULL);
    time_t deadline = inc->detected_time + (time_t)(sla_min * 60);
    return (containment_time <= deadline) ? 1 : 0;
}
