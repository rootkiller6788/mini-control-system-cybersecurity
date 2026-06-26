/**
 * @file incident_response.h
 * @brief Incident Response and Playbooks for ICS/OT SOC — L6/L7
 *
 * Implements NIST SP 800-61 Rev.2 incident response lifecycle
 * for industrial control systems. Includes playbook management,
 * incident tracking, containment actions, and post-incident
 * activity (lessons learned) tracking.
 *
 * References:
 *   - NIST SP 800-61 Rev.2: Computer Security Incident Handling
 *   - IEC 62443-2-1: IACS Security Program
 *   - SANS PICERL: Preparation, Identification, Containment,
 *                   Eradication, Recovery, Lessons Learned
 *
 * Knowledge Mapping:
 *   L3 - Engineering Structures: Incident data model, playbook workflow
 *   L6 - Canonical Problems: Brute-force, PLC tamper, malware IR
 *   L7 - Industrial Applications: ICS-specific containment, safety-aware IR
 */

#ifndef INCIDENT_RESPONSE_H
#define INCIDENT_RESPONSE_H

#include "siem_defs.h"

/* ──────────────────────────────────────────────────
 * Incident Record (L3)
 *
 * Tracks a single security incident from detection
 * through post-incident analysis.
 * ────────────────────────────────────────────────── */
#define SIEM_MAX_INCIDENTS      64
#define SIEM_INC_MAX_DESC       2048
#define SIEM_INC_MAX_EVIDENCE   64
#define SIEM_INC_MAX_ACTIONS    32
#define SIEM_INC_MAX_LESSONS    16

typedef struct {
    uint64_t              incident_id;
    char                  title[SIEM_MAX_ALERT_TITLE_LEN];
    char                  description[SIEM_INC_MAX_DESC];
    siem_incident_category_t category;
    siem_incident_severity_t severity;
    siem_ir_phase_t       current_phase;
    time_t                detected_time;
    time_t                contained_time;
    time_t                eradicated_time;
    time_t                recovered_time;
    time_t                closed_time;
    uint32_t              source_zone;
    uint32_t              affected_zones[8];
    uint32_t              affected_zone_count;
    uint64_t              root_cause_event_id;
    uint32_t              related_alerts[16];
    uint32_t              related_alert_count;
    uint32_t              lead_analyst_id;
    int                   safety_impact;
    int                   production_impact;
    double                financial_impact_est;
    double                downtime_minutes;
    int                   regulatory_reportable;
} siem_incident_t;

/** Initialize an incident record */
void siem_incident_init(siem_incident_t* inc);

/** Advance incident to next IR phase with validation */
int siem_incident_advance_phase(siem_incident_t* inc);

/* ──────────────────────────────────────────────────
 * Playbook Step (L3)
 *
 * A single step in an incident response playbook.
 * ────────────────────────────────────────────────── */
#define SIEM_PB_MAX_STEPS       24
#define SIEM_PB_MAX_STEP_DESC   512
#define SIEM_PB_MAX_NAME_LEN    128

typedef struct {
    uint32_t          step_number;
    siem_action_type_t action_type;
    char              description[SIEM_PB_MAX_STEP_DESC];
    char              command[256];          /**< CLI command or API call */
    uint32_t          expected_duration_min;
    int               requires_approval;
    int               safety_critical;       /**< May affect process safety */
    int               completed;
    time_t            started_time;
    time_t            completed_time;
    uint32_t          completed_by_analyst;
} siem_playbook_step_t;

/* ──────────────────────────────────────────────────
 * Playbook Template (L3/L7)
 *
 * Predefined response procedures for common ICS
 * incident types.
 * ────────────────────────────────────────────────── */
typedef struct {
    uint64_t              playbook_id;
    char                  name[SIEM_PB_MAX_NAME_LEN];
    char                  description[SIEM_MAX_ALERT_DESC_LEN];
    siem_incident_category_t incident_category;
    siem_incident_severity_t default_severity;
    uint32_t              step_count;
    siem_playbook_step_t  steps[SIEM_PB_MAX_STEPS];
    int                   active;
} siem_playbook_t;

/** Initialize a playbook template */
void siem_playbook_init(siem_playbook_t* pb);

/** Add a step to a playbook template */
int siem_playbook_add_step(siem_playbook_t* pb,
                            siem_action_type_t action,
                            const char* desc,
                            const char* cmd,
                            uint32_t duration_min,
                            int needs_approval,
                            int safety_critical);

/* ──────────────────────────────────────────────────
 * Incident Response Manager (L3)
 *
 * Coordinates incident tracking, playbook execution,
 * and evidence collection.
 * ────────────────────────────────────────────────── */
typedef struct {
    siem_incident_t     incidents[SIEM_MAX_INCIDENTS];
    uint32_t            incident_count;
    siem_playbook_t     playbooks[8];
    uint32_t            playbook_count;
    uint64_t            next_incident_id;
    uint64_t            total_incidents_handled;
    /** Evidence log — file paths or artifact references */
    char                evidence_files[SIEM_INC_MAX_EVIDENCE][256];
    uint32_t            evidence_count;
    /** Lessons learned entries */
    char                lessons_learned[SIEM_INC_MAX_LESSONS][512];
    uint32_t            lessons_count;
} siem_ir_manager_t;

/** Initialize the IR manager */
void siem_ir_manager_init(siem_ir_manager_t* ir);

/**
 * @brief Create a new incident from a confirmed alert.
 * @return incident index, -1 on failure
 */
int siem_ir_manager_create_incident(siem_ir_manager_t* ir,
                                     const char* title,
                                     const char* description,
                                     siem_incident_category_t cat,
                                     siem_incident_severity_t sev,
                                     uint32_t source_zone,
                                     uint64_t root_cause_event);

/**
 * @brief Attach a playbook to an incident and initialize step 1.
 * @return 0 on success, -1 if playbook or incident not found
 */
int siem_ir_manager_attach_playbook(siem_ir_manager_t* ir,
                                     uint64_t incident_id,
                                     uint64_t playbook_id);

/**
 * @brief Execute the next pending step in an incident's playbook.
 * Returns the step being executed.
 * @return pointer to step being executed, NULL if all done
 */
const siem_playbook_step_t* siem_ir_manager_execute_next_step(
    siem_ir_manager_t* ir, uint64_t incident_id);

/**
 * @brief Log an evidence file to the IR system.
 * @return evidence index, -1 on full
 */
int siem_ir_manager_log_evidence(siem_ir_manager_t* ir,
                                  const char* file_path);

/**
 * @brief Record a lessons-learned entry.
 * @return entry index, -1 on full
 */
int siem_ir_manager_record_lesson(siem_ir_manager_t* ir,
                                   const char* lesson);

/**
 * @brief Load predefined ICS playbook templates.
 *
 * Preloaded templates:
 *   - ICS Brute Force Response
 *   - PLC Unauthorized Access
 *   - Malware/Stuxnet-style Response
 *   - DoS on IACS Network
 *   - Safety System Bypass Alert
 *
 * @return number of playbooks loaded
 */
uint32_t siem_ir_manager_load_standard_playbooks(siem_ir_manager_t* ir);

/**
 * @brief Compute incident containment time SLA.
 *
 * For ICS: containment must NOT cause safety shutdown.
 * SLA targets per severity:
 *   Critical: 30 min, High: 2 hr, Medium: 8 hr, Low: 48 hr
 */
uint32_t siem_incident_containment_sla_min(siem_incident_severity_t sev);

/**
 * @brief Check if incident containment is within SLA.
 */
int siem_incident_within_containment_sla(const siem_incident_t* inc);

#endif /* INCIDENT_RESPONSE_H */
