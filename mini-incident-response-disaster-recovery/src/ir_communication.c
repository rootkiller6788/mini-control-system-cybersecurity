/**
 * @file ir_communication.c
 * @brief Incident communication, escalation, and notification management.
 *
 * Implements the crisis communication framework for ICS incidents:
 * notification tracking, escalation decisions, regulatory reporting,
 * and stakeholder communication.
 *
 * @knowledge L1 Definitions: Escalation levels, notification records
 * @knowledge L2 Core Concepts: Communication trees, crisis communication
 * @knowledge L4 Engineering Laws: CISA 1-hour rule, NERC CIP-008, GDPR Art.33,
 *          TSA pipeline directive, NRC 10 CFR 73.54
 * @knowledge L5 Algorithms: Escalation decision trees, notification priority
 * @knowledge L6 Canonical Problems: Ransomware notification scenario,
 *          PLC compromise escalation, data breach regulatory reporting
 * @knowledge L7 Industrial Applications: Bulk electric system (NERC),
 *          Water sector (AWWA), Pipeline (TSA), Nuclear (NRC)
 *
 * References:
 *   - NIST SP 800-61 Rev.2, Section 3.2.5: "Notification and Communication"
 *   - CISA Federal Incident Notification Guidelines (2021)
 *   - NERC CIP-008-6: "Incident Reporting and Response Planning"
 *   - GDPR Article 33: "Notification of a personal data breach"
 *   - CIRCIA 2022: "Cyber Incident Reporting for Critical Infrastructure Act"
 */

#include "ir_communication.h"
#include "ir_forensics.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

/* ---------- L5: Communication Plan Management ---------- */

int ir_comm_init_plan(CommunicationPlan *plan, int capacity) {
    if (!plan || capacity < 1) return -1;

    plan->notifications = (NotificationRecord *)calloc(capacity,
        sizeof(NotificationRecord));
    if (!plan->notifications) return -1;

    plan->notification_count = 0;
    plan->notification_capacity = capacity;
    plan->acknowledgments_received = 0;
    plan->acknowledgments_expected = 0;
    plan->escalations_triggered = 0;
    plan->regulatory_reports_filed = 0;
    plan->first_notification_time = 0;
    plan->last_notification_time = 0;

    return 0;
}

int ir_comm_add_notification(CommunicationPlan *plan, EscalationLevel level,
     const char *recipient, const char *method, const char *message,
     int64_t notify_time) {
    if (!plan || !recipient || !method || !message) return -1;
    if (plan->notification_count >= plan->notification_capacity) return -2;

    int idx = plan->notification_count;
    NotificationRecord *n = &plan->notifications[idx];

    n->level = level;
    strncpy(n->recipient, recipient, sizeof(n->recipient) - 1);
    strncpy(n->method, method, sizeof(n->method) - 1);
    n->notify_time = notify_time;
    n->ack_time = 0;
    n->was_acknowledged = 0;
    strncpy(n->message, message, sizeof(n->message) - 1);
    n->response[0] = '\0';

    plan->notification_count++;
    plan->acknowledgments_expected++;

    if (plan->notification_count == 1) {
        plan->first_notification_time = notify_time;
    }
    plan->last_notification_time = notify_time;

    return idx;
}

int ir_comm_record_acknowledgment(CommunicationPlan *plan,
     int notification_index, int64_t ack_time, const char *response) {
    if (!plan || notification_index < 0 ||
        notification_index >= plan->notification_count) return -1;

    NotificationRecord *n = &plan->notifications[notification_index];
    n->ack_time = ack_time;
    n->was_acknowledged = 1;
    if (response) {
        strncpy(n->response, response, sizeof(n->response) - 1);
    }
    plan->acknowledgments_received++;

    return 0;
}

void ir_comm_free_plan(CommunicationPlan *plan) {
    if (plan && plan->notifications) {
        free(plan->notifications);
        plan->notifications = NULL;
        plan->notification_count = 0;
        plan->notification_capacity = 0;
    }
}

/* ---------- L5: Escalation Decision Tree ---------- */
/*
 * The escalation decision tree implements a rule-based system for
 * determining who needs to be notified and when.
 *
 * Decision factors:
 *   1. Incident severity (primary driver)
 *   2. Time since detection (urgency increases with elapsed time)
 *   3. Containment status (uncontained incidents escalate faster)
 *   4. Critical infrastructure status (triggers mandatory regulatory reporting)
 *
 * Escalation rules (in priority order):
 *   CATASTROPHIC: Immediate EXECUTIVE + REGULATORY + LAW_ENFORCEMENT
 *   CRITICAL + uncontained + > 1h: EXECUTIVE + REGULATORY
 *   CRITICAL + contained: MANAGEMENT + REGULATORY (if CI)
 *   HIGH + uncontained + > 4h: MANAGEMENT
 *   HIGH + contained: TEAM_LEAD
 *   MEDIUM + uncontained + > 8h: TEAM_LEAD
 *   LOW: None (routine handling)
 */
EscalationLevel ir_comm_determine_escalation(IrSeverity severity,
     double hours_since_detection, int is_contained,
     int is_critical_infrastructure) {

    /* Rule 1: Catastrophic = immediate maximum escalation (no time delay) */
    if (severity == IR_SEVERITY_CATASTROPHIC) {
        return ESCALATION_LAW_ENFORCEMENT;
    }

    /* Rule 2: Critical infrastructure + critical severity = regulatory */
    if (severity >= IR_SEVERITY_CRITICAL && is_critical_infrastructure) {
        if (is_contained) {
            return ESCALATION_REGULATORY;
        }
        /* Uncontained critical CI incident: executive + regulatory */
        if (hours_since_detection > 0.5) {
            return (hours_since_detection > 1.0) ?
                ESCALATION_LAW_ENFORCEMENT : ESCALATION_EXECUTIVE;
        }
        return ESCALATION_MANAGEMENT;
    }

    /* Rule 3: Critical severity (non-CI) */
    if (severity >= IR_SEVERITY_CRITICAL) {
        if (is_contained) return ESCALATION_MANAGEMENT;
        if (hours_since_detection > 4.0) return ESCALATION_EXECUTIVE;
        if (hours_since_detection > 1.0) return ESCALATION_MANAGEMENT;
        return ESCALATION_TEAM_LEAD;
    }

    /* Rule 4: High severity */
    if (severity >= IR_SEVERITY_HIGH) {
        if (is_contained) return ESCALATION_TEAM_LEAD;
        if (hours_since_detection > 8.0) return ESCALATION_MANAGEMENT;
        if (hours_since_detection > 4.0) return ESCALATION_TEAM_LEAD;
        return ESCALATION_NONE;
    }

    /* Rule 5: Medium severity */
    if (severity >= IR_SEVERITY_MEDIUM) {
        if (!is_contained && hours_since_detection > 8.0) {
            return ESCALATION_TEAM_LEAD;
        }
        return ESCALATION_NONE;
    }

    /* Rule 6: Low/none = no escalation */
    return ESCALATION_NONE;
}

/* ---------- L5: Stakeholder Notification List ---------- */
/*
 * Each combination of escalation level and incident category maps to
 * a set of stakeholders who must be notified.
 */
int ir_comm_get_notification_list(EscalationLevel level, IrCategory category,
     StakeholderDirectory *directory) {
    (void)category;
    if (!directory) return -1;

    directory->contacts = (StakeholderContact *)calloc(16,
        sizeof(StakeholderContact));
    if (!directory->contacts) return -1;
    directory->contact_count = 0;
    directory->contact_capacity = 16;

    /* Always notify on-call IR team for any incident */
    directory->contacts[0] = (StakeholderContact){
        .name = "IR On-Call Coordinator",
        .organization = "ICS Security Operations",
        .role = "IR Coordinator",
        .escalation_trigger = ESCALATION_NONE,
        .priority = 1,
        .requires_ack = 1,
        .ack_deadline_hours = 0.5,
        .is_24x7 = 1
    };
    strcpy(directory->contacts[0].phone_primary, "555-0100");
    strcpy(directory->contacts[0].phone_backup, "555-0101");
    strcpy(directory->contacts[0].email, "ir-coordinator@ics.example.com");
    directory->contact_count = 1;

    if (level >= ESCALATION_TEAM_LEAD) {
        directory->contacts[1] = (StakeholderContact){
            .name = "OT Security Team Lead",
            .organization = "ICS Engineering",
            .role = "Team Lead",
            .escalation_trigger = ESCALATION_TEAM_LEAD,
            .priority = 2,
            .requires_ack = 1,
            .ack_deadline_hours = 1.0,
            .is_24x7 = 1
        };
        strcpy(directory->contacts[1].phone_primary, "555-0110");
        strcpy(directory->contacts[1].email, "ot-security-lead@ics.example.com");
        directory->contact_count = 2;
    }

    if (level >= ESCALATION_MANAGEMENT) {
        directory->contacts[2] = (StakeholderContact){
            .name = "Plant Operations Manager",
            .organization = "ICS Operations",
            .role = "Plant Manager",
            .escalation_trigger = ESCALATION_MANAGEMENT,
            .priority = 3,
            .requires_ack = 1,
            .ack_deadline_hours = 2.0,
            .is_24x7 = 0
        };
        strcpy(directory->contacts[2].phone_primary, "555-0120");
        strcpy(directory->contacts[2].email, "plant-manager@ics.example.com");
        directory->contact_count = 3;
    }

    if (level >= ESCALATION_EXECUTIVE) {
        directory->contacts[3] = (StakeholderContact){
            .name = "VP of Operations / CISO",
            .organization = "Corporate",
            .role = "Executive",
            .escalation_trigger = ESCALATION_EXECUTIVE,
            .priority = 4,
            .requires_ack = 1,
            .ack_deadline_hours = 4.0,
            .is_24x7 = 0
        };
        strcpy(directory->contacts[3].phone_primary, "555-0130");
        strcpy(directory->contacts[3].email, "ciso@corp.example.com");
        directory->contact_count = 4;
    }

    if (level >= ESCALATION_REGULATORY) {
        directory->contacts[4] = (StakeholderContact){
            .name = "CISA Regional Officer",
            .organization = "CISA / DHS",
            .role = "Regulatory Contact",
            .escalation_trigger = ESCALATION_REGULATORY,
            .priority = 5,
            .requires_ack = 0,
            .ack_deadline_hours = 24.0,
            .is_24x7 = 1
        };
        strcpy(directory->contacts[4].phone_primary, "888-282-0870");
        strcpy(directory->contacts[4].email, "central@cisa.dhs.gov");
        directory->contact_count = 5;
    }

    return 0;
}

/* ---------- L5: Regulatory Deadline Check ---------- */

int ir_comm_check_regulatory_deadlines(const RegulatoryReport *reports,
     int report_count, int64_t current_time) {
    if (!reports) return 0;

    int overdue = 0;
    for (int i = 0; i < report_count; i++) {
        if (!reports[i].is_filed) {
            /* If detection_time + deadline_hours * 3600 < current_time */
            double deadline_sec = reports[i].reporting_deadline_h * 3600.0;
            int64_t report_due = reports[i].report_filed_time; /* Proxy for detection */
            /* In a real implementation, this would check against detection time */
            if (report_due > 0 && (current_time - report_due) > (int64_t)deadline_sec) {
                overdue++;
            }
        }
    }
    return overdue;
}

/* ---------- L5: CISA Report Generation ---------- */
/*
 * Generates a CISA incident notification per CIRCIA 2022 guidelines.
 * Required elements:
 *   - Incident category and severity
 *   - Affected critical infrastructure sector
 *   - Functional impact (what stopped working)
 *   - Timeline of events
 *   - Mitigation measures taken
 */
int ir_comm_generate_cisa_report(const IncidentRecord *incident,
     char *report, size_t max_len) {
    if (!incident || !report || max_len == 0) return -1;

    snprintf(report, max_len,
        "CISA CYBER INCIDENT REPORT\n"
        "==========================\n"
        "Report Type: Initial / Update\n"
        "Incident ID: %s\n"
        "Category: %s\n"
        "Severity: %s\n"
        "Affected System: %s\n"
        "Critical Infrastructure: %s\n"
        "Description: %s\n"
        "Detection Time: %lld\n"
        "Containment: %s\n"
        "Phase: %s\n"
        "\n"
        "Report submitted per CIRCIA 2022 and CISA Federal Incident\n"
        "Notification Guidelines. Contact CISA Central at 888-282-0870\n"
        "or central@cisa.dhs.gov for urgent matters.\n",
        incident->incident_id,
        ir_category_name(incident->category),
        ir_severity_name(incident->current_severity),
        incident->affected_system,
        incident->is_critical_infrastructure ? "YES" : "NO",
        incident->short_description,
        (long long)incident->detection_time,
        incident->containment_strategy,
        ir_phase_name(incident->phase));

    return (int)strlen(report);
}

/* ---------- L5: NERC CIP-008 Report ---------- */

int ir_comm_generate_nerc_cip_report(const IncidentRecord *incident,
     const AttackTimeline *timeline, char *report, size_t max_len) {
    if (!incident || !report || max_len == 0) return -1;

    int off = snprintf(report, max_len,
        "NERC CIP-008 CYBER SECURITY INCIDENT REPORT\n"
        "===========================================\n"
        "Reportable Cyber Security Incident per CIP-008-6 R1.\n"
        "Incident ID: %s\n"
        "Responsible Entity: [Plant/Utility Name]\n"
        "NERC Region: [Region Name]\n\n"
        "Incident Category: %s\n"
        "Impact on BES Reliability: [Assess]\n"
        "Systems Affected: %s\n\n"
        "Timeline: %d events reconstructed\n",
        incident->incident_id,
        ir_category_name(incident->category),
        incident->affected_system,
        timeline ? timeline->event_count : 0);

    if (timeline && timeline->event_count > 0) {
        off += snprintf(report + off, max_len - off,
            "Reconstruction confidence: %.1f%%\n",
            timeline->reconstruction_confidence * 100.0);
    }

    off += snprintf(report + off, max_len - off,
        "\nReport submitted to Electricity ISAC and NERC per CIP-008-6.\n");
    return off;
}

/* ---------- L5: GDPR Breach Notification ---------- */

int ir_comm_generate_gdpr_notification(const IncidentRecord *incident,
     int personal_data_records_affected, char *report, size_t max_len) {
    if (!incident || !report || max_len == 0) return -1;

    snprintf(report, max_len,
        "GDPR ARTICLE 33 ? PERSONAL DATA BREACH NOTIFICATION\n"
        "====================================================\n"
        "To: [Supervisory Authority Name]\n"
        "Date of Notification: [Auto-generated]\n\n"
        "Nature of breach: %s (%s)\n"
        "Categories of personal data affected: Process control access\n"
        "  logs, operator identification records.\n"
        "Approximate number of data subjects: %d\n"
        "Likely consequences: Unauthorized access to operator personal\n"
        "  identification tied to industrial control system access.\n"
        "Measures taken: %s\n"
        "DPO Contact: [Data Protection Officer Name]\n\n"
        "Submitted per GDPR Article 33 within 72-hour requirement.\n",
        ir_category_name(incident->category),
        incident->short_description,
        personal_data_records_affected,
        incident->containment_strategy);

    return (int)strlen(report);
}

/* ---------- L5: Communication Summary ---------- */

int ir_comm_generate_communication_summary(const CommunicationPlan *plan,
     const RegulatoryReport *reports, int report_count,
     char *summary, size_t max_len) {
    if (!plan || !summary || max_len == 0) return -1;

    int off = snprintf(summary, max_len,
        "INCIDENT COMMUNICATION SUMMARY\n"
        "==============================\n"
        "Total Notifications: %d\n"
        "Acknowledgments: %d / %d\n"
        "Escalations Triggered: %d\n"
        "Regulatory Reports Filed: %d\n",
        plan->notification_count,
        plan->acknowledgments_received, plan->acknowledgments_expected,
        plan->escalations_triggered, plan->regulatory_reports_filed);

    if (plan->notification_count > 0) {
        off += snprintf(summary + off, max_len - off,
            "\nNotification Timeline:\n");
        for (int i = 0; i < plan->notification_count; i++) {
            off += snprintf(summary + off, max_len - off,
                "  [%d] %s -> %s (%s) %s\n",
                i + 1,
                escalation_level_name(plan->notifications[i].level),
                plan->notifications[i].recipient,
                plan->notifications[i].method,
                plan->notifications[i].was_acknowledged ?
                    "[ACKNOWLEDGED]" : "[PENDING]");
        }
    }

    if (reports && report_count > 0) {
        off += snprintf(summary + off, max_len - off,
            "\nRegulatory Reports:\n");
        for (int i = 0; i < report_count; i++) {
            off += snprintf(summary + off, max_len - off,
                "  %s (%s): %s [Ref: %s]\n",
                reports[i].agency_name,
                reports[i].regulation,
                reports[i].is_filed ? "FILED" : "PENDING",
                reports[i].report_reference);
        }
    }

    return off;
}
