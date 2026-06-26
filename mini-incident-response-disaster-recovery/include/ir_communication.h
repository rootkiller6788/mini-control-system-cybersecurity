/**
 * @file ir_communication.h
 * @brief Incident communication, escalation, and notification management.
 *
 * Manages the flow of information during an incident: team notification,
 * escalation to management/regulators, internal stakeholder communication,
 * external communications (press, customers, partners), and documentation
 * of all communications for post-incident review.
 *
 * @knowledge L1 Definitions: Escalation levels, notification types
 * @knowledge L2 Core Concepts: Communication trees, crisis communication
 * @knowledge L4 Engineering Laws: NERC CIP reporting, CISA reporting timelines,
 *          GDPR 72-hour breach notification, EU NIS Directive
 * @knowledge L5 Algorithms: Escalation decision trees, notification priority queues
 *
 * Key ICS consideration: Communication failures during incidents are common
 * due to overloaded phone systems, network isolation during containment,
 * and unavailability of key personnel. Out-of-band communication methods
 * (satellite phones, radio) must be planned.
 *
 * References:
 *   - NIST SP 800-61 Rev.2, Section 3.2.5: "Notification and Communication"
 *   - CISA Federal Incident Notification Guidelines (2021)
 *   - NERC CIP-008-6, "Cyber Security - Incident Reporting and Response Planning"
 *   - GDPR Article 33: "Notification of a personal data breach to the supervisory authority"
 */

#ifndef IR_COMMUNICATION_H
#define IR_COMMUNICATION_H

#include "ir_types.h"
#include "ir_forensics.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* L2: Communication plan for a specific incident */
typedef struct {
    NotificationRecord *notifications;
    int                 notification_count;
    int                 notification_capacity;
    int                 acknowledgments_received;
    int                 acknowledgments_expected;
    int                 escalations_triggered;
    int                 regulatory_reports_filed;
    int64_t             first_notification_time;
    int64_t             last_notification_time;
} CommunicationPlan;

/* L2: Stakeholder contact information */
typedef struct {
    char     name[128];
    char     organization[128];
    char     role[64];
    EscalationLevel escalation_trigger;
    char     phone_primary[32];
    char     phone_backup[32];
    char     email[128];
    int      priority;           /* 1=highest notification priority */
    int      requires_ack;       /* 1 if acknowledgment is required */
    double   ack_deadline_hours; /* Must acknowledge within this time */
    int      is_24x7;            /* 1 if available 24/7 */
} StakeholderContact;

/* L2: Stakeholder directory */
typedef struct {
    StakeholderContact *contacts;
    int                 contact_count;
    int                 contact_capacity;
} StakeholderDirectory;

/* L2: Regulatory reporting tracker */
typedef struct {
    char     agency_name[128];      /* CISA, NERC, EPA, etc. */
    char     regulation[64];        /* e.g., CIP-008, GDPR, NIS */
    double   reporting_deadline_h;  /* Hours from detection to report */
    int64_t  report_filed_time;     /* When report was submitted */
    char     report_reference[64];  /* Agency-assigned reference number */
    int      is_filed;              /* 1 if report has been filed */
    char     filing_method[32];     /* Web portal, email, phone */
    int      requires_follow_up;    /* 1 if follow-up report needed */
} RegulatoryReport;

/* L5: Communication API */

/*
 * Initialize a communication plan for an incident.
 * Allocates notification tracking structures.
 */
int ir_comm_init_plan(CommunicationPlan *plan, int capacity);

/*
 * Add a notification to the communication plan.
 * Records the notification attempt with recipient, method, and message.
 */
int ir_comm_add_notification(CommunicationPlan *plan, EscalationLevel level,
     const char *recipient, const char *method, const char *message,
     int64_t notify_time);

/*
 * Record an acknowledgment for a previously sent notification.
 */
int ir_comm_record_acknowledgment(CommunicationPlan *plan,
     int notification_index, int64_t ack_time, const char *response);

/*
 * Determine the required escalation level based on incident severity,
 * elapsed time, and whether containment has been achieved.
 *
 * Escalation decision tree:
 *   Severity CRITICAL + not contained in 1h -> EXECUTIVE + REGULATORY
 *   Severity HIGH + not contained in 4h -> MANAGEMENT
 *   Severity MEDIUM + not contained in 8h -> TEAM_LEAD
 *   Severity CATASTROPHIC -> IMMEDIATE EXECUTIVE + REGULATORY + LAW_ENFORCEMENT
 *   Affects critical infrastructure? -> REGULATORY (per PPD-21)
 */
EscalationLevel ir_comm_determine_escalation(IrSeverity severity,
     double hours_since_detection, int is_contained,
     int is_critical_infrastructure);

/*
 * Determine the list of stakeholders who must be notified for a given
 * escalation level and incident category.
 * Populates the stakeholder directory with required contacts.
 */
int ir_comm_get_notification_list(EscalationLevel level, IrCategory category,
     StakeholderDirectory *directory);

/*
 * Check if regulatory reporting deadlines have been met.
 * Returns the number of overdue reports.
 */
int ir_comm_check_regulatory_deadlines(const RegulatoryReport *reports,
     int report_count, int64_t current_time);

/*
 * Generate the mandatory CISA incident notification.
 * Per CISA guidelines: critical infrastructure incidents with actual or
 * potential significant impact must be reported within 1 hour.
 */
int ir_comm_generate_cisa_report(const IncidentRecord *incident,
     char *report, size_t max_len);

/*
 * Generate a NERC CIP-008 incident report.
 * Required for bulk electric system (BES) cyber security incidents
 * that have compromised or disrupted reliability tasks.
 */
int ir_comm_generate_nerc_cip_report(const IncidentRecord *incident,
     const AttackTimeline *timeline, char *report, size_t max_len);

/*
 * Generate a GDPR breach notification for incidents involving
 * EU personal data (even if the ICS is not in the EU, GDPR may
 * apply if EU residents' data is processed).
 */
int ir_comm_generate_gdpr_notification(const IncidentRecord *incident,
     int personal_data_records_affected, char *report, size_t max_len);

/*
 * Generate an after-action communication summary.
 * Lists all notifications sent, acknowledgments received,
 * escalations triggered, and regulatory reports filed.
 */
int ir_comm_generate_communication_summary(const CommunicationPlan *plan,
     const RegulatoryReport *reports, int report_count,
     char *summary, size_t max_len);

/*
 * Communication plan cleanup.
 */
void ir_comm_free_plan(CommunicationPlan *plan);

#ifdef __cplusplus
}
#endif

#endif /* IR_COMMUNICATION_H */
