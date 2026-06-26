/**
 * @file ir_types.h
 * @brief Core Incident Response and Disaster Recovery type definitions.
 *
 * Defines the fundamental data structures for ICS/OT incident response and
 * disaster recovery planning, aligned with NIST SP 800-61 Rev.2, NIST SP 800-34,
 * IEC 62443-2-1, and IEC 62443-3-3.
 *
 * @knowledge L1 Definitions: Incident severity, DR tiers, RTO/RPO/MTD, BIA
 * @knowledge L2 Core Concepts: IR lifecycle phases, DR strategies, backup types
 * @knowledge L3 Engineering Structures: Event logging, runbook structures
 * @knowledge L4 Engineering Laws: NIST SP 800-61, NIST SP 800-34, IEC 62443
 *
 * References:
 *   - NIST SP 800-61 Rev.2 (2012), "Computer Security Incident Handling Guide"
 *   - NIST SP 800-34 Rev.1 (2010), "Contingency Planning Guide for Federal Information Systems"
 *   - IEC 62443-2-1 (2010), "Industrial communication networks - Network and system security"
 *   - Cichonski, Millar, Grance, Scarfone (2012), "Computer Security Incident Handling Guide"
 */

#ifndef IR_TYPES_H
#define IR_TYPES_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    IR_SEVERITY_NONE       = 0,
    IR_SEVERITY_LOW        = 1,
    IR_SEVERITY_MEDIUM     = 2,
    IR_SEVERITY_HIGH       = 3,
    IR_SEVERITY_CRITICAL   = 4,
    IR_SEVERITY_CATASTROPHIC = 5
} IrSeverity;

typedef enum {
    IR_CAT_MALWARE_RANSOMWARE  = 0,
    IR_CAT_UNAUTHORIZED_ACCESS = 1,
    IR_CAT_INSIDER_THREAT      = 2,
    IR_CAT_DOS_ATTACK          = 3,
    IR_CAT_DATA_BREACH         = 4,
    IR_CAT_EQUIPMENT_FAILURE   = 5,
    IR_CAT_SUPPLY_CHAIN        = 6,
    IR_CAT_PHYSICAL_ATTACK     = 7,
    IR_CAT_POLICY_VIOLATION    = 8,
    IR_CAT_UNKNOWN             = 9
} IrCategory;

typedef enum {
    IR_PHASE_PREPARATION        = 0,
    IR_PHASE_DETECTION_ANALYSIS = 1,
    IR_PHASE_CONTAINMENT        = 2,
    IR_PHASE_ERADICATION        = 3,
    IR_PHASE_RECOVERY           = 4,
    IR_PHASE_LESSONS_LEARNED    = 5
} IrPhase;

typedef enum {
    DR_TIER_0_COLD_NO_DATA      = 0,
    DR_TIER_1_WARM_BACKUP       = 1,
    DR_TIER_2_HOT_REPLICATION   = 2,
    DR_TIER_3_ACTIVE_ACTIVE     = 3,
    DR_TIER_4_ZERO_DATA_LOSS    = 4
} DrTier;

typedef struct {
    double rto_hours;
    double rpo_hours;
    double mtd_hours;
    double current_rto_hours;
    double current_rpo_hours;
    int    rto_met;
    int    rpo_met;
} DrMetrics;

typedef struct {
    char    asset_id[64];
    char    asset_name[128];
    int     criticality_rank;
    double  financial_impact;
    double  safety_impact;
    double  environmental_impact;
    double  reputational_impact;
    double  regulatory_impact;
    DrMetrics recovery_metrics;
    int     dependency_count;
    char    dependencies[16][64];
} BiaAsset;

typedef struct {
    char        incident_id[48];
    IrCategory  category;
    IrSeverity  initial_severity;
    IrSeverity  current_severity;
    IrPhase     phase;
    int64_t     detection_time;
    int64_t     containment_time;
    int64_t     eradication_time;
    int64_t     recovery_time;
    int64_t     closure_time;
    char        source_ip[46];
    char        affected_system[128];
    char        short_description[256];
    char        containment_strategy[256];
    int         affected_asset_count;
    int         evidence_item_count;
    int         is_critical_infrastructure;
    int         requires_regulatory_report;
    int         lessons_learned_complete;
} IncidentRecord;

typedef struct {
    char     evidence_id[48];
    char     description[256];
    int      evidence_type;
    char     source_system[128];
    int64_t  collection_time;
    char     collector_name[128];
    char     hash_sha256[65];
    int      chain_of_custody_count;
    int64_t  custody_transfer_times[16];
    char     custody_transfer_to[16][128];
    char     storage_location[256];
    int      is_sealed;
} EvidenceItem;

typedef struct {
    char     name[128];
    char     role[64];
    int      is_primary;
    char     contact_phone[32];
    char     contact_email[128];
    int      is_on_call;
    int      response_time_minutes;
    int      certifications_count;
    char     certifications[8][64];
} IrTeamMember;

typedef struct {
    char         team_name[128];
    IrTeamMember members[24];
    int          member_count;
    int          on_call_count;
    int64_t      last_drill_time;
    int          drills_per_year;
    double       mean_response_time_hrs;
} IrTeam;

typedef enum {
    BACKUP_TYPE_FULL         = 0,
    BACKUP_TYPE_INCREMENTAL  = 1,
    BACKUP_TYPE_DIFFERENTIAL = 2,
    BACKUP_TYPE_DELTA        = 3,
    BACKUP_TYPE_SNAPSHOT     = 4
} BackupType;

typedef struct {
    char        asset_id[64];
    BackupType  type;
    int         frequency_hours;
    int         retention_days;
    int         offsite_copies;
    char        offsite_location[256];
    int64_t     last_backup_time;
    int64_t     last_verify_time;
    int         last_backup_size_mb;
    int         is_encrypted;
    char        encryption_algo[32];
} BackupScheduleEntry;

typedef struct {
    int      step_number;
    char     action[256];
    char     responsible_role[64];
    double   expected_duration_m;
    int      is_automated;
    char     automation_script[256];
    int      requires_approval;
    int      is_verification;
    char     success_criteria[256];
    int      rollback_step;
} DrRunbookStep;

typedef struct {
    char            runbook_id[48];
    char            scenario[256];
    char            system[128];
    DrTier          tier;
    DrRunbookStep  *steps;
    int             step_count;
    double          total_rto_hours;
    double          total_rpo_hours;
    int64_t         last_test_time;
    int             last_test_success;
    int             test_frequency_days;
} DrRunbook;

typedef enum {
    ESCALATION_NONE          = 0,
    ESCALATION_TEAM_LEAD     = 1,
    ESCALATION_MANAGEMENT    = 2,
    ESCALATION_EXECUTIVE     = 3,
    ESCALATION_REGULATORY    = 4,
    ESCALATION_LAW_ENFORCEMENT = 5
} EscalationLevel;

typedef struct {
    EscalationLevel level;
    char            recipient[128];
    char            method[32];
    int64_t         notify_time;
    int64_t         ack_time;
    int             was_acknowledged;
    char            message[512];
    char            response[512];
} NotificationRecord;

typedef struct {
    char     incident_id[48];
    int64_t  review_date;
    char     facilitator[128];
    int      attendee_count;
    char     key_findings[8][512];
    int      finding_count;
    char     root_cause[512];
    char     contributing_factors[512];
    int      prevention_action_count;
    char     prevention_actions[16][256];
    double   total_cost_usd;
    double   downtime_hours;
    int      was_externally_reported;
    char     external_report_id[48];
    int      recommendations_implemented;
    int      recommendations_total;
} LessonsLearned;

typedef struct {
    int      incidents_ytd;
    int      incidents_open;
    double   mean_time_to_detect_h;
    double   mean_time_to_contain_h;
    double   mean_time_to_eradicate_h;
    double   mean_time_to_recover_h;
    double   mean_time_to_resolve_h;
    int      severity_counts[6];
    int      category_counts[10];
    double   total_cost_ytd_usd;
    int      drills_completed;
    int      lessons_learned_count;
    int      recommendations_open;
} IrDashboardMetrics;

const char *ir_severity_name(IrSeverity s);
const char *ir_category_name(IrCategory c);
const char *ir_phase_name(IrPhase p);
const char *dr_tier_name(DrTier t);
const char *backup_type_name(BackupType b);
const char *escalation_level_name(EscalationLevel e);
double ir_severity_notification_deadline(IrSeverity s);
int ir_category_recommended_playbook(IrCategory c, char *playbook_id, size_t max_len);
int ir_validate_incident_record(const IncidentRecord *r);
int ir_validate_chain_of_custody(const EvidenceItem *e);
double bia_composite_risk_score(const BiaAsset *asset);
DrTier dr_tier_for_targets(double rto_hours, double rpo_hours);

#ifdef __cplusplus
}
#endif

#endif /* IR_TYPES_H */
