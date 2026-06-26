/**
 * @file siem_defs.h
 * @brief SIEM/SOC Core Definitions for ICS/OT — L1/L2
 *
 * Defines foundational types, enumerations, and data structures
 * for Security Information and Event Management (SIEM) and
 * Security Operations Center (SOC) in industrial control systems.
 *
 * References:
 *   - NIST SP 800-92: Guide to Computer Security Log Management
 *   - NIST SP 800-61 Rev.2: Computer Security Incident Handling
 *   - IEC 62443-2-1: IACS Security Program Requirements
 *   - MITRE ATT&CK for ICS: Tactics, Techniques, and Procedures
 *
 * Knowledge Mapping:
 *   L1 - Definitions: SIEM, SOC, log source, event, alert, incident
 *   L2 - Core Concepts: log normalization, correlation, triage
 *
 * Curriculum Alignment:
 *   CMU 24-677 - Industrial Control Systems Security
 *   RWTH Aachen - Industrial Control Systems Engineering
 *   Stanford EE392 - Industrial AI / Security Operations
 *   Purdue ME 575 - Industrial Control Systems
 */
#ifndef SIEM_DEFS_H
#define SIEM_DEFS_H

#include <stdint.h>
#include <stddef.h>
#include <time.h>

/* ──────────────────────────────────────────────────
 * 1. Log Source Types (L1)
 *
 * Classifies the origin of log data in an ICS/OT
 * environment. Each source type has distinct log
 * formats and security relevance.
 * ────────────────────────────────────────────────── */
typedef enum {
    SIEM_SRC_HMI              = 0,  /**< Human-Machine Interface */
    SIEM_SRC_EWS              = 1,  /**< Engineering Workstation */
    SIEM_SRC_PLC              = 2,  /**< Programmable Logic Controller */
    SIEM_SRC_RTU              = 3,  /**< Remote Terminal Unit */
    SIEM_SRC_DCS              = 4,  /**< Distributed Control System */
    SIEM_SRC_SCADA            = 5,  /**< SCADA Master Station */
    SIEM_SRC_SIS              = 6,  /**< Safety Instrumented System */
    SIEM_SRC_FIREWALL         = 7,  /**< Industrial Firewall */
    SIEM_SRC_IDS              = 8,  /**< Intrusion Detection System */
    SIEM_SRC_SWITCH           = 9,  /**< Industrial Switch */
    SIEM_SRC_DOMAIN_CTRL      = 10, /**< Domain Controller */
    SIEM_SRC_HISTORIAN        = 11, /**< Data Historian */
    SIEM_SRC_ANTIVIRUS        = 12, /**< Endpoint Protection */
    SIEM_SRC_VPN              = 13, /**< VPN Concentrator */
    SIEM_SRC_APPLICATION      = 14, /**< Custom Application */
    SIEM_SRC_OS               = 15, /**< Operating System */
    SIEM_SRC_NUM_TYPES        = 16
} siem_source_type_t;

const char* siem_source_type_name(siem_source_type_t t);

/* ──────────────────────────────────────────────────
 * 2. Event Severity (L1) — RFC 5424 Syslog aligned
 * ────────────────────────────────────────────────── */
typedef enum {
    SIEM_SEV_EMERGENCY = 0,  /**< System is unusable */
    SIEM_SEV_ALERT     = 1,  /**< Action must be taken immediately */
    SIEM_SEV_CRITICAL  = 2,  /**< Critical conditions */
    SIEM_SEV_ERROR     = 3,  /**< Error conditions */
    SIEM_SEV_WARNING   = 4,  /**< Warning conditions */
    SIEM_SEV_NOTICE    = 5,  /**< Normal but significant */
    SIEM_SEV_INFO      = 6,  /**< Informational messages */
    SIEM_SEV_DEBUG     = 7,  /**< Debug-level messages */
    SIEM_SEV_NUM       = 8
} siem_severity_t;

const char* siem_severity_name(siem_severity_t s);

/* ──────────────────────────────────────────────────
 * 3. MITRE ATT&CK for ICS Tactics (L1)
 *
 * The 12 ICS-specific tactics from the MITRE ATT&CK
 * for ICS knowledge base. Used to classify detected
 * adversary behavior.
 * ────────────────────────────────────────────────── */
typedef enum {
    SIEM_TACTIC_INITIAL_ACCESS        = 0,
    SIEM_TACTIC_EXECUTION             = 1,
    SIEM_TACTIC_PERSISTENCE           = 2,
    SIEM_TACTIC_PRIVILEGE_ESCALATION  = 3,
    SIEM_TACTIC_EVASION               = 4,
    SIEM_TACTIC_DISCOVERY             = 5,
    SIEM_TACTIC_LATERAL_MOVEMENT      = 6,
    SIEM_TACTIC_COLLECTION            = 7,
    SIEM_TACTIC_COMMAND_AND_CONTROL   = 8,
    SIEM_TACTIC_INHIBIT_RESPONSE      = 9,
    SIEM_TACTIC_IMPACT                = 10,  /**< Also: Impair Process Control */
    SIEM_TACTIC_EXFILTRATION          = 11,
    SIEM_TACTIC_NUM                   = 12
} siem_tactic_t;

const char* siem_tactic_name(siem_tactic_t t);

/* ──────────────────────────────────────────────────
 * 4. ICS-Specific Techniques (L1)
 *
 * Common MITRE ATT&CK for ICS technique identifiers.
 * Each maps to specific detection patterns in logs.
 * ────────────────────────────────────────────────── */
typedef enum {
    SIEM_TECH_UNKNOWN               = 0,
    SIEM_TECH_T0800_VALID_ACCOUNTS  = 1,
    SIEM_TECH_T0806_BRUTE_FORCE     = 2,
    SIEM_TECH_T0839_MODULE_FIRMWARE = 3,
    SIEM_TECH_T0843_PROGRAM_DOWNLOAD = 4,
    SIEM_TECH_T0878_ALARM_SUPPRESSION = 5,
    SIEM_TECH_T0849_MASQUERADING    = 6,
    SIEM_TECH_T0855_SERVICE_STOP    = 7,
    SIEM_TECH_T0861_POINT_TAG_MANIP = 8,
    SIEM_TECH_T0817_LATERAL_TOOL    = 9,
    SIEM_TECH_T0830_MAN_IN_MIDDLE   = 10,
    SIEM_TECH_T0882_NETWORK_LISTEN  = 11,
    SIEM_TECH_T0885_C2_PROTOCOL     = 12,
    SIEM_TECH_T0866_MODIFY_PROGRAM  = 13,
    SIEM_TECH_T0801_WIRELESS_COMPROMISE = 14,
    SIEM_TECH_NUM                   = 15
} siem_technique_t;

const char* siem_technique_name(siem_technique_t tech);

/* ──────────────────────────────────────────────────
 * 5. Normalized Log Event (L1/L3)
 *
 * The universal event format used by the SIEM after
 * parsing and normalizing raw logs from diverse sources.
 * All fields are structured for efficient correlation.
 * ────────────────────────────────────────────────── */
#define SIEM_MAX_SRC_IP_LEN     46   /**< IPv6 max length */
#define SIEM_MAX_DST_IP_LEN     46
#define SIEM_MAX_MESSAGE_LEN    512
#define SIEM_MAX_USERNAME_LEN   64
#define SIEM_MAX_HOSTNAME_LEN   128
#define SIEM_MAX_PROCESS_LEN    128
#define SIEM_MAX_EVENT_ID_LEN   32

typedef struct {
    uint64_t        event_id;          /**< Globally unique event ID */
    time_t          timestamp;         /**< Original event timestamp (UTC) */
    time_t          ingest_time;       /**< SIEM ingestion timestamp */
    siem_source_type_t source_type;    /**< Type of originating device */
    siem_severity_t    severity;       /**< Normalized severity */
    siem_tactic_t      tactic;         /**< MITRE ATT&CK tactic (if mapped) */
    siem_technique_t   technique;      /**< MITRE ATT&CK technique (if mapped) */
    uint32_t        source_zone;       /**< ICS zone ID (Purdue model) */
    uint32_t        dest_zone;         /**< Destination zone ID */
    char            source_ip[SIEM_MAX_SRC_IP_LEN];   /**< Source IP */
    char            dest_ip[SIEM_MAX_DST_IP_LEN];     /**< Destination IP */
    uint16_t        source_port;       /**< Source port */
    uint16_t        dest_port;         /**< Destination port */
    char            username[SIEM_MAX_USERNAME_LEN];  /**< Authenticated user */
    char            hostname[SIEM_MAX_HOSTNAME_LEN];  /**< Source hostname */
    char            process_name[SIEM_MAX_PROCESS_LEN]; /**< Process name */
    char            event_code[SIEM_MAX_EVENT_ID_LEN];  /**< Original event code/ID */
    char            raw_message[SIEM_MAX_MESSAGE_LEN];  /**< Normalized message */
    uint32_t        raw_length;        /**< Original raw log length */
    double          anomaly_score;     /**< ML-based anomaly score [0,1] */
    int             is_threat;         /**< Flag: known threat indicator match */
    int             is_correlated;     /**< Flag: correlated with other events */
    uint32_t        session_id;        /**< Linked session identifier */
} siem_event_t;

/** Initialize an empty SIEM event with defaults */
void siem_event_init(siem_event_t* evt);

/* ──────────────────────────────────────────────────
 * 6. Alert Lifecycle States (L1)
 *
 * Tracks the full lifecycle of a security alert from
 * creation through resolution and closure.
 * ────────────────────────────────────────────────── */
typedef enum {
    SIEM_ALERT_NEW         = 0,  /**< Newly created, not yet triaged */
    SIEM_ALERT_TRIAGING    = 1,  /**< Under active triage */
    SIEM_ALERT_ESCALATED   = 2,  /**< Escalated to higher tier */
    SIEM_ALERT_INVESTIGATING = 3, /**< Under investigation */
    SIEM_ALERT_CONTAINED   = 4,  /**< Threat contained */
    SIEM_ALERT_RESOLVED    = 5,  /**< Resolution completed */
    SIEM_ALERT_CLOSED      = 6,  /**< Permanently closed */
    SIEM_ALERT_FALSE_POS   = 7,  /**< Confirmed false positive */
    SIEM_ALERT_NUM_STATES  = 8
} siem_alert_state_t;

const char* siem_alert_state_name(siem_alert_state_t s);

/* ──────────────────────────────────────────────────
 * 7. Alert Priority (L1)
 * ────────────────────────────────────────────────── */
typedef enum {
    SIEM_PRIORITY_LOW      = 0,
    SIEM_PRIORITY_MEDIUM   = 1,
    SIEM_PRIORITY_HIGH     = 2,
    SIEM_PRIORITY_CRITICAL = 3,
    SIEM_PRIORITY_NUM      = 4
} siem_priority_t;

const char* siem_priority_name(siem_priority_t p);

/* ──────────────────────────────────────────────────
 * 8. Alert Record (L1/L3)
 *
 * A full alert generated by the correlation engine.
 * Contains aggregated context from correlated events
 * and supports the complete SOC alert lifecycle.
 * ────────────────────────────────────────────────── */
#define SIEM_MAX_ALERT_TITLE_LEN  256
#define SIEM_MAX_ALERT_DESC_LEN   1024
#define SIEM_MAX_CORRELATED       32

typedef struct {
    uint64_t      alert_id;          /**< Unique alert identifier */
    time_t        created_time;      /**< Alert creation timestamp */
    time_t        last_updated;      /**< Last modification time */
    time_t        resolved_time;     /**< Time of resolution (0 if open) */
    siem_alert_state_t state;        /**< Current lifecycle state */
    siem_priority_t    priority;     /**< Alert priority */
    siem_severity_t    max_severity; /**< Highest severity among correlated */
    siem_tactic_t      primary_tactic;   /**< Primary MITRE tactic */
    siem_technique_t   primary_technique;/**< Primary MITRE technique */
    char          title[SIEM_MAX_ALERT_TITLE_LEN];   /**< Human-readable title */
    char          description[SIEM_MAX_ALERT_DESC_LEN]; /**< Detailed description */
    uint64_t      rule_id;           /**< Correlation rule that triggered */
    uint32_t      source_zone;       /**< Affected ICS zone */
    uint32_t      target_zone;       /**< Target ICS zone */
    uint32_t      correlated_count;  /**< Number of correlated events */
    uint64_t      correlated_events[SIEM_MAX_CORRELATED]; /**< Event IDs */
    uint32_t      assignee_id;       /**< SOC analyst assigned (0=none) */
    double        confidence;        /**< Alert confidence score [0,1] */
    double        risk_score;        /**< Computed risk score */
    uint32_t      parent_alert_id;   /**< Parent alert for coalesced alerts */
    int           is_coalesced;      /**< Flag: part of alert coalescing group */
} siem_alert_t;

/** Initialize an empty alert */
void siem_alert_init(siem_alert_t* alert);

/** Transition alert to a new state (with validation) */
int siem_alert_transition(siem_alert_t* alert, siem_alert_state_t new_state);

/* ──────────────────────────────────────────────────
 * 9. Incident Severity (L1)
 *
 * Per NIST SP 800-61 Rev.2 incident classification.
 * ────────────────────────────────────────────────── */
typedef enum {
    SIEM_INCIDENT_LOW      = 0,
    SIEM_INCIDENT_MEDIUM   = 1,
    SIEM_INCIDENT_HIGH     = 2,
    SIEM_INCIDENT_CRITICAL = 3,
    SIEM_INCIDENT_NUM      = 4
} siem_incident_severity_t;

const char* siem_incident_severity_name(siem_incident_severity_t s);

/* ──────────────────────────────────────────────────
 * 10. Incident Lifecycle (L2)
 *
 * NIST SP 800-61 incident response phases.
 * ────────────────────────────────────────────────── */
typedef enum {
    SIEM_IR_PREPARATION       = 0,
    SIEM_IR_DETECTION_ANALYSIS = 1,
    SIEM_IR_CONTAINMENT        = 2,
    SIEM_IR_ERADICATION        = 3,
    SIEM_IR_RECOVERY           = 4,
    SIEM_IR_POST_INCIDENT      = 5,
    SIEM_IR_CLOSED             = 6,
    SIEM_IR_NUM_PHASES         = 7
} siem_ir_phase_t;

const char* siem_ir_phase_name(siem_ir_phase_t p);

/* ──────────────────────────────────────────────────
 * 11. Incident Categories for ICS (L1)
 * ────────────────────────────────────────────────── */
typedef enum {
    SIEM_INC_MALWARE       = 0,
    SIEM_INC_UNAUTHORIZED  = 1,
    SIEM_INC_DOS           = 2,
    SIEM_INC_DATA_BREACH   = 3,
    SIEM_INC_POLICY_VIOL   = 4,
    SIEM_INC_INSIDER       = 5,
    SIEM_INC_PHYSICAL      = 6,
    SIEM_INC_SIS_TRIP      = 7,
    SIEM_INC_SAFETY_EVENT  = 8,
    SIEM_INC_PLC_TAMPER    = 9,
    SIEM_INC_COMMS_LOSS    = 10,
    SIEM_INC_CONFIG_CHANGE = 11,
    SIEM_INC_NUM_CATEGORIES = 12
} siem_incident_category_t;

const char* siem_incident_category_name(siem_incident_category_t c);

/* ──────────────────────────────────────────────────
 * 12. Playbook Action Types (L3)
 * ────────────────────────────────────────────────── */
typedef enum {
    SIEM_ACTION_MANUAL     = 0,  /**< Requires human intervention */
    SIEM_ACTION_AUTOMATED  = 1,  /**< Can be executed automatically */
    SIEM_ACTION_APPROVAL   = 2,  /**< Requires approval before execution */
    SIEM_ACTION_NOTIFY     = 3,  /**< Send notification */
    SIEM_ACTION_QUARANTINE = 4,  /**< Isolate/quarantine asset */
    SIEM_ACTION_BLOCK_IP   = 5,  /**< Block source IP */
    SIEM_ACTION_DISABLE_ACCT = 6, /**< Disable user account */
    SIEM_ACTION_CAPTURE_PCAP = 7, /**< Start packet capture */
    SIEM_ACTION_SNAPSHOT   = 8,  /**< Take system snapshot */
    SIEM_ACTION_KILL_PROC  = 9,  /**< Terminate process */
    SIEM_ACTION_NUM_TYPES  = 10
} siem_action_type_t;

const char* siem_action_type_name(siem_action_type_t a);

/* ──────────────────────────────────────────────────
 * 13. Threat Intel Source Types (L7)
 * ────────────────────────────────────────────────── */
typedef enum {
    SIEM_TI_OPEN_SOURCE   = 0,  /**< OSINT feeds */
    SIEM_TI_COMMERCIAL    = 1,  /**< Commercial threat intel */
    SIEM_TI_GOVERNMENT    = 2,  /**< Gov/CERT advisories */
    SIEM_TI_ISAC          = 3,  /**< Industry ISAC sharing */
    SIEM_TI_INTERNAL      = 4,  /**< Internally derived intel */
    SIEM_TI_VENDOR        = 5,  /**< Vendor-specific intel */
    SIEM_TI_NUM_SOURCES   = 6
} siem_ti_source_type_t;

const char* siem_ti_source_type_name(siem_ti_source_type_t t);

/* ──────────────────────────────────────────────────
 * 14. Indicator of Compromise (IOC) Types (L1)
 * ────────────────────────────────────────────────── */
typedef enum {
    SIEM_IOC_IPV4         = 0,
    SIEM_IOC_IPV6         = 1,
    SIEM_IOC_DOMAIN       = 2,
    SIEM_IOC_URL          = 3,
    SIEM_IOC_HASH_MD5     = 4,
    SIEM_IOC_HASH_SHA1    = 5,
    SIEM_IOC_HASH_SHA256  = 6,
    SIEM_IOC_EMAIL        = 7,
    SIEM_IOC_FILENAME     = 8,
    SIEM_IOC_FILEPATH     = 9,
    SIEM_IOC_REGISTRY_KEY = 10,
    SIEM_IOC_MUTEX        = 11,
    SIEM_IOC_USER_AGENT   = 12,
    SIEM_IOC_CERTIFICATE  = 13,
    SIEM_IOC_NUM_TYPES    = 14
} siem_ioc_type_t;

const char* siem_ioc_type_name(siem_ioc_type_t t);

#endif /* SIEM_DEFS_H */
