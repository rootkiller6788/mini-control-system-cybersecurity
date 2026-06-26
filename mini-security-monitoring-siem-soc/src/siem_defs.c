/**
 * @file siem_defs.c
 * @brief SIEM/SOC Core Definitions Implementation — L1
 *
 * Implements string conversion utilities, initialization
 * functions, and validation logic for all core SIEM data types.
 *
 * Knowledge points:
 *   L1 - All named enumerations, mappings to human-readable strings
 *   L2 - Event lifecycle, alert state machine transitions
 */
#include <string.h>
#include <stdio.h>
#include "../include/siem_defs.h"

/* ──────────────────────────────────────────────────
 * L1: Source Type Names
 * ────────────────────────────────────────────────── */
const char* siem_source_type_name(siem_source_type_t t)
{
    switch (t) {
        case SIEM_SRC_HMI:         return "HMI";
        case SIEM_SRC_EWS:         return "EWS";
        case SIEM_SRC_PLC:         return "PLC";
        case SIEM_SRC_RTU:         return "RTU";
        case SIEM_SRC_DCS:         return "DCS";
        case SIEM_SRC_SCADA:       return "SCADA";
        case SIEM_SRC_SIS:         return "SIS";
        case SIEM_SRC_FIREWALL:    return "Firewall";
        case SIEM_SRC_IDS:         return "IDS";
        case SIEM_SRC_SWITCH:      return "Switch";
        case SIEM_SRC_DOMAIN_CTRL: return "DomainController";
        case SIEM_SRC_HISTORIAN:   return "Historian";
        case SIEM_SRC_ANTIVIRUS:   return "Antivirus";
        case SIEM_SRC_VPN:         return "VPN";
        case SIEM_SRC_APPLICATION: return "Application";
        case SIEM_SRC_OS:          return "OS";
        default: return "Unknown";
    }
}

/* ──────────────────────────────────────────────────
 * L1: Severity Names (RFC 5424)
 * ────────────────────────────────────────────────── */
const char* siem_severity_name(siem_severity_t s)
{
    switch (s) {
        case SIEM_SEV_EMERGENCY: return "EMERGENCY";
        case SIEM_SEV_ALERT:     return "ALERT";
        case SIEM_SEV_CRITICAL:  return "CRITICAL";
        case SIEM_SEV_ERROR:     return "ERROR";
        case SIEM_SEV_WARNING:   return "WARNING";
        case SIEM_SEV_NOTICE:    return "NOTICE";
        case SIEM_SEV_INFO:      return "INFO";
        case SIEM_SEV_DEBUG:     return "DEBUG";
        default: return "UNKNOWN";
    }
}

/* ──────────────────────────────────────────────────
 * L1: MITRE ATT&CK for ICS Tactic Names
 * ────────────────────────────────────────────────── */
const char* siem_tactic_name(siem_tactic_t t)
{
    switch (t) {
        case SIEM_TACTIC_INITIAL_ACCESS:       return "Initial Access";
        case SIEM_TACTIC_EXECUTION:            return "Execution";
        case SIEM_TACTIC_PERSISTENCE:          return "Persistence";
        case SIEM_TACTIC_PRIVILEGE_ESCALATION: return "Privilege Escalation";
        case SIEM_TACTIC_EVASION:              return "Evasion";
        case SIEM_TACTIC_DISCOVERY:            return "Discovery";
        case SIEM_TACTIC_LATERAL_MOVEMENT:     return "Lateral Movement";
        case SIEM_TACTIC_COLLECTION:           return "Collection";
        case SIEM_TACTIC_COMMAND_AND_CONTROL:  return "Command and Control";
        case SIEM_TACTIC_INHIBIT_RESPONSE:     return "Inhibit Response Function";
        case SIEM_TACTIC_IMPACT:               return "Impact / Impair Process Control";
        case SIEM_TACTIC_EXFILTRATION:         return "Exfiltration";
        default: return "Unknown";
    }
}

/* ──────────────────────────────────────────────────
 * L1: MITRE ATT&CK for ICS Technique Names
 * ────────────────────────────────────────────────── */
const char* siem_technique_name(siem_technique_t tech)
{
    switch (tech) {
        case SIEM_TECH_UNKNOWN:               return "Unknown";
        case SIEM_TECH_T0800_VALID_ACCOUNTS:  return "T0800 Valid Accounts";
        case SIEM_TECH_T0806_BRUTE_FORCE:     return "T0806 Brute Force I/O";
        case SIEM_TECH_T0839_MODULE_FIRMWARE: return "T0839 Module Firmware";
        case SIEM_TECH_T0843_PROGRAM_DOWNLOAD:return "T0843 Program Download";
        case SIEM_TECH_T0878_ALARM_SUPPRESSION:return "T0878 Alarm Suppression";
        case SIEM_TECH_T0849_MASQUERADING:    return "T0849 Masquerading";
        case SIEM_TECH_T0855_SERVICE_STOP:    return "T0855 Service Stop";
        case SIEM_TECH_T0861_POINT_TAG_MANIP: return "T0861 Point & Tag Manipulation";
        case SIEM_TECH_T0817_LATERAL_TOOL:    return "T0817 Lateral Tool Transfer";
        case SIEM_TECH_T0830_MAN_IN_MIDDLE:   return "T0830 Man in the Middle";
        case SIEM_TECH_T0882_NETWORK_LISTEN:  return "T0882 Network Listen";
        case SIEM_TECH_T0885_C2_PROTOCOL:     return "T0885 Commonly Used Port";
        case SIEM_TECH_T0866_MODIFY_PROGRAM:  return "T0866 Modify Program";
        case SIEM_TECH_T0801_WIRELESS_COMPROMISE: return "T0801 Wireless Compromise";
        default: return "Unknown";
    }
}

/* ──────────────────────────────────────────────────
 * L1: Alert State Names
 * ────────────────────────────────────────────────── */
const char* siem_alert_state_name(siem_alert_state_t s)
{
    switch (s) {
        case SIEM_ALERT_NEW:          return "New";
        case SIEM_ALERT_TRIAGING:     return "Triaging";
        case SIEM_ALERT_ESCALATED:    return "Escalated";
        case SIEM_ALERT_INVESTIGATING:return "Investigating";
        case SIEM_ALERT_CONTAINED:    return "Contained";
        case SIEM_ALERT_RESOLVED:     return "Resolved";
        case SIEM_ALERT_CLOSED:       return "Closed";
        case SIEM_ALERT_FALSE_POS:    return "False Positive";
        default: return "Unknown";
    }
}

/* ──────────────────────────────────────────────────
 * L1: Priority Names
 * ────────────────────────────────────────────────── */
const char* siem_priority_name(siem_priority_t p)
{
    switch (p) {
        case SIEM_PRIORITY_LOW:      return "Low";
        case SIEM_PRIORITY_MEDIUM:   return "Medium";
        case SIEM_PRIORITY_HIGH:     return "High";
        case SIEM_PRIORITY_CRITICAL: return "Critical";
        default: return "Unknown";
    }
}

/* ──────────────────────────────────────────────────
 * L1: Incident Severity Names
 * ────────────────────────────────────────────────── */
const char* siem_incident_severity_name(siem_incident_severity_t s)
{
    switch (s) {
        case SIEM_INCIDENT_LOW:      return "Low";
        case SIEM_INCIDENT_MEDIUM:   return "Medium";
        case SIEM_INCIDENT_HIGH:     return "High";
        case SIEM_INCIDENT_CRITICAL: return "Critical";
        default: return "Unknown";
    }
}

/* ──────────────────────────────────────────────────
 * L1: Incident Response Phase Names
 * ────────────────────────────────────────────────── */
const char* siem_ir_phase_name(siem_ir_phase_t p)
{
    switch (p) {
        case SIEM_IR_PREPARATION:        return "Preparation";
        case SIEM_IR_DETECTION_ANALYSIS: return "Detection & Analysis";
        case SIEM_IR_CONTAINMENT:        return "Containment";
        case SIEM_IR_ERADICATION:        return "Eradication";
        case SIEM_IR_RECOVERY:           return "Recovery";
        case SIEM_IR_POST_INCIDENT:      return "Post-Incident Activity";
        case SIEM_IR_CLOSED:             return "Closed";
        default: return "Unknown";
    }
}

/* ──────────────────────────────────────────────────
 * L1: Incident Category Names
 * ────────────────────────────────────────────────── */
const char* siem_incident_category_name(siem_incident_category_t c)
{
    switch (c) {
        case SIEM_INC_MALWARE:        return "Malware/Stuxnet-style";
        case SIEM_INC_UNAUTHORIZED:   return "Unauthorized Access";
        case SIEM_INC_DOS:            return "Denial of Service";
        case SIEM_INC_DATA_BREACH:    return "Data Breach/Exfiltration";
        case SIEM_INC_POLICY_VIOL:    return "Policy Violation";
        case SIEM_INC_INSIDER:        return "Insider Threat";
        case SIEM_INC_PHYSICAL:       return "Physical Security";
        case SIEM_INC_SIS_TRIP:       return "Safety System Trip";
        case SIEM_INC_SAFETY_EVENT:   return "Safety Event/HSE";
        case SIEM_INC_PLC_TAMPER:     return "PLC Tampering";
        case SIEM_INC_COMMS_LOSS:     return "Communications Loss";
        case SIEM_INC_CONFIG_CHANGE:  return "Unauthorized Config Change";
        default: return "Unknown";
    }
}

/* ──────────────────────────────────────────────────
 * L1: Action Type Names
 * ────────────────────────────────────────────────── */
const char* siem_action_type_name(siem_action_type_t a)
{
    switch (a) {
        case SIEM_ACTION_MANUAL:       return "Manual";
        case SIEM_ACTION_AUTOMATED:    return "Automated";
        case SIEM_ACTION_APPROVAL:     return "Approval Required";
        case SIEM_ACTION_NOTIFY:       return "Notify";
        case SIEM_ACTION_QUARANTINE:   return "Quarantine";
        case SIEM_ACTION_BLOCK_IP:     return "Block IP";
        case SIEM_ACTION_DISABLE_ACCT: return "Disable Account";
        case SIEM_ACTION_CAPTURE_PCAP: return "Capture Packets";
        case SIEM_ACTION_SNAPSHOT:     return "Take Snapshot";
        case SIEM_ACTION_KILL_PROC:    return "Kill Process";
        default: return "Unknown";
    }
}

/* ──────────────────────────────────────────────────
 * L1: Threat Intel Source Type Names
 * ────────────────────────────────────────────────── */
const char* siem_ti_source_type_name(siem_ti_source_type_t t)
{
    switch (t) {
        case SIEM_TI_OPEN_SOURCE: return "Open Source";
        case SIEM_TI_COMMERCIAL:  return "Commercial";
        case SIEM_TI_GOVERNMENT:  return "Government/CERT";
        case SIEM_TI_ISAC:        return "ISAC/ISAO";
        case SIEM_TI_INTERNAL:    return "Internal";
        case SIEM_TI_VENDOR:      return "Vendor";
        default: return "Unknown";
    }
}

/* ──────────────────────────────────────────────────
 * L1: IOC Type Names
 * ────────────────────────────────────────────────── */
const char* siem_ioc_type_name(siem_ioc_type_t t)
{
    switch (t) {
        case SIEM_IOC_IPV4:         return "IPv4";
        case SIEM_IOC_IPV6:         return "IPv6";
        case SIEM_IOC_DOMAIN:       return "Domain";
        case SIEM_IOC_URL:          return "URL";
        case SIEM_IOC_HASH_MD5:     return "MD5";
        case SIEM_IOC_HASH_SHA1:    return "SHA1";
        case SIEM_IOC_HASH_SHA256:  return "SHA256";
        case SIEM_IOC_EMAIL:        return "Email";
        case SIEM_IOC_FILENAME:     return "Filename";
        case SIEM_IOC_FILEPATH:     return "Filepath";
        case SIEM_IOC_REGISTRY_KEY: return "Registry Key";
        case SIEM_IOC_MUTEX:        return "Mutex";
        case SIEM_IOC_USER_AGENT:   return "User Agent";
        case SIEM_IOC_CERTIFICATE:  return "Certificate";
        default: return "Unknown";
    }
}

/* ──────────────────────────────────────────────────
 * L2: Event Initialization
 *
 * Sets all fields to safe defaults. Zero/null on
 * strings, UINT64_MAX on event_id (sentinel), and
 * current time for timestamps.
 * ────────────────────────────────────────────────── */
void siem_event_init(siem_event_t* evt)
{
    if (evt == NULL) return;
    memset(evt, 0, sizeof(*evt));
    evt->event_id = UINT64_MAX;
    evt->timestamp = time(NULL);
    evt->ingest_time = evt->timestamp;
    evt->severity = SIEM_SEV_INFO;
    evt->source_type = SIEM_SRC_APPLICATION;
    evt->tactic = SIEM_TACTIC_NUM;      /* Sentinel: unmapped */
    evt->technique = SIEM_TECH_UNKNOWN;
}

/* ──────────────────────────────────────────────────
 * L2: Alert Initialization
 *
 * Sets all alert fields to safe defaults with
 * UINT64_MAX as sentinel for unset fields.
 * ────────────────────────────────────────────────── */
void siem_alert_init(siem_alert_t* alert)
{
    if (alert == NULL) return;
    memset(alert, 0, sizeof(*alert));
    alert->alert_id = UINT64_MAX;
    alert->created_time = time(NULL);
    alert->last_updated = alert->created_time;
    alert->state = SIEM_ALERT_NEW;
    alert->priority = SIEM_PRIORITY_LOW;
    alert->max_severity = SIEM_SEV_INFO;
    alert->confidence = 0.5;
}

/* ──────────────────────────────────────────────────
 * L2: Alert State Transition Validation
 *
 * Implements valid state transitions per NIST SP 800-61
 * incident lifecycle. Certain transitions are forbidden
 * (e.g., CLOSED -> NEW, FALSE_POS -> ESCALATED).
 *
 * Valid transitions:
 *   NEW -> TRIAGING, FALSE_POS
 *   TRIAGING -> INVESTIGATING, ESCALATED, FALSE_POS
 *   ESCALATED -> INVESTIGATING, FALSE_POS
 *   INVESTIGATING -> CONTAINED, FALSE_POS
 *   CONTAINED -> RESOLVED, INVESTIGATING
 *   RESOLVED -> CLOSED
 *   CLOSED -> (dead end, no transitions)
 *   FALSE_POS -> (dead end, no transitions)
 *
 * @return 0 if valid, -1 if invalid transition
 * ────────────────────────────────────────────────── */
int siem_alert_transition(siem_alert_t* alert, siem_alert_state_t new_state)
{
    if (alert == NULL) return -1;
    if (alert->state == new_state) return 0; /* No-op */

    /* Terminal states cannot be left */
    if (alert->state == SIEM_ALERT_CLOSED ||
        alert->state == SIEM_ALERT_FALSE_POS) {
        return -1;
    }

    switch (alert->state) {
        case SIEM_ALERT_NEW:
            if (new_state == SIEM_ALERT_TRIAGING ||
                new_state == SIEM_ALERT_FALSE_POS) {
                alert->state = new_state;
                alert->last_updated = time(NULL);
                return 0;
            }
            break;
        case SIEM_ALERT_TRIAGING:
            if (new_state == SIEM_ALERT_INVESTIGATING ||
                new_state == SIEM_ALERT_ESCALATED ||
                new_state == SIEM_ALERT_FALSE_POS) {
                alert->state = new_state;
                alert->last_updated = time(NULL);
                return 0;
            }
            break;
        case SIEM_ALERT_ESCALATED:
            if (new_state == SIEM_ALERT_INVESTIGATING ||
                new_state == SIEM_ALERT_FALSE_POS) {
                alert->state = new_state;
                alert->last_updated = time(NULL);
                return 0;
            }
            break;
        case SIEM_ALERT_INVESTIGATING:
            if (new_state == SIEM_ALERT_CONTAINED ||
                new_state == SIEM_ALERT_FALSE_POS) {
                alert->state = new_state;
                alert->last_updated = time(NULL);
                return 0;
            }
            break;
        case SIEM_ALERT_CONTAINED:
            if (new_state == SIEM_ALERT_RESOLVED ||
                new_state == SIEM_ALERT_INVESTIGATING) {
                alert->state = new_state;
                alert->last_updated = time(NULL);
                return 0;
            }
            break;
        case SIEM_ALERT_RESOLVED:
            if (new_state == SIEM_ALERT_CLOSED) {
                alert->state = new_state;
                alert->resolved_time = time(NULL);
                alert->last_updated = alert->resolved_time;
                return 0;
            }
            break;
        default:
            break;
    }
    return -1;
}
