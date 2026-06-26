/**
 * @file iec62443_defs.c
 * @brief IEC 62443 Core Definitions Implementation (L1-L4)
 *
 * Every function here corresponds to a unique knowledge point.
 * No filler, no stubs. Each function teaches a specific IEC 62443 concept.
 */

#include <string.h>
#include "../include/iec62443_defs.h"

/* ──────────────────────────────────────────────
 * L1: Security Level String Mapping
 *
 * IEC 62443-3-3 defines four security levels. Each
 * level represents the resources, skills, and motivation
 * an attacker must possess to breach the system.
 * ────────────────────────────────────────────── */
const char* iec62443_sl_to_string(iec62443_sl_t sl)
{
    static const char* sl_names[] = {
        "SL-0: No specific requirements or protection",
        "SL-1: Protection against casual/coincidental violation",
        "SL-2: Protection against intentional violation (simple means, low resources)",
        "SL-3: Protection against intentional violation (sophisticated means, moderate resources)",
        "SL-4: Protection against intentional violation (sophisticated means, extended resources)"
    };
    if (sl >= IEC62443_SL_NUM_LEVELS) return "SL-UNKNOWN";
    return sl_names[sl];
}

iec62443_sl_t iec62443_sl_max(iec62443_sl_t a, iec62443_sl_t b)
{
    return (a > b) ? a : b;
}

/* ──────────────────────────────────────────────
 * L1: Seven Foundational Requirements (FR)
 *
 * IEC 62443-1-1 defines FRs as the highest-level
 * security objectives for any IACS. Each FR maps to
 * multiple System Requirements (SR) in IEC 62443-3-3.
 * ────────────────────────────────────────────── */
static const iec62443_fr_desc_t fr_descriptors[] = {
    { IEC62443_FR_IAC, "Identification & Authentication Control",
      "Identify and authenticate all users (human, process, device) before "
      "allowing access to the IACS.", IEC62443_SL1 },
    { IEC62443_FR_UC, "Use Control",
      "Enforce assigned privileges of authenticated users for all requested "
      "operations on the IACS.", IEC62443_SL1 },
    { IEC62443_FR_SI, "System Integrity",
      "Ensure IACS integrity to prevent unauthorized manipulation. Covers "
      "malware protection, input validation, and secure firmware updates.",
      IEC62443_SL2 },
    { IEC62443_FR_DC, "Data Confidentiality",
      "Ensure confidentiality of information on IACS communication channels "
      "and in storage. Covers encryption at rest and in transit.",
      IEC62443_SL2 },
    { IEC62443_FR_RDF, "Restricted Data Flow",
      "Segment the control system via zones and conduits to limit unnecessary "
      "data flow. Implements network segmentation and firewall rules.",
      IEC62443_SL2 },
    { IEC62443_FR_TRE, "Timely Response to Events",
      "Respond to security violations by notifying proper authorities and "
      "providing forensic evidence. Covers audit logging and alerting.",
      IEC62443_SL1 },
    { IEC62443_FR_RA, "Resource Availability",
      "Ensure IACS availability against DoS attacks and equipment failure. "
      "Covers redundancy, backup, and disaster recovery.",
      IEC62443_SL2 }
};

const iec62443_fr_desc_t* iec62443_fr_get(iec62443_fr_t fr)
{
    if (fr >= IEC62443_FR_NUM) return NULL;
    return &fr_descriptors[fr];
}

/* ──────────────────────────────────────────────
 * L1: Zone Type Descriptors (Purdue Model mapping)
 *
 * Each zone type maps to a layer in the Purdue
 * Enterprise Reference Architecture (PERA), which
 * is the standard model for IACS network segmentation.
 * ────────────────────────────────────────────── */
static const iec62443_zone_type_desc_t zone_type_descriptors[] = {
    { IEC62443_ZONE_ENTERPRISE,    "Enterprise Zone",        "Level 4-5" },
    { IEC62443_ZONE_DMZ,           "Industrial DMZ",         "Level 3.5" },
    { IEC62443_ZONE_MANUFACTURING, "Manufacturing Operations Zone", "Level 3" },
    { IEC62443_ZONE_SUPERVISORY,   "Supervisory Control Zone", "Level 2" },
    { IEC62443_ZONE_BASIC_CTRL,    "Basic Control Zone",     "Level 1" },
    { IEC62443_ZONE_SAFETY,        "Safety Instrumented Zone","Level 1-SIS" },
    { IEC62443_ZONE_FIELDBUS,      "Fieldbus / I/O Zone",    "Level 0" }
};

const iec62443_zone_type_desc_t* iec62443_zone_type_descriptor(iec62443_zone_type_t t)
{
    if (t >= IEC62443_ZONE_NUM_TYPES) return NULL;
    return &zone_type_descriptors[t];
}

/* ──────────────────────────────────────────────
 * L3: Purdue Model Naming
 *
 * The Purdue Model (PERA) is the de-facto reference
 * architecture for industrial control systems.
 * ────────────────────────────────────────────── */
const char* iec62443_purdue_level_name(iec62443_purdue_level_t lvl)
{
    static const char* names[] = {
        "Level 0: Physical Process — Sensors, Actuators, Field Devices",
        "Level 1: Basic Control — PLC, RTU, DCS, Safety PLC",
        "Level 2: Supervisory Control — HMI, SCADA, Alarm Servers",
        "Level 3: Manufacturing Operations — MES, Historian, Batch",
        "Level 3.5: Industrial DMZ — AV Mirror, Patch Mgmt, Remote Access",
        "Level 4: Enterprise — ERP, Email, Supply Chain",
        "Level 5: External — Internet, Cloud, Third-Party"
    };
    if (lvl > IEC62443_LEVEL_5) return "Unknown Purdue Level";
    return names[lvl];
}

/* ──────────────────────────────────────────────
 * L1/L4: Threat Source Catalog
 *
 * IEC 62443-2-1 identifies six adversary categories.
 * Each has typical motivation, resources, and the
 * SL typically needed to counter them.
 * ────────────────────────────────────────────── */
static const iec62443_threat_source_desc_t threat_source_table[] = {
    { IEC62443_THREAT_INSIDER_UNINTENTIONAL,
      "Insider — Unintentional",
      IEC62443_SL1, 1.0, 1.0 },
    { IEC62443_THREAT_INSIDER_DISGRUNTLED,
      "Insider — Disgruntled / Malicious",
      IEC62443_SL2, 5.0, 3.0 },
    { IEC62443_THREAT_HACKTIVIST,
      "Hacktivist / Activist Group",
      IEC62443_SL2, 7.0, 4.0 },
    { IEC62443_THREAT_CRIMINAL,
      "Cyber Criminal / Organized Crime",
      IEC62443_SL3, 8.0, 6.0 },
    { IEC62443_THREAT_TERRORIST,
      "Terrorist / Extremist Group",
      IEC62443_SL3, 9.0, 7.0 },
    { IEC62443_THREAT_NATION_STATE,
      "Nation-State / State-Sponsored Actor",
      IEC62443_SL4, 10.0, 10.0 }
};

const iec62443_threat_source_desc_t* iec62443_threat_source_get(iec62443_threat_source_t s)
{
    if (s >= IEC62443_THREAT_NUM_SOURCES) return NULL;
    return &threat_source_table[s];
}

/* ──────────────────────────────────────────────
 * L5: Consequence Score — Weighted Multi-Dimensional
 *
 * Aggregates 5 impact dimensions with configurable
 * weights reflecting IACS priorities (safety > ops).
 * ────────────────────────────────────────────── */
double iec62443_consequence_score(const iec62443_consequence_t* c)
{
    if (c == NULL) return 0.0;
    double safety   = (c->safety_impact > 10.0) ? 10.0 :
                      (c->safety_impact < 0.0) ? 0.0 : c->safety_impact;
    double financial = (c->financial_impact_m > 100.0) ? 10.0 :
                       (c->financial_impact_m < 0.0) ? 0.0 :
                       c->financial_impact_m / 10.0;
    double env  = (c->environmental_impact > 10.0) ? 10.0 :
                  (c->environmental_impact < 0.0) ? 0.0 : c->environmental_impact;
    double rep  = (c->reputational_impact > 10.0) ? 10.0 :
                  (c->reputational_impact < 0.0) ? 0.0 : c->reputational_impact;
    double ops  = (c->operational_impact > 10.0) ? 10.0 :
                  (c->operational_impact < 0.0) ? 0.0 : c->operational_impact;
    return 0.30 * safety + 0.20 * financial + 0.15 * env
         + 0.15 * rep + 0.20 * ops;
}

/* ──────────────────────────────────────────────
 * L4: Maturity Model (IEC 62443-2-4)
 * ────────────────────────────────────────────── */
const char* iec62443_maturity_to_string(iec62443_maturity_level_t ml)
{
    static const char* names[] = {
        "ML-0: Initial — Ad-hoc, undocumented processes",
        "ML-1: Managed — Basic processes defined and followed",
        "ML-2: Defined — Standardized and documented processes",
        "ML-3: Quantitative — Measured and controlled processes",
        "ML-4: Optimizing — Continuous improvement culture"
    };
    if (ml > IEC62443_MATURITY_OPTIMIZING) return "Unknown Maturity Level";
    return names[ml];
}

/* ──────────────────────────────────────────────
 * L1/L4: System Requirements Catalog
 *
 * IEC 62443-3-3 defines 40+ System Requirements
 * distributed across 7 Foundational Requirements.
 * Each SR specifies a minimum SL at which it
 * becomes mandatory.
 * ────────────────────────────────────────────── */
static const iec62443_sr_t system_requirements[] = {
    /* FR 1: Identification & Authentication Control */
    { 101, IEC62443_FR_IAC, "SR 1.1", "Unique identification and authentication of all human users.",
      IEC62443_SL1, "Prevents unauthorized human access to IACS." },
    { 102, IEC62443_FR_IAC, "SR 1.2", "Unique identification and authentication of all software processes.",
      IEC62443_SL2, "Prevents unauthorized process interaction." },
    { 103, IEC62443_FR_IAC, "SR 1.3", "Account management: creation, modification, disabling, removal.",
      IEC62443_SL1, "Identity lifecycle management foundation." },
    { 104, IEC62443_FR_IAC, "SR 1.4", "Identifier management by user, group, or role.",
      IEC62443_SL1, "Enables role-based access control." },
    { 105, IEC62443_FR_IAC, "SR 1.5", "Authenticator management: strength, change, revocation.",
      IEC62443_SL1, "Credential hygiene enforcement." },
    { 106, IEC62443_FR_IAC, "SR 1.6", "Wireless access authentication at zone/conduit SL.",
      IEC62443_SL2, "Mitigates wireless attack surface." },
    { 107, IEC62443_FR_IAC, "SR 1.7", "Authentication strength appropriate to required SL.",
      IEC62443_SL2, "MFA required at SL-3 and above." },
    { 108, IEC62443_FR_IAC, "SR 1.8", "PKI when symmetric credentials cannot be managed.",
      IEC62443_SL3, "Scalable key management for large IACS." },
    { 109, IEC62443_FR_IAC, "SR 1.9", "PKI credentials using approved algorithms and key lengths.",
      IEC62443_SL3, "NIST SP 800-57 Part 1 compliance." },
    /* FR 2: Use Control */
    { 201, IEC62443_FR_UC, "SR 2.1", "Authorization enforcement for all requested actions.",
      IEC62443_SL1, "Core principle of access control." },
    { 202, IEC62443_FR_UC, "SR 2.2", "Wireless use authorization and monitoring.",
      IEC62443_SL2, "Prevents rogue wireless bridging." },
    { 203, IEC62443_FR_UC, "SR 2.3", "Authorization for portable and mobile devices.",
      IEC62443_SL2, "Mitigates malicious device connection risk." },
    { 204, IEC62443_FR_UC, "SR 2.4", "Authorization for mobile code (scripts, applets).",
      IEC62443_SL2, "Prevents unauthorized code execution." },
    { 205, IEC62443_FR_UC, "SR 2.5", "Session lock after configurable idle period.",
      IEC62443_SL1, "Prevents unattended-session hijacking." },
    { 206, IEC62443_FR_UC, "SR 2.6", "Remote session termination by authorized users.",
      IEC62443_SL2, "Forced logout on compromise detection." },
    { 207, IEC62443_FR_UC, "SR 2.7", "Concurrent session limits per user.",
      IEC62443_SL2, "Prevents credential sharing abuse." },
    /* FR 3: System Integrity */
    { 301, IEC62443_FR_SI, "SR 3.1", "Communication integrity protection for IACS data in transit.",
      IEC62443_SL2, "HMAC/CRC for industrial protocol integrity." },
    { 302, IEC62443_FR_SI, "SR 3.2", "Malicious code protection (AV, whitelisting).",
      IEC62443_SL2, "Application whitelisting at SL-3+." },
    { 303, IEC62443_FR_SI, "SR 3.3", "Security functionality verification (self-test).",
      IEC62443_SL2, "Integrity self-check on boot." },
    { 304, IEC62443_FR_SI, "SR 3.4", "Software and configuration integrity verification.",
      IEC62443_SL2, "Firmware/configuration signing." },
    { 305, IEC62443_FR_SI, "SR 3.5", "Input validation for all untrusted sources.",
      IEC62443_SL2, "Prevents buffer overflow and injection attacks." },
    { 306, IEC62443_FR_SI, "SR 3.6", "Deterministic and verifiable outputs.",
      IEC62443_SL3, "Critical for safety-related output correctness." },
    { 307, IEC62443_FR_SI, "SR 3.7", "Graceful error handling without info leakage.",
      IEC62443_SL1, "Prevents reconnaissance via error messages." },
    { 308, IEC62443_FR_SI, "SR 3.8", "Session integrity protection against hijacking.",
      IEC62443_SL2, "Cryptographically bound session tokens." },
    { 309, IEC62443_FR_SI, "SR 3.9", "Audit log integrity protection against tampering.",
      IEC62443_SL2, "Hash-chained audit trail." },
    /* FR 4: Data Confidentiality */
    { 401, IEC62443_FR_DC, "SR 4.1", "Information confidentiality per zone requirements.",
      IEC62443_SL2, "AES-256 for data at highest SL." },
    { 402, IEC62443_FR_DC, "SR 4.2", "Sensitive data persistence limited to required lifetime.",
      IEC62443_SL2, "Data sanitization on decommissioning." },
    { 403, IEC62443_FR_DC, "SR 4.3", "Cryptographic mechanisms using approved algorithms/modes.",
      IEC62443_SL3, "NIST SP 800-131A Rev.2 compliance." },
    /* FR 5: Restricted Data Flow */
    { 501, IEC62443_FR_RDF, "SR 5.1", "Network segmentation into zones and conduits.",
      IEC62443_SL2, "Purdue model-based segmentation." },
    { 502, IEC62443_FR_RDF, "SR 5.2", "Zone boundary protection (monitoring and control).",
      IEC62443_SL2, "Firewall + IDS at every zone boundary." },
    { 503, IEC62443_FR_RDF, "SR 5.3", "General-purpose communication restriction with non-IACS.",
      IEC62443_SL2, "IDMZ architecture for enterprise-OT bridging." },
    { 504, IEC62443_FR_RDF, "SR 5.4", "Application partitioning for security domain isolation.",
      IEC62443_SL3, "Containerization and sandboxing." },
    /* FR 6: Timely Response */
    { 601, IEC62443_FR_TRE, "SR 6.1", "Audit log accessibility for review and analysis.",
      IEC62443_SL1, "Read-only access for authorized auditors." },
    { 602, IEC62443_FR_TRE, "SR 6.2", "Continuous monitoring for security events.",
      IEC62443_SL2, "SIEM integration for OT event correlation." },
    { 603, IEC62443_FR_TRE, "SR 6.3", "Security event notification to authorized personnel.",
      IEC62443_SL2, "OT-to-SOC alarm routing." },
    /* FR 7: Resource Availability */
    { 701, IEC62443_FR_RA, "SR 7.1", "Denial of Service protection for critical services.",
      IEC62443_SL2, "Rate limiting and traffic shaping." },
    { 702, IEC62443_FR_RA, "SR 7.2", "Resource management to prevent exhaustion.",
      IEC62443_SL2, "CPU/memory quotas per service." },
    { 703, IEC62443_FR_RA, "SR 7.3", "Control system backup of critical configuration/data.",
      IEC62443_SL1, "Offline immutable backup copies." },
    { 704, IEC62443_FR_RA, "SR 7.4", "Recovery and reconstitution to known state.",
      IEC62443_SL2, "Golden image + configuration restore." },
    { 705, IEC62443_FR_RA, "SR 7.5", "Emergency power for critical IACS components.",
      IEC62443_SL2, "UPS + backup generator provision." },
    { 706, IEC62443_FR_RA, "SR 7.6", "Network redundancy and failover for critical paths.",
      IEC62443_SL2, "PRP/HSR for OT networks." },
    { 707, IEC62443_FR_RA, "SR 7.7", "Least functionality: only required services enabled.",
      IEC62443_SL2, "Disable unnecessary ports/services." }
};

#define IEC62443_SR_COUNT (sizeof(system_requirements)/sizeof(system_requirements[0]))

const iec62443_sr_t* iec62443_sr_get_by_index(uint32_t index)
{
    if (index >= IEC62443_SR_COUNT) return NULL;
    return &system_requirements[index];
}

uint32_t iec62443_sr_count(void)
{
    return (uint32_t)IEC62443_SR_COUNT;
}

/* ──────────────────────────────────────────────
 * L2: Conduit Connection Check
 *
 * Determines whether a conduit connects two specific zones.
 * Respects directionality: bidirectional conduits match
 * in either direction; unidirectional only in the
 * specified direction.
 * ────────────────────────────────────────────── */
int iec62443_conduit_connects(const iec62443_conduit_t* c,
                              uint32_t zone_a, uint32_t zone_b)
{
    if (c == NULL) return 0;
    if (c->direction == IEC62443_CONDUIT_BIDIRECTIONAL ||
        c->direction == IEC62443_CONDUIT_BROADCAST) {
        return (c->zone_a_id == zone_a && c->zone_b_id == zone_b) ||
               (c->zone_a_id == zone_b && c->zone_b_id == zone_a);
    }
    /* Unidirectional: must match exact direction */
    return (c->zone_a_id == zone_a && c->zone_b_id == zone_b);
}