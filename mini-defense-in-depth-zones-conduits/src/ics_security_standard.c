/**
 * @file ics_security_standard.c
 * @brief ICS security standards implementation (IEC 62443, NIST CSF, ISO 27001)
 *
 * Implements cross-standard mappings between the major ICS security
 * frameworks, enabling organizations to demonstrate compliance across
 * multiple regulatory regimes simultaneously.
 *
 * Standards taxonomy:
 *   IEC 62443: Industrial automation and control systems security
 *     - Part 1: General (terminology, concepts, models)
 *     - Part 2: Policies and procedures (security program)
 *     - Part 3: System (risk assessment, system requirements)
 *     - Part 4: Component (product development, technical requirements)
 *
 *   NIST CSF: Cybersecurity Framework
 *     - Identify, Protect, Detect, Respond, Recover
 *
 *   ISO/IEC 27001:2022: Information Security Management
 *     - Annex A: 93 controls in 4 groups
 *
 * Knowledge Coverage:
 *   L4 (Standards): Complete IEC 62443 taxonomy, NIST CSF, ISO 27001
 *   L7 (Applications): Compliance scoring, cross-reference tables
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <math.h>
#include "ics_security_standard.h"
#include "security_zone.h"

/* ──────────────────────────────────────────────
 * L4: IEC 62443 Parts catalog
 * ─────────────────────────────────────────────── */

const char* const iec62443_part_names[] = {
    [IEC_62443_1_1] = "IEC 62443-1-1: Terminology, concepts and models",
    [IEC_62443_1_2] = "IEC 62443-1-2: Master glossary of terms",
    [IEC_62443_1_3] = "IEC 62443-1-3: System security conformance metrics",
    [IEC_62443_1_4] = "IEC 62443-1-4: IACS security lifecycle and use cases",
    [IEC_62443_2_1] = "IEC 62443-2-1: Establishing an IACS security program",
    [IEC_62443_2_2] = "IEC 62443-2-2: IACS security program ratings",
    [IEC_62443_2_3] = "IEC 62443-2-3: Patch management in IACS",
    [IEC_62443_2_4] = "IEC 62443-2-4: Requirements for IACS service providers",
    [IEC_62443_3_1] = "IEC 62443-3-1: Security technologies for IACS",
    [IEC_62443_3_2] = "IEC 62443-3-2: Security risk assessment for system design",
    [IEC_62443_3_3] = "IEC 62443-3-3: System security requirements and SLs",
    [IEC_62443_4_1] = "IEC 62443-4-1: Secure product development lifecycle",
    [IEC_62443_4_2] = "IEC 62443-4-2: Technical security requirements for IACS components",
};

const char* const iec62443_part_desc[] = {
    [IEC_62443_1_1] = "Defines the fundamental terminology, concepts, and models for IACS security.",
    [IEC_62443_1_2] = "Compiles all terms and abbreviations used across the 62443 series.",
    [IEC_62443_1_3] = "Defines metrics for evaluating IACS security conformance.",
    [IEC_62443_1_4] = "Describes the IACS security lifecycle and typical use cases.",
    [IEC_62443_2_1] = "Requirements for establishing, implementing, and maintaining an IACS security program. Based on ISO 27001 adapted for IACS.",
    [IEC_62443_2_2] = "Methodology for rating the maturity of an IACS security program against 62443-2-1 requirements.",
    [IEC_62443_2_3] = "Guidance on patch management for IACS, addressing the unique constraints of OT environments.",
    [IEC_62443_2_4] = "Defines security capability requirements for IACS integration and maintenance service providers.",
    [IEC_62443_3_1] = "Catalog of security technologies applicable to IACS environments.",
    [IEC_62443_3_2] = "Defines the risk assessment methodology for identifying security levels for zones and conduits.",
    [IEC_62443_3_3] = "Defines system security requirements (SRs) organized by foundational requirements, with four security levels.",
    [IEC_62443_4_1] = "Defines secure development lifecycle requirements for IACS product suppliers.",
    [IEC_62443_4_2] = "Defines technical security requirement capabilities for IACS components (embedded, host, network, application).",
};

/* ──────────────────────────────────────────────
 * L4: NIST CSF functions
 * ─────────────────────────────────────────────── */

const char* const nist_csf_function_names[] = {
    [NIST_CSF_IDENTIFY] = "Identify",
    [NIST_CSF_PROTECT]  = "Protect",
    [NIST_CSF_DETECT]   = "Detect",
    [NIST_CSF_RESPOND]  = "Respond",
    [NIST_CSF_RECOVER]  = "Recover"
};

/* ──────────────────────────────────────────────
 * L4: NIST CSF to IEC 62443 mapping table
 *
 * Maps key NIST CSF subcategories to their corresponding
 * IEC 62443 system requirements (SRs).
 * ─────────────────────────────────────────────── */

typedef struct {
    const char* csf_cat;
    const char* csf_sub;
    const char* iec_sr;
} csf_to_iec_t;

static const csf_to_iec_t csf_iec_mappings[] = {
    { "ID.AM", "ID.AM-1", "SR 7.8"  },  /* Asset inventory */
    { "ID.AM", "ID.AM-2", "SR 7.8"  },  /* Software/firmware inventory */
    { "ID.AM", "ID.AM-3", "SR 2.3"  },  /* Communication flows mapped */
    { "ID.AM", "ID.AM-5", "SR 2.8"  },  /* Asset criticality classification */
    { "ID.RA", "ID.RA-1", "SR 1.1"  },  /* Vulnerability identification */
    { "ID.RA", "ID.RA-4", "SR 1.1"  },  /* Risk assessment */
    { "PR.AC", "PR.AC-1", "SR 1.1"  },  /* Identity management */
    { "PR.AC", "PR.AC-3", "SR 1.3"  },  /* Remote access management */
    { "PR.AC", "PR.AC-4", "SR 1.4"  },  /* Access permissions (least privilege) */
    { "PR.AC", "PR.AC-5", "SR 1.2"  },  /* Network integrity (segregation) */
    { "PR.DS", "PR.DS-1", "SR 4.1"  },  /* Data-at-rest protection */
    { "PR.DS", "PR.DS-2", "SR 4.2"  },  /* Data-in-transit protection */
    { "PR.DS", "PR.DS-5", "SR 3.1"  },  /* Integrity checking */
    { "PR.IP", "PR.IP-1", "SR 2.1"  },  /* Configuration management */
    { "PR.IP", "PR.IP-3", "SR 2.5"  },  /* Change control */
    { "PR.PT", "PR.PT-1", "SR 6.1"  },  /* Audit/log records */
    { "PR.PT", "PR.PT-3", "SR 5.1"  },  /* Least functionality */
    { "DE.CM", "DE.CM-1", "SR 6.2"  },  /* Network monitoring */
    { "DE.CM", "DE.CM-3", "SR 6.1"  },  /* Personnel activity monitoring */
    { "DE.CM", "DE.CM-7", "SR 6.2"  },  /* Unauthorized activity monitoring */
    { "RS.AN", "RS.AN-2", "SR 3.2"  },  /* Incident impact analysis */
    { NULL, NULL, NULL }
};

/* ──────────────────────────────────────────────
 * L4: ISO 27001 to IEC 62443 mapping
 * ─────────────────────────────────────────────── */

typedef struct {
    const char* iso_control;
    const char* iec_sr;
} iso_to_iec_t;

static const iso_to_iec_t iso_iec_mappings[] = {
    { "A.5.1",  "SR 2.1"  },  /* Policies for information security */
    { "A.5.8",  "SR 1.1"  },  /* Information security in project management */
    { "A.5.15", "SR 2.3"  },  /* Access control */
    { "A.5.17", "SR 1.5"  },  /* Authentication information */
    { "A.5.18", "SR 1.7"  },  /* Access rights */
    { "A.5.24", "SR 7.1"  },  /* Information security incident management */
    { "A.5.29", "SR 7.3"  },  /* ICT readiness for business continuity */
    { "A.5.33", "SR 2.5"  },  /* Audit logging */
    { "A.5.36", "SR 2.1"  },  /* Compliance with policies and standards */
    { "A.6.1",  "SR 1.6"  },  /* Screening */
    { "A.6.3",  "SR 1.1"  },  /* Information security awareness */
    { "A.7.4",  "SR 1.13" },  /* Physical security monitoring */
    { "A.7.7",  "SR 5.1"  },  /* Clear desk and clear screen */
    { "A.8.1",  "SR 7.4"  },  /* User endpoint devices */
    { "A.8.5",  "SR 1.3"  },  /* Secure authentication */
    { "A.8.7",  "SR 5.1"  },  /* Protection against malware */
    { "A.8.8",  "SR 3.4"  },  /* Management of technical vulnerabilities */
    { "A.8.11", "SR 4.1"  },  /* Data masking */
    { "A.8.12", "SR 4.1"  },  /* Data leakage prevention */
    { "A.8.15", "SR 4.2"  },  /* Logging */
    { "A.8.16", "SR 6.1"  },  /* Monitoring activities */
    { "A.8.20", "SR 5.2"  },  /* Network security */
    { "A.8.21", "SR 1.1"  },  /* Security of network services */
    { "A.8.22", "SR 5.3"  },  /* Segregation of networks */
    { "A.8.24", "SR 4.2"  },  /* Use of cryptography */
    { "A.8.26", "SR 2.5"  },  /* Application security requirements */
    { NULL, NULL }
};

/* ──────────────────────────────────────────────
 * L4: SL description tables
 *
 * Human-readable descriptions of what each security level
 * means for each foundational requirement.
 * ─────────────────────────────────────────────── */

static const char* sl_fr_descriptions[7][5] = {
    /* FR_IAC: Identification & Authentication Control */
    [0] = {
        [0] = "No identification or authentication required.",
        [1] = "Identification and authentication of users via unique ID and password.",
        [2] = "Unique identification and authentication for all users including software processes and devices.",
        [3] = "Multi-factor authentication for all users; device-to-device authentication.",
        [4] = "Continuous authentication; biometric factors; hardware-rooted identity."
    },
    /* FR_UC: Use Control */
    [1] = {
        [0] = "No use control measures required.",
        [1] = "Basic authorization via role-based access control.",
        [2] = "Fine-grained access control; separation of duties enforced.",
        [3] = "Context-aware access control; time/location-based restrictions.",
        [4] = "Attribute-based access control; dynamic policy enforcement."
    },
    /* FR_SI: System Integrity */
    [2] = {
        [0] = "No integrity protection required.",
        [1] = "Basic integrity checking via checksums; manual verification.",
        [2] = "Automated integrity verification at system start and on-demand.",
        [3] = "Continuous integrity monitoring with automated alerting and recovery.",
        [4] = "Hardware-rooted integrity; cryptographic chain of trust; formal verification."
    },
    /* FR_DC: Data Confidentiality */
    [3] = {
        [0] = "No confidentiality protection required.",
        [1] = "Basic access controls prevent casual data access.",
        [2] = "Encryption for data at rest; access logging for sensitive data.",
        [3] = "End-to-end encryption for data in transit and at rest; DLP measures.",
        [4] = "Quantum-resistant encryption; comprehensive data lifecycle protection."
    },
    /* FR_RDF: Restricted Data Flow */
    [4] = {
        [0] = "No data flow restrictions required.",
        [1] = "Basic network segmentation; default firewall rules.",
        [2] = "Zone-based segmentation; conduit-enforced traffic rules.",
        [3] = "Application-layer filtering; deep packet inspection; data diode for critical flows.",
        [4] = "Micro-segmentation; dynamic policy-based routing; zero-trust networking."
    },
    /* FR_TRE: Timely Response to Events */
    [5] = {
        [0] = "No event response capability required.",
        [1] = "Manual event logging; basic alert notifications.",
        [2] = "Automated event logging with trend analysis; defined incident response.",
        [3] = "Real-time event correlation; automated incident response playbooks.",
        [4] = "AI-driven anomaly detection; autonomous incident response and forensics."
    },
    /* FR_RA: Resource Availability */
    [6] = {
        [0] = "No availability requirements beyond inherent capability.",
        [1] = "Basic redundancy for critical components; manual failover.",
        [2] = "Automated failover; redundant communication paths; regular backups.",
        [3] = "Resilient architecture; geographic redundancy; DDoS protection.",
        [4] = "Self-healing systems; predictive failure analysis; continuous availability."
    }
};

/* ──────────────────────────────────────────────
 * L4: Standard information functions
 * ─────────────────────────────────────────────── */

const char* iec62443_part_get_name(iec62443_part_t part)
{
    if (part < 0 || part >= IEC_62443_PARTS_COUNT) return "Unknown";
    return iec62443_part_names[part];
}

const char* iec62443_part_get_desc(iec62443_part_t part)
{
    if (part < 0 || part >= IEC_62443_PARTS_COUNT) return "No description available.";
    return iec62443_part_desc[part];
}

/* ──────────────────────────────────────────────
 * L4: Security Level description
 *
 * Provides a human-readable explanation of what a given
 * security level means for a specific foundational requirement.
 * ─────────────────────────────────────────────── */

int iec62443_sl_describe(int fr, int sl, char* buf, size_t sz)
{
    if (!buf || sz == 0) return 0;

    if (fr < 0 || fr >= 7 || sl < 0 || sl > 4) {
        return snprintf(buf, sz, "Invalid FR=%d or SL=%d", fr, sl);
    }

    const char* desc = sl_fr_descriptions[fr][sl];
    return snprintf(buf, sz, "[%s at SL %d] %s",
                    fr_names[fr], sl, desc);
}

/* ──────────────────────────────────────────────
 * L7: NIST CSF to IEC 62443 mapping
 * ─────────────────────────────────────────────── */

int nist_csf_to_iec62443(const char* csf_cat, const char* csf_sub,
                         char* iec_ref, size_t ref_sz)
{
    if (!csf_cat || !csf_sub || !iec_ref || ref_sz == 0) return -1;

    for (int i = 0; csf_iec_mappings[i].csf_cat != NULL; i++) {
        if (strcmp(csf_iec_mappings[i].csf_cat, csf_cat) == 0 &&
            strcmp(csf_iec_mappings[i].csf_sub, csf_sub) == 0) {
            strncpy(iec_ref, csf_iec_mappings[i].iec_sr, ref_sz - 1);
            iec_ref[ref_sz - 1] = '\0';
            return 0;
        }
    }

    return -1;  /* no mapping found */
}

/* ──────────────────────────────────────────────
 * L7: ISO 27001 to IEC 62443 mapping
 * ─────────────────────────────────────────────── */

int iso27001_to_iec62443(const char* iso_control, char* iec_ref, size_t ref_sz)
{
    if (!iso_control || !iec_ref || ref_sz == 0) return -1;

    for (int i = 0; iso_iec_mappings[i].iso_control != NULL; i++) {
        if (strcmp(iso_iec_mappings[i].iso_control, iso_control) == 0) {
            strncpy(iec_ref, iso_iec_mappings[i].iec_sr, ref_sz - 1);
            iec_ref[ref_sz - 1] = '\0';
            return 0;
        }
    }

    return -1;
}

/* ──────────────────────────────────────────────
 * L7: Compliance score computation
 *
 * Computes a compliance score and maturity level based on
 * the counts of met, partially met, and unmet requirements.
 *
 * Maturity levels per IEC 62443-2-2:
 *   1.0-1.9: Initial (ad hoc, undocumented)
 *   2.0-2.9: Managed (documented processes)
 *   3.0-3.9: Defined (standardized processes)
 *   4.0-4.9: Quantitatively managed (measured and controlled)
 *   5.0:     Optimizing (continuous improvement)
 * ─────────────────────────────────────────────── */

int iec62443_compliance_score(uint32_t met, uint32_t partial,
                              uint32_t unmet, uint32_t total,
                              compliance_score_t* score)
{
    if (!score || total == 0) return -1;

    score->total_requirements = total;
    score->met_requirements = met;
    score->partially_met = partial;
    score->not_met = unmet;

    /* Compliance percentage: met gets full credit, partial gets half */
    double effective_met = (double)met + 0.5 * (double)partial;
    score->compliance_pct = (effective_met / (double)total) * 100.0;

    /* Maturity level mapping */
    double pct = score->compliance_pct;
    if (pct >= 95.0)       score->maturity_level = 5.0;
    else if (pct >= 85.0)  score->maturity_level = 4.0 + (pct - 85.0) / 10.0;
    else if (pct >= 65.0)  score->maturity_level = 3.0 + (pct - 65.0) / 20.0;
    else if (pct >= 40.0)  score->maturity_level = 2.0 + (pct - 40.0) / 25.0;
    else if (pct >= 10.0)  score->maturity_level = 1.0 + (pct - 10.0) / 30.0;
    else                   score->maturity_level = pct / 10.0;

    return 0;
}

/* ──────────────────────────────────────────────
 * L7: Maturity level description
 *
 * Per IEC 62443-2-2 security program maturity model.
 * ─────────────────────────────────────────────── */

int iec62443_maturity_describe(double level, char* buf, size_t sz)
{
    if (!buf || sz == 0) return 0;

    const char* desc;
    if (level < 1.0)       desc = "Maturity Level 0: Non-existent. No security processes in place.";
    else if (level < 2.0)  desc = "ML 1 - Initial: Ad hoc processes, success depends on individuals.";
    else if (level < 3.0)  desc = "ML 2 - Managed: Processes are documented and followed; basic metrics collected.";
    else if (level < 4.0)  desc = "ML 3 - Defined: Standardized processes across the organization; proactive management.";
    else if (level < 5.0)  desc = "ML 4 - Quantitatively Managed: Processes measured with metrics; data-driven decisions.";
    else                   desc = "ML 5 - Optimizing: Continuous improvement culture; predictive analytics; innovation-driven.";

    return snprintf(buf, sz, "%.1f: %s", level, desc);
}

/* ──────────────────────────────────────────────
 * L7: Standards cross-reference table
 *
 * Generates a comprehensive cross-reference between
 * NIST CSF, IEC 62443 SRs, and ISO 27001 controls.
 * ─────────────────────────────────────────────── */

int standards_cross_reference_table(char* buf, size_t sz)
{
    if (!buf || sz == 0) return 0;

    int offset = 0;

    offset += snprintf(buf + offset,
        (sz > (size_t)offset) ? sz - offset : 0,
        "===== Standards Cross-Reference =====\n"
        "NIST CSF Category | IEC 62443 SR | ISO 27001 Control\n"
        "------------------|--------------|------------------\n");

    /* Output CSF → IEC mappings */
    for (int i = 0; csf_iec_mappings[i].csf_cat != NULL; i++) {
        /* Find corresponding ISO control if available */
        const char* iso = "";
        for (int j = 0; iso_iec_mappings[j].iso_control != NULL; j++) {
            if (strcmp(iso_iec_mappings[j].iec_sr, csf_iec_mappings[i].iec_sr) == 0) {
                iso = iso_iec_mappings[j].iso_control;
                break;
            }
        }

        offset += snprintf(buf + offset,
            (sz > (size_t)offset) ? sz - offset : 0,
            "%-18s %-13s %s\n",
            csf_iec_mappings[i].csf_sub,
            csf_iec_mappings[i].iec_sr,
            iso[0] ? iso : "N/A");
    }

    return offset;
}
