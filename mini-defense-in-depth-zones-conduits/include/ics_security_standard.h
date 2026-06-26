/**
 * @file ics_security_standard.h
 * @brief ICS/OT security standards mapping (IEC 62443, NIST CSF, ISO 27001)
 *
 * Provides structural mappings between major industrial control system
 * security standards, enabling cross-standard compliance verification.
 *
 * Standards covered:
 *   - IEC 62443 series (Industrial automation and control systems security)
 *   - NIST Cybersecurity Framework (CSF) v1.1
 *   - NIST SP 800-82 Rev 2 (Guide to ICS Security)
 *   - ISO/IEC 27001:2022 (Information security management)
 *
 * Reference: IEC 62443-1-1:2009 - Terminology, concepts and models
 * Reference: NIST Framework for Improving Critical Infrastructure Cybersecurity
 * Reference: ISO/IEC 27001:2022 Annex A
 *
 * Knowledge Coverage:
 *   L1 (Definitions): Standard identifiers, requirement references
 *   L2 (Core Concepts): Security program, maturity model
 *   L3 (Structures): Requirement hierarchy, mapping crosswalks
 *   L4 (Standards): IEC 62443, NIST CSF, ISO 27001 complete taxonomy
 *   L7 (Applications): Real-world standard application, compliance scoring
 */

#ifndef ICS_SECURITY_STANDARD_H
#define ICS_SECURITY_STANDARD_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

/* ──────────────────────────────────────────────
 * L1: IEC 62443 Parts catalog
 * ─────────────────────────────────────────────── */
typedef enum {
    IEC_62443_1_1 = 0,  /**< Terminology, concepts and models */
    IEC_62443_1_2 = 1,  /**< Master glossary of terms and abbreviations */
    IEC_62443_1_3 = 2,  /**< System security conformance metrics */
    IEC_62443_1_4 = 3,  /**< IACS security lifecycle and use cases */
    IEC_62443_2_1 = 4,  /**< Establishing an IACS security program */
    IEC_62443_2_2 = 5,  /**< IACS security program ratings */
    IEC_62443_2_3 = 6,  /**< Patch management in the IACS environment */
    IEC_62443_2_4 = 7,  /**< Security program requirements for IACS service providers */
    IEC_62443_3_1 = 8,  /**< Security technologies for IACS */
    IEC_62443_3_2 = 9,  /**< Security risk assessment for system design */
    IEC_62443_3_3 = 10, /**< System security requirements and security levels */
    IEC_62443_4_1 = 11, /**< Secure product development lifecycle */
    IEC_62443_4_2 = 12, /**< Technical security requirements for IACS components */
    IEC_62443_PARTS_COUNT = 13
} iec62443_part_t;

extern const char* const iec62443_part_names[];
extern const char* const iec62443_part_desc[];

/* ──────────────────────────────────────────────
 * L4: System Requirements (SR) from IEC 62443-3-3
 *
 * The seven FRs each decompose into System Requirements (SRs).
 * Total count: approximately 50+ SRs across all FRs.
 * ─────────────────────────────────────────────── */
typedef enum {
    SR_FR1_IAC = 0,
    SR_FR2_UC  = 1,
    SR_FR3_SI  = 2,
    SR_FR4_DC  = 3,
    SR_FR5_RDF = 4,
    SR_FR6_TRE = 5,
    SR_FR7_RA  = 6
} sr_category_t;

/** System requirement reference string (e.g., "SR 1.1", "SR 2.3") */
#define SR_REF_MAX 16

typedef struct {
    sr_category_t category;
    char          reference[SR_REF_MAX];
    char          title[128];
    char          description[256];
    uint8_t       min_sl;     /**< Minimum security level required */
    bool          is_mandatory; /**< True if compulsory at all SLs */
} system_requirement_t;

/* ──────────────────────────────────────────────
 * L4: NIST Cybersecurity Framework mapping
 * ─────────────────────────────────────────────── */
typedef enum {
    NIST_CSF_IDENTIFY    = 0,
    NIST_CSF_PROTECT     = 1,
    NIST_CSF_DETECT      = 2,
    NIST_CSF_RESPOND     = 3,
    NIST_CSF_RECOVER     = 4,
    NIST_CSF_FUNCTIONS_COUNT = 5
} nist_csf_function_t;

extern const char* const nist_csf_function_names[];

/** NIST CSF Category (e.g., "ID.AM", "PR.AC", "DE.CM") */
#define CSF_CAT_MAX 8
#define CSF_DESC_MAX 256

typedef struct {
    nist_csf_function_t function;
    char                category_id[CSF_CAT_MAX];
    char                subcategory_id[CSF_CAT_MAX];
    char                description[CSF_DESC_MAX];
    char                iec62443_sr_ref[SR_REF_MAX]; /**< Corresponding IEC SR */
} nist_csf_subcategory_t;

/* ──────────────────────────────────────────────
 * L4: ISO 27001:2022 Annex A control mapping
 * ─────────────────────────────────────────────── */
typedef enum {
    ISO27001_A5_ORGANIZATIONAL  = 0,
    ISO27001_A6_PEOPLE          = 1,
    ISO27001_A7_PHYSICAL        = 2,
    ISO27001_A8_TECHNOLOGICAL   = 3,
    ISO27001_CONTROL_GROUPS     = 4
} iso27001_control_group_t;

typedef struct {
    char             control_id[8];   /**< e.g., "A.5.1" */
    char             title[128];
    char             description[256];
    nist_csf_function_t csf_function; /**< Corresponding NIST CSF function */
    char             iec62443_sr[SR_REF_MAX];
} iso27001_control_t;

/* ──────────────────────────────────────────────
 * L7: Compliance assessment for ICS security programs
 * ─────────────────────────────────────────────── */
typedef struct {
    uint32_t total_requirements;
    uint32_t met_requirements;
    uint32_t partially_met;
    uint32_t not_met;
    double   compliance_pct;     /**< 0.0 - 100.0 */
    double   maturity_level;     /**< 1.0 (initial) - 5.0 (optimizing) */
} compliance_score_t;

/* ──────────────────────────────────────────────
 * L4/L7: Standards API
 * ─────────────────────────────────────────────── */

/**
 * @brief Get the full name of an IEC 62443 part.
 *
 * @param part Standard part identifier
 * @return Static string with part name.
 */
const char* iec62443_part_get_name(iec62443_part_t part);

/**
 * @brief Get the description of an IEC 62443 part.
 */
const char* iec62443_part_get_desc(iec62443_part_t part);

/**
 * @brief Get a human-readable description of what SL N means for a given FR.
 *
 * Example: FR_IAC at SL_2 means "Unique identification and authentication
 * of all users (human, software process, and device)."
 *
 * @param fr  Foundational requirement
 * @param sl  Security level
 * @param buf Output buffer
 * @param sz  Buffer size
 * @return Characters written.
 */
int iec62443_sl_describe(int fr, int sl, char* buf, size_t sz);

/**
 * @brief Map a NIST CSF subcategory to its corresponding IEC 62443 SR.
 *
 * @param csf_cat   CSF category ID (e.g., "ID.AM")
 * @param csf_sub   CSF subcategory ID (e.g., "ID.AM-1")
 * @param iec_ref   Output: IEC 62443 SR reference
 * @param ref_sz    IEC reference buffer size
 * @return 0 if mapping found, -1 if no mapping exists.
 */
int nist_csf_to_iec62443(const char* csf_cat, const char* csf_sub,
                         char* iec_ref, size_t ref_sz);

/**
 * @brief Map an ISO 27001:2022 Annex A control to IEC 62443 SR.
 *
 * @param iso_control ISO control ID (e.g., "A.8.1")
 * @param iec_ref     Output: IEC 62443 SR reference
 * @param ref_sz      IEC reference buffer size
 * @return 0 if mapping found, -1 if no mapping exists.
 */
int iso27001_to_iec62443(const char* iso_control, char* iec_ref, size_t ref_sz);

/**
 * @brief Compute compliance score against IEC 62443-3-3 system requirements.
 *
 * Given a set of met/partial/unmet requirement counts, computes
 * overall compliance percentage and maturity level.
 *
 * @param met        Number of fully met requirements
 * @param partial    Number of partially met requirements
 * @param unmet      Number of unmet requirements
 * @param total      Total applicable requirements
 * @param score      Output compliance score
 * @return 0 on success.
 */
int iec62443_compliance_score(uint32_t met, uint32_t partial,
                              uint32_t unmet, uint32_t total,
                              compliance_score_t* score);

/**
 * @brief Describe the IEC 62443 maturity level for a security program.
 *
 * Level 1 (Initial) through Level 5 (Optimizing) per IEC 62443-2-1.
 *
 * @param level Maturity level (1.0 - 5.0)
 * @param buf   Output description buffer
 * @param sz    Buffer size
 * @return Characters written.
 */
int iec62443_maturity_describe(double level, char* buf, size_t sz);

/**
 * @brief Generate a standards cross-reference table.
 *
 * Outputs a mapping between NIST CSF, IEC 62443, and ISO 27001
 * for the most common ICS security controls.
 *
 * @param buf Output buffer
 * @param sz  Buffer size
 * @return Characters written.
 */
int standards_cross_reference_table(char* buf, size_t sz);

#endif /* ICS_SECURITY_STANDARD_H */
