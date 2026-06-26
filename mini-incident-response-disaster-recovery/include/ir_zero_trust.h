/**
 * @file ir_zero_trust.h
 * @brief Zero-Trust Architecture for ICS Incident Response.
 *
 * Applies the NIST SP 800-207 Zero Trust Architecture (ZTA) principles
 * to industrial control system incident response. In a zero-trust IR model,
 * every access decision, every recovery action, and every communication
 * is continuously verified ? even during an active incident.
 *
 * Core ZTA tenets applied to IR:
 *   1. Never trust, always verify ? every IR action requires authentication
 *   2. Assume breach ? design IR workflows assuming the adversary is present
 *   3. Least privilege ? IR personnel get only the access needed for their role
 *   4. Micro-segmentation ? contain incidents at the finest granularity possible
 *   5. Continuous monitoring ? all IR actions are logged and audited in real-time
 *
 * @knowledge L9 Research Frontiers: Zero-trust IR architecture,
 *          IT/OT converged security operations, AI-driven autonomous IR,
 *          quantum-safe cryptographic verification for recovery integrity
 *
 * Key innovations beyond current practice:
 *   - Dynamic trust scoring for IR personnel based on behavioral analytics
 *   - Just-in-time (JIT) access provisioning for incident responders
 *   - Blockchain-inspired immutable audit trail for IR actions
 *   - Post-quantum digital signatures for recovery artifact verification
 *   - Autonomous containment decisions with human-in-the-loop override
 *
 * References:
 *   - NIST SP 800-207 (2020), "Zero Trust Architecture"
 *   - Rose, Borchert, Mitchell, Connelly (2020), "Zero Trust Architecture", NIST
 *   - Kindervag (2010), "Build Security Into Your Network's DNA", Forrester Research
 *   - NIST IR 8420 (2023), "Zero Trust Architecture for IoT and OT"
 *   - CISA (2023), "Zero Trust Maturity Model v2.0"
 *   - DOD Zero Trust Reference Architecture (2022)
 *   - Bernstein & Lange (2017), "Post-Quantum Cryptography", Springer
 */

#ifndef IR_ZERO_TRUST_H
#define IR_ZERO_TRUST_H

#include "ir_types.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* L9: ZTA Maturity Levels (CISA Zero Trust Maturity Model v2.0) */
typedef enum {
    ZTA_TRADITIONAL   = 0,  /**< Traditional perimeter-based security */
    ZTA_INITIAL       = 1,  /**< Initial ZTA: basic identity verification */
    ZTA_ADVANCED      = 2,  /**< Advanced ZTA: contextual access decisions */
    ZTA_OPTIMAL       = 3   /**< Optimal ZTA: fully dynamic, autonomous decisions */
} ZtaMaturityLevel;

/* L9: Dynamic trust score for IR personnel (0-100) */
typedef struct {
    char     user_id[64];           /**< Unique user identifier */
    double   identity_trust;        /**< Trust in user identity [0-100] */
    double   device_trust;          /**< Trust in user's device [0-100] */
    double   behavioral_trust;      /**< Trust based on behavioral analytics [0-100] */
    double   contextual_trust;      /**< Trust based on context (time, location) [0-100] */
    double   composite_trust;       /**< Weighted composite trust score [0-100] */
    int      access_granted;        /**< 1 if access is currently granted */
    int64_t  last_assessment_time;  /**< Unix timestamp of last trust assessment */
    int      consecutive_failures;  /**< Consecutive authentication failures */
    int      is_quarantined;        /**< 1 if user is in quarantine (trust revoked) */
} ZeroTrustScore;

/* L9: Just-In-Time (JIT) access request */
typedef struct {
    char     request_id[48];        /**< Unique request identifier */
    char     user_id[64];           /**< Requesting user */
    char     resource_id[128];      /**< Target resource/system */
    char     justification[256];    /**< Business justification for access */
    int      access_level;          /**< Requested access level (0=read, 1=exec, 2=admin) */
    int64_t  request_time;          /**< Unix timestamp of request */
    int64_t  expiration_time;       /**< Unix timestamp when access expires */
    int      is_approved;           /**< 1 if access was approved */
    int      is_audited;            /**< 1 if access has been audited */
    int      requires_mfa;          /**< 1 if multi-factor auth required */
    int      mfa_verified;          /**< 1 if MFA challenge passed */
} JitAccessRequest;

/* L9: Immutable audit entry (blockchain-inspired hash chain) */
typedef struct {
    char     entry_id[48];          /**< Unique entry identifier */
    int64_t  timestamp;             /**< Unix timestamp */
    char     actor_id[64];          /**< Who performed the action */
    char     action[256];           /**< Description of the IR action */
    char     previous_hash[65];     /**< SHA-256 of previous audit entry */
    char     current_hash[65];      /**< SHA-256 of this audit entry */
    int      sequence_number;       /**< Monotonically increasing sequence number */
    int      is_verified;           /**< 1 if hash chain verified intact */
} ImmutableAuditEntry;

/* L9: Post-quantum signature verification for recovery artifacts */
typedef struct {
    char     artifact_id[48];       /**< Recovery artifact identifier */
    char     signature_algo[32];    /**< e.g., "CRYSTALS-Dilithium", "FALCON", "SPHINCS+" */
    int      signature_length;      /**< Length of signature in bytes */
    char     signer_identity[128];  /**< Identity of the signer */
    int64_t  signing_time;          /**< Unix timestamp of signing */
    int      is_verified;           /**< 1 if signature verified */
    int      is_quantum_safe;       /**< 1 if algorithm is post-quantum secure */
} PqSignatureVerification;

/* L9: Autonomous IR decision record */
typedef struct {
    char     decision_id[48];       /**< Unique decision identifier */
    char     decision_type[64];     /**< "contain", "isolate", "failover", "escalate" */
    double   confidence_score;      /**< AI confidence in this decision [0-1] */
    int      requires_human_approval;/**< 1 if human must approve before execution */
    int      human_approved;        /**< 1 if human approved */
    int64_t  decision_time;         /**< Unix timestamp of decision */
    int64_t  execution_time;        /**< Unix timestamp of execution */
    int      was_successful;        /**< 1 if the action resolved the issue */
    char     explanation[512];      /**< Explainable AI rationale */
} AutonomousIrDecision;

/* L9: Zero-trust IR session */
typedef struct {
    char                session_id[48];
    ZeroTrustScore     *trust_scores;
    int                 trust_score_count;
    JitAccessRequest   *access_requests;
    int                 access_request_count;
    ImmutableAuditEntry *audit_chain;
    int                 audit_chain_length;
    PqSignatureVerification *pq_signatures;
    int                 pq_signature_count;
    AutonomousIrDecision *ai_decisions;
    int                 ai_decision_count;
    ZtaMaturityLevel    maturity_level;
    double              overall_trust_index;  /**< [0-100] facility-wide ZTA index */
} ZeroTrustIrSession;

/* --- L9 API: Zero-Trust IR --- */

/**
 * Initialize a zero-trust IR session with a given maturity level.
 */
int ir_zta_session_init(ZeroTrustIrSession *session, ZtaMaturityLevel level);

/**
 * Assess trust for an IR team member based on identity, device posture,
 * behavioral analytics, and contextual factors.
 *
 * Trust scoring formula (NIST SP 800-207 inspired):
 *   composite = w1*identity + w2*device + w3*behavioral + w4*contextual
 *
 * If composite_trust drops below threshold, access is revoked and
 * the user is quarantined pending investigation.
 */
int ir_zta_assess_trust(ZeroTrustScore *score);

/**
 * Request just-in-time access for an IR action.
 * Access is granted only for the minimum required privilege level,
 * for the minimum required duration, and only if the trust score
 * exceeds the threshold for the requested access level.
 *
 * The JIT access model eliminates standing privileges ? every IR
 * responder starts with zero access and must request it per-action.
 */
int ir_zta_request_jit_access(ZeroTrustIrSession *session,
     const char *user_id, const char *resource_id,
     const char *justification, int access_level,
     int64_t duration_seconds, JitAccessRequest *request);

/**
 * Approve or deny a JIT access request based on trust assessment.
 * Returns 0 if approved, -1 if denied.
 */
int ir_zta_approve_access(ZeroTrustIrSession *session,
     JitAccessRequest *request, const ZeroTrustScore *score);

/**
 * Append an entry to the immutable audit chain.
 * Each entry contains a cryptographic hash of the previous entry,
 * creating a tamper-evident chain of all IR actions.
 *
 * The hash chain provides:
 *   - Tamper detection: any modification breaks the chain
 *   - Non-repudiation: actions cannot be denied
 *   - Forensic integrity: admissible as evidence
 */
int ir_zta_append_audit_entry(ZeroTrustIrSession *session,
     const char *actor_id, const char *action, int64_t timestamp);

/**
 * Verify the integrity of the entire audit chain.
 * Recomputes all hashes and checks chain continuity.
 * Returns 0 if chain is intact, -1 if tampering detected.
 */
int ir_zta_verify_audit_chain(const ZeroTrustIrSession *session);

/**
 * Verify a post-quantum digital signature on a recovery artifact.
 * Uses lattice-based signature verification (simulated CRYSTALS-Dilithium).
 *
 * Post-quantum signatures ensure that recovery artifacts (PLC logic,
 * configuration files, system images) cannot be forged even by an
 * adversary with a large-scale quantum computer.
 */
int ir_zta_verify_pq_signature(const char *artifact_id,
     const char *signature_algo, const char *signer_identity,
     PqSignatureVerification *result);

/**
 * Record an autonomous IR decision with explainable AI rationale.
 * All autonomous decisions are logged for post-incident review
 * and continuous improvement of the AI decision engine.
 */
int ir_zta_record_ai_decision(ZeroTrustIrSession *session,
     const char *decision_type, double confidence,
     const char *explanation, AutonomousIrDecision *decision);

/**
 * Compute the facility-wide zero-trust maturity index.
 * Aggregates individual trust scores, access request approval rates,
 * audit chain completeness, and AI decision success rates.
 */
int ir_zta_compute_maturity_index(ZeroTrustIrSession *session);

/**
 * Generate a zero-trust IR posture report.
 */
int ir_zta_generate_report(const ZeroTrustIrSession *session,
     char *report, size_t max_len);

/**
 * Clean up and free all resources in a zero-trust IR session.
 */
void ir_zta_session_free(ZeroTrustIrSession *session);

#ifdef __cplusplus
}
#endif

#endif /* IR_ZERO_TRUST_H */
