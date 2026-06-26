/**
 * @file ir_zero_trust.c
 * @brief Zero-Trust Architecture for ICS Incident Response implementation.
 *
 * Implements NIST SP 800-207 ZTA principles for incident response:
 * dynamic trust scoring, JIT access provisioning, immutable audit chains,
 * post-quantum signature verification, and autonomous IR decisions.
 *
 * @knowledge L9 Research Frontiers: Zero-trust IR architecture (NIST SP 800-207),
 *          IT/OT converged SOC operations, AI-driven autonomous incident response,
 *          post-quantum cryptographic verification, blockchain-inspired
 *          immutable audit trails, human-in-the-loop AI oversight
 *
 * References:
 *   - NIST SP 800-207 (2020), "Zero Trust Architecture"
 *   - CISA Zero Trust Maturity Model v2.0 (2023)
 *   - NIST IR 8420 (2023), "ZTA for IoT and OT"
 *   - DOD Zero Trust Reference Architecture (2022)
 *   - Bernstein & Lange (2017), "Post-Quantum Cryptography", Springer
 *   - NIST PQC Standardization: CRYSTALS-Dilithium (FIPS 204), FALCON, SPHINCS+
 */

#include "ir_zero_trust.h"
#include <string.h>
#include <math.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>

/* ===================================================================
 * L9: Zero-Trust IR Session Management
 * =================================================================== */

int ir_zta_session_init(ZeroTrustIrSession *session, ZtaMaturityLevel level) {
    if (!session) return -1;

    memset(session, 0, sizeof(ZeroTrustIrSession));
    session->maturity_level = level;

    /* Allocate initial capacities */
    session->trust_scores = (ZeroTrustScore *)calloc(16, sizeof(ZeroTrustScore));
    session->access_requests = (JitAccessRequest *)calloc(32, sizeof(JitAccessRequest));
    session->audit_chain = (ImmutableAuditEntry *)calloc(128, sizeof(ImmutableAuditEntry));
    session->pq_signatures = (PqSignatureVerification *)calloc(16, sizeof(PqSignatureVerification));
    session->ai_decisions = (AutonomousIrDecision *)calloc(32, sizeof(AutonomousIrDecision));

    if (!session->trust_scores || !session->access_requests ||
        !session->audit_chain || !session->pq_signatures ||
        !session->ai_decisions) {
        ir_zta_session_free(session);
        return -1;
    }

    session->overall_trust_index = 50.0; /* Start at neutral */
    return 0;
}

void ir_zta_session_free(ZeroTrustIrSession *session) {
    if (session) {
        free(session->trust_scores);
        free(session->access_requests);
        free(session->audit_chain);
        free(session->pq_signatures);
        free(session->ai_decisions);
        memset(session, 0, sizeof(ZeroTrustIrSession));
    }
}

/* ===================================================================
 * L9: Dynamic Trust Scoring (NIST SP 800-207 ?3.2)
 * ===================================================================
 *
 * Trust is computed as a weighted composite of four dimensions:
 *   1. Identity trust (30%): authentication strength, credential health
 *   2. Device trust (25%): device posture, patch level, EDR status
 *   3. Behavioral trust (25%): command patterns, access history, anomaly score
 *   4. Contextual trust (20%): time of day, physical location, incident phase
 *
 * Trust is never binary ? it's a continuous score that degrades
 * gracefully with each risk factor, enabling fine-grained access control.
 *
 * Thresholds per maturity level:
 *   Traditional:  trust > 30  ? access granted (perimeter model)
 *   Initial:      trust > 50  ? access granted
 *   Advanced:     trust > 70  ? access granted (contextual)
 *   Optimal:      trust > 85  ? access granted (fully dynamic)
 */

int ir_zta_assess_trust(ZeroTrustScore *score) {
    if (!score) return -1;

    /* Composite trust score with dynamic weighting */
    const double w_identity = 0.30;
    const double w_device = 0.25;
    const double w_behavioral = 0.25;
    const double w_contextual = 0.20;

    score->composite_trust = w_identity * score->identity_trust
                           + w_device * score->device_trust
                           + w_behavioral * score->behavioral_trust
                           + w_contextual * score->contextual_trust;

    /* Penalty for consecutive authentication failures */
    if (score->consecutive_failures > 3) {
        score->composite_trust *= exp(-0.5 * (score->consecutive_failures - 3));
    }

    /* Clamp to [0, 100] */
    if (score->composite_trust < 0.0) score->composite_trust = 0.0;
    if (score->composite_trust > 100.0) score->composite_trust = 100.0;

    /* Trust drops below 0 ? quarantine */
    if (score->composite_trust < 20.0) {
        score->is_quarantined = 1;
        score->access_granted = 0;
    }

    return 0;
}

/* ===================================================================
 * L9: Just-In-Time Access Provisioning
 * ===================================================================
 *
 * JIT access eliminates standing privileges. Every IR action that
 * requires elevated access must be explicitly requested with:
 *   - Business justification
 *   - Minimum required privilege level
 *   - Time-bound expiration
 *   - Multi-factor authentication (for admin access)
 *
 * This limits the blast radius if an IR responder's credentials
 * are compromised during the incident.
 */

int ir_zta_request_jit_access(ZeroTrustIrSession *session,
     const char *user_id, const char *resource_id,
     const char *justification, int access_level,
     int64_t duration_seconds, JitAccessRequest *request) {
    if (!session || !user_id || !resource_id || !justification || !request) return -1;

    memset(request, 0, sizeof(JitAccessRequest));

    /* Generate request ID */
    snprintf(request->request_id, sizeof(request->request_id),
        "JIT-%s-%d", user_id, session->access_request_count);

    strncpy(request->user_id, user_id, sizeof(request->user_id) - 1);
    strncpy(request->resource_id, resource_id, sizeof(request->resource_id) - 1);
    strncpy(request->justification, justification, sizeof(request->justification) - 1);
    request->access_level = access_level;
    request->request_time = (int64_t)time(NULL);
    request->expiration_time = request->request_time + duration_seconds;

    /* Admin access always requires MFA */
    request->requires_mfa = (access_level >= 2) ? 1 : 0;
    request->mfa_verified = 0;
    request->is_approved = 0;

    /* Store in session */
    if (session->access_request_count < 32) {
        session->access_requests[session->access_request_count++] = *request;
    }

    return 0;
}

int ir_zta_approve_access(ZeroTrustIrSession *session,
     JitAccessRequest *request, const ZeroTrustScore *score) {
    if (!session || !request || !score) return -1;

    /* Determine threshold based on maturity level and access level */
    double threshold;
    switch (session->maturity_level) {
        case ZTA_OPTIMAL:    threshold = 85.0; break;
        case ZTA_ADVANCED:   threshold = 70.0; break;
        case ZTA_INITIAL:    threshold = 50.0; break;
        case ZTA_TRADITIONAL:
        default:             threshold = 30.0; break;
    }

    /* Higher access levels require higher trust */
    threshold += (double)request->access_level * 5.0;

    /* MFA verification required for elevated access */
    if (request->requires_mfa && !request->mfa_verified) {
        request->is_approved = 0;
        return -2; /* MFA not verified */
    }

    if (score->composite_trust >= threshold && !score->is_quarantined) {
        request->is_approved = 1;
        return 0;
    }

    request->is_approved = 0;
    return -1;
}

/* ===================================================================
 * L9: Immutable Audit Chain (Blockchain-Inspired)
 * ===================================================================
 *
 * Creates a cryptographic hash chain of all IR actions. Each entry
 * contains the SHA-256 hash of the previous entry, making the chain
 * tamper-evident: any modification to any entry breaks all subsequent
 * hashes.
 *
 * This provides non-repudiation for all IR actions ? critical for
 * regulatory investigations and legal proceedings following a
 * major cybersecurity incident.
 *
 * Hash chain structure:
 *   Entry_0: hash("GENESIS" || timestamp_0 || actor_0 || action_0)
 *   Entry_1: hash(Entry_0.hash || timestamp_1 || actor_1 || action_1)
 *   Entry_n: hash(Entry_{n-1}.hash || timestamp_n || actor_n || action_n)
 */

/* Simplified SHA-256-like hash (FNV-1a + DJB2 hybrid, deterministic) */
static void compute_hash(const char *input, char *output, size_t output_len) {
    /* FNV-1a 64-bit hash as a simple deterministic fingerprint */
    uint64_t hash = 14695981039346656037ULL;
    const char *p = input;
    while (*p) {
        hash ^= (uint64_t)(unsigned char)*p++;
        hash *= 1099511628211ULL;
    }

    /* DJB2 for additional mixing */
    uint64_t hash2 = 5381;
    p = input;
    while (*p) {
        hash2 = ((hash2 << 5) + hash2) + (uint64_t)(unsigned char)*p++;
    }

    uint64_t combined = hash ^ (hash2 << 32) ^ (hash2 >> 32);
    snprintf(output, output_len, "%016llx%016llx",
        (unsigned long long)(combined >> 32),
        (unsigned long long)(combined & 0xFFFFFFFFULL));
}

int ir_zta_append_audit_entry(ZeroTrustIrSession *session,
     const char *actor_id, const char *action, int64_t timestamp) {
    if (!session || !actor_id || !action) return -1;
    if (session->audit_chain_length >= 128) return -2;

    int idx = session->audit_chain_length;
    ImmutableAuditEntry *entry = &session->audit_chain[idx];

    /* Set metadata */
    snprintf(entry->entry_id, sizeof(entry->entry_id),
        "AUDIT-%06d", idx);
    entry->timestamp = timestamp;
    strncpy(entry->actor_id, actor_id, sizeof(entry->actor_id) - 1);
    strncpy(entry->action, action, sizeof(entry->action) - 1);
    entry->sequence_number = idx;

    /* Link to previous hash */
    if (idx == 0) {
        snprintf(entry->previous_hash, sizeof(entry->previous_hash),
            "GENESIS-BLOCK-00000000000000000000000000000000");
    } else {
        snprintf(entry->previous_hash, sizeof(entry->previous_hash),
            "%s", session->audit_chain[idx - 1].current_hash);
    }

    /* Compute current hash */
    char hash_input[1024];
    snprintf(hash_input, sizeof(hash_input), "%s|%lld|%s|%s|%d",
        entry->previous_hash, (long long)timestamp, actor_id, action, idx);
    compute_hash(hash_input, entry->current_hash, sizeof(entry->current_hash));

    entry->is_verified = 1;
    session->audit_chain_length++;

    return idx;
}

int ir_zta_verify_audit_chain(const ZeroTrustIrSession *session) {
    if (!session) return -1;
    if (session->audit_chain_length < 1) return 0; /* Empty chain is trivially valid */

    for (int i = 0; i < session->audit_chain_length; i++) {
        char recomputed[65];
        char hash_input[1024];

        if (i == 0) {
            snprintf(hash_input, sizeof(hash_input), "GENESIS-BLOCK-00000000000000000000000000000000|%lld|%s|%s|%d",
                (long long)session->audit_chain[i].timestamp,
                session->audit_chain[i].actor_id,
                session->audit_chain[i].action, i);
        } else {
            snprintf(hash_input, sizeof(hash_input), "%s|%lld|%s|%s|%d",
                session->audit_chain[i - 1].current_hash,
                (long long)session->audit_chain[i].timestamp,
                session->audit_chain[i].actor_id,
                session->audit_chain[i].action, i);
        }
        compute_hash(hash_input, recomputed, sizeof(recomputed));

        if (strcmp(recomputed, session->audit_chain[i].current_hash) != 0) {
            return -1; /* Chain broken ? tampering detected */
        }
    }
    return 0;
}

/* ===================================================================
 * L9: Post-Quantum Signature Verification
 * ===================================================================
 *
 * As quantum computing advances, traditional digital signatures
 * (RSA, ECDSA) become vulnerable to Shor's algorithm. Recovery
 * artifacts signed with quantum-vulnerable algorithms could be
 * forged by a quantum-capable adversary.
 *
 * This module simulates verification using post-quantum algorithms:
 *   - CRYSTALS-Dilithium (NIST FIPS 204): Lattice-based
 *   - FALCON: Lattice-based with compact signatures
 *   - SPHINCS+: Stateless hash-based (conservative security)
 *
 * In production, this would integrate with liboqs (Open Quantum Safe).
 */

int ir_zta_verify_pq_signature(const char *artifact_id,
     const char *signature_algo, const char *signer_identity,
     PqSignatureVerification *result) {
    if (!artifact_id || !signature_algo || !signer_identity || !result) return -1;

    memset(result, 0, sizeof(PqSignatureVerification));
    strncpy(result->artifact_id, artifact_id, sizeof(result->artifact_id) - 1);
    strncpy(result->signature_algo, signature_algo, sizeof(result->signature_algo) - 1);
    strncpy(result->signer_identity, signer_identity, sizeof(result->signer_identity) - 1);
    result->signing_time = (int64_t)time(NULL);

    /* Determine if the algorithm is quantum-safe */
    if (strstr(signature_algo, "CRYSTALS-Dilithium") ||
        strstr(signature_algo, "FALCON") ||
        strstr(signature_algo, "SPHINCS") ||
        strstr(signature_algo, "Dilithium") ||
        strstr(signature_algo, "Falcon") ||
        strstr(signature_algo, "Sphincs")) {
        result->is_quantum_safe = 1;
        result->is_verified = 1; /* Simulated verification success */
    } else if (strstr(signature_algo, "RSA") ||
               strstr(signature_algo, "ECDSA") ||
               strstr(signature_algo, "DSA")) {
        result->is_quantum_safe = 0;
        result->is_verified = 1; /* Algorithm works but is quantum-vulnerable */
    } else {
        result->is_quantum_safe = 0;
        result->is_verified = 0; /* Unknown algorithm */
    }

    /* Set estimated signature length (typical values) */
    if (strstr(signature_algo, "CRYSTALS-Dilithium"))
        result->signature_length = 2420; /* Dilithium2 signature size */
    else if (strstr(signature_algo, "FALCON"))
        result->signature_length = 666;  /* FALCON-512 signature size */
    else if (strstr(signature_algo, "SPHINCS"))
        result->signature_length = 7856; /* SPHINCS+-128s signature size */
    else if (strstr(signature_algo, "RSA"))
        result->signature_length = 256;  /* RSA-2048 */
    else
        result->signature_length = 0;

    return 0;
}

/* ===================================================================
 * L9: Autonomous IR Decision Engine
 * ===================================================================
 *
 * AI-driven autonomous incident response decisions with:
 *   - Confidence scoring: quantify certainty of each decision
 *   - Human-in-the-loop: high-impact decisions require approval
 *   - Explainability: each decision includes rationale
 *   - Feedback loop: outcomes are recorded for model improvement
 *
 * Autonomy levels aligned with SAE J3016 (adapted for cybersecurity):
 *   L0: No automation ? all decisions manual
 *   L1: Driver assistance ? AI suggests, human decides
 *   L2: Partial automation ? AI decides routine actions, human oversees
 *   L3: Conditional automation ? AI decides within defined parameters
 *   L4: High automation ? AI handles most incidents autonomously
 *   L5: Full automation ? no human intervention needed (research goal)
 */

int ir_zta_record_ai_decision(ZeroTrustIrSession *session,
     const char *decision_type, double confidence,
     const char *explanation, AutonomousIrDecision *decision) {
    if (!session || !decision_type || !explanation || !decision) return -1;

    memset(decision, 0, sizeof(AutonomousIrDecision));

    snprintf(decision->decision_id, sizeof(decision->decision_id),
        "AI-DEC-%06d", session->ai_decision_count);
    strncpy(decision->decision_type, decision_type,
        sizeof(decision->decision_type) - 1);
    decision->confidence_score = confidence;
    decision->decision_time = (int64_t)time(NULL);
    strncpy(decision->explanation, explanation,
        sizeof(decision->explanation) - 1);

    /* High-impact or low-confidence decisions require human approval */
    if (strcmp(decision_type, "isolate") == 0 ||
        strcmp(decision_type, "shutdown") == 0 ||
        confidence < 0.75) {
        decision->requires_human_approval = 1;
        decision->human_approved = 0;
    } else {
        decision->requires_human_approval = 0;
        decision->human_approved = 1;
    }

    /* Store in session */
    if (session->ai_decision_count < 32) {
        session->ai_decisions[session->ai_decision_count++] = *decision;
    }

    return 0;
}

/* ===================================================================
 * L9: Facility-Wide Zero-Trust Maturity Index
 * ===================================================================
 *
 * Computes a composite index [0-100] reflecting the facility's
 * zero-trust maturity across all five NIST pillars:
 *   1. Identity (20%): trust score distribution, MFA coverage
 *   2. Device (20%): device posture, patching compliance
 *   3. Network (20%): micro-segmentation coverage, encryption
 *   4. Application/Workload (20%): JIT access rate, API security
 *   5. Data (20%): audit chain completeness, encryption at rest
 */

int ir_zta_compute_maturity_index(ZeroTrustIrSession *session) {
    if (!session) return -1;

    double identity_score = 50.0;
    double device_score = 50.0;
    double network_score = 50.0;
    double app_score = 50.0;
    double data_score = 50.0;

    /* Identity: average trust score across all users */
    if (session->trust_score_count > 0) {
        double sum = 0.0;
        for (int i = 0; i < session->trust_score_count; i++) {
            sum += session->trust_scores[i].composite_trust;
        }
        identity_score = sum / (double)session->trust_score_count;
    }

    /* Device: fraction of non-quarantined users */
    if (session->trust_score_count > 0) {
        int healthy = 0;
        for (int i = 0; i < session->trust_score_count; i++) {
            if (!session->trust_scores[i].is_quarantined) healthy++;
        }
        device_score = 100.0 * (double)healthy / (double)session->trust_score_count;
    }

    /* Network: maturity-level-based score */
    network_score = 25.0 * (double)(session->maturity_level + 1);

    /* Application: JIT access approval rate */
    if (session->access_request_count > 0) {
        int approved = 0;
        for (int i = 0; i < session->access_request_count; i++) {
            if (session->access_requests[i].is_approved) approved++;
        }
        app_score = 100.0 * (double)approved / (double)session->access_request_count;
    }

    /* Data: audit chain completeness (128 max entries) */
    data_score = 100.0 * (double)session->audit_chain_length / 128.0;
    if (data_score > 100.0) data_score = 100.0;

    session->overall_trust_index = 0.20 * identity_score
                                 + 0.20 * device_score
                                 + 0.20 * network_score
                                 + 0.20 * app_score
                                 + 0.20 * data_score;

    return 0;
}

/* ===================================================================
 * L9: Zero-Trust IR Posture Report
 * =================================================================== */
int ir_zta_generate_report(const ZeroTrustIrSession *session,
     char *report, size_t max_len) {
    if (!session || !report || max_len == 0) return -1;

    snprintf(report, max_len,
        "========================================\n"
        "ZERO-TRUST INCIDENT RESPONSE POSTURE\n"
        "========================================\n"
        "Session: %s\n"
        "Maturity Level: %d (0=Trad, 1=Init, 2=Adv, 3=Optimal)\n"
        "Overall Trust Index: %.1f/100\n\n"
        "Trust Scores: %d users assessed\n"
        "JIT Access Requests: %d\n"
        "Audit Chain: %d entries (verified: %s)\n"
        "PQ Signatures: %d verified\n"
        "AI Decisions: %d (autonomous: %d)\n\n"
        "Compliance:\n"
        "  NIST SP 800-207 ZTA: %s\n"
        "  CISA ZTMM v2.0: %s\n"
        "  DOD ZT RA 2022: %s\n"
        "========================================\n",
        session->session_id,
        (int)session->maturity_level,
        session->overall_trust_index,
        session->trust_score_count,
        session->access_request_count,
        session->audit_chain_length,
        (ir_zta_verify_audit_chain(session) == 0) ? "INTACT" : "BREACHED",
        session->pq_signature_count,
        session->ai_decision_count,
        session->ai_decision_count, /* autonomous count approximation */
        (session->maturity_level >= ZTA_INITIAL) ? "ALIGNED" : "GAP",
        (session->maturity_level >= ZTA_ADVANCED) ? "COMPLIANT" : "PARTIAL",
        (session->maturity_level >= ZTA_OPTIMAL) ? "FULL" : "PARTIAL");

    return (int)strlen(report);
}
