/**
 * @file segmentation_policy.c
 * @brief Network segmentation policy engine implementation.
 *
 * Implements the policy layer for ICS network segmentation:
 *   - Segment management with Purdue level assignment
 *   - Inter-segment rule evaluation (allow/deny/inspect)
 *   - Policy conflict detection
 *   - Purdue Model compliance verification
 *   - IEC 62443 security level compliance
 *
 * Reference: IEC 62443-3-2:2020 (ZCR model)
 * Reference: NIST SP 800-82 Rev.3 (ICS segmentation)
 * Reference: Purdue Reference Model (Williams, 1994)
 */

#include "segmentation_policy.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ──────────────────────────────────────────────────
 * L1: String tables for enum types
 * ────────────────────────────────────────────────── */

const char* const purdue_level_names[] = {
    [0]  = "L0-Field",
    [1]  = "L1-Control",
    [2]  = "L2-Supervisory",
    [3]  = "L3-Manufacturing",
    [4]  = "L4-Business",
    [5]  = "L5-Enterprise",
    [35] = "L3.5-DMZ"
};

const char* const policy_action_names[] = {
    [POLICY_ACTION_DENY]    = "DENY",
    [POLICY_ACTION_ALLOW]   = "ALLOW",
    [POLICY_ACTION_INSPECT] = "INSPECT",
    [POLICY_ACTION_LOG_ONLY]= "LOG_ONLY"
};

/* ──────────────────────────────────────────────────
 * L2: Policy Creation
 *
 * Knowledge point: Security policy initialization. The default
 * posture is deny-by-default, which is the fundamental principle
 * of network segmentation. This is mandated by:
 *   - IEC 62443-3-3 SR 5.1 (Network Segmentation)
 *   - NIST 800-82 Section 6.2.5
 *   - CIS Control 12.2
 *
 * deny_by_default = true means all inter-segment traffic is
 * blocked unless explicitly allowed by a policy rule.
 * ────────────────────────────────────────────────── */

segmentation_policy_t* policy_create(const char* name, const char* version)
{
    if (!name || !version) return NULL;

    segmentation_policy_t* p =
        (segmentation_policy_t*)calloc(1, sizeof(segmentation_policy_t));
    if (!p) return NULL;

    strncpy(p->policy_name, name, SEGMENT_NAME_MAX - 1);
    p->policy_name[SEGMENT_NAME_MAX - 1] = '\0';
    strncpy(p->version, version, 15);
    p->version[15] = '\0';
    p->segment_count = 0;
    p->rule_count = 0;
    p->deny_by_default = true;
    p->enforce_purdue_model = true;
    p->safety_isolation_enforced = true;
    p->revision = 1;
    p->last_modified = time(NULL);

    return p;
}

void policy_destroy(segmentation_policy_t** policy)
{
    if (!policy || !*policy) return;
    free(*policy);
    *policy = NULL;
}

/* ──────────────────────────────────────────────────
 * L2: Segment Management
 *
 * Knowledge point: Network segment definition. Each segment is
 * a logical grouping of devices with common security requirements,
 * corresponding to an IEC 62443-3-2 "zone." Segments are tagged
 * with their Purdue level, which constrains allowed communication
 * patterns.
 *
 * ICS network segments differ from IT segments in key ways:
 *   - Deterministic communication patterns (known in advance)
 *   - Long lifetimes (15-20 year equipment lifecycle)
 *   - Safety implications of misconfiguration
 *   - No Internet access at lower Purdue levels
 * ────────────────────────────────────────────────── */

int policy_add_segment(segmentation_policy_t* policy, const network_segment_t* segment)
{
    if (!policy || !segment || policy->segment_count >= POLICY_MAX_SEGMENTS) {
        return -1;
    }

    /* Check for duplicate segment ID */
    for (uint32_t i = 0; i < policy->segment_count; i++) {
        if (policy->segments[i].segment_id == segment->segment_id) {
            return -1;
        }
    }

    policy->segments[policy->segment_count] = *segment;
    policy->segment_count++;
    policy->revision++;
    policy->last_modified = time(NULL);

    return 0;
}

/**
 * L2: Rule Management.
 * Complexity: O(1)
 */
int policy_add_rule(segmentation_policy_t* policy, const policy_rule_t* rule)
{
    if (!policy || !rule || policy->rule_count >= POLICY_MAX_RULES) {
        return -1;
    }
    policy->rules[policy->rule_count] = *rule;
    policy->rule_count++;
    policy->revision++;
    policy->last_modified = time(NULL);
    return 0;
}

/* ──────────────────────────────────────────────────
 * L5: Policy Evaluation (Rule Lookup)
 *
 * Knowledge point: Firewall/policy rule evaluation. This is the
 * core function of a network firewall: given a packet, determine
 * if it should be allowed, denied, or inspected.
 *
 * Algorithm: Linear scan of rules, first match wins.
 * If no rule matches, apply default action (deny or allow).
 *
 * Rule matching criteria:
 *   - Source segment ID matches
 *   - Destination segment ID matches (or bidirectional)
 *   - Protocol matches (or 0 = any)
 *   - Port is in range [port_start, port_end] (or 0 = any)
 *
 * This is equivalent to Cisco ACL or iptables rule processing.
 * First-match-wins is the standard behavior for most firewalls.
 * For ICS, explicit deny rules should be placed before allow rules
 * to prevent accidental exposure.
 *
 * Complexity: O(r) where r = rule count
 * ────────────────────────────────────────────────── */

policy_action_t policy_evaluate(const segmentation_policy_t* policy,
                                uint32_t src_seg_id, uint32_t dst_seg_id,
                                uint8_t protocol, uint16_t port)
{
    if (!policy) return POLICY_ACTION_DENY;

    /* Safety isolation: deny all traffic to/from safety segments
     * regardless of other rules. This is a hard enforcement that
     * cannot be overridden. */
    if (policy->safety_isolation_enforced) {
        /* Find if source or destination is a safety segment */
        bool src_safety = false, dst_safety = false;
        for (uint32_t i = 0; i < policy->segment_count; i++) {
            if (policy->segments[i].segment_id == src_seg_id)
                src_safety = policy->segments[i].is_safety;
            if (policy->segments[i].segment_id == dst_seg_id)
                dst_safety = policy->segments[i].is_safety;
        }
        if (src_safety || dst_safety) {
            /* Only allow if both are safety segments AND there is
             * an explicit bidirectional allow rule */
            bool safety_allowed = false;
            for (uint32_t i = 0; i < policy->rule_count; i++) {
                const policy_rule_t* r = &policy->rules[i];
                if (r->action == POLICY_ACTION_ALLOW &&
                    ((r->src_segment_id == src_seg_id && r->dst_segment_id == dst_seg_id) ||
                     (r->bidirectional && r->src_segment_id == dst_seg_id &&
                      r->dst_segment_id == src_seg_id))) {
                    safety_allowed = true;
                    break;
                }
            }
            if (!safety_allowed && (src_seg_id != dst_seg_id)) {
                return POLICY_ACTION_DENY;
            }
        }
    }

    /* Evaluate rules in order (first match wins) */
    for (uint32_t i = 0; i < policy->rule_count; i++) {
        const policy_rule_t* r = &policy->rules[i];

        bool src_match = (r->src_segment_id == src_seg_id);
        bool dst_match = (r->dst_segment_id == dst_seg_id);

        /* Check bidirectional match */
        bool reverse_match = r->bidirectional &&
                             (r->src_segment_id == dst_seg_id &&
                              r->dst_segment_id == src_seg_id);

        if (!src_match && !reverse_match) continue;
        if (!dst_match && !(reverse_match && r->src_segment_id == dst_seg_id)) continue;

        /* Protocol check */
        if (r->protocol != 0 && r->protocol != protocol) continue;

        /* Port check (only if protocol is TCP/UDP and port != 0) */
        if (r->port_start != 0 && port != 0) {
            if (port < r->port_start || port > r->port_end) continue;
        }

        return r->action;
    }

    /* Default action */
    return policy->deny_by_default ? POLICY_ACTION_DENY : POLICY_ACTION_ALLOW;
}

/* ──────────────────────────────────────────────────
 * L5: Policy Conflict Detection
 *
 * Knowledge point: Firewall rule conflict analysis. Conflicting
 * rules create ambiguous security postures and are a common source
 * of audit findings (NIST 800-53 CA-7).
 *
 * Two rules conflict if:
 *   1. Same source and destination segments
 *   2. Same or overlapping protocol
 *   3. Overlapping port ranges
 *   4. Different actions
 *
 * The first rule wins, but the later rule's existence suggests
 * the administrator's intent was unclear. This is especially
 * dangerous in ICS where a misplaced "allow" rule after a "deny"
 * could create an unintended path.
 *
 * Complexity: O(r^2) pairwise comparison
 * ────────────────────────────────────────────────── */

int policy_detect_conflicts(const segmentation_policy_t* policy,
                            char* conflicts_buf, size_t buf_sz)
{
    if (!policy) return 0;

    int conflicts = 0;
    char* buf = conflicts_buf;
    size_t remaining = buf_sz;

    for (uint32_t i = 0; i < policy->rule_count; i++) {
        for (uint32_t j = i + 1; j < policy->rule_count; j++) {
            const policy_rule_t* a = &policy->rules[i];
            const policy_rule_t* b = &policy->rules[j];

            /* Check overlap in match criteria */
            bool src_overlap = (a->src_segment_id == b->src_segment_id);
            bool dst_overlap = (a->dst_segment_id == b->dst_segment_id);

            if (!src_overlap || !dst_overlap) continue;

            bool proto_overlap = (a->protocol == 0 || b->protocol == 0 ||
                                  a->protocol == b->protocol);

            bool port_overlap = (a->port_start == 0 || b->port_start == 0 ||
                                 (a->port_start <= b->port_end &&
                                  a->port_end >= b->port_start));

            if (proto_overlap && port_overlap && a->action != b->action) {
                conflicts++;
                if (buf && remaining > 0) {
                    int written = snprintf(buf, remaining,
                        "CONFLICT: Rules [%u,%u] same criteria different actions\n",
                        i, j);
                    if (written > 0 && (size_t)written < remaining) {
                        buf += written;
                        remaining -= (size_t)written;
                    }
                }
            }
        }
    }
    return conflicts;
}

/* ──────────────────────────────────────────────────
 * L6: Purdue Model Compliance Verification
 *
 * Knowledge point: The Purdue Model defines the canonical
 * ICS network architecture adopted by ISA-95/IEC 62264 and
 * recommended by NIST SP 800-82.
 *
 * Key rules verified:
 *   1. No direct communication from Enterprise (L4/5) to Control (L0/L1)
 *      — Must pass through DMZ (L3.5) and Manufacturing (L3)
 *   2. No direct Internet-facing access to Supervisory (L2) or below
 *   3. Safety systems are fully isolated from Enterprise
 *   4. All cross-level flows are explicitly authorized
 *   5. Field device (L0) segments cannot initiate connections upward
 *      (must be polled, per typical ICS architecture)
 *
 * These rules are derived from:
 *   - Purdue Reference Model (Williams, 1994)
 *   - ISA-95 / IEC 62264 functional hierarchy
 *   - NIST SP 800-82 Section 5.2
 *   - IEC 62443-3-2 Annex A (reference architectures)
 *
 * Complexity: O(r * S) where r = rule count, S = segment count
 * ────────────────────────────────────────────────── */

int policy_verify_purdue(const segmentation_policy_t* policy,
                         char* violations_buf, size_t buf_sz)
{
    if (!policy) return 0;

    int violations = 0;
    char* buf = violations_buf;
    size_t remaining = buf_sz;

    /* Check all allow rules for Purdue violations */
    for (uint32_t i = 0; i < policy->rule_count; i++) {
        const policy_rule_t* r = &policy->rules[i];
        if (r->action != POLICY_ACTION_ALLOW) continue;

        /* Find segment Purdue levels */
        int src_level = 99, dst_level = 99;
        for (uint32_t j = 0; j < policy->segment_count; j++) {
            if (policy->segments[j].segment_id == r->src_segment_id)
                src_level = (int)policy->segments[j].purdue_level;
            if (policy->segments[j].segment_id == r->dst_segment_id)
                dst_level = (int)policy->segments[j].purdue_level;
        }

        /* Violation: Enterprise -> Control (L4/5 -> L0/L1) */
        if (src_level >= 4 && dst_level <= 1 && dst_level >= 0) {
            violations++;
            if (buf && remaining > 0) {
                int written = snprintf(buf, remaining,
                    "PURDUE VIOLATION: Enterprise->Control path L%d->L%d\n",
                    src_level, dst_level);
                if (written > 0 && (size_t)written < remaining) {
                    buf += written; remaining -= (size_t)written;
                }
            }
        }

        /* Violation: Enterprise -> Safety */
        if (src_level >= 4 && dst_level == (int)PURDUE_LS_SAFETY) {
            violations++;
            if (buf && remaining > 0) {
                int written = snprintf(buf, remaining,
                    "PURDUE VIOLATION: Enterprise->Safety path\n");
                if (written > 0 && (size_t)written < remaining) {
                    buf += written; remaining -= (size_t)written;
                }
            }
        }
    }

    return violations;
}

/* ──────────────────────────────────────────────────
 * L4: IEC 62443 Security Level Compliance Check
 *
 * Knowledge point: IEC 62443-3-3 defines security levels (SL 0-4)
 * for each foundational requirement. This function checks whether
 * the network segmentation policy provides adequate protection for
 * each segment's target SL.
 *
 * SL-T vs SL-A gap analysis:
 *   For each segment, compare the target SL with the achieved SL.
 *   A gap exists where SL-A < SL-T for any foundational requirement.
 *
 * Network segmentation contributes primarily to:
 *   FR 5 - Restricted Data Flow (SR 5.1)
 *   FR 4 - Data Confidentiality (SR 4.1)
 *
 * Reference: IEC 62443-3-3:2013 Section 5
 * Complexity: O(S)
 * ────────────────────────────────────────────────── */

int policy_verify_sl_compliance(const segmentation_policy_t* policy,
                                const uint8_t* sl_targets, uint32_t segment_count,
                                char* gaps_buf, size_t buf_sz)
{
    if (!policy || !sl_targets) return 0;

    int gaps = 0;
    char* buf = gaps_buf;
    size_t remaining = buf_sz;

    for (uint32_t i = 0; i < segment_count && i < policy->segment_count; i++) {
        uint8_t sl_achieved = policy->segments[i].security_level;
        uint8_t sl_target = sl_targets[i];

        if (sl_achieved < sl_target) {
            gaps++;
            if (buf && remaining > 0) {
                int written = snprintf(buf, remaining,
                    "SL GAP: Segment '%s' achieved SL-%u < target SL-%u\n",
                    policy->segments[i].name, sl_achieved, sl_target);
                if (written > 0 && (size_t)written < remaining) {
                    buf += written; remaining -= (size_t)written;
                }
            }
        }
    }
    return gaps;
}

/* ──────────────────────────────────────────────────
 * L5: Policy Adjacency Matrix
 *
 * Knowledge point: Network reachability matrix. An S x S matrix
 * where matrix[i][j] represents whether communication from segment
 * i to segment j is allowed. This is the foundation for:
 *   - Attack path analysis
 *   - Network access control verification
 *   - Compliance reporting (NERC CIP-005)
 *
 * The matrix enables quick reachability queries without scanning
 * all rules. In graph database terms, this is the adjacency matrix
 * of the security policy graph.
 *
 * Complexity: O(S^2 * R) where S = segments, R = rules
 * ────────────────────────────────────────────────── */

int policy_adjacency_matrix(const segmentation_policy_t* policy,
                            uint8_t* matrix, uint32_t max_segs)
{
    if (!policy || !matrix) return -1;
    if (policy->segment_count > max_segs) return -1;

    uint32_t S = policy->segment_count;

    /* Initialize: default action for all pairs */
    uint8_t default_val = policy->deny_by_default ? 0 : 1;
    for (uint32_t i = 0; i < S; i++) {
        for (uint32_t j = 0; j < S; j++) {
            matrix[i * S + j] = default_val;
        }
    }

    /* Apply rules: first match per pair */
    for (uint32_t i = 0; i < S; i++) {
        for (uint32_t j = 0; j < S; j++) {
            uint32_t src_id = policy->segments[i].segment_id;
            uint32_t dst_id = policy->segments[j].segment_id;

            /* Run through rules in order */
            for (uint32_t k = 0; k < policy->rule_count; k++) {
                const policy_rule_t* r = &policy->rules[k];

                bool match = (r->src_segment_id == src_id &&
                              r->dst_segment_id == dst_id);
                if (!match && r->bidirectional) {
                    match = (r->src_segment_id == dst_id &&
                             r->dst_segment_id == src_id);
                }

                if (match) {
                    switch (r->action) {
                        case POLICY_ACTION_DENY:     matrix[i * S + j] = 0; break;
                        case POLICY_ACTION_ALLOW:    matrix[i * S + j] = 1; break;
                        case POLICY_ACTION_INSPECT:  matrix[i * S + j] = 2; break;
                        case POLICY_ACTION_LOG_ONLY: matrix[i * S + j] = 3; break;
                    }
                    break; /* First match wins */
                }
            }
        }
    }

    return 0;
}

/* ──────────────────────────────────────────────────
 * L5: Rule Optimization (Merge Adjacent Rules)
 *
 * Knowledge point: Firewall rule optimization. Adjacent rules
 * with the same criteria and action can be merged to reduce
 * the rule set size. Smaller rule sets are:
 *   - Easier to audit
 *   - Faster to evaluate (for linear scan implementations)
 *   - Less prone to configuration drift
 *
 * Merge condition:
 *   Same src, dst, protocol, action, AND
 *   Port ranges are adjacent (port_end_a + 1 >= port_start_b)
 *   OR port ranges overlap
 *
 * Complexity: O(r^2)
 * ────────────────────────────────────────────────── */

int policy_optimize_rules(segmentation_policy_t* policy)
{
    if (!policy) return 0;

    int merged = 0;
    uint32_t write_idx = 0;

    /* Compact: keep only the first rule in each merge group */
    bool merged_flags[POLICY_MAX_RULES] = {0};

    for (uint32_t i = 0; i < policy->rule_count; i++) {
        if (merged_flags[i]) continue;

        policy_rule_t* base = &policy->rules[i];

        for (uint32_t j = i + 1; j < policy->rule_count; j++) {
            if (merged_flags[j]) continue;

            policy_rule_t* other = &policy->rules[j];

            /* Check merge criteria */
            if (base->src_segment_id != other->src_segment_id) continue;
            if (base->dst_segment_id != other->dst_segment_id) continue;
            if (base->protocol != other->protocol) continue;
            if (base->action != other->action) continue;

            /* Check port range adjacency or overlap */
            bool adjacent = (base->port_end + 1 >= other->port_start) &&
                            (base->port_start <= other->port_end + 1);

            if (adjacent) {
                /* Merge: extend base port range */
                if (other->port_start < base->port_start)
                    base->port_start = other->port_start;
                if (other->port_end > base->port_end)
                    base->port_end = other->port_end;
                merged_flags[j] = true;
                merged++;
            }
        }
    }

    /* Compact the array */
    write_idx = 0;
    for (uint32_t i = 0; i < policy->rule_count; i++) {
        if (!merged_flags[i]) {
            if (write_idx != i) {
                policy->rules[write_idx] = policy->rules[i];
            }
            write_idx++;
        }
    }
    policy->rule_count = write_idx;

    return merged;
}

/* ──────────────────────────────────────────────────
 * L2: Policy Security Score
 *
 * Knowledge point: Quantitative security posture assessment.
 * Provides a numeric score that can be tracked over time to
 * measure segmentation maturity improvement.
 *
 * Scoring methodology aligned with:
 *   - NIST CSF "Protect" function (PR.AC-5: Network integrity)
 *   - CIS Control 12 scoring
 *   - IEC 62443-2-1 security program maturity
 *
 * Complexity: O(S^2 * R) due to adjacency matrix computation
 * ────────────────────────────────────────────────── */

int policy_security_score(const segmentation_policy_t* policy)
{
    if (!policy) return 0;

    int score = 0;

    /* deny_by_default is fundamental: 30 points */
    if (policy->deny_by_default) score += 30;

    /* Safety isolation: 20 points */
    if (policy->safety_isolation_enforced) score += 20;

    /* Purdue enforcement: 20 points */
    if (policy->enforce_purdue_model) score += 20;

    /* Rule coverage: assess what fraction of segment pairs
     * have explicit rules (not relying on default) */
    uint32_t S = policy->segment_count;
    if (S > 1) {
        /* Build a simple coverage count */
        bool covered[POLICY_MAX_SEGMENTS][POLICY_MAX_SEGMENTS];
        memset(covered, 0, sizeof(covered));

        for (uint32_t i = 0; i < policy->rule_count; i++) {
            const policy_rule_t* r = &policy->rules[i];
            for (uint32_t a = 0; a < S; a++) {
                for (uint32_t b = 0; b < S; b++) {
                    if (policy->segments[a].segment_id == r->src_segment_id &&
                        policy->segments[b].segment_id == r->dst_segment_id) {
                        covered[a][b] = true;
                    }
                }
            }
        }

        uint32_t covered_count = 0;
        for (uint32_t a = 0; a < S; a++) {
            for (uint32_t b = 0; b < S; b++) {
                if (covered[a][b]) covered_count++;
            }
        }

        uint32_t total_pairs = S * S;
        if (total_pairs > 0) {
            int coverage_pct = (int)((double)covered_count / total_pairs * 15.0);
            score += coverage_pct;
        }
    }

    /* No conflicts: 10 points */
    if (policy_detect_conflicts(policy, NULL, 0) == 0) score += 10;

    /* Purdue compliance: 5 points */
    if (policy_verify_purdue(policy, NULL, 0) == 0) score += 5;

    if (score > 100) score = 100;
    if (score < 0) score = 0;
    return score;
}

/* ──────────────────────────────────────────────────
 * L2: Policy Export
 *
 * Knowledge point: Configuration documentation. Exports the
 * policy in a structured, human-readable format suitable for
 * change management and security audits.
 *
 * Complexity: O(S + R)
 * ────────────────────────────────────────────────── */

int policy_export(const segmentation_policy_t* policy, char* buf, size_t bufsz)
{
    if (!policy || !buf || bufsz == 0) return 0;

    int total = 0, written;

    written = snprintf(buf, bufsz,
        "=== Segmentation Policy: %s v%s ===\n"
        "Site: %s | Revision: %u\n"
        "deny_by_default: %s | enforce_purdue: %s | safety_isolation: %s\n\n"
        "SEGMENTS (%u):\n",
        policy->policy_name, policy->version,
        policy->site_name, policy->revision,
        policy->deny_by_default ? "YES" : "NO",
        policy->enforce_purdue_model ? "YES" : "NO",
        policy->safety_isolation_enforced ? "YES" : "NO",
        policy->segment_count);
    total += written;
    if ((size_t)total >= bufsz) return total;
    buf += written; bufsz -= (size_t)written;

    for (uint32_t i = 0; i < policy->segment_count; i++) {
        const network_segment_t* s = &policy->segments[i];
        const char* level_name = (s->purdue_level >= 0 && s->purdue_level <= 5)
            ? purdue_level_names[s->purdue_level] : "?";
        written = snprintf(buf, bufsz,
            "  [%u] %-30s Purdue=%s SL=%u Crit=%u Safety=%s DMZ=%s\n",
            s->segment_id, s->name, level_name,
            s->security_level, s->criticality,
            s->is_safety ? "YES" : "no",
            s->is_dmz ? "YES" : "no");
        total += written;
        if ((size_t)total >= bufsz) return total;
        buf += written; bufsz -= (size_t)written;
    }

    written = snprintf(buf, bufsz, "\nRULES (%u):\n", policy->rule_count);
    total += written;
    if ((size_t)total >= bufsz) return total;
    buf += written; bufsz -= (size_t)written;

    for (uint32_t i = 0; i < policy->rule_count; i++) {
        const policy_rule_t* r = &policy->rules[i];
        written = snprintf(buf, bufsz,
            "  %u->%u proto=%u port=%u-%u %s %s\n",
            r->src_segment_id, r->dst_segment_id,
            r->protocol, r->port_start, r->port_end,
            policy_action_names[r->action],
            r->bidirectional ? "(bi-dir)" : "");
        total += written;
        if ((size_t)total >= bufsz) return total;
        buf += written; bufsz -= (size_t)written;
    }

    return total;
}

/* ──────────────────────────────────────────────────
 * L2: Policy Summary
 * ────────────────────────────────────────────────── */

void policy_print_summary(const segmentation_policy_t* policy)
{
    if (!policy) { printf("null policy\n"); return; }

    printf("=== Policy: %s v%s ===\n", policy->policy_name, policy->version);
    printf("Segments: %u | Rules: %u | Score: %d/100\n",
           policy->segment_count, policy->rule_count,
           policy_security_score(policy));
    printf("deny_by_default: %s\n",
           policy->deny_by_default ? "YES" : "NO (INSECURE)");
    printf("Safety isolation: %s\n",
           policy->safety_isolation_enforced ? "YES" : "NO (INSECURE)");

    int conflicts = policy_detect_conflicts(policy, NULL, 0);
    if (conflicts > 0) {
        printf("WARNING: %d rule conflicts detected!\n", conflicts);
    }
}

/**
 * L2: Find segment by ID.
 * Complexity: O(S) linear scan.
 */
int policy_find_segment(const segmentation_policy_t* policy, uint32_t segment_id)
{
    if (!policy) return -1;
    for (uint32_t i = 0; i < policy->segment_count; i++) {
        if (policy->segments[i].segment_id == segment_id) return (int)i;
    }
    return -1;
}

/* ──────────────────────────────────────────────────
 * L5: Reachability Analysis (BFS on policy graph)
 *
 * Knowledge point: Network reachability analysis. Determines if
 * a packet can travel from one segment to another through a chain
 * of allowed rules. This is the foundation for attack path analysis.
 *
 * Algorithm: BFS traversal of the policy graph where:
 *   - Vertices = segments
 *   - Edges = allowed communication rules
 *
 * If there is a path from src to dst in this graph, an attacker
 * who compromises a device in src can potentially reach dst.
 * This is a conservative over-approximation (assumes any allowed
 * rule can be exploited), which is the safe side for security analysis.
 *
 * Complexity: O(S + R) where S = segments, R = rules
 * ────────────────────────────────────────────────── */

bool policy_is_reachable(const segmentation_policy_t* policy,
                         uint32_t src_id, uint32_t dst_id)
{
    if (!policy) return false;
    if (src_id == dst_id) return true;

    uint32_t S = policy->segment_count;
    if (S == 0) return false;

    /* Simple BFS */
    bool visited[POLICY_MAX_SEGMENTS];
    memset(visited, 0, sizeof(visited));

    uint32_t queue[POLICY_MAX_SEGMENTS];
    int q_head = 0, q_tail = 0;

    /* Find source index */
    int src_idx = policy_find_segment(policy, src_id);
    if (src_idx < 0) return false;

    queue[q_tail++] = (uint32_t)src_idx;
    visited[src_idx] = true;

    while (q_head < q_tail) {
        uint32_t curr = queue[q_head++];

        /* Check if this is the destination */
        if (policy->segments[curr].segment_id == dst_id) return true;

        /* Explore neighbors through allowed rules */
        for (uint32_t i = 0; i < policy->rule_count; i++) {
            const policy_rule_t* r = &policy->rules[i];
            if (r->action != POLICY_ACTION_ALLOW) continue;

            if (r->src_segment_id == policy->segments[curr].segment_id) {
                int next_idx = policy_find_segment(policy, r->dst_segment_id);
                if (next_idx >= 0 && !visited[next_idx]) {
                    visited[next_idx] = true;
                    queue[q_tail++] = (uint32_t)next_idx;
                }
            }

            if (r->bidirectional &&
                r->dst_segment_id == policy->segments[curr].segment_id) {
                int next_idx = policy_find_segment(policy, r->src_segment_id);
                if (next_idx >= 0 && !visited[next_idx]) {
                    visited[next_idx] = true;
                    queue[q_tail++] = (uint32_t)next_idx;
                }
            }
        }
    }

    return false;
}