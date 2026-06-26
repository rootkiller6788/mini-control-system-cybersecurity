/**
 * @file segmentation_policy.h
 * @brief Network Segmentation Policy Engine for ICS Security Architecture
 *
 * Implements the policy layer above VLAN, NAT, and firewall primitives.
 * Network segmentation in ICS is the practice of dividing networks into
 * security zones with controlled communication between them.
 *
 * This module defines:
 *   - Security levels per network segment (aligned with IEC 62443 SL)
 *   - Inter-segment communication rules (allow/deny/inspect)
 *   - Policy composition and conflict detection
 *   - Policy compliance verification against standards
 *
 * Key principle (L4): The Purdue Model + IEC 62443-3-2 ZCR model defines
 * that all traffic from lower to higher levels must pass through a
 * demilitarized zone (DMZ) and be explicitly authorized.
 *
 * Reference: IEC 62443-3-2:2020 - Security risk assessment for system design
 * Reference: NIST SP 800-82 Rev.3 - Guide to ICS Security, Section 6
 * Reference: CISA/NSA - Network Segmentation for Control Systems (2023)
 * Reference: CIS Controls v8 - Control 12: Network Infrastructure Management
 *
 * Knowledge Coverage:
 *   L1 (Definitions): Security segment, policy rule, deny-by-default,
 *                      allow list, segmentation boundary, DMZ
 *   L2 (Core Concepts): Defense in depth, least privilege, need-to-know,
 *                        micro-segmentation, macro-segmentation
 *   L3 (Structures): Policy table, rule chain, segment graph
 *   L4 (Standards): IEC 62443-3-2, Purdue Model, ISA-99/IEC 62443
 *   L5 (Algorithms): Policy conflict detection, path analysis,
 *                     compliance checking, rule optimization
 */

#ifndef SEGMENTATION_POLICY_H
#define SEGMENTATION_POLICY_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

/* ============================================================
 * L1: Purdue Enterprise Reference Architecture Levels
 *
 * The standard model for ICS network hierarchy:
 *   Level 4/5: Enterprise/Business (ERP, email, Internet)
 *   Level 3.5: DMZ (Data exchange, AV, patch management)
 *   Level 3:   Manufacturing Operations (MES, historian)
 *   Level 2:   Supervisory Control (HMI, SCADA, engineering)
 *   Level 1:   Basic/Process Control (PLC, DCS, RTU)
 *   Level 0:   Field Devices (sensors, actuators, I/O)
 *   Level S:   Safety (SIS, ESD, F&G) - logically at Level 1-2
 *              but physically/logically isolated
 *
 * Reference: ISA-95 / IEC 62264, Purdue Reference Model (Williams, 1994)
 * ============================================================ */
typedef enum {
    PURDUE_L5_ENTERPRISE     = 5,
    PURDUE_L4_BUSINESS       = 4,
    PURDUE_L35_DMZ           = 35,
    PURDUE_L3_MANUFACTURING  = 3,
    PURDUE_L2_SUPERVISORY    = 2,
    PURDUE_L1_CONTROL        = 1,
    PURDUE_L0_FIELD          = 0,
    PURDUE_LS_SAFETY         = -1
} purdue_level_t;

extern const char* const purdue_level_names[];

/* ============================================================
 * L1: Network Segment definition
 *
 * A network segment is a logical grouping of devices that shares
 * a common security posture. In ICS, segments are defined by:
 *   - Purdue level
 *   - Criticality
 *   - Required security level (SL-T from IEC 62443-3-3)
 *   - VLAN assignment
 *   - IP subnet
 *
 * Per IEC 62443-3-2 Section 4.2.6, each segment is a "zone."
 * ============================================================ */
#define SEGMENT_NAME_MAX    64
#define SEGMENT_VLAN_MAX    16
#define SEGMENT_SUBNET_MAX  16

typedef struct {
    uint32_t        segment_id;
    char            name[SEGMENT_NAME_MAX];
    purdue_level_t  purdue_level;
    uint8_t         security_level;
    uint32_t        criticality;
    uint16_t        vlans[SEGMENT_VLAN_MAX];
    uint32_t        vlan_count;
    uint32_t        ip_subnet;
    uint32_t        subnet_mask;
    uint32_t        ip_gateway;
    bool            is_dmz;
    bool            is_safety;
    bool            is_wireless;
    bool            remote_access_allowed;
    uint32_t        device_count;
    char            description[256];
} network_segment_t;

/* ============================================================
 * L1: Communication Policy Rule
 *
 * Defines whether traffic between two segments is allowed.
 * The default policy is DENY-BY-DEFAULT: all inter-segment
 * traffic is denied unless explicitly allowed.
 *
 * Each rule specifies:
 *   - Source and destination segments
 *   - Protocol and port range
 *   - Action (allow, deny, inspect/log)
 *   - Time window (for temporary access, e.g., maintenance)
 *
 * Reference: NIST SP 800-82 Section 6.2.5 (Firewalls and ACLs)
 * ============================================================ */
typedef enum {
    POLICY_ACTION_DENY       = 0,
    POLICY_ACTION_ALLOW      = 1,
    POLICY_ACTION_INSPECT    = 2,
    POLICY_ACTION_LOG_ONLY   = 3
} policy_action_t;

extern const char* const policy_action_names[];

typedef struct {
    uint32_t        src_segment_id;
    uint32_t        dst_segment_id;
    uint8_t         protocol;
    uint16_t        port_start;
    uint16_t        port_end;
    policy_action_t action;
    bool            bidirectional;
    char            justification[256];
} policy_rule_t;

/* ============================================================
 * L3: Segmentation Policy Table
 *
 * A complete policy definition for a control system network.
 * Contains all segments, inter-segment rules, and metadata.
 * ============================================================ */
#define POLICY_MAX_SEGMENTS  64
#define POLICY_MAX_RULES     512

typedef struct {
    char                policy_name[SEGMENT_NAME_MAX];
    char                version[16];
    char                site_name[SEGMENT_NAME_MAX];
    network_segment_t   segments[POLICY_MAX_SEGMENTS];
    uint32_t            segment_count;
    policy_rule_t       rules[POLICY_MAX_RULES];
    uint32_t            rule_count;
    bool                deny_by_default;
    bool                enforce_purdue_model;
    bool                safety_isolation_enforced;
    uint32_t            revision;
    time_t              last_modified;
} segmentation_policy_t;

/* ============================================================
 * L2: Policy Engine API
 * ============================================================ */

segmentation_policy_t* policy_create(const char* name, const char* version);
void policy_destroy(segmentation_policy_t** policy);

/**
 * Add a network segment to the policy.
 * Complexity: O(1)
 */
int policy_add_segment(segmentation_policy_t* policy, const network_segment_t* segment);

/**
 * Add an inter-segment communication rule.
 * Complexity: O(1) for insertion
 * Reference: IEC 62443-3-3 SR 5.1 (Network Segmentation)
 */
int policy_add_rule(segmentation_policy_t* policy, const policy_rule_t* rule);

/**
 * Evaluate whether communication between two segments is permitted.
 *
 * Checks all matching rules. The first match determines the result.
 * If no rule matches, returns the default action (DENY if deny_by_default).
 *
 * @param policy Segmentation policy
 * @param src_seg_id Source segment ID
 * @param dst_seg_id Destination segment ID
 * @param protocol IP protocol number
 * @param port Destination port (0 for all ports)
 * @return POLICY_ACTION_ALLOW / DENY / INSPECT / LOG_ONLY
 *
 * Complexity: O(r) where r = rule count (linear scan).
 */
policy_action_t policy_evaluate(const segmentation_policy_t* policy,
                                uint32_t src_seg_id, uint32_t dst_seg_id,
                                uint8_t protocol, uint16_t port);

/**
 * Detect policy conflicts: two rules that overlap in match criteria
 * but specify different actions.
 *
 * A conflict exists when rules R1 and R2 match the same traffic
 * (same src, dst, protocol, port range) but have different actions.
 * The first rule wins in most implementations, which may be a
 * security gap if not intentional.
 *
 * @param policy Segmentation policy
 * @param conflicts_buf Output buffer for conflict descriptions
 * @param buf_sz Buffer size
 * @return Number of conflicts found.
 *
 * Complexity: O(r^2)
 */
int policy_detect_conflicts(const segmentation_policy_t* policy,
                            char* conflicts_buf, size_t buf_sz);

/**
 * Verify Purdue Model compliance of the policy.
 *
 * Checks the following rules derived from ISA-95 / IEC 62443:
 *   1. No direct L4/L5 -> L1/L0 communication (must go through L3.5 DMZ)
 *   2. No direct Internet (L5) -> L2 or below
 *   3. Safety segment is fully isolated from enterprise
 *   4. All L3-L2, L2-L1, L1-L0 communications are explicitly defined
 *   5. No L5 -> LS (safety) under any circumstances
 *
 * @param policy Segmentation policy
 * @param violations_buf Output buffer for violation descriptions
 * @param buf_sz Buffer size
 * @return Number of Purdue Model violations found.
 *
 * Reference: Purdue Reference Model (Williams, 1994)
 * Reference: NIST SP 800-82 Section 5.2 (Architecture)
 */
int policy_verify_purdue(const segmentation_policy_t* policy,
                         char* violations_buf, size_t buf_sz);

/**
 * Verify IEC 62443-3-3 security level compliance.
 *
 * Checks that the achieved security level (SL-A) meets or exceeds
 * the target security level (SL-T) for each segment, per:
 *   SL-A[i] >= SL-T[i] for all FR i in [0..6]
 *
 * @param policy Segmentation policy
 * @param sl_targets Array of target SL per segment index
 * @param segment_count Number of segments
 * @param gaps_buf Output buffer for gap description
 * @param buf_sz Buffer size
 * @return Number of segments with SL gaps.
 *
 * Reference: IEC 62443-3-3 Section 5 (Security Levels)
 */
int policy_verify_sl_compliance(const segmentation_policy_t* policy,
                                const uint8_t* sl_targets, uint32_t segment_count,
                                char* gaps_buf, size_t buf_sz);

/**
 * Generate a visualization of the segmentation policy as an
 * adjacency matrix showing allowed communications.
 *
 * @param policy Segmentation policy
 * @param matrix Output: SxS uint8_t matrix (0=deny, 1=allow, 2=inspect)
 *               where S = segment_count. Caller must provide S*S bytes.
 * @param max_segs Maximum segments the matrix can hold
 * @return 0 on success, -1 if segment_count > max_segs.
 */
int policy_adjacency_matrix(const segmentation_policy_t* policy,
                            uint8_t* matrix, uint32_t max_segs);

/**
 * Optimize the rule set: merge adjacent rules with same action.
 *
 * Rules R_i and R_j (i < j) can be merged if:
 *   - Same src_segment_id and dst_segment_id
 *   - Same protocol
 *   - Same action
 *   - Port ranges are adjacent or overlapping
 *
 * @param policy Segmentation policy
 * @return Number of rules merged.
 *
 * Complexity: O(r^2)
 */
int policy_optimize_rules(segmentation_policy_t* policy);

/**
 * Compute the policy's security score.
 *
 * Scoring factors:
 *   - deny_by_default = +30 points
 *   - safety_isolation_enforced = +20 points
 *   - enforce_purdue_model = +20 points
 *   - explicit rules coverage (rules/S^2 ratio) = max 15 points
 *   - no conflicts = +10 points
 *   - Purdue compliance = +5 points
 *
 * @param policy Segmentation policy
 * @return Security score [0, 100].
 */
int policy_security_score(const segmentation_policy_t* policy);

/**
 * Export policy in human-readable format.
 */
int policy_export(const segmentation_policy_t* policy, char* buf, size_t bufsz);

/**
 * Print a summary of the segmentation policy.
 */
void policy_print_summary(const segmentation_policy_t* policy);

/**
 * Find a segment by ID.
 * @return Index in segments[] or -1 if not found.
 */
int policy_find_segment(const segmentation_policy_t* policy, uint32_t segment_id);

/**
 * Check if a segment is reachable from another segment based on rules.
 * Uses BFS through allowed connections in the policy graph.
 *
 * @param policy Segmentation policy
 * @param src_id Source segment ID
 * @param dst_id Destination segment ID
 * @return true if there is a path of allowed rules from src to dst.
 *
 * Complexity: O(S + R) where S = segment count, R = rule count
 */
bool policy_is_reachable(const segmentation_policy_t* policy,
                         uint32_t src_id, uint32_t dst_id);

#endif /* SEGMENTATION_POLICY_H */