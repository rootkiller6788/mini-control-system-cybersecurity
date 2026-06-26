/**
 * firewall_rules.h — Stateful Firewall Rule Engine for ICS Networks
 *
 * Implements industrial firewall rule processing with 5-tuple matching,
 * stateful connection tracking, rule conflict detection, and rule optimization.
 *
 * Reference: IEC 62443-3-3 SR 1.1 (network segmentation), iptables/nftables model
 * Course: CMU 24-677, RWTH Aachen Industrial Control Systems
 * Knowledge Level: L2 (Core Concepts) + L5 (Algorithms)
 */

#ifndef FIREWALL_RULES_H
#define FIREWALL_RULES_H

#include <stdint.h>
#include <stddef.h>

/* ─── Protocol Types (IANA + ICS-specific) ────────────────────────── */

typedef enum {
    PROTO_ANY     = 0,
    PROTO_TCP     = 6,
    PROTO_UDP     = 17,
    PROTO_ICMP    = 1,
    PROTO_MODBUS  = 200,  /* Modbus TCP (port 502 convention) */
    PROTO_DNP3    = 201,  /* DNP3 (port 20000 convention) */
    PROTO_ETHERCAT = 202, /* EtherCAT */
    PROTO_PROFINET = 203, /* PROFINET */
    PROTO_ETHIP    = 204, /* EtherNet/IP */
    PROTO_OPCUA    = 205  /* OPC UA (port 4840 convention) */
} fw_protocol_t;

/* ─── Connection State Tracking ───────────────────────────────────── */

typedef enum {
    CONN_NEW         = 0,  /* First packet of new connection */
    CONN_ESTABLISHED = 1,  /* Part of established connection */
    CONN_RELATED     = 2,  /* Related to existing connection (e.g., FTP data) */
    CONN_INVALID     = 3,  /* Invalid state transition */
    CONN_CLOSED      = 4   /* Connection terminated */
} conn_state_t;

/* ─── Firewall Action ─────────────────────────────────────────────── */

typedef enum {
    FW_ACCEPT   = 0,  /* Allow packet */
    FW_DROP     = 1,  /* Silently discard */
    FW_REJECT   = 2,  /* Discard with ICMP reject */
    FW_LOG      = 3,  /* Log and continue to next rule */
    FW_RATE_LIMIT = 4 /* Allow but rate-limit */
} fw_action_t;

/* ─── 5-Tuple Firewall Rule ───────────────────────────────────────── */

#define MAX_RULE_COMMENT 64

typedef struct {
    uint32_t      src_ip;        /* Source IP (0 = any) */
    uint32_t      src_mask;      /* Source subnet mask */
    uint32_t      dst_ip;        /* Destination IP (0 = any) */
    uint32_t      dst_mask;      /* Destination subnet mask */
    uint16_t      src_port_min;  /* Source port range start (0 = any) */
    uint16_t      src_port_max;
    uint16_t      dst_port_min;  /* Destination port range start (0 = any) */
    uint16_t      dst_port_max;
    fw_protocol_t protocol;      /* PROTO_ANY matches all */
    fw_action_t   action;
    conn_state_t  required_state; /* Required connection state */
    uint32_t      priority;      /* Lower value = higher priority */
    uint64_t      hit_count;     /* Matched packet counter */
    uint8_t       enabled;       /* 0 = rule disabled */
    char          comment[MAX_RULE_COMMENT];
} fw_rule_t;

/* ─── Connection Tracking Entry ────────────────────────────────────── */

typedef struct {
    uint32_t      src_ip;
    uint16_t      src_port;
    uint32_t      dst_ip;
    uint16_t      dst_port;
    fw_protocol_t protocol;
    conn_state_t  state;
    uint64_t      last_seen;     /* Timestamp (seconds) */
    uint64_t      bytes_sent;
    uint64_t      bytes_recv;
    uint32_t      timeout_sec;   /* Idle timeout */
} conn_track_entry_t;

/* ─── Rule Match Result ───────────────────────────────────────────── */

typedef struct {
    fw_action_t action;
    int         matched_rule_index;  /* -1 if no match (default policy) */
    uint64_t    processing_time_ns;
    uint8_t     log_required;
} fw_match_result_t;

/* ─── Firewall Configuration ──────────────────────────────────────── */

#define MAX_RULES 256
#define MAX_CONN_TRACK 4096

typedef struct {
    fw_rule_t          rules[MAX_RULES];
    int                rule_count;
    conn_track_entry_t conn_table[MAX_CONN_TRACK];
    int                conn_count;
    fw_action_t        default_policy;  /* Applied when no rule matches */
    uint8_t            stateful_enabled;
    uint64_t           total_packets_processed;
    uint64_t           total_bytes_filtered;
} firewall_config_t;

/* ─── API: Firewall Management ────────────────────────────────────── */

/** Initialize firewall with deny-by-default policy (ICS best practice). */
void fw_init(firewall_config_t *fw);

/**
 * Add a firewall rule at the next available slot.
 * Rules are evaluated in priority order, then insertion order.
 * Returns rule index on success, -1 on failure (table full).
 */
int fw_add_rule(firewall_config_t *fw, const fw_rule_t *rule);

/**
 * Delete a firewall rule by index.
 * Returns 0 on success, -1 if index invalid.
 */
int fw_delete_rule(firewall_config_t *fw, int index);

/**
 * Move a rule to a new priority position.
 * Returns 0 on success, -1 on invalid parameters.
 */
int fw_move_rule_priority(firewall_config_t *fw, int index, uint32_t new_priority);

/**
 * Process a packet through the firewall.
 *
 * Implements first-match semantics: rules are scanned in priority order,
 * first matching rule determines the action. If stateful tracking is
 * enabled, connection state is verified before rule matching.
 *
 * Time complexity: O(R + C) where R = rules, C = tracked connections.
 */
fw_match_result_t fw_process_packet(firewall_config_t *fw,
                                     uint32_t src_ip, uint16_t src_port,
                                     uint32_t dst_ip, uint16_t dst_port,
                                     fw_protocol_t protocol,
                                     const uint8_t *payload, size_t payload_len);

/**
 * Expire stale connection tracking entries.
 * Removes entries where (now - last_seen) > timeout_sec.
 * Returns number of entries removed.
 */
int fw_expire_connections(firewall_config_t *fw, uint64_t now_sec);

/* ─── API: Rule Conflict Detection ────────────────────────────────── */

typedef enum {
    CONFLICT_NONE     = 0,  /* Rules are independent */
    CONFLICT_SHADOWED = 1,  /* Lower-priority rule is fully shadowed */
    CONFLICT_REDUNDANT = 2, /* Rules are exact duplicates */
    CONFLICT_GENERALIZATION = 3, /* Rule A is a generalization of Rule B */
    CONFLICT_CORRELATED = 4 /* Rules overlap partially */
} rule_conflict_t;

/**
 * Detect conflicts between two firewall rules.
 *
 * Structural conflict detection algorithm based on set-theoretic
 * comparison of 5-tuple match spaces. O(1) per pair.
 */
rule_conflict_t fw_detect_conflict(const fw_rule_t *rule_a,
                                    const fw_rule_t *rule_b);

/**
 * Report all conflicts in the current ruleset.
 * Returns number of conflicted rule pairs found.
 * Writes each conflict description to `report` buffer.
 */
int fw_report_conflicts(const firewall_config_t *fw,
                         char *report, size_t report_size);

/* ─── API: Rule Optimization ──────────────────────────────────────── */

/**
 * Remove redundant and shadowed rules from the firewall.
 * Returns number of rules removed.
 *
 * Algorithm: topological sort of rule match spaces, then
 * eliminate rules whose match space is fully covered by
 * higher-priority rules with the same action.
 */
int fw_remove_redundant_rules(firewall_config_t *fw);

/**
 * Sort rules by hit count to optimize frequent matches.
 * Moves high-hit rules to lower priority values.
 * Does not change the semantics — only equal-action rules
 * within the same match subspace are reordered.
 */
void fw_sort_by_hitcount(firewall_config_t *fw);

/**
 * Compute firewall ruleset complexity metric.
 * Complexity = Σ (match_space_coverage × log₂(1/match_space_coverage))
 * Higher values indicate more complex (harder to audit) rulesets.
 */
double fw_ruleset_complexity(const firewall_config_t *fw);

#endif /* FIREWALL_RULES_H */
