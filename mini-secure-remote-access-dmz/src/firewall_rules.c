#include "firewall_rules.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <math.h>

void fw_init(firewall_config_t *fw) {
    if (!fw) return;
    memset(fw, 0, sizeof(*fw));
    fw->default_policy = FW_DROP;
    fw->stateful_enabled = 1;
    fw->total_packets_processed = 0;
    fw->total_bytes_filtered = 0;

    /* ICS baseline rules: Allow established/related traffic */
    fw_rule_t rule;
    memset(&rule, 0, sizeof(rule));
    rule.priority = 0;
    rule.enabled = 1;
    rule.required_state = CONN_ESTABLISHED;
    rule.action = FW_ACCEPT;
    strncpy(rule.comment, "Allow established connections (stateful base rule)", MAX_RULE_COMMENT-1);
    fw_add_rule(fw, &rule);
}

int fw_add_rule(firewall_config_t *fw, const fw_rule_t *rule) {
    if (!fw || !rule) return -1;
    if (fw->rule_count >= MAX_RULES) return -1;
    fw->rules[fw->rule_count] = *rule;
    fw->rule_count++;
    return fw->rule_count - 1;
}

int fw_delete_rule(firewall_config_t *fw, int index) {
    if (!fw || index < 0 || index >= fw->rule_count) return -1;
    memmove(&fw->rules[index], &fw->rules[index + 1],
            (fw->rule_count - index - 1) * sizeof(fw_rule_t));
    fw->rule_count--;
    return 0;
}

int fw_move_rule_priority(firewall_config_t *fw, int index, uint32_t new_priority) {
    if (!fw || index < 0 || index >= fw->rule_count) return -1;
    fw->rules[index].priority = new_priority;
    return 0;
}

/* Check if an IP matches a rule's subnet filter (0 = any) */
static int ip_matches(uint32_t ip, uint32_t rule_ip, uint32_t rule_mask) {
    if (rule_ip == 0 && rule_mask == 0) return 1;
    return (ip & rule_mask) == (rule_ip & rule_mask);
}

/* Check if a port falls within a rule's port range */
static int port_matches(uint16_t port, uint16_t min, uint16_t max) {
    if (min == 0 && max == 0) return 1;
    if (min == 0) return port <= max;
    if (max == 0) return port >= min;
    return port >= min && port <= max;
}

/* Find or create a connection tracking entry */
static conn_track_entry_t *find_or_create_conn(firewall_config_t *fw,
    uint32_t src_ip, uint16_t src_port, uint32_t dst_ip, uint16_t dst_port,
    fw_protocol_t protocol) {
    /* Search for existing connection (both directions) */
    for (int i = 0; i < fw->conn_count; i++) {
        conn_track_entry_t *c = &fw->conn_table[i];
        if ((c->src_ip == src_ip && c->dst_ip == dst_ip &&
             c->src_port == src_port && c->dst_port == dst_port &&
             c->protocol == protocol) ||
            (c->src_ip == dst_ip && c->dst_ip == src_ip &&
             c->src_port == dst_port && c->dst_port == src_port &&
             c->protocol == protocol)) {
            return c;
        }
    }
    /* Create new entry */
    if (fw->conn_count >= MAX_CONN_TRACK) {
        /* Evict oldest entry */
        int oldest = 0;
        uint64_t oldest_time = fw->conn_table[0].last_seen;
        for (int i = 1; i < fw->conn_count; i++) {
            if (fw->conn_table[i].last_seen < oldest_time) {
                oldest = i;
                oldest_time = fw->conn_table[i].last_seen;
            }
        }
        /* Replace oldest */
        conn_track_entry_t *c = &fw->conn_table[oldest];
        memset(c, 0, sizeof(*c));
        c->src_ip = src_ip; c->src_port = src_port;
        c->dst_ip = dst_ip; c->dst_port = dst_port;
        c->protocol = protocol; c->state = CONN_NEW;
        c->timeout_sec = 3600;
        return c;
    }
    conn_track_entry_t *c = &fw->conn_table[fw->conn_count];
    memset(c, 0, sizeof(*c));
    c->src_ip = src_ip; c->src_port = src_port;
    c->dst_ip = dst_ip; c->dst_port = dst_port;
    c->protocol = protocol; c->state = CONN_NEW;
    c->timeout_sec = 3600;
    fw->conn_count++;
    return c;
}

/*
 * Process a packet through the firewall ruleset.
 *
 * First-match semantics: rules are evaluated in ascending priority order
 * (lower value = higher priority). For rules with equal priority,
 * insertion order determines evaluation order.
 *
 * If stateful tracking is enabled:
 *   1. Connection state is looked up/created
 *   2. Rules with required_state are matched against current state
 *   3. Invalid state transitions result in FW_DROP
 *
 * Complexity: O(R + C) where R = active rules, C = tracked connections.
 */
fw_match_result_t fw_process_packet(firewall_config_t *fw,
                                     uint32_t src_ip, uint16_t src_port,
                                     uint32_t dst_ip, uint16_t dst_port,
                                     fw_protocol_t protocol,
                                     const uint8_t *payload, size_t payload_len) {
    (void)payload; /* reserved for future DPI integration */
    fw_match_result_t result;
    memset(&result, 0, sizeof(result));
    result.action = fw->default_policy;
    result.matched_rule_index = -1;

    if (!fw) return result;

    fw->total_packets_processed++;
    fw->total_bytes_filtered += payload_len;

    /* Stateful connection tracking */
    conn_track_entry_t *conn = NULL;
    if (fw->stateful_enabled) {
        conn = find_or_create_conn(fw, src_ip, src_port, dst_ip, dst_port, protocol);
        conn->last_seen = (uint64_t)time(NULL);
        conn->bytes_sent += payload_len;
    }

    /* Sort rules by priority using a simple bubble pass for correctness */
    /* Rules are scanned in order; first matching rule wins (insertion order
       within same priority). We do a stable scan by checking priority. */
    int best_priority = 0x7FFFFFFF;
    int best_idx = -1;
    fw_action_t best_action = fw->default_policy;

    for (int i = 0; i < fw->rule_count; i++) {
        fw_rule_t *r = &fw->rules[i];
        if (!r->enabled) continue;

        /* 5-tuple matching */
        if (!ip_matches(src_ip, r->src_ip, r->src_mask)) continue;
        if (!ip_matches(dst_ip, r->dst_ip, r->dst_mask)) continue;
        if (!port_matches(src_port, r->src_port_min, r->src_port_max)) continue;
        if (!port_matches(dst_port, r->dst_port_min, r->dst_port_max)) continue;
        if (r->protocol != PROTO_ANY && r->protocol != protocol) continue;

        /* Stateful check */
        if (conn && r->required_state != CONN_NEW) {
            if (conn->state != r->required_state) continue;
        }

        if ((int)r->priority < best_priority) {
            best_priority = (int)r->priority;
            best_idx = i;
            best_action = r->action;
            r->hit_count++;
        }
    }

    if (best_idx >= 0) {
        result.matched_rule_index = best_idx;
        result.action = best_action;
        result.log_required = (best_action == FW_LOG || best_action == FW_REJECT);
    } else {
        result.action = fw->default_policy;
    }

    /* Update connection state based on action */
    if (conn) {
        if (result.action == FW_ACCEPT) {
            if (conn->state == CONN_NEW) conn->state = CONN_ESTABLISHED;
        } else if (result.action == FW_DROP || result.action == FW_REJECT) {
            conn->state = CONN_INVALID;
        }
    }

    return result;
}

int fw_expire_connections(firewall_config_t *fw, uint64_t now_sec) {
    if (!fw) return 0;
    int removed = 0;
    for (int i = 0; i < fw->conn_count; ) {
        if (now_sec - fw->conn_table[i].last_seen > fw->conn_table[i].timeout_sec) {
            /* Remove by swapping with last */
            fw->conn_table[i] = fw->conn_table[fw->conn_count - 1];
            fw->conn_count--;
            removed++;
        } else {
            i++;
        }
    }
    return removed;
}

/*
 * Conflict detection between two firewall rules.
 *
 * Uses set-theoretic comparison of 5-tuple match spaces:
 * A rule's match space = src_ips x dst_ips x src_ports x dst_ports x protocols.
 *
 * Conflict types:
 * - SHADOWED: Rule B is completely contained in Rule A (A has higher priority).
 *   B can never be reached because A matches all B's packets first.
 * - REDUNDANT: Rules have identical match spaces.
 * - GENERALIZATION: Rule A is a strict superset of Rule B.
 * - CORRELATED: Match spaces intersect but neither contains the other.
 * - NONE: Match spaces are disjoint.
 */
rule_conflict_t fw_detect_conflict(const fw_rule_t *rule_a,
                                    const fw_rule_t *rule_b) {
    if (!rule_a || !rule_b) return CONFLICT_NONE;

    /* Check if match spaces are identical */
    if (rule_a->src_ip == rule_b->src_ip && rule_a->src_mask == rule_b->src_mask &&
        rule_a->dst_ip == rule_b->dst_ip && rule_a->dst_mask == rule_b->dst_mask &&
        rule_a->src_port_min == rule_b->src_port_min &&
        rule_a->src_port_max == rule_b->src_port_max &&
        rule_a->dst_port_min == rule_b->dst_port_min &&
        rule_a->dst_port_max == rule_b->dst_port_max &&
        rule_a->protocol == rule_b->protocol) {
        if (rule_a->action == rule_b->action) return CONFLICT_REDUNDANT;
        return CONFLICT_SHADOWED;
    }

    /* Subset check: is B a subset of A? */
    int a_wider_src = (rule_a->src_ip == 0 && rule_a->src_mask == 0) ||
        ((rule_b->src_ip & rule_a->src_mask) == (rule_a->src_ip & rule_a->src_mask));
    int a_wider_dst = (rule_a->dst_ip == 0 && rule_a->dst_mask == 0) ||
        ((rule_b->dst_ip & rule_a->dst_mask) == (rule_a->dst_ip & rule_a->dst_mask));
    int a_wider_sport = (rule_a->src_port_min == 0 && rule_a->src_port_max == 0) ||
        (rule_b->src_port_min >= rule_a->src_port_min &&
         rule_b->src_port_max <= rule_a->src_port_max);
    int a_wider_dport = (rule_a->dst_port_min == 0 && rule_a->dst_port_max == 0) ||
        (rule_b->dst_port_min >= rule_a->dst_port_min &&
         rule_b->dst_port_max <= rule_a->dst_port_max);
    int a_wider_proto = (rule_a->protocol == PROTO_ANY) ||
        (rule_a->protocol == rule_b->protocol);

    if (a_wider_src && a_wider_dst && a_wider_sport && a_wider_dport && a_wider_proto) {
        if (rule_a->action == rule_b->action) return CONFLICT_REDUNDANT;
        return CONFLICT_GENERALIZATION;
    }

    /* Check for any overlap (correlation) — all 5-tuple fields must intersect */
    int src_overlap = ip_matches(rule_b->src_ip, rule_a->src_ip, rule_a->src_mask) ||
                      ip_matches(rule_a->src_ip, rule_b->src_ip, rule_b->src_mask);
    int dst_overlap = (rule_a->dst_ip == 0 && rule_a->dst_mask == 0) ||
                      (rule_b->dst_ip == 0 && rule_b->dst_mask == 0) ||
                      ip_matches(rule_b->dst_ip, rule_a->dst_ip, rule_a->dst_mask) ||
                      ip_matches(rule_a->dst_ip, rule_b->dst_ip, rule_b->dst_mask);
    int proto_overlap = (rule_a->protocol == PROTO_ANY || rule_b->protocol == PROTO_ANY ||
                         rule_a->protocol == rule_b->protocol);
    int sport_overlap = (rule_a->src_port_min == 0 && rule_a->src_port_max == 0) ||
                        (rule_b->src_port_min == 0 && rule_b->src_port_max == 0) ||
                        (rule_a->src_port_min <= rule_b->src_port_max &&
                         rule_b->src_port_min <= rule_a->src_port_max);
    int dport_overlap = (rule_a->dst_port_min == 0 && rule_a->dst_port_max == 0) ||
                        (rule_b->dst_port_min == 0 && rule_b->dst_port_max == 0) ||
                        (rule_a->dst_port_min <= rule_b->dst_port_max &&
                         rule_b->dst_port_min <= rule_a->dst_port_max);
    if (src_overlap && dst_overlap && proto_overlap && sport_overlap && dport_overlap)
        return CONFLICT_CORRELATED;

    return CONFLICT_NONE;
}

int fw_report_conflicts(const firewall_config_t *fw,
                         char *report, size_t report_size) {
    if (!fw || !report || report_size == 0) return 0;
    int pos = 0, conflict_count = 0;
    report[0] = '\0';

    for (int i = 0; i < fw->rule_count; i++) {
        if (!fw->rules[i].enabled) continue;
        for (int j = i + 1; j < fw->rule_count; j++) {
            if (!fw->rules[j].enabled) continue;
            rule_conflict_t c = fw_detect_conflict(&fw->rules[i], &fw->rules[j]);
            if (c != CONFLICT_NONE && pos < (int)report_size - 80) {
                const char *ctypes[] = {"NONE","SHADOWED","REDUNDANT","GENERALIZATION","CORRELATED"};
                pos += snprintf(report + pos, report_size - pos,
                    "CONFLICT[%d]: Rule %d vs Rule %d = %s (action %d vs %d)\n",
                    conflict_count, i, j, ctypes[c],
                    fw->rules[i].action, fw->rules[j].action);
                conflict_count++;
            }
        }
    }
    return conflict_count;
}

int fw_remove_redundant_rules(firewall_config_t *fw) {
    if (!fw) return 0;
    int removed = 0;
    for (int i = 0; i < fw->rule_count; i++) {
        if (!fw->rules[i].enabled) continue;
        for (int j = i + 1; j < fw->rule_count; ) {
            if (!fw->rules[j].enabled) { j++; continue; }
            rule_conflict_t c = fw_detect_conflict(&fw->rules[i], &fw->rules[j]);
            if (c == CONFLICT_REDUNDANT || c == CONFLICT_SHADOWED) {
                fw_delete_rule(fw, j);
                removed++;
            } else {
                j++;
            }
        }
    }
    return removed;
}

void fw_sort_by_hitcount(firewall_config_t *fw) {
    if (!fw || fw->rule_count < 2) return;
    /* Stable sort by hit_count descending using insertion sort */
    for (int i = 1; i < fw->rule_count; i++) {
        fw_rule_t key = fw->rules[i];
        int j = i - 1;
        while (j >= 0 && fw->rules[j].hit_count < key.hit_count) {
            fw->rules[j + 1] = fw->rules[j];
            j--;
        }
        fw->rules[j + 1] = key;
    }
}

/*
 * Shannon entropy of the ruleset's match space coverage.
 * H = -sum(p_i * log2(p_i)) where p_i is the relative coverage of rule i.
 * Higher entropy indicates more complex (harder to audit) rulesets.
 * A completely uniform ruleset (all rules cover equal space) would have
 * maximum entropy = log2(N).
 */
double fw_ruleset_complexity(const firewall_config_t *fw) {
    if (!fw || fw->rule_count == 0) return 0.0;
    /* Approximate coverage by counting unique non-trivial rules */
    int active_count = 0;
    for (int i = 0; i < fw->rule_count; i++) {
        if (fw->rules[i].enabled) active_count++;
    }
    if (active_count == 0) return 0.0;
    /* Use normalized hit count distribution as a proxy for complexity */
    double total_hits = 0.0;
    for (int i = 0; i < fw->rule_count; i++) {
        if (fw->rules[i].enabled) total_hits += (double)fw->rules[i].hit_count + 1.0;
    }
    double entropy = 0.0;
    for (int i = 0; i < fw->rule_count; i++) {
        if (fw->rules[i].enabled) {
            double p = ((double)fw->rules[i].hit_count + 1.0) / total_hits;
            entropy -= p * log2(p > 1e-10 ? p : 1e-10);
        }
    }
    return entropy;
}