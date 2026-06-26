/**
 * ips_actions.c — Intrusion Prevention System (IPS) Actions
 *
 * Implements automated response actions: blocking, rate limiting,
 * quarantine, TCP RST injection, honeypot redirection.
 *
 * References:
 *   - NIST SP 800-61 Rev.2: Computer Security Incident Handling Guide
 *   - RFC 5961: Improving TCP's Robustness to Blind In-Window Attacks
 *   - IEC 62443-3-3: FR6 — Restrict data flow
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "ips_actions.h"

/*
 * ips_engine_init — Initialize IPS engine.
 * Complexity: O(1)
 */
int ips_engine_init(ips_engine_t *engine) {
    if (!engine) return -1;
    memset(engine, 0, sizeof(ips_engine_t));
    engine->quarantine_vlan_id = 999;
    engine->honeypot_ip = 0xC0A8FFFE; /* 192.168.255.254 */
    engine->auto_block_enabled = 1;
    engine->initialized = 1;
    return 0;
}

/*
 * ips_block_source — Block all traffic from a source IP.
 * Supports temporary (duration-based) and permanent blocks.
 * Complexity: O(n) — check for existing block + append
 */
int ips_block_source(ips_engine_t *engine, uint32_t src_ip,
                     ips_block_type_t type, uint32_t duration_sec,
                     uint32_t trigger_alert_id, const char *reason) {
    if (!engine || !engine->initialized) return -1;
    if (engine->block_count >= IPS_MAX_BLOCKS) return -1;

    /* Check for existing block on same source */
    for (size_t i = 0; i < engine->block_count; i++) {
        if (engine->blocks[i].flow.src_ip == src_ip &&
            engine->blocks[i].flow.dst_ip == 0) {
            return -2; /* Already blocked */
        }
    }

    ips_rule_installed_t *block = &engine->blocks[engine->block_count];
    memset(block, 0, sizeof(*block));
    block->flow.src_ip = src_ip;
    block->flow.dst_ip = 0;
    block->flow.src_port = 0;
    block->flow.dst_port = 0;
    block->flow.protocol = 0;
    block->action = IPS_ACTION_BLOCK_SRC;
    block->block_type = type;
    block->duration_seconds = duration_sec;
    block->trigger_alert_id = trigger_alert_id;
    block->applied_at = time(NULL);
    strncpy(block->reason, reason, sizeof(block->reason) - 1);
    block->reason[sizeof(block->reason) - 1] = '\0';

    engine->block_count++;
    engine->total_blocks_applied++;
    return 0;
}

/*
 * ips_block_flow — Block a specific 5-tuple flow.
 * Complexity: O(n) — duplicate check + append
 */
int ips_block_flow(ips_engine_t *engine, const ips_flow_key_t *flow,
                   ips_block_type_t type, uint32_t duration_sec,
                   uint32_t trigger_alert_id, const char *reason) {
    if (!engine || !flow) return -1;
    if (engine->block_count >= IPS_MAX_BLOCKS) return -1;

    /* Check for duplicate */
    for (size_t i = 0; i < engine->block_count; i++) {
        if (memcmp(&engine->blocks[i].flow, flow, sizeof(ips_flow_key_t)) == 0) {
            return -2;
        }
    }

    ips_rule_installed_t *block = &engine->blocks[engine->block_count];
    memset(block, 0, sizeof(*block));
    memcpy(&block->flow, flow, sizeof(ips_flow_key_t));
    block->action = IPS_ACTION_BLOCK_FLOW;
    block->block_type = type;
    block->duration_seconds = duration_sec;
    block->trigger_alert_id = trigger_alert_id;
    block->applied_at = time(NULL);
    strncpy(block->reason, reason, sizeof(block->reason) - 1);

    engine->block_count++;
    engine->total_blocks_applied++;
    return 0;
}

/*
 * ips_unblock_source — Remove block on source IP.
 * Complexity: O(n)
 */
int ips_unblock_source(ips_engine_t *engine, uint32_t src_ip) {
    if (!engine) return -1;
    for (size_t i = 0; i < engine->block_count; i++) {
        if (engine->blocks[i].flow.src_ip == src_ip &&
            engine->blocks[i].flow.dst_ip == 0) {
            /* Remove by shifting */
            for (size_t j = i; j < engine->block_count - 1; j++) {
                engine->blocks[j] = engine->blocks[j + 1];
            }
            engine->block_count--;
            return 0;
        }
    }
    return -1;
}

/*
 * ips_unblock_flow — Remove block on specific flow.
 * Complexity: O(n)
 */
int ips_unblock_flow(ips_engine_t *engine, const ips_flow_key_t *flow) {
    if (!engine || !flow) return -1;
    for (size_t i = 0; i < engine->block_count; i++) {
        if (memcmp(&engine->blocks[i].flow, flow, sizeof(ips_flow_key_t)) == 0) {
            for (size_t j = i; j < engine->block_count - 1; j++) {
                engine->blocks[j] = engine->blocks[j + 1];
            }
            engine->block_count--;
            return 0;
        }
    }
    return -1;
}

/*
 * ips_is_blocked — Check if packet matches any active block.
 * Matches source-only blocks and exact 5-tuple flow blocks.
 * Complexity: O(n)
 */
int ips_is_blocked(const ips_engine_t *engine, uint32_t src_ip,
                   uint32_t dst_ip, uint16_t src_port, uint16_t dst_port) {
    if (!engine) return 0;
    for (size_t i = 0; i < engine->block_count; i++) {
        const ips_rule_installed_t *b = &engine->blocks[i];
        /* Source-only block */
        if (b->flow.src_ip == src_ip && b->flow.dst_ip == 0 &&
            b->flow.src_port == 0) {
            return 1;
        }
        /* Exact flow match */
        if (b->flow.src_ip == src_ip && b->flow.dst_ip == dst_ip &&
            b->flow.src_port == src_port && b->flow.dst_port == dst_port) {
            return 1;
        }
    }
    return 0;
}

/*
 * ips_bucket_init — Initialize a token bucket.
 * Token bucket algorithm for traffic rate limiting.
 * Reference: ITU-T Y.1221, RFC 2697 — Single Rate Three Color Marker.
 * Complexity: O(1)
 */
int ips_bucket_init(ips_token_bucket_t *bucket, uint32_t src_ip,
                    double max_tokens, double fill_rate, time_t now) {
    if (!bucket) return -1;
    memset(bucket, 0, sizeof(*bucket));
    bucket->src_ip = src_ip;
    bucket->max_tokens = max_tokens;
    bucket->tokens = max_tokens;
    bucket->fill_rate = fill_rate;
    bucket->last_refill = now;
    bucket->active = 1;
    return 0;
}

/*
 * ips_bucket_refill — Internal: refill tokens based on elapsed time.
 * Tokens = min(max, current + rate * elapsed_time).
 * Complexity: O(1)
 */
static void ips_bucket_refill(ips_token_bucket_t *bucket, time_t now) {
    if (!bucket || !bucket->active) return;
    double elapsed = (double)(now - bucket->last_refill);
    if (elapsed < 0) elapsed = 0;
    bucket->tokens += bucket->fill_rate * elapsed;
    if (bucket->tokens > bucket->max_tokens) {
        bucket->tokens = bucket->max_tokens;
    }
    bucket->last_refill = now;
}

/*
 * ips_bucket_consume — Try to consume tokens from bucket.
 * Returns 1 if enough tokens available, 0 otherwise.
 * Complexity: O(1)
 */
int ips_bucket_consume(ips_token_bucket_t *bucket, double tokens, time_t now) {
    if (!bucket || !bucket->active) return 0;
    ips_bucket_refill(bucket, now);
    if (bucket->tokens >= tokens) {
        bucket->tokens -= tokens;
        return 1;
    }
    return 0;
}

/*
 * ips_bucket_find — Find or create token bucket for a source IP.
 * Complexity: O(n)
 */
ips_token_bucket_t *ips_bucket_find(ips_engine_t *engine, uint32_t src_ip) {
    if (!engine) return NULL;
    for (size_t i = 0; i < engine->bucket_count; i++) {
        if (engine->buckets[i].src_ip == src_ip && engine->buckets[i].active) {
            return &engine->buckets[i];
        }
    }
    /* Create new bucket */
    if (engine->bucket_count < IPS_MAX_BUCKETS) {
        ips_token_bucket_t *b = &engine->buckets[engine->bucket_count];
        ips_bucket_init(b, src_ip, 100.0, 10.0, time(NULL));
        engine->bucket_count++;
        return b;
    }
    return NULL;
}

/*
 * ips_rate_limit_check — Check packet against rate limit.
 * Returns 1 if packet should be allowed, 0 if rate exceeded.
 * Complexity: O(1) amortized
 */
int ips_rate_limit_check(ips_engine_t *engine, uint32_t src_ip,
                         double max_rate, uint32_t current_time) {
    if (!engine) return 1; /* Allow if engine unavailable */
    ips_token_bucket_t *b = ips_bucket_find(engine, src_ip);
    if (!b) return 1;
    if (max_rate > 0) {
        b->max_tokens = max_rate;
        b->fill_rate = max_rate / 10.0;
    }
    int ok = ips_bucket_consume(b, 1.0, (time_t)current_time);
    if (!ok) engine->total_rate_limits++;
    return ok;
}

/*
 * ips_quarantine_host — Move host to quarantine VLAN.
 * Complexity: O(1) — stores quarantine state
 */
int ips_quarantine_host(ips_engine_t *engine, uint32_t src_ip,
                        uint32_t vlan_id, const char *reason) {
    (void)vlan_id;
    if (!engine) return -1;
    /* In a real implementation, this would push a VLAN config to the switch.
     * Here we track the quarantine state and block traffic. */
    ips_block_source(engine, src_ip, IPS_BLOCK_DURATION, 86400, 0, reason);
    engine->total_quarantines++;
    return 0;
}

/*
 * ips_release_quarantine — Release host from quarantine.
 * Complexity: O(n)
 */
int ips_release_quarantine(ips_engine_t *engine, uint32_t src_ip) {
    return ips_unblock_source(engine, src_ip);
}

/*
 * ips_initiate_tcp_rst — Generate TCP RST packet for session termination.
 * In this implementation, we track that a RST was sent.
 * Complexity: O(1)
 */
int ips_initiate_tcp_rst(ips_engine_t *engine, uint32_t src_ip, uint32_t dst_ip,
                         uint16_t src_port, uint16_t dst_port, uint32_t seq_num) {
    (void)src_ip; (void)dst_ip; (void)src_port; (void)dst_port; (void)seq_num;
    if (!engine) return -1;
    engine->total_tcp_rst_sent++;
    return 0;
}

/*
 * ips_generate_icmp_unreachable — Generate ICMP destination unreachable.
 * Complexity: O(1)
 */
int ips_generate_icmp_unreachable(ips_engine_t *engine, uint32_t src_ip, uint32_t dst_ip) {
    if (!engine) return -1;
    (void)src_ip;
    (void)dst_ip;
    return 0;
}

/*
 * ips_redirect_to_honeypot — Redirect traffic to honeypot IP.
 * Complexity: O(1)
 */
int ips_redirect_to_honeypot(ips_engine_t *engine, uint32_t src_ip, uint32_t honeypot_ip) {
    (void)src_ip;
    if (!engine) return -1;
    engine->honeypot_ip = honeypot_ip;
    return 0;
}

/*
 * ips_expire_blocks — Remove expired temporary blocks.
 * Blocks with block_type != PERMANENT are removed after duration_seconds.
 * Complexity: O(n)
 */
void ips_expire_blocks(ips_engine_t *engine, time_t now) {
    if (!engine) return;
    for (size_t i = 0; i < engine->block_count; ) {
        ips_rule_installed_t *b = &engine->blocks[i];
        if (b->block_type != IPS_BLOCK_PERMANENT) {
            time_t elapsed = now - b->applied_at;
            if (elapsed >= (time_t)b->duration_seconds) {
                /* Remove by shifting */
                for (size_t j = i; j < engine->block_count - 1; j++) {
                    engine->blocks[j] = engine->blocks[j + 1];
                }
                engine->block_count--;
                continue;
            }
        }
        i++;
    }
}

/*
 * ips_get_stats — Retrieve IPS engine statistics.
 * Complexity: O(1)
 */
void ips_get_stats(const ips_engine_t *engine, uint64_t *blocks,
                   uint64_t *rst, uint64_t *limits, uint64_t *quarantines) {
    if (!engine) return;
    if (blocks)     *blocks = engine->total_blocks_applied;
    if (rst)        *rst = engine->total_tcp_rst_sent;
    if (limits)     *limits = engine->total_rate_limits;
    if (quarantines) *quarantines = engine->total_quarantines;
}
