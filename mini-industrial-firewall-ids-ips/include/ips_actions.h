/**
 * ips_actions.h — Intrusion Prevention System (IPS) Actions
 *
 * Defines response actions that an IPS can take when an intrusion
 * is detected, bridging the gap between detection and response.
 *
 * Knowledge Coverage:
 *   L1: IPS action types (block, rate-limit, quarantine, honeypot redirect)
 *   L2: Inline vs passive deployment, automated response
 *   L3: TCP RST injection, ICMP unreachable, session termination
 *   L4: IEC 62443-3-3 FR6 (Restricted Data Flow), NIST 800-61 IR
 *   L5: Rate limiting via token bucket, quarantine via VLAN steering
 *   L6: Modbus write blocking, DNP3 unsolicited suppression
 *   L7: Tofino/Tripwire IPS, Cisco IPS 4300 series
 *   L8: Adaptive response, game-theoretic IPS
 *   L9: Autonomous response for zero-trust OT
 */

#ifndef IPS_ACTIONS_H
#define IPS_ACTIONS_H

#include <stdint.h>
#include <stddef.h>
#include <time.h>

typedef enum {
    IPS_ACTION_NONE       = 0,
    IPS_ACTION_BLOCK_SRC  = 1,
    IPS_ACTION_BLOCK_DST  = 2,
    IPS_ACTION_BLOCK_FLOW = 3,
    IPS_ACTION_RATE_LIMIT = 4,
    IPS_ACTION_QUARANTINE = 5,
    IPS_ACTION_TCP_RST    = 6,
    IPS_ACTION_ICMP_UNREACH = 7,
    IPS_ACTION_REDIRECT_HONEYPOT = 8,
    IPS_ACTION_LOG_ONLY   = 9,
    IPS_ACTION_SNMP_TRAP  = 10,
    IPS_ACTION_SYSLOG     = 11
} ips_action_t;

typedef enum {
    IPS_BLOCK_TEMPORARY = 0,
    IPS_BLOCK_PERMANENT = 1,
    IPS_BLOCK_DURATION  = 2
} ips_block_type_t;

typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  protocol;
} ips_flow_key_t;

typedef struct {
    ips_flow_key_t flow;
    ips_action_t   action;
    time_t         applied_at;
    uint32_t       duration_seconds;
    ips_block_type_t block_type;
    uint32_t       trigger_alert_id;
    char           reason[128];
} ips_rule_installed_t;

/* Token Bucket for rate limiting (L5: Algorithm) */
typedef struct {
    double   tokens;
    double   max_tokens;
    double   fill_rate;
    time_t   last_refill;
    uint32_t src_ip;
    uint8_t  active;
} ips_token_bucket_t;

#define IPS_MAX_BLOCKS      2048
#define IPS_MAX_BUCKETS     4096
#define IPS_MAX_QUARANTINE   256
#define IPS_HONEYPOT_PORT  9999

typedef struct {
    ips_rule_installed_t blocks[IPS_MAX_BLOCKS];
    size_t               block_count;
    ips_token_bucket_t   buckets[IPS_MAX_BUCKETS];
    size_t               bucket_count;
    uint32_t             quarantine_vlan_id;
    uint32_t             honeypot_ip;
    uint64_t             total_blocks_applied;
    uint64_t             total_tcp_rst_sent;
    uint64_t             total_rate_limits;
    uint64_t             total_quarantines;
    uint8_t              auto_block_enabled;
    uint8_t              initialized;
} ips_engine_t;

/* API */

int ips_engine_init(ips_engine_t *engine);
int ips_block_source(ips_engine_t *engine, uint32_t src_ip,
                     ips_block_type_t type, uint32_t duration_sec,
                     uint32_t trigger_alert_id, const char *reason);
int ips_block_flow(ips_engine_t *engine, const ips_flow_key_t *flow,
                   ips_block_type_t type, uint32_t duration_sec,
                   uint32_t trigger_alert_id, const char *reason);
int ips_unblock_source(ips_engine_t *engine, uint32_t src_ip);
int ips_unblock_flow(ips_engine_t *engine, const ips_flow_key_t *flow);
int ips_is_blocked(const ips_engine_t *engine, uint32_t src_ip,
                   uint32_t dst_ip, uint16_t src_port, uint16_t dst_port);
int ips_rate_limit_check(ips_engine_t *engine, uint32_t src_ip,
                         double max_rate, uint32_t current_time);
int ips_quarantine_host(ips_engine_t *engine, uint32_t src_ip,
                        uint32_t vlan_id, const char *reason);
int ips_release_quarantine(ips_engine_t *engine, uint32_t src_ip);
int ips_initiate_tcp_rst(ips_engine_t *engine, uint32_t src_ip, uint32_t dst_ip,
                         uint16_t src_port, uint16_t dst_port, uint32_t seq_num);
int ips_generate_icmp_unreachable(ips_engine_t *engine, uint32_t src_ip, uint32_t dst_ip);
int ips_redirect_to_honeypot(ips_engine_t *engine, uint32_t src_ip, uint32_t honeypot_ip);
void ips_expire_blocks(ips_engine_t *engine, time_t now);
void ips_get_stats(const ips_engine_t *engine, uint64_t *blocks,
                   uint64_t *rst, uint64_t *limits, uint64_t *quarantines);
ips_token_bucket_t *ips_bucket_find(ips_engine_t *engine, uint32_t src_ip);
int ips_bucket_init(ips_token_bucket_t *bucket, uint32_t src_ip,
                    double max_tokens, double fill_rate, time_t now);
int ips_bucket_consume(ips_token_bucket_t *bucket, double tokens, time_t now);

#endif /* IPS_ACTIONS_H */
