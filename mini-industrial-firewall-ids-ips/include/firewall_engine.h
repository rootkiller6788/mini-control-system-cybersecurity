/**
 * firewall_engine.h — Industrial Firewall Engine
 *
 * Implements IEC 62443-3-3 zone-based firewall with stateful inspection
 * for industrial control system (ICS) protocols.
 *
 * Knowledge Coverage:
 *   L1: Firewall types (stateful, stateless, application-layer), rule actions
 *   L2: Zone-based security, whitelist/blacklist, stateful inspection
 *   L3: Hash-table rule storage, 5-tuple flow tracking
 *   L4: IEC 62443-3-3 FR1, FR2, FR5
 *   L5: Connection tracking via hash table, rule matching via priority-sorted list
 *   L6: Modbus write protection, DNP3 flood prevention
 *   L7: SCALANCE/Cisco IE firewall pattern
 *   L8: Adaptive rule ordering
 *   L9: Zero-trust micro-segmentation for OT
 *
 * References:
 *   - IEC 62443-3-3: System security requirements and security levels
 *   - NIST SP 800-82 Rev.3: Guide to Operational Technology (OT) Security
 *   - Knapp & Langill (2014): Industrial Network Security, 2nd Ed.
 */

#ifndef FIREWALL_ENGINE_H
#define FIREWALL_ENGINE_H

#include <stdint.h>
#include <stddef.h>
#include <time.h>

/* L1: Core Firewall Definitions */

typedef enum {
    FW_ACTION_ALLOW   = 0,
    FW_ACTION_DENY    = 1,
    FW_ACTION_REJECT  = 2,
    FW_ACTION_LOG     = 3,
    FW_ACTION_ALERT   = 4
} fw_action_t;

typedef enum {
    FW_DIR_INBOUND   = 0,
    FW_DIR_OUTBOUND  = 1,
    FW_DIR_INTERNAL  = 2,
    FW_DIR_ANY       = 3
} fw_direction_t;

typedef enum {
    PROTO_ANY        = 0,
    PROTO_MODBUS_TCP = 502,
    PROTO_DNP3       = 20000,
    PROTO_ETH_IP     = 44818,
    PROTO_OPC_UA     = 4840,
    PROTO_PROFINET   = 34964,
    PROTO_IEC104     = 2404,
    PROTO_HTTP       = 80,
    PROTO_SSH        = 22,
    PROTO_ENGINEERING = 102
} proto_id_t;

typedef enum {
    SL_NONE    = 0,
    SL_1       = 1,
    SL_2       = 2,
    SL_3       = 3,
    SL_4       = 4
} security_level_t;

typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  protocol;
} fw_flow_key_t;

typedef struct {
    fw_flow_key_t key;
    uint8_t       tcp_state;
    uint32_t      bytes_sent;
    uint32_t      packets;
    time_t        created;
    time_t        last_seen;
    uint32_t      timeout;
} fw_conn_entry_t;

/* L2: Zone and Rule Structures */

typedef struct {
    uint32_t zone_id;
    char     zone_name[64];
    uint8_t  purdue_level;
    security_level_t min_sl;
    uint32_t subnet;
    uint32_t subnet_mask;
} fw_zone_t;

typedef struct {
    uint32_t conduit_id;
    uint32_t zone_a;
    uint32_t zone_b;
    security_level_t required_sl;
    uint8_t  is_bidirectional;
} fw_conduit_t;

typedef struct {
    uint32_t     rule_id;
    uint32_t     priority;
    fw_action_t  action;
    fw_direction_t direction;
    uint32_t     src_zone;
    uint32_t     dst_zone;
    uint32_t     src_ip;
    uint32_t     src_mask;
    uint32_t     dst_ip;
    uint32_t     dst_mask;
    uint16_t     src_port_min;
    uint16_t     src_port_max;
    uint16_t     dst_port_min;
    uint16_t     dst_port_max;
    proto_id_t   protocol;
    uint64_t     hit_count;
    uint8_t      enabled;
    char         description[128];
} fw_rule_t;

/* L3: Firewall Engine State */

#define FW_MAX_RULES       1024
#define FW_MAX_ZONES        256
#define FW_MAX_CONDUITS     512
#define FW_MAX_CONN_TRACK  4096

typedef struct {
    fw_rule_t  rules[FW_MAX_RULES];
    size_t     rule_count;

    fw_zone_t  zones[FW_MAX_ZONES];
    size_t     zone_count;
    fw_conduit_t conduits[FW_MAX_CONDUITS];
    size_t     conduit_count;

    fw_conn_entry_t conn_table[FW_MAX_CONN_TRACK];
    size_t          conn_count;
    uint32_t        conn_timeout_default;
    size_t          conn_hits;
    size_t          conn_misses;

    uint64_t total_packets_processed;
    uint64_t total_packets_allowed;
    uint64_t total_packets_denied;
    uint64_t total_packets_logged;
    uint64_t total_bytes_processed;
    time_t   engine_start_time;
    uint8_t  initialized;
} fw_engine_t;

/* L5: API */

int fw_engine_init(fw_engine_t *engine);
int fw_rule_add(fw_engine_t *engine, const fw_rule_t *rule);
fw_action_t fw_process_packet(fw_engine_t *engine,
                               uint32_t src_ip, uint32_t dst_ip,
                               uint16_t src_port, uint16_t dst_port,
                               uint8_t protocol,
                               const uint8_t *payload, size_t pay_len);
int fw_rule_delete(fw_engine_t *engine, uint32_t rule_id);
fw_conn_entry_t *fw_conn_lookup(fw_engine_t *engine, const fw_flow_key_t *key);
size_t fw_conn_expire(fw_engine_t *engine, time_t now);
int fw_zone_add(fw_engine_t *engine, const fw_zone_t *zone);
int fw_conduit_add(fw_engine_t *engine, const fw_conduit_t *conduit);
int fw_conduit_check(const fw_engine_t *engine, uint32_t zone_a, uint32_t zone_b, security_level_t sl);
void fw_get_stats(const fw_engine_t *engine, size_t *total_rules,
                  size_t *total_zones, size_t *total_conns, double *allow_pct);
void fw_stats_reset(fw_engine_t *engine);

#endif /* FIREWALL_ENGINE_H */