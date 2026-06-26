/**
 * firewall_engine.c — Industrial Firewall Engine Implementation
 *
 * Implements IEC 62443-3-3 compliant zone-based stateful firewall
 * with connection tracking and rule-based packet filtering.
 *
 * References:
 *   - RFC 6146: Stateful NAT64
 *   - IEC 62443-3-3: System security requirements
 *   - NIST SP 800-82 Rev.3
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "firewall_engine.h"
#include "packet_filter.h"

/*
 * FNV-1a hash for connection tracking 5-tuple keys.
 * Reference: Fowler-Noll-Vo hash (1991)
 * Complexity: O(1) — constant time hash of fixed-size key
 */
static uint32_t fw_hash_flow_key(const fw_flow_key_t *key) {
    uint32_t hash = 2166136261u;
    const uint8_t *data = (const uint8_t *)key;
    for (size_t i = 0; i < sizeof(fw_flow_key_t); i++) {
        hash ^= data[i];
        hash *= 16777619u;
    }
    return hash;
}

/*
 * Check whether IP falls within a subnet (network/mask).
 * Complexity: O(1)
 */
static int fw_ip_in_subnet(uint32_t ip, uint32_t network, uint32_t mask) {
    return (ip & mask) == (network & mask);
}

/*
 * Match a single rule against packet parameters.
 * Checks: enabled, protocol, zones, IP ranges, port ranges.
 * Complexity: O(1) — fixed comparisons per rule
 */
static int fw_rule_match(const fw_rule_t *rule,
                          uint32_t src_zone, uint32_t dst_zone,
                          uint32_t src_ip, uint32_t dst_ip,
                          uint16_t src_port, uint16_t dst_port,
                          proto_id_t protocol) {
    if (!rule->enabled) return 0;
    if (rule->protocol != PROTO_ANY && rule->protocol != protocol) return 0;
    if (rule->src_zone != 0 && rule->src_zone != src_zone) return 0;
    if (rule->dst_zone != 0 && rule->dst_zone != dst_zone) return 0;
    if (rule->src_ip != 0) {
        if (!fw_ip_in_subnet(src_ip, rule->src_ip, rule->src_mask)) return 0;
    }
    if (rule->dst_ip != 0) {
        if (!fw_ip_in_subnet(dst_ip, rule->dst_ip, rule->dst_mask)) return 0;
    }
    if (rule->src_port_min != 0 || rule->src_port_max != 0) {
        if (src_port < rule->src_port_min || src_port > rule->src_port_max) return 0;
    }
    if (rule->dst_port_min != 0 || rule->dst_port_max != 0) {
        if (dst_port < rule->dst_port_min || dst_port > rule->dst_port_max) return 0;
    }
    return 1;
}

/*
 * Resolve which zone an IP address belongs to.
 * Complexity: O(n) — linear scan of zones
 */
static uint32_t fw_resolve_zone(const fw_engine_t *engine, uint32_t ip) {
    for (size_t i = 0; i < engine->zone_count; i++) {
        if (fw_ip_in_subnet(ip, engine->zones[i].subnet, engine->zones[i].subnet_mask)) {
            return engine->zones[i].zone_id;
        }
    }
    return 0;
}

/*
 * fw_engine_init — Initialize firewall engine with Purdue Model zones.
 * Creates 7 zones (L0-L5 + DMZ) and 6 conduits with appropriate SL.
 * Also installs 4 default whitelist firewall rules.
 * Complexity: O(1) — fixed number of zones/conduits/rules
 */
int fw_engine_init(fw_engine_t *engine) {
    if (!engine) return -1;
    memset(engine, 0, sizeof(fw_engine_t));
    engine->conn_timeout_default = 3600;
    engine->engine_start_time = time(NULL);
    engine->initialized = 1;

    /* Purdue Model zones: name, level, SL, subnet, mask */
    struct { const char *name; uint8_t level; security_level_t sl; uint32_t net; uint32_t mask; } zdefs[] = {
        {"L0-Physical-Process",  0,  SL_1, 0xC0A80000, 0xFFFFFF00},
        {"L1-Basic-Control",     1,  SL_3, 0xC0A80100, 0xFFFFFF00},
        {"L2-Area-Supervisory",  2,  SL_3, 0xC0A80200, 0xFFFFFF00},
        {"L3-Site-Operations",   3,  SL_3, 0xC0A80300, 0xFFFFFF00},
        {"L3_DMZ",               35, SL_3, 0xC0A80400, 0xFFFFFF00},
        {"L4-Business-Planning", 4,  SL_2, 0xC0A80500, 0xFFFFFF00},
        {"L5-Enterprise",        5,  SL_2, 0xC0A80600, 0xFFFFFF00},
    };
    for (int i = 0; i < 7; i++) {
        fw_zone_t z;
        memset(&z, 0, sizeof(z));
        z.zone_id = (uint32_t)(i + 1);
        strncpy(z.zone_name, zdefs[i].name, sizeof(z.zone_name) - 1);
        z.purdue_level = zdefs[i].level;
        z.min_sl = zdefs[i].sl;
        z.subnet = zdefs[i].net;
        z.subnet_mask = zdefs[i].mask;
        fw_zone_add(engine, &z);
    }

    /* Default conduits: inter-zone communication paths */
    fw_conduit_t cdefs[] = {
        {1, 1, 2, SL_3, 1}, {2, 2, 3, SL_3, 1}, {3, 3, 4, SL_3, 1},
        {4, 4, 5, SL_3, 0}, {5, 5, 6, SL_2, 1}, {6, 6, 7, SL_2, 1},
    };
    for (int i = 0; i < 6; i++) {
        fw_conduit_add(engine, &cdefs[i]);
    }

    /* Default whitelist rules */
    fw_rule_t rdefs[] = {
        { .rule_id=1, .priority=10,  .action=FW_ACTION_DENY,  .src_zone=5, .dst_zone=4,
          .protocol=PROTO_ANY, .enabled=1, .description="Block direct L4→L3 without DMZ" },
        { .rule_id=2, .priority=20,  .action=FW_ACTION_ALLOW, .src_zone=5, .dst_zone=4,
          .dst_port_min=4840, .dst_port_max=4840, .protocol=PROTO_OPC_UA, .enabled=1,
          .description="Allow OPC UA through DMZ" },
        { .rule_id=3, .priority=30,  .action=FW_ACTION_ALLOW, .src_zone=1, .dst_zone=2,
          .protocol=PROTO_MODBUS_TCP, .enabled=1, .description="Allow Modbus L0→L1" },
        { .rule_id=4, .priority=1000,.action=FW_ACTION_DENY,  .protocol=PROTO_ANY,
          .enabled=1, .description="Default deny all (whitelist policy)" },
    };
    for (int i = 0; i < 4; i++) fw_rule_add(engine, &rdefs[i]);

    return (int)engine->zone_count;
}

int fw_zone_add(fw_engine_t *engine, const fw_zone_t *zone) {
    if (!engine || !zone) return -1;
    if (engine->zone_count >= FW_MAX_ZONES) return -1;
    for (size_t i = 0; i < engine->zone_count; i++) {
        if (strcmp(engine->zones[i].zone_name, zone->zone_name) == 0) return -2;
    }
    engine->zones[engine->zone_count] = *zone;
    engine->zone_count++;
    return 0;
}

int fw_conduit_add(fw_engine_t *engine, const fw_conduit_t *conduit) {
    if (!engine || !conduit) return -1;
    if (engine->conduit_count >= FW_MAX_CONDUITS) return -1;
    int za = 0, zb = 0;
    for (size_t i = 0; i < engine->zone_count; i++) {
        if (engine->zones[i].zone_id == conduit->zone_a) za = 1;
        if (engine->zones[i].zone_id == conduit->zone_b) zb = 1;
    }
    if (!za || !zb) return -2;
    engine->conduits[engine->conduit_count] = *conduit;
    engine->conduit_count++;
    return 0;
}

int fw_conduit_check(const fw_engine_t *engine, uint32_t zone_a, uint32_t zone_b, security_level_t sl) {
    if (!engine) return 0;
    for (size_t i = 0; i < engine->conduit_count; i++) {
        const fw_conduit_t *c = &engine->conduits[i];
        if ((c->zone_a == zone_a && c->zone_b == zone_b) ||
            (c->is_bidirectional && c->zone_a == zone_b && c->zone_b == zone_a)) {
            return (sl >= c->required_sl) ? 1 : 0;
        }
    }
    return 0;
}

int fw_rule_add(fw_engine_t *engine, const fw_rule_t *rule) {
    if (!engine || !rule) return -1;
    if (engine->rule_count >= FW_MAX_RULES) return -1;
    for (size_t i = 0; i < engine->rule_count; i++) {
        if (engine->rules[i].rule_id == rule->rule_id) return -2;
    }
    size_t insert_at = engine->rule_count;
    for (size_t i = 0; i < engine->rule_count; i++) {
        if (rule->priority < engine->rules[i].priority) { insert_at = i; break; }
    }
    for (size_t i = engine->rule_count; i > insert_at; i--) {
        engine->rules[i] = engine->rules[i - 1];
    }
    engine->rules[insert_at] = *rule;
    engine->rule_count++;
    return (int)insert_at;
}

int fw_rule_delete(fw_engine_t *engine, uint32_t rule_id) {
    if (!engine) return -1;
    for (size_t i = 0; i < engine->rule_count; i++) {
        if (engine->rules[i].rule_id == rule_id) {
            for (size_t j = i; j < engine->rule_count - 1; j++) {
                engine->rules[j] = engine->rules[j + 1];
            }
            engine->rule_count--;
            return 0;
        }
    }
    return -1;
}

fw_conn_entry_t *fw_conn_lookup(fw_engine_t *engine, const fw_flow_key_t *key) {
    if (!engine || !key) return NULL;
    uint32_t hash = fw_hash_flow_key(key);
    size_t index = hash % FW_MAX_CONN_TRACK;
    for (size_t p = 0; p < 16; p++) {
        size_t pi = (index + p) % FW_MAX_CONN_TRACK;
        fw_conn_entry_t *entry = &engine->conn_table[pi];
        if (entry->timeout == 0 && entry->created == 0) {
            memcpy(&entry->key, key, sizeof(fw_flow_key_t));
            entry->tcp_state = 0;
            entry->bytes_sent = 0;
            entry->packets = 1;
            entry->created = time(NULL);
            entry->last_seen = entry->created;
            entry->timeout = engine->conn_timeout_default;
            engine->conn_count++;
            engine->conn_misses++;
            return entry;
        }
        if (memcmp(&entry->key, key, sizeof(fw_flow_key_t)) == 0) {
            entry->last_seen = time(NULL);
            entry->packets++;
            engine->conn_hits++;
            return entry;
        }
    }
    engine->conn_misses++;
    return NULL;
}

size_t fw_conn_expire(fw_engine_t *engine, time_t now) {
    if (!engine) return 0;
    size_t expired = 0;
    for (size_t i = 0; i < FW_MAX_CONN_TRACK; i++) {
        fw_conn_entry_t *entry = &engine->conn_table[i];
        if (entry->timeout > 0 && (now - entry->last_seen) > (time_t)entry->timeout) {
            memset(entry, 0, sizeof(fw_conn_entry_t));
            expired++;
            if (engine->conn_count > 0) engine->conn_count--;
        }
    }
    return expired;
}

fw_action_t fw_process_packet(fw_engine_t *engine,
                               uint32_t src_ip, uint32_t dst_ip,
                               uint16_t src_port, uint16_t dst_port,
                               uint8_t protocol,
                               const uint8_t *payload, size_t pay_len) {
    if (!engine || !engine->initialized) return FW_ACTION_DENY;
    engine->total_packets_processed++;
    if (payload) engine->total_bytes_processed += pay_len;

    /* Connection tracking */
    fw_flow_key_t fkey;
    memset(&fkey, 0, sizeof(fkey));
    fkey.src_ip = src_ip;
    fkey.dst_ip = dst_ip;
    fkey.src_port = src_port;
    fkey.dst_port = dst_port;
    fkey.protocol = protocol;
    fw_conn_entry_t *conn = fw_conn_lookup(engine, &fkey);
    if (!conn && protocol == IP_PROTO_TCP) {
        engine->total_packets_denied++;
        return FW_ACTION_DENY;
    }

    /* Zone resolution */
    uint32_t src_zone = fw_resolve_zone(engine, src_ip);
    uint32_t dst_zone = fw_resolve_zone(engine, dst_ip);

    /* Conduit check */
    if (src_zone && dst_zone) {
        if (!fw_conduit_check(engine, src_zone, dst_zone, SL_3)) {
            engine->total_packets_denied++;
            engine->total_packets_logged++;
            return FW_ACTION_DENY;
        }
    }

    /* Determine direction */
    fw_direction_t dir = FW_DIR_INTERNAL;
    if (src_zone && dst_zone) {
        const fw_zone_t *sz = NULL, *dz = NULL;
        for (size_t i = 0; i < engine->zone_count; i++) {
            if (engine->zones[i].zone_id == src_zone) sz = &engine->zones[i];
            if (engine->zones[i].zone_id == dst_zone) dz = &engine->zones[i];
        }
        if (sz && dz) {
            if (sz->purdue_level < dz->purdue_level) dir = FW_DIR_INBOUND;
            else if (sz->purdue_level > dz->purdue_level) dir = FW_DIR_OUTBOUND;
        }
    }

    /* Protocol detection from port */
    proto_id_t proto_id = PROTO_ANY;
    switch (dst_port) {
        case 502:   proto_id = PROTO_MODBUS_TCP; break;
        case 20000: proto_id = PROTO_DNP3; break;
        case 44818: proto_id = PROTO_ETH_IP; break;
        case 4840:  proto_id = PROTO_OPC_UA; break;
        case 34964: proto_id = PROTO_PROFINET; break;
        case 2404:  proto_id = PROTO_IEC104; break;
        case 80:    proto_id = PROTO_HTTP; break;
        case 22:    proto_id = PROTO_SSH; break;
        case 102:   proto_id = PROTO_ENGINEERING; break;
        default: break;
    }

    /* Rule matching — first match wins */
    for (size_t i = 0; i < engine->rule_count; i++) {
        fw_rule_t *rule = &engine->rules[i];
        if (!fw_rule_match(rule, src_zone, dst_zone, src_ip, dst_ip,
                           src_port, dst_port, proto_id)) continue;
        if (rule->direction != FW_DIR_ANY && rule->direction != dir) continue;
        rule->hit_count++;
        switch (rule->action) {
            case FW_ACTION_ALLOW:  engine->total_packets_allowed++; return FW_ACTION_ALLOW;
            case FW_ACTION_DENY:   engine->total_packets_denied++;  return FW_ACTION_DENY;
            case FW_ACTION_REJECT: engine->total_packets_denied++;  return FW_ACTION_REJECT;
            case FW_ACTION_LOG:    engine->total_packets_allowed++; engine->total_packets_logged++; return FW_ACTION_LOG;
            case FW_ACTION_ALERT:  engine->total_packets_allowed++; return FW_ACTION_ALERT;
            default: break;
        }
    }

    /* Default deny (whitelist policy) */
    engine->total_packets_denied++;
    return FW_ACTION_DENY;
}

void fw_get_stats(const fw_engine_t *engine, size_t *total_rules,
                  size_t *total_zones, size_t *total_conns, double *allow_pct) {
    if (!engine) return;
    if (total_rules) *total_rules = engine->rule_count;
    if (total_zones) *total_zones = engine->zone_count;
    if (total_conns) *total_conns = engine->conn_count;
    if (allow_pct) {
        *allow_pct = (engine->total_packets_processed > 0)
            ? 100.0 * (double)engine->total_packets_allowed / (double)engine->total_packets_processed
            : 0.0;
    }
}

void fw_stats_reset(fw_engine_t *engine) {
    if (!engine) return;
    engine->total_packets_processed = 0;
    engine->total_packets_allowed = 0;
    engine->total_packets_denied = 0;
    engine->total_packets_logged = 0;
    engine->total_bytes_processed = 0;
    engine->conn_hits = 0;
    engine->conn_misses = 0;
    for (size_t i = 0; i < engine->rule_count; i++) {
        engine->rules[i].hit_count = 0;
    }
}
