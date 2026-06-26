/**
 * @file security_conduit.c
 * @brief IEC 62443 Security Conduit implementation
 *
 * Implements conduits as the controlled communication channels between
 * security zones. Each conduit enforces traffic flow rules, protocol
 * whitelisting, and security level requirements.
 *
 * Key knowledge points implemented:
 *   - Conduit as the ONLY inter-zone communication path (L2)
 *   - Flow rule enforcement engine (L2)
 *   - Protocol whitelisting for ICS protocols (L7)
 *   - Data diode / unidirectional conduit support (L3)
 *   - Conduit risk scoring (L5)
 *   - Conduit compliance verification per IEC 62443-3-3 (L4)
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "security_conduit.h"

/* ──────────────────────────────────────────────
 * L1: Static lookup tables
 * ─────────────────────────────────────────────── */

const char* const conduit_type_names[] = {
    [CONDUIT_TYPE_NETWORK]        = "Ethernet/IP Network",
    [CONDUIT_TYPE_SERIAL]         = "RS-232/485 Serial",
    [CONDUIT_TYPE_FIELDBUS]       = "Fieldbus (PROFIBUS/FF/Modbus)",
    [CONDUIT_TYPE_WIRELESS]       = "Wireless (WirelessHART/ISA100)",
    [CONDUIT_TYPE_UNIDIRECTIONAL] = "Unidirectional (Data Diode)",
    [CONDUIT_TYPE_VIRTUAL]        = "Virtual (VPN/VLAN)"
};

/* ──────────────────────────────────────────────
 * L1: ICS protocol database
 *
 * Comprehensive list of industrial control system communication
 * protocols organized by usage domain.
 * ─────────────────────────────────────────────── */

const protocol_info_t protocol_db[] = {
    { PROTO_MODBUS_TCP,   "Modbus/TCP",        502,   false, false },
    { PROTO_MODBUS_RTU,   "Modbus RTU",        0,     false, false },
    { PROTO_PROFINET,     "PROFINET IO",       34964, false, false },
    { PROTO_ETHERCAT,     "EtherCAT",          34980, false, false },
    { PROTO_ETHERNET_IP,  "EtherNet/IP",       44818, false, false },
    { PROTO_DNP3,         "DNP3",              20000, false, true  },
    { PROTO_IEC_61850,    "IEC 61850 MMS/GOOSE", 102, false, false },
    { PROTO_OPC_UA,       "OPC Unified Architecture", 4840, true, true },
    { PROTO_HART_IP,      "HART-IP",           5094,  false, false },
    { PROTO_MQTT,         "MQTT",              1883,  true,  true  },
    { PROTO_HTTP,         "HTTP/HTTPS",        80,    true,  false },
    { PROTO_SNMP,         "SNMP",              161,   false, true  },
    { PROTO_NTP,          "NTP",               123,   false, false },
};

const size_t protocol_db_size = sizeof(protocol_db) / sizeof(protocol_db[0]);

/* ──────────────────────────────────────────────
 * L2: Conduit lifecycle
 * ─────────────────────────────────────────────── */

security_conduit_t* conduit_create(const char* name, conduit_type_t type,
                                   uint32_t conduit_id,
                                   uint32_t zone_a_id, uint32_t zone_b_id)
{
    security_conduit_t* conduit = (security_conduit_t*)calloc(1,
                                        sizeof(security_conduit_t));
    if (!conduit) return NULL;

    conduit->conduit_id = conduit_id;
    strncpy(conduit->name, name, CONDUIT_NAME_MAX - 1);
    conduit->name[CONDUIT_NAME_MAX - 1] = '\0';
    conduit->type = type;
    conduit->zone_a_id = zone_a_id;
    conduit->zone_b_id = zone_b_id;

    /* Default: bidirectional communication allowed */
    conduit->is_unidirectional = false;
    conduit->a_to_b_allowed = true;
    conduit->b_to_a_allowed = true;

    conduit->rule_count = 0;
    conduit->bandwidth_mbps = 100.0;   /* default: Fast Ethernet */
    conduit->latency_ms = 1.0;
    conduit->is_encrypted = false;
    conduit->is_authenticated = false;
    conduit->is_monitored = false;

    /* Default required SL: minimal */
    memset(&conduit->sl_required, 0, sizeof(sl_vector_t));

    return conduit;
}

void conduit_destroy(security_conduit_t** conduit_ptr)
{
    if (!conduit_ptr || !*conduit_ptr) return;
    free(*conduit_ptr);
    *conduit_ptr = NULL;
}

/* ──────────────────────────────────────────────
 * L2: SL management
 * ─────────────────────────────────────────────── */

int conduit_set_sl(security_conduit_t* conduit, foundational_requirement_t fr,
                   security_level_t level)
{
    if (!conduit) return -1;
    if (fr < 0 || fr >= IEC62443_NUM_FR) return -1;
    if (level < SL_0 || level > SL_4) return -1;

    conduit->sl_required.levels[fr] = (uint8_t)level;
    return 0;
}

/* ──────────────────────────────────────────────
 * L2: Flow rule management
 *
 * Flow rules define what traffic is allowed through the conduit.
 * Rules are evaluated in order (first-match wins).
 * ─────────────────────────────────────────────── */

int conduit_add_flow_rule(security_conduit_t* conduit, const flow_rule_t* rule)
{
    if (!conduit || !rule) return -1;
    if (conduit->rule_count >= CONDUIT_MAX_RULES) return -1;

    /* Check for duplicate rule_id */
    for (uint32_t i = 0; i < conduit->rule_count; i++) {
        if (conduit->rules[i].rule_id == rule->rule_id) {
            return -1;  /* duplicate */
        }
    }

    conduit->rules[conduit->rule_count] = *rule;  /* copy */
    conduit->rule_count++;
    return 0;
}

int conduit_remove_flow_rule(security_conduit_t* conduit, uint32_t rule_id)
{
    if (!conduit) return -1;

    int found_idx = -1;
    for (uint32_t i = 0; i < conduit->rule_count; i++) {
        if (conduit->rules[i].rule_id == rule_id) {
            found_idx = (int)i;
            break;
        }
    }

    if (found_idx < 0) return -1;

    /* Compact */
    for (uint32_t i = (uint32_t)found_idx; i < conduit->rule_count - 1; i++) {
        conduit->rules[i] = conduit->rules[i + 1];
    }
    conduit->rule_count--;

    return 0;
}

/* ──────────────────────────────────────────────
 * L2: Traffic flow checking
 *
 * Evaluates flow rules in order. First matching rule determines
 * the result. If no rule matches, default-deny applies.
 *
 * Traffic is checked against:
 *   - Protocol type filter
 *   - Port filter
 *   - Source/destination address hints
 *   - Rate limits (informational only in this check)
 * ─────────────────────────────────────────────── */

bool conduit_check_traffic(const security_conduit_t* conduit, protocol_id_t protocol,
                           uint16_t port, bool from_a)
{
    if (!conduit) return false;

    /* Check directionality */
    if (from_a && !conduit->a_to_b_allowed) return false;
    if (!from_a && !conduit->b_to_a_allowed) return false;

    /* If no rules defined, default-allow (for backward compatibility) */
    if (conduit->rule_count == 0) {
        return true;
    }

    /* Evaluate rules in order; first match determines result */
    for (uint32_t i = 0; i < conduit->rule_count; i++) {
        const flow_rule_t* rule = &conduit->rules[i];
        bool matched = false;

        /* Check protocol match */
        if (rule->filter_mask & FILTER_BY_PROTOCOL) {
            if (rule->protocol == protocol) {
                matched = true;
            } else {
                continue;  /* protocol filter active but no match */
            }
        }

        /* Check port match */
        if (rule->filter_mask & FILTER_BY_PORT) {
            if (rule->port == port || rule->port == 0) {
                matched = true;
            } else if (matched) {
                continue;  /* port mismatch */
            }
        }

        /* If we get here with a match (or no filters matched), return rule action */
        if (matched || (rule->filter_mask == 0)) {
            return (rule->action == FLOW_ALLOW);
        }
    }

    /* Default: deny (no rule matched) */
    return false;
}

/* ──────────────────────────────────────────────
 * L3: Directionality control (Data Diode)
 *
 * Unidirectional conduits implement the "data diode" pattern:
 * data can flow only in one direction, enforced by physical
 * or logical means. This is a critical defense-in-depth
 * measure for high-security ICS environments.
 * ─────────────────────────────────────────────── */

int conduit_set_direction(security_conduit_t* conduit, bool a_to_b, bool b_to_a)
{
    if (!conduit) return -1;

    conduit->a_to_b_allowed = a_to_b;
    conduit->b_to_a_allowed = b_to_a;
    conduit->is_unidirectional = (a_to_b != b_to_a);  /* XOR */
    return 0;
}

/* ──────────────────────────────────────────────
 * L4: Conduit compliance verification
 *
 * A conduit is compliant per IEC 62443-3-3 when:
 *   - Encryption is active if required by SL
 *   - Authentication is active if required by SL
 *   - Monitoring is active for SL 3+
 *   - At least one flow rule exists for SL 2+
 * ─────────────────────────────────────────────── */

bool conduit_is_compliant(const security_conduit_t* conduit)
{
    if (!conduit) return false;

    /* For each FR, check if conduit meets the required level */
    for (int fr = 0; fr < IEC62443_NUM_FR; fr++) {
        uint8_t required = conduit->sl_required.levels[fr];

        if (required >= SL_1) {
            /* At SL 1+: basic protection */
            if (fr == FR_IAC && !conduit->is_authenticated) return false;
        }
        if (required >= SL_2) {
            /* At SL 2+: additional measures */
            if (fr == FR_DC && !conduit->is_encrypted) return false;
            if (fr == FR_RDF && conduit->rule_count == 0) return false;
        }
        if (required >= SL_3) {
            /* At SL 3+: monitoring required */
            if (!conduit->is_monitored) return false;
        }
        if (required >= SL_4) {
            /* At SL 4+: must be unidirectional or heavily monitored */
            if (!conduit->is_unidirectional && !conduit->is_monitored)
                return false;
        }
    }

    return true;
}

/* ──────────────────────────────────────────────
 * L5: Conduit risk scoring
 *
 * Risk = exposure * (1 - protection_factor)
 * where protection_factor considers encryption, auth, monitoring.
 * ─────────────────────────────────────────────── */

double conduit_risk_score(const security_conduit_t* conduit)
{
    if (!conduit) return 0.0;

    double protection = 0.0;
    if (conduit->is_encrypted)     protection += 0.25;
    if (conduit->is_authenticated) protection += 0.25;
    if (conduit->is_monitored)     protection += 0.25;
    if (conduit->is_unidirectional) protection += 0.25;
    if (conduit->rule_count > 0)   protection += 0.10;

    /* Cap at 1.0 */
    if (protection > 1.0) protection = 1.0;

    return 1.0 - protection;
}

/* ──────────────────────────────────────────────
 * L2: Conduit description
 * ─────────────────────────────────────────────── */

int conduit_describe(const security_conduit_t* conduit, char* buf, size_t bufsz)
{
    if (!conduit || !buf || bufsz == 0) return 0;

    int written = snprintf(buf, bufsz,
        "Conduit %u: %s\n"
        "  Type: %s\n"
        "  Zones: %u <-> %u\n"
        "  Direction: %s%s\n"
        "  Bandwidth: %.1f Mbps | Latency: %.1f ms\n"
        "  Encryption: %s | Auth: %s | Monitored: %s\n"
        "  Flow Rules: %u\n"
        "  SL Required: [%u %u %u %u %u %u %u]\n"
        "  Compliant: %s\n"
        "  Risk Score: %.3f\n",
        conduit->conduit_id,
        conduit->name,
        conduit_type_names[conduit->type],
        conduit->zone_a_id, conduit->zone_b_id,
        conduit->a_to_b_allowed ? "A->B " : "",
        conduit->b_to_a_allowed ? "B->A" : "",
        conduit->bandwidth_mbps,
        conduit->latency_ms,
        conduit->is_encrypted ? "YES" : "NO",
        conduit->is_authenticated ? "YES" : "NO",
        conduit->is_monitored ? "YES" : "NO",
        conduit->rule_count,
        conduit->sl_required.levels[0], conduit->sl_required.levels[1],
        conduit->sl_required.levels[2], conduit->sl_required.levels[3],
        conduit->sl_required.levels[4], conduit->sl_required.levels[5],
        conduit->sl_required.levels[6],
        conduit_is_compliant(conduit) ? "YES" : "NO",
        conduit_risk_score(conduit)
    );

    return (written < 0) ? 0 : written;
}

void conduit_print_summary(const security_conduit_t* conduit)
{
    if (!conduit) {
        printf("(null conduit)\n");
        return;
    }

    char buf[1024];
    conduit_describe(conduit, buf, sizeof(buf));
    printf("%s", buf);
}

/* ──────────────────────────────────────────────
 * L7: Protocol utility functions
 * ─────────────────────────────────────────────── */

const protocol_info_t* conduit_protocol_lookup(protocol_id_t proto)
{
    for (size_t i = 0; i < protocol_db_size; i++) {
        if (protocol_db[i].protocol == proto) {
            return &protocol_db[i];
        }
    }
    return NULL;
}

bool conduit_protocol_is_ics(protocol_id_t proto)
{
    /* ICS-specific industrial protocols (as opposed to general IT protocols) */
    switch (proto) {
        case PROTO_MODBUS_TCP:
        case PROTO_MODBUS_RTU:
        case PROTO_PROFINET:
        case PROTO_ETHERCAT:
        case PROTO_ETHERNET_IP:
        case PROTO_DNP3:
        case PROTO_IEC_61850:
        case PROTO_HART_IP:
            return true;
        default:
            return false;
    }
}
