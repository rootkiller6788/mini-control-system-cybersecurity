/**
 * @file security_conduit.h
 * @brief IEC 62443 Security Conduit definitions and operations
 *
 * Implements the Conduit concept from IEC 62443-3-2. A conduit is a logical
 * grouping of communication channels connecting two or more zones that share
 * common security requirements. Conduits provide the mechanism to enforce
 * security policies on data flowing between zones.
 *
 * Key concept (L2): Conduits are the ONLY allowed communication paths
 * between zones. All inter-zone traffic must pass through a conduit.
 *
 * Reference: IEC 62443-3-2:2020 Section 4.3 - Conduits
 * Reference: IEC 62443-3-3:2013 Section 6 - RE Requirements
 *
 * Knowledge Coverage:
 *   L1 (Definitions): Conduit, Protocol whitelist, Traffic flow rules
 *   L2 (Core Concepts): Conduit control, inter-zone communication, data diode
 *   L3 (Structures): Conduit graph edges, flow policy representation
 *   L4 (Standards): IEC 62443-3-2 §4.3, IEC 62443-3-3 RE-1/RE-2
 */

#ifndef SECURITY_CONDUIT_H
#define SECURITY_CONDUIT_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "security_zone.h"

/* ──────────────────────────────────────────────
 * L1: Conduit type classification
 * ─────────────────────────────────────────────── */
typedef enum {
    CONDUIT_TYPE_NETWORK       = 0,  /**< Ethernet/IP network segment */
    CONDUIT_TYPE_SERIAL        = 1,  /**< RS-232/485 serial link */
    CONDUIT_TYPE_FIELDBUS      = 2,  /**< PROFIBUS, Foundation Fieldbus, Modbus */
    CONDUIT_TYPE_WIRELESS      = 3,  /**< WirelessHART, ISA100.11a */
    CONDUIT_TYPE_UNIDIRECTIONAL = 4, /**< Data diode (one-way) */
    CONDUIT_TYPE_VIRTUAL       = 5   /**< VPN tunnel, VLAN trunk */
} conduit_type_t;

extern const char* const conduit_type_names[];

/* ──────────────────────────────────────────────
 * L1: Protocol definition for conduit whitelisting
 * ─────────────────────────────────────────────── */
#define PROTO_NAME_MAX 32

typedef enum {
    PROTO_MODBUS_TCP  = 0,
    PROTO_MODBUS_RTU  = 1,
    PROTO_PROFINET    = 2,
    PROTO_ETHERCAT    = 3,
    PROTO_ETHERNET_IP = 4,
    PROTO_DNP3        = 5,
    PROTO_IEC_61850   = 6,
    PROTO_OPC_UA      = 7,
    PROTO_HART_IP     = 8,
    PROTO_MQTT        = 9,
    PROTO_HTTP        = 10,
    PROTO_SNMP        = 11,
    PROTO_NTP         = 12,
    PROTO_UNKNOWN     = 255
} protocol_id_t;

typedef struct {
    protocol_id_t protocol;
    char          name[PROTO_NAME_MAX];
    uint16_t      default_port;
    bool          is_encrypted;
    bool          is_authenticated;
} protocol_info_t;

/** Protocol database: standard ICS protocol information */
extern const protocol_info_t protocol_db[];
extern const size_t protocol_db_size;

/* ──────────────────────────────────────────────
 * L1: Traffic flow rule
 *
 * Defines allowed communication patterns within a conduit.
 * Supports both allow-list and deny-list semantics.
 * ─────────────────────────────────────────────── */
#define FLOW_RULE_DESC_MAX 128
#define FLOW_RULE_MAX_FILTERS 16

typedef enum {
    FLOW_ALLOW = 0,  /**< Whitelist: allow matching traffic */
    FLOW_DENY  = 1   /**< Blacklist: deny matching traffic */
} flow_rule_action_t;

typedef enum {
    FILTER_BY_PROTOCOL   = 0x01,  /**< Filter on protocol type */
    FILTER_BY_PORT       = 0x02,  /**< Filter on TCP/UDP port */
    FILTER_BY_SRC_ADDR   = 0x04,  /**< Filter on source address */
    FILTER_BY_DST_ADDR   = 0x08,  /**< Filter on destination address */
    FILTER_BY_RATE_LIMIT = 0x10,  /**< Rate limiting */
    FILTER_BY_PAYLOAD    = 0x20   /**< Deep packet inspection */
} flow_filter_type_t;

typedef struct {
    uint32_t            rule_id;
    flow_rule_action_t  action;
    uint8_t             filter_mask;      /**< Bitmask of active filters */
    protocol_id_t       protocol;
    uint16_t            port;
    uint32_t            src_addr_hint;    /**< Source zone/address reference */
    uint32_t            dst_addr_hint;    /**< Dest zone/address reference */
    uint32_t            rate_limit_bps;   /**< 0 = no limit */
    char                description[FLOW_RULE_DESC_MAX];
} flow_rule_t;

/* ──────────────────────────────────────────────
 * L1: Security Conduit
 *
 * A conduit connects exactly two zones (source and destination) and
 * enforces security policies on traffic between them.
 * ─────────────────────────────────────────────── */
#define CONDUIT_NAME_MAX 128
#define CONDUIT_MAX_RULES 64

typedef struct security_conduit {
    uint32_t            conduit_id;
    char                name[CONDUIT_NAME_MAX];
    conduit_type_t      type;
    uint32_t            zone_a_id;        /**< Source zone ID */
    uint32_t            zone_b_id;        /**< Destination zone ID */
    sl_vector_t         sl_required;      /**< Required SL for this conduit */
    flow_rule_t         rules[CONDUIT_MAX_RULES];
    uint32_t            rule_count;
    bool                is_unidirectional; /**< True for data diode */
    bool                a_to_b_allowed;   /**< Direction: A->B */
    bool                b_to_a_allowed;   /**< Direction: B->A */
    double              bandwidth_mbps;
    double              latency_ms;
    bool                is_encrypted;
    bool                is_authenticated;
    bool                is_monitored;      /**< IDS/IPS monitoring active */
} security_conduit_t;

/* ──────────────────────────────────────────────
 * L2: Conduit operations API
 * ─────────────────────────────────────────────── */

/**
 * @brief Create a new security conduit between two zones.
 *
 * @param name       Conduit display name
 * @param type       Physical conduit type
 * @param conduit_id Unique identifier
 * @param zone_a_id  First zone (source/destination depending on direction)
 * @param zone_b_id  Second zone
 * @return Allocated conduit, or NULL on failure.
 */
security_conduit_t* conduit_create(const char* name, conduit_type_t type,
                                   uint32_t conduit_id,
                                   uint32_t zone_a_id, uint32_t zone_b_id);

/** @brief Destroy a conduit and free memory. */
void conduit_destroy(security_conduit_t** conduit);

/**
 * @brief Set the required security level for the conduit.
 *
 * @param conduit Target conduit
 * @param fr      Foundational requirement
 * @param level   Required SL
 * @return 0 on success.
 */
int conduit_set_sl(security_conduit_t* conduit, foundational_requirement_t fr,
                   security_level_t level);

/**
 * @brief Add a traffic flow rule to the conduit.
 *
 * @param conduit Target conduit
 * @param rule    Flow rule (copied into conduit)
 * @return 0 on success, -1 if rule table is full.
 */
int conduit_add_flow_rule(security_conduit_t* conduit, const flow_rule_t* rule);

/**
 * @brief Remove a flow rule by rule_id.
 *
 * @param conduit Target conduit
 * @param rule_id Rule to remove
 * @return 0 on success, -1 if not found.
 */
int conduit_remove_flow_rule(security_conduit_t* conduit, uint32_t rule_id);

/**
 * @brief Check if a specific traffic flow is permitted by conduit rules.
 *
 * Evaluates all rules (in priority order) to determine if traffic
 * matching the given parameters is allowed.
 *
 * @param conduit  Conduit to check
 * @param protocol Protocol of the traffic
 * @param port     Destination port
 * @param from_a   True if direction is A->B, false if B->A
 * @return true if traffic is allowed, false if denied.
 */
bool conduit_check_traffic(const security_conduit_t* conduit, protocol_id_t protocol,
                           uint16_t port, bool from_a);

/**
 * @brief Set conduit directionality (data diode support).
 *
 * For unidirectional conduits, data flows only in one direction,
 * typically enforced by physical hardware (data diode).
 *
 * @param conduit    Target conduit
 * @param a_to_b     Allow A->B traffic
 * @param b_to_a     Allow B->A traffic
 * @return 0 on success.
 */
int conduit_set_direction(security_conduit_t* conduit, bool a_to_b, bool b_to_a);

/**
 * @brief Verify conduit compliance with required SL.
 *
 * Checks if the conduit's security measures meet the required SL
 * for each foundational requirement.
 *
 * @param conduit Conduit to verify
 * @return true if fully compliant.
 */
bool conduit_is_compliant(const security_conduit_t* conduit);

/**
 * @brief Compute conduit risk score based on configuration and SL.
 *
 * @param conduit Conduit to evaluate
 * @return Risk score in [0.0, 1.0].
 */
double conduit_risk_score(const security_conduit_t* conduit);

/**
 * @brief Describe conduit configuration in human-readable form.
 *
 * @param conduit Conduit to describe
 * @param buf     Output buffer
 * @param bufsz   Buffer size
 * @return Characters written.
 */
int conduit_describe(const security_conduit_t* conduit, char* buf, size_t bufsz);

/**
 * @brief Print conduit summary to stdout.
 */
void conduit_print_summary(const security_conduit_t* conduit);

/**
 * @brief Look up protocol information by protocol_id.
 *
 * @param proto Protocol identifier
 * @return Pointer to static protocol info, or NULL if not found.
 */
const protocol_info_t* conduit_protocol_lookup(protocol_id_t proto);

/**
 * @brief Determine if a protocol is typically used in ICS environments.
 *
 * @param proto Protocol identifier
 * @return true if the protocol is ICS-specific.
 */
bool conduit_protocol_is_ics(protocol_id_t proto);

#endif /* SECURITY_CONDUIT_H */
