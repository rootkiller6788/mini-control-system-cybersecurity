/**
 * @file iec62443_defense.h
 * @brief IEC 62443 Defense-in-Depth & Network Segmentation — L2/L6/L8
 *
 * Implements the Defense-in-Depth (DiD) architecture for IACS
 * including network segmentation patterns, firewall rule modeling,
 * Industrial DMZ design, and zero-trust architecture concepts.
 *
 * Knowledge Mapping:
 *   L2 - Core Concepts: Defense-in-Depth, Network Segmentation
 *   L6 - Canonical Problems: Firewall rule analysis, IDMZ design
 *   L8 - Advanced: Zero-trust micro-segmentation for OT networks
 */

#ifndef IEC62443_DEFENSE_H
#define IEC62443_DEFENSE_H

#include "iec62443_defs.h"
#include <stdint.h>

/* ──────────────────────────────────────────────
 * 1. Defense Layer Model
 *
 * Each layer represents a ring in the defense-in-depth
 * architecture. Layers are nested, with inner layers
 * requiring higher assurance.
 * ────────────────────────────────────────────── */

typedef enum {
    IEC62443_LAYER_PHYSICAL       = 0, /**< Perimeter: fences, locks, guards */
    IEC62443_LAYER_NETWORK_EDGE   = 1, /**< Edge: firewalls, IPS, DMZ */
    IEC62443_LAYER_NETWORK_CORE   = 2, /**< Core: VLAN segmentation, NAC */
    IEC62443_LAYER_HOST           = 3, /**< Host: endpoint protection, HIPS */
    IEC62443_LAYER_APPLICATION    = 4, /**< App: whitelisting, code signing */
    IEC62443_LAYER_DATA           = 5, /**< Data: encryption, integrity checks */
    IEC62443_LAYER_PROCESS_SAFETY = 6, /**< Safety: SIS, interlock, watchdog */
    IEC62443_NUM_LAYERS           = 7
} iec62443_defense_layer_t;

typedef struct {
    iec62443_defense_layer_t layer;
    const char* name;
    const char* controls[4];   /**< Up to 4 typical controls at this layer */
    uint32_t num_controls;
    iec62443_sl_t min_sl;      /**< Minimum SL at this layer */
} iec62443_defense_layer_desc_t;

const iec62443_defense_layer_desc_t* iec62443_defense_layer_get(iec62443_defense_layer_t dl);

/**
 * @brief Assess defense-in-depth posture.
 *        Returns the number of effective layers that meet or exceed SL-T.
 */
uint32_t iec62443_defense_assess(const iec62443_defense_layer_desc_t** layers,
                                  uint32_t num_layers, iec62443_sl_t target);

/* ──────────────────────────────────────────────
 * 2. Firewall Rule Model
 *
 * Models firewall rules for IACS network segmentation.
 * Rule format inspired by iptables / pf but simplified
 * for IACS-specific analysis.
 * ────────────────────────────────────────────── */

typedef enum {
    IEC62443_FW_ALLOW = 0,
    IEC62443_FW_DENY  = 1
} iec62443_fw_action_t;

typedef enum {
    IEC62443_PROTO_TCP = 0,
    IEC62443_PROTO_UDP = 1,
    IEC62443_PROTO_ICMP = 2,
    IEC62443_PROTO_MODBUS = 3,
    IEC62443_PROTO_DNP3 = 4,
    IEC62443_PROTO_OPC_UA = 5,
    IEC62443_PROTO_PROFINET = 6,
    IEC62443_PROTO_ETHERCAT = 7,
    IEC62443_PROTO_HART_IP = 8,
    IEC62443_PROTO_NUM = 9
} iec62443_protocol_t;

typedef struct {
    uint32_t rule_id;
    iec62443_fw_action_t action;
    iec62443_protocol_t protocol;
    uint32_t src_zone;
    uint32_t dst_zone;
    uint16_t src_port_start;
    uint16_t src_port_end;
    uint16_t dst_port_start;
    uint16_t dst_port_end;
    int is_enabled;
    uint32_t priority;          /**< Lower number = higher priority */
    char comment[128];
} iec62443_fw_rule_t;

#define IEC62443_MAX_FW_RULES 256

typedef struct {
    iec62443_fw_rule_t rules[IEC62443_MAX_FW_RULES];
    uint32_t num_rules;
} iec62443_fw_rule_set_t;

void iec62443_fw_ruleset_init(iec62443_fw_rule_set_t* rs);
int iec62443_fw_add_rule(iec62443_fw_rule_set_t* rs, const iec62443_fw_rule_t* rule);

/**
 * @brief Evaluate a packet against the rule set.
 *        First match wins (ordered by priority).
 * @return action: IEC62443_FW_ALLOW or IEC62443_FW_DENY
 */
iec62443_fw_action_t iec62443_fw_evaluate(const iec62443_fw_rule_set_t* rs,
                                           iec62443_protocol_t proto,
                                           uint32_t src_zone, uint32_t dst_zone,
                                           uint16_t src_port, uint16_t dst_port);

/**
 * @brief Detect shadowed rules (rules that can never match because
 *        a higher-priority rule covers all their cases).
 * @return number of shadowed rules found
 */
uint32_t iec62443_fw_detect_shadowed(const iec62443_fw_rule_set_t* rs,
                                      uint32_t* shadowed_rule_ids,
                                      uint32_t max_ids);

/**
 * @brief Verify that a "default deny" policy is in place.
 *        The last rule (lowest priority) should deny all.
 * @return 1 if default deny exists, 0 otherwise
 */
int iec62443_fw_has_default_deny(const iec62443_fw_rule_set_t* rs);

/* ──────────────────────────────────────────────
 * 3. Industrial DMZ (IDMZ)
 *
 * Per IEC 62443-3-3 and NIST SP 800-82, the IDMZ sits
 * between the enterprise and control network. Key services:
 *   - Terminal server (controlled access to OT)
 *   - Patch management server
 *   - AV/malware update mirror
 *   - Historian mirror
 * ────────────────────────────────────────────── */

typedef enum {
    IEC62443_IDMZ_TERMINAL_SERVER   = 0,
    IEC62443_IDMZ_PATCH_MANAGEMENT  = 1,
    IEC62443_IDMZ_AV_MIRROR         = 2,
    IEC62443_IDMZ_HISTORIAN_MIRROR  = 3,
    IEC62443_IDMZ_REMOTE_ACCESS     = 4,
    IEC62443_IDMZ_DOMAIN_CONTROLLER = 5,
    IEC62443_IDMZ_NUM_SERVICES      = 6
} iec62443_idmz_service_t;

typedef struct {
    iec62443_idmz_service_t service;
    int is_deployed;
    int is_patched;
    int requires_mfa;
    iec62443_sl_t sl_required;
} iec62443_idmz_component_t;

/**
 * @brief Assess IDMZ readiness.
 *        Returns a compliance score [0, 1] where:
 *          1.0 = all services deployed, patched, with MFA
 *          0.0 = nothing deployed
 */
double iec62443_idmz_assess(const iec62443_idmz_component_t* components,
                             uint32_t num_components);

/* ──────────────────────────────────────────────
 * 4. Zero-Trust Architecture for OT — L8 Advanced
 *
 * Zero-trust principles applied to IACS:
 *   - Never trust, always verify
 *   - Least-privilege access per session
 *   - Micro-segmentation (per-device zoning)
 *   - Continuous monitoring and validation
 * ────────────────────────────────────────────── */

typedef struct {
    uint32_t device_id;
    uint32_t micro_zone_id;
    uint32_t allowed_peer_mask[8]; /**< Bitmask of allowed peer device IDs */
    uint32_t allowed_protocols;
    uint32_t trust_score;        /**< Dynamic trust score [0, 100] */
    int requires_continuous_auth;
    time_t last_validated;
} iec62443_zt_device_t;

/**
 * @brief Evaluate a zero-trust access request.
 *        Verifies: device trust score, peer authorization,
 *        protocol compliance, and session recency.
 *
 * @return 1 if access granted, 0 if denied
 */
int iec62443_zt_evaluate_access(const iec62443_zt_device_t* src,
                                 const iec62443_zt_device_t* dst,
                                 iec62443_protocol_t proto,
                                 time_t now,
                                 uint32_t max_session_age_sec);

/**
 * @brief Update device trust score based on observed behavior.
 *        Trust decays over time and is replenished by
 *        successful authentication and compliant behavior.
 */
uint32_t iec62443_zt_update_trust(iec62443_zt_device_t* device,
                                   int auth_success,
                                   int policy_violation,
                                   time_t now);

#endif /* IEC62443_DEFENSE_H */
