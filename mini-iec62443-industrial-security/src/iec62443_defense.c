/**
 * @file iec62443_defense.c
 * @brief Defense-in-Depth & Network Segmentation Implementation (L2/L6/L8)
 *
 * Implements:
 *   - Defense-in-Depth layer model and assessment
 *   - Firewall rule evaluation, shadow detection, default-deny verification
 *   - Industrial DMZ readiness assessment
 *   - Zero-Trust Architecture for OT: trust scoring and access evaluation
 *
 * Knowledge mapping:
 *   L2 - Defense-in-Depth rings, least privilege, network segmentation
 *   L6 - Firewall policy analysis, DMZ design verification
 *   L8 - Zero-trust micro-segmentation, dynamic trust scoring
 *   L7 - IACS firewall rule patterns, Purdue model zone policies
 */

#include <string.h>
#include <math.h>
#include <time.h>
#include "../include/iec62443_defense.h"

/* ──────────────────────────────────────────────
 * L2.1: Defense Layer Descriptors
 *
 * Seven layers of defense per IEC 62443 reference
 * architecture. Each layer has up to 4 typical
 * controls and a minimum SL.
 * ────────────────────────────────────────────── */

static const iec62443_defense_layer_desc_t defense_layers[] = {
    { IEC62443_LAYER_PHYSICAL, "Physical Security",
      { "Perimeter fencing", "Access-controlled doors", "CCTV surveillance",
        "Security guards" }, 4, IEC62443_SL1 },
    { IEC62443_LAYER_NETWORK_EDGE, "Network Edge",
      { "Next-gen firewall", "IPS/IDS", "DDoS protection",
        "VPN concentrator" }, 4, IEC62443_SL2 },
    { IEC62443_LAYER_NETWORK_CORE, "Network Core",
      { "VLAN segmentation", "NAC (802.1X)", "Port security",
        "NetFlow monitoring" }, 4, IEC62443_SL2 },
    { IEC62443_LAYER_HOST, "Host/Endpoint",
      { "Application whitelisting", "HIPS", "USB control",
        "Antivirus (if applicable)" }, 4, IEC62443_SL2 },
    { IEC62443_LAYER_APPLICATION, "Application",
      { "Code signing", "Input validation", "Least privilege execution",
        "Secure boot" }, 4, IEC62443_SL3 },
    { IEC62443_LAYER_DATA, "Data Protection",
      { "Encryption at rest", "Encryption in transit", "Data integrity checks",
        "Key management" }, 4, IEC62443_SL3 },
    { IEC62443_LAYER_PROCESS_SAFETY, "Process Safety",
      { "Safety PLC / SIS", "Hardwired interlocks", "Watchdog timers",
        "Independent safety layer" }, 4, IEC62443_SL4 }
};

const iec62443_defense_layer_desc_t* iec62443_defense_layer_get(iec62443_defense_layer_t dl)
{
    if (dl >= IEC62443_NUM_LAYERS) return NULL;
    return &defense_layers[dl];
}

/* ──────────────────────────────────────────────
 * L2.2: Defense-in-Depth Assessment
 *
 * Evaluates how many defense layers meet or exceed
 * the target SL. More layers = stronger defense.
 *
 * Returns: count of effective layers
 * ────────────────────────────────────────────── */

uint32_t iec62443_defense_assess(const iec62443_defense_layer_desc_t** layers,
                                  uint32_t num_layers, iec62443_sl_t target)
{
    if (layers == NULL) return 0;
    uint32_t effective = 0;
    for (uint32_t i = 0; i < num_layers; i++) {
        if (layers[i] != NULL && layers[i]->min_sl >= target) {
            effective++;
        }
    }
    return effective;
}

/* ──────────────────────────────────────────────
 * L6.1: Firewall Rule Set Management
 * ────────────────────────────────────────────── */

void iec62443_fw_ruleset_init(iec62443_fw_rule_set_t* rs)
{
    if (rs == NULL) return;
    memset(rs, 0, sizeof(*rs));
}

int iec62443_fw_add_rule(iec62443_fw_rule_set_t* rs, const iec62443_fw_rule_t* rule)
{
    if (rs == NULL || rule == NULL) return -1;
    if (rs->num_rules >= IEC62443_MAX_FW_RULES) return -1;
    rs->rules[rs->num_rules] = *rule;
    rs->num_rules++;
    return 0;
}

/* ──────────────────────────────────────────────
 * L6.2: Firewall Rule Evaluation (First Match Wins)
 *
 * Evaluates a packet against the ordered rule set.
 * Rules are sorted by priority (ascending = higher
 * priority). The first matching rule determines
 * the action (allow/deny).
 *
 * If no rule matches, the default is DENY.
 * ────────────────────────────────────────────── */

iec62443_fw_action_t iec62443_fw_evaluate(const iec62443_fw_rule_set_t* rs,
                                           iec62443_protocol_t proto,
                                           uint32_t src_zone, uint32_t dst_zone,
                                           uint16_t src_port, uint16_t dst_port)
{
    if (rs == NULL || rs->num_rules == 0) return IEC62443_FW_DENY;

    /* Find highest priority (lowest priority number) */
    uint32_t best_idx = 0;
    uint32_t best_priority = UINT32_MAX;

    for (uint32_t i = 0; i < rs->num_rules; i++) {
        if (!rs->rules[i].is_enabled) continue;

        /* Check protocol match (exact match or rule matches all) */
        if (rs->rules[i].protocol != proto && rs->rules[i].protocol != IEC62443_PROTO_NUM) {
            continue;
        }

        /* Check zone match */
        if (rs->rules[i].src_zone != src_zone && rs->rules[i].src_zone != 0xFFFFFFFF) {
            continue;
        }
        if (rs->rules[i].dst_zone != dst_zone && rs->rules[i].dst_zone != 0xFFFFFFFF) {
            continue;
        }

        /* Check port range match */
        if (src_port < rs->rules[i].src_port_start ||
            src_port > rs->rules[i].src_port_end) {
            continue;
        }
        if (dst_port < rs->rules[i].dst_port_start ||
            dst_port > rs->rules[i].dst_port_end) {
            continue;
        }

        /* First match wins (by priority) */
        if (rs->rules[i].priority < best_priority) {
            best_priority = rs->rules[i].priority;
            best_idx = i;
        }
    }

    if (best_priority == UINT32_MAX) return IEC62443_FW_DENY; /* Default deny */
    return rs->rules[best_idx].action;
}

/* ──────────────────────────────────────────────
 * L6.3: Shadowed Rule Detection
 *
 * A rule is "shadowed" when all packets it can
 * match are already matched by a higher-priority
 * rule. Shadowed rules are dead code and may
 * indicate configuration errors.
 *
 * Detection approach: For each pair (higher_priority,
 * lower_priority), check if higher completely
 * covers lower's match space.
 * ────────────────────────────────────────────── */

static int rule_covers(const iec62443_fw_rule_t* higher,
                       const iec62443_fw_rule_t* lower)
{
    if (!higher->is_enabled || !lower->is_enabled) return 0;
    if (higher == lower) return 0;

    /* Higher priority must be more general or equal in all dimensions */
    int proto_match = (higher->protocol == lower->protocol ||
                       higher->protocol == IEC62443_PROTO_NUM);
    int src_match = (higher->src_zone == lower->src_zone ||
                     higher->src_zone == 0xFFFFFFFF);
    int dst_match = (higher->dst_zone == lower->dst_zone ||
                     higher->dst_zone == 0xFFFFFFFF);
    int sport_match = (higher->src_port_start <= lower->src_port_start &&
                       higher->src_port_end >= lower->src_port_end);
    int dport_match = (higher->dst_port_start <= lower->dst_port_start &&
                       higher->dst_port_end >= lower->dst_port_end);

    return proto_match && src_match && dst_match && sport_match && dport_match;
}

uint32_t iec62443_fw_detect_shadowed(const iec62443_fw_rule_set_t* rs,
                                      uint32_t* shadowed_rule_ids,
                                      uint32_t max_ids)
{
    if (rs == NULL || shadowed_rule_ids == NULL) return 0;

    uint32_t count = 0;
    for (uint32_t i = 0; i < rs->num_rules && count < max_ids; i++) {
        if (!rs->rules[i].is_enabled) continue;
        for (uint32_t j = 0; j < rs->num_rules; j++) {
            if (i == j) continue;
            if (!rs->rules[j].is_enabled) continue;
            /* Check if rule j (higher priority) shadows rule i */
            if (rs->rules[j].priority < rs->rules[i].priority &&
                rule_covers(&rs->rules[j], &rs->rules[i]) &&
                rs->rules[j].action == rs->rules[i].action) {
                shadowed_rule_ids[count++] = rs->rules[i].rule_id;
                break; /* Only count once per rule */
            }
        }
    }
    return count;
}

/* ──────────────────────────────────────────────
 * L6.4: Default Deny Check
 *
 * Verifies that the lowest-priority (highest number)
 * rule implements a "deny all" policy. This is a
 * fundamental security best practice: explicitly
 * allow only what is needed, deny everything else.
 * ────────────────────────────────────────────── */

int iec62443_fw_has_default_deny(const iec62443_fw_rule_set_t* rs)
{
    if (rs == NULL || rs->num_rules == 0) return 0;

    /* Find the rule with highest priority number */
    uint32_t lowest_idx = 0;
    uint32_t highest_pri = 0;
    for (uint32_t i = 0; i < rs->num_rules; i++) {
        if (rs->rules[i].is_enabled && rs->rules[i].priority >= highest_pri) {
            highest_pri = rs->rules[i].priority;
            lowest_idx = i;
        }
    }

    const iec62443_fw_rule_t* last = &rs->rules[lowest_idx];
    return (last->action == IEC62443_FW_DENY &&
            last->protocol == IEC62443_PROTO_NUM &&
            last->src_zone == 0xFFFFFFFF &&
            last->dst_zone == 0xFFFFFFFF &&
            last->src_port_start == 0 &&
            last->src_port_end == 65535 &&
            last->dst_port_start == 0 &&
            last->dst_port_end == 65535) ? 1 : 0;
}

/* ──────────────────────────────────────────────
 * L6.5: Industrial DMZ Assessment
 *
 * Evaluates IDMZ readiness by checking whether
 * all required services are deployed, patched,
 * and configured with MFA.
 *
 * Score formula:
 *   score = (deployed_score + patch_score + mfa_score) / 3
 *
 * Each component contributes equally.
 * ────────────────────────────────────────────── */

double iec62443_idmz_assess(const iec62443_idmz_component_t* components,
                             uint32_t num_components)
{
    if (components == NULL || num_components == 0) return 0.0;

    double deployed_sum = 0.0, patch_sum = 0.0, mfa_sum = 0.0;
    double count = (double)num_components;

    for (uint32_t i = 0; i < num_components; i++) {
        if (components[i].is_deployed) deployed_sum += 1.0;
        if (components[i].is_patched)  patch_sum += 1.0;
        if (components[i].requires_mfa && components[i].is_deployed) {
            mfa_sum += 1.0;
        }
        /* If component doesn't require MFA, count it as satisfied */
        if (!components[i].requires_mfa) mfa_sum += 1.0;
    }

    return (deployed_sum + patch_sum + mfa_sum) / (3.0 * count);
}

/* ──────────────────────────────────────────────
 * L8.1: Zero-Trust Access Evaluation
 *
 * Implements zero-trust principles for OT:
 *
 * 1. Device trust score must be >= 50 (threshold)
 * 2. Destination must be in source's allowed peer list
 * 3. Protocol must be allowed
 * 4. Session must be recent (last_validated within max_age)
 *
 * All four conditions must pass for access to be granted.
 * This is the "never trust, always verify" paradigm
 * applied to industrial control networks.
 * ────────────────────────────────────────────── */

#define ZT_TRUST_THRESHOLD 50

int iec62443_zt_evaluate_access(const iec62443_zt_device_t* src,
                                 const iec62443_zt_device_t* dst,
                                 iec62443_protocol_t proto,
                                 time_t now,
                                 uint32_t max_session_age_sec)
{
    if (src == NULL || dst == NULL) return 0;

    /* Condition 1: Trust score */
    if (src->trust_score < ZT_TRUST_THRESHOLD) return 0;

    /* Condition 2: Peer authorization via bitmask */
    int peer_allowed = 0;
    uint32_t dst_chunk = dst->device_id / 32;
    uint32_t dst_bit = dst->device_id % 32;
    if (dst_chunk < 8) {
        if (src->allowed_peer_mask[dst_chunk] & (1u << dst_bit)) {
            peer_allowed = 1;
        }
    }
    if (!peer_allowed) return 0;

    /* Condition 3: Protocol allowed */
    if (!(src->allowed_protocols & (1u << (uint32_t)proto))) return 0;

    /* Condition 4: Session recency */
    if (max_session_age_sec > 0) {
        double age = difftime(now, src->last_validated);
        if (age > (double)max_session_age_sec) return 0;
    }

    return 1; /* All checks passed */
}

/* ──────────────────────────────────────────────
 * L8.2: Dynamic Trust Score Update
 *
 * Trust is a dynamic attribute that evolves:
 *   - Successful auth: +10 trust (capped at 100)
 *   - Policy violation: -30 trust (minimum 0)
 *   - Idle decay: -1 per hour since last validation
 *
 * This models the continuous authentication and
 * behavioral trust evaluation required for
 * zero-trust architectures.
 * ────────────────────────────────────────────── */

uint32_t iec62443_zt_update_trust(iec62443_zt_device_t* device,
                                   int auth_success,
                                   int policy_violation,
                                   time_t now)
{
    if (device == NULL) return 0;

    int32_t score = (int32_t)device->trust_score;

    /* Apply idle decay */
    double hours_idle = difftime(now, device->last_validated) / 3600.0;
    if (hours_idle > 0.0 && hours_idle < 8760.0) { /* Cap at 1 year */
        score -= (int32_t)hours_idle;
    }

    /* Apply auth result */
    if (auth_success) {
        score += 10;
    }

    /* Apply violation penalty */
    if (policy_violation) {
        score -= 30;
    }

    /* Clamp to [0, 100] */
    if (score < 0) score = 0;
    if (score > 100) score = 100;

    device->trust_score = (uint32_t)score;
    device->last_validated = now;

    return device->trust_score;
}