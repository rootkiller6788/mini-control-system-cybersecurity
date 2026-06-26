#include "dmz_topology.h"
#include <string.h>
#include <stdio.h>

void dmz_topology_init(dmz_topology_t *topo) {
    if (!topo) return;
    memset(topo, 0, sizeof(*topo));
    topo->architecture = DMZ_DUAL_TIER;
    topo->outer_firewall_strict = 1;
    topo->inner_firewall_strict = 1;
    topo->air_gapped = 0;

    /* Level 4 - Enterprise Zone */
    network_zone_t ent = {0};
    strncpy(ent.name, "Enterprise Network", MAX_ZONE_NAME - 1);
    ent.type = ZONE_ENTERPRISE;
    ent.purdue_level = PURDUE_LEVEL_4;
    ent.security_level = SECLEVEL_RESTRICTED;
    ent.subnet_count = 1;
    ent.subnets[0].network_addr = 0x0A000000u;
    ent.subnets[0].prefix_len = 8;
    strncpy(ent.subnets[0].description, "Corporate LAN", 47);
    ent.allows_internet = 1;
    ent.requires_dmz = 0;
    ent.zone_id = 1;
    dmz_topology_add_zone(topo, &ent);

    /* Level 3.5 - Industrial DMZ */
    network_zone_t dmz = {0};
    strncpy(dmz.name, "Industrial DMZ", MAX_ZONE_NAME - 1);
    dmz.type = ZONE_DMZ;
    dmz.purdue_level = PURDUE_LEVEL_3_5;
    dmz.security_level = SECLEVEL_SECRET;
    dmz.subnet_count = 1;
    dmz.subnets[0].network_addr = 0xAC100000u;
    dmz.subnets[0].prefix_len = 12;
    strncpy(dmz.subnets[0].description, "DMZ Services Network", 47);
    dmz.allows_internet = 0;
    dmz.requires_dmz = 0;
    dmz.zone_id = 2;
    dmz_topology_add_zone(topo, &dmz);

    /* Level 3 - Manufacturing */
    network_zone_t mfg = {0};
    strncpy(mfg.name, "Manufacturing Operations", MAX_ZONE_NAME - 1);
    mfg.type = ZONE_MANUFACTURING;
    mfg.purdue_level = PURDUE_LEVEL_3;
    mfg.security_level = SECLEVEL_CONFIDENTIAL;
    mfg.subnet_count = 1;
    mfg.subnets[0].network_addr = 0xC0A80000u;
    mfg.subnets[0].prefix_len = 16;
    strncpy(mfg.subnets[0].description, "MES/Historian Network", 47);
    mfg.allows_internet = 0;
    mfg.requires_dmz = 1;
    mfg.zone_id = 3;
    dmz_topology_add_zone(topo, &mfg);

    /* Level 2 - Supervisory */
    network_zone_t sup = {0};
    strncpy(sup.name, "Supervisory Control (SCADA)", MAX_ZONE_NAME - 1);
    sup.type = ZONE_SUPERVISORY;
    sup.purdue_level = PURDUE_LEVEL_2;
    sup.security_level = SECLEVEL_SECRET;
    sup.subnet_count = 1;
    sup.subnets[0].network_addr = 0xC0A80100u;
    sup.subnets[0].prefix_len = 24;
    strncpy(sup.subnets[0].description, "SCADA/HMI Network", 47);
    sup.allows_internet = 0;
    sup.requires_dmz = 1;
    sup.zone_id = 4;
    dmz_topology_add_zone(topo, &sup);

    /* Level 1 - Basic Control */
    network_zone_t ctrl = {0};
    strncpy(ctrl.name, "Basic Control (PLC/RTU)", MAX_ZONE_NAME - 1);
    ctrl.type = ZONE_CONTROL;
    ctrl.purdue_level = PURDUE_LEVEL_1;
    ctrl.security_level = SECLEVEL_CRITICAL;
    ctrl.subnet_count = 1;
    ctrl.subnets[0].network_addr = 0xC0A80200u;
    ctrl.subnets[0].prefix_len = 24;
    strncpy(ctrl.subnets[0].description, "PLC Backplane Network", 47);
    ctrl.allows_internet = 0;
    ctrl.requires_dmz = 1;
    ctrl.zone_id = 5;
    dmz_topology_add_zone(topo, &ctrl);

    /* Level 0 - Field I/O */
    network_zone_t fld = {0};
    strncpy(fld.name, "Field I/O Devices", MAX_ZONE_NAME - 1);
    fld.type = ZONE_FIELD;
    fld.purdue_level = PURDUE_LEVEL_0;
    fld.security_level = SECLEVEL_CRITICAL;
    fld.subnet_count = 1;
    fld.subnets[0].network_addr = 0xC0A80300u;
    fld.subnets[0].prefix_len = 24;
    strncpy(fld.subnets[0].description, "Fieldbus/Sensor Network", 47);
    fld.allows_internet = 0;
    fld.requires_dmz = 1;
    fld.zone_id = 6;
    dmz_topology_add_zone(topo, &fld);

    /* Connectivity Rules */
    zone_connectivity_rule_t r01;
    memset(&r01, 0, sizeof(r01));
    r01.from_zone = ZONE_FIELD;
    r01.to_zone = ZONE_CONTROL;
    r01.default_action = TRAFFIC_ALLOW;
    r01.max_ports_allowed = 32;
    r01.require_encryption = 0;
    r01.require_authentication = 0;
    r01.rationale = "Field I/O to PLC is real-time traffic; physical security provides compensating control";
    dmz_topology_add_rule(topo, &r01);

    zone_connectivity_rule_t r12;
    memset(&r12, 0, sizeof(r12));
    r12.from_zone = ZONE_CONTROL;
    r12.to_zone = ZONE_SUPERVISORY;
    r12.default_action = TRAFFIC_INSPECT;
    r12.max_ports_allowed = 64;
    r12.require_encryption = 0;
    r12.require_authentication = 1;
    r12.rationale = "SCADA write commands must be inspected";
    dmz_topology_add_rule(topo, &r12);

    zone_connectivity_rule_t r23;
    memset(&r23, 0, sizeof(r23));
    r23.from_zone = ZONE_SUPERVISORY;
    r23.to_zone = ZONE_MANUFACTURING;
    r23.default_action = TRAFFIC_ALLOW;
    r23.max_ports_allowed = 16;
    r23.require_encryption = 1;
    r23.require_authentication = 1;
    r23.rationale = "Process data to MES must be encrypted";
    dmz_topology_add_rule(topo, &r23);

    zone_connectivity_rule_t r3dmz;
    memset(&r3dmz, 0, sizeof(r3dmz));
    r3dmz.from_zone = ZONE_MANUFACTURING;
    r3dmz.to_zone = ZONE_DMZ;
    r3dmz.default_action = TRAFFIC_INSPECT;
    r3dmz.max_ports_allowed = 8;
    r3dmz.require_encryption = 1;
    r3dmz.require_authentication = 1;
    r3dmz.rationale = "DMZ access requires DPI and encryption";
    dmz_topology_add_rule(topo, &r3dmz);

    zone_connectivity_rule_t rdmz4;
    memset(&rdmz4, 0, sizeof(rdmz4));
    rdmz4.from_zone = ZONE_DMZ;
    rdmz4.to_zone = ZONE_ENTERPRISE;
    rdmz4.default_action = TRAFFIC_INSPECT;
    rdmz4.max_ports_allowed = 4;
    rdmz4.require_encryption = 1;
    rdmz4.require_authentication = 1;
    rdmz4.rationale = "Enterprise-DMZ boundary is primary attack surface";
    dmz_topology_add_rule(topo, &rdmz4);

    zone_connectivity_rule_t r45;
    memset(&r45, 0, sizeof(r45));
    r45.from_zone = ZONE_ENTERPRISE;
    r45.to_zone = ZONE_EXTERNAL;
    r45.default_action = TRAFFIC_ALLOW;
    r45.max_ports_allowed = 65535;
    r45.require_encryption = 0;
    r45.require_authentication = 0;
    r45.rationale = "Standard enterprise internet access";
    dmz_topology_add_rule(topo, &r45);

    /* DMZ Services */
    dmz_service_t jump = {0};
    jump.type = DMZ_SERVICE_JUMP_SERVER;
    strncpy(jump.hostname, "bastion-01.dmz.local", 63);
    jump.ip_address = 0xC0100A05u;
    jump.listen_port = 22;
    jump.requires_mfa = 1;
    jump.allows_direct_control = 0;
    jump.log_all_sessions = 1;
    dmz_topology_add_service(topo, &jump);

    dmz_service_t vpn = {0};
    vpn.type = DMZ_SERVICE_VPN_TERMINATION;
    strncpy(vpn.hostname, "vpn-gw.dmz.local", 63);
    vpn.ip_address = 0xC0100A01u;
    vpn.listen_port = 443;
    vpn.requires_mfa = 1;
    vpn.allows_direct_control = 0;
    vpn.log_all_sessions = 1;
    dmz_topology_add_service(topo, &vpn);

    dmz_service_t av = {0};
    av.type = DMZ_SERVICE_AV_SERVER;
    strncpy(av.hostname, "av-update.dmz.local", 63);
    av.ip_address = 0xC0100A0Au;
    av.listen_port = 80;
    av.requires_mfa = 0;
    av.allows_direct_control = 0;
    av.log_all_sessions = 0;
    dmz_topology_add_service(topo, &av);

    dmz_service_t hist = {0};
    hist.type = DMZ_SERVICE_HISTORIAN_REPLICA;
    strncpy(hist.hostname, "historian-replica.dmz.local", 63);
    hist.ip_address = 0xC0100A14u;
    hist.listen_port = 5450;
    hist.requires_mfa = 0;
    hist.allows_direct_control = 0;
    hist.log_all_sessions = 0;
    dmz_topology_add_service(topo, &hist);
}
int dmz_topology_add_zone(dmz_topology_t *topo, const network_zone_t *zone) {
    if (!topo || !zone) return -1;
    if (topo->zone_count >= DMZ_MAX_ZONES) return -1;
    for (int i = 0; i < topo->zone_count; i++) {
        if (topo->zones[i].zone_id == zone->zone_id) return -2;
    }
    topo->zones[topo->zone_count] = *zone;
    topo->zone_count++;
    return 0;
}

int dmz_topology_add_service(dmz_topology_t *topo, const dmz_service_t *svc) {
    if (!topo || !svc) return -1;
    if (topo->service_count >= DMZ_MAX_SERVICES) return -1;
    topo->dmz_services[topo->service_count] = *svc;
    topo->service_count++;
    return 0;
}

int dmz_topology_add_rule(dmz_topology_t *topo,
                          const zone_connectivity_rule_t *rule) {
    if (!topo || !rule) return -1;
    if (topo->rule_count >= DMZ_MAX_RULES) return -1;
    topo->connectivity_rules[topo->rule_count] = *rule;
    topo->rule_count++;
    return 0;
}

/* Zone classification helpers */
static int is_control_zone(zone_type_t t) {
    return (t == ZONE_CONTROL || t == ZONE_FIELD || t == ZONE_SUPERVISORY);
}

static int is_enterprise_zone(zone_type_t t) {
    return (t == ZONE_ENTERPRISE || t == ZONE_EXTERNAL);
}

static int is_dmz_zone(zone_type_t t) {
    return (t == ZONE_DMZ);
}

/*
 * IEC 62443-3-3 Compliance Validation
 *
 * C1: DMZ BYPASS — Control zones (Level 0-2) must never connect
 *     directly to Enterprise zones (Level 4-5) without traversing DMZ.
 *     IEC 62443-3-3 SR 1.1 Network Segmentation.
 *
 * C2: MFA & AUDIT — DMZ services with direct control access must
 *     require MFA and log all sessions. IEC 62443-3-3 SR 1.2, SR 2.8.
 *
 * C3: AIR GAP — If t->air_gapped, no zone may allow internet access.
 *
 * C4: ENCRYPTION — All trust-boundary-crossing traffic must require
 *     encryption. IEC 62443-3-3 SR 1.13.
 *
 * C5: CRITICAL ISOLATION — SECLEVEL_CRITICAL zones must never allow
 *     internet access.
 */
int dmz_topology_validate_iec62443(const dmz_topology_t *topo,
                                   char *violations, size_t bufsize) {
    int count = 0;
    int pos = 0;
    if (!topo || !violations || bufsize == 0) return -1;
    violations[0] = '\0';

    /* C1: DMZ BYPASS detection */
    for (int i = 0; i < topo->rule_count; i++) {
        const zone_connectivity_rule_t *r = &topo->connectivity_rules[i];
        if (r->from_zone == r->to_zone) continue;

        if (is_control_zone(r->from_zone) && is_enterprise_zone(r->to_zone)) {
            if (r->default_action == TRAFFIC_DENY) continue;

            int has_ctrl_to_dmz = 0, has_dmz_to_ent = 0;
            for (int j = 0; j < topo->rule_count; j++) {
                const zone_connectivity_rule_t *r2 = &topo->connectivity_rules[j];
                if (r2->from_zone == r->from_zone && is_dmz_zone(r2->to_zone)
                    && r2->default_action != TRAFFIC_DENY)
                    has_ctrl_to_dmz = 1;
                if (is_dmz_zone(r2->from_zone) && r2->to_zone == r->to_zone
                    && r2->default_action != TRAFFIC_DENY)
                    has_dmz_to_ent = 1;
            }

            if (!has_ctrl_to_dmz || !has_dmz_to_ent) {
                count++;
                if (pos < (int)bufsize - 140) {
                    pos += snprintf(violations + pos, bufsize - pos,
                        "VIOLATION[%d]: DMZ BYPASS - Zone 0x%02x connects "
                        "directly to zone 0x%02x without traversing DMZ. "
                        "IEC 62443-3-3 SR 1.1 requires network segmentation "
                        "with DMZ isolation between control (Level 0-2) and "
                        "enterprise (Level 4-5) networks.\n",
                        count, r->from_zone, r->to_zone);
                }
            }
        }
    }

    /* C2: MFA & session logging for direct-control DMZ services */
    for (int i = 0; i < topo->service_count; i++) {
        const dmz_service_t *svc = &topo->dmz_services[i];
        if (svc->allows_direct_control) {
            if (!svc->requires_mfa) {
                count++;
                if (pos < (int)bufsize - 140) {
                    pos += snprintf(violations + pos, bufsize - pos,
                        "VIOLATION[%d]: DMZ service '%s' (port %u) allows "
                        "direct control without MFA. IEC 62443-3-3 SR 1.2 "
                        "requires multi-factor authentication for privileged "
                        "access to IACS.\n",
                        count, svc->hostname, svc->listen_port);
                }
            }
            if (!svc->log_all_sessions) {
                count++;
                if (pos < (int)bufsize - 140) {
                    pos += snprintf(violations + pos, bufsize - pos,
                        "VIOLATION[%d]: DMZ service '%s' allows direct "
                        "control without session logging. IEC 62443-3-3 "
                        "SR 2.8 requires auditable events for all control "
                        "actions affecting safety or availability.\n",
                        count, svc->hostname);
                }
            }
        }
    }

    /* C3: Air-gap consistency check */
    if (topo->air_gapped) {
        for (int i = 0; i < topo->zone_count; i++) {
            if (topo->zones[i].allows_internet) {
                count++;
                if (pos < (int)bufsize - 140) {
                    pos += snprintf(violations + pos, bufsize - pos,
                        "VIOLATION[%d]: Zone '%s' (id=%u) allows internet "
                        "access but topology is declared air-gapped. "
                        "Air-gapped systems require zero connectivity "
                        "to untrusted networks.\n",
                        count, topo->zones[i].name,
                        topo->zones[i].zone_id);
                }
            }
        }
    }

    /* C4: Encryption across trust boundaries */
    for (int i = 0; i < topo->rule_count; i++) {
        const zone_connectivity_rule_t *r = &topo->connectivity_rules[i];
        if (r->default_action == TRAFFIC_DENY) continue;

        int crosses_boundary = 0;
        if ((is_control_zone(r->from_zone) && is_enterprise_zone(r->to_zone)) ||
            (is_enterprise_zone(r->from_zone) && is_control_zone(r->to_zone)))
            crosses_boundary = 1;
        if ((r->from_zone == ZONE_DMZ && r->to_zone == ZONE_EXTERNAL) ||
            (r->to_zone == ZONE_DMZ && r->from_zone == ZONE_EXTERNAL))
            crosses_boundary = 1;

        if (crosses_boundary) {
            if (!r->require_encryption) {
                count++;
                if (pos < (int)bufsize - 140)
                    pos += snprintf(violations + pos, bufsize - pos,
                        "VIOLATION[%d]: Traffic 0x%02x<->0x%02x crosses "
                        "trust boundary without encryption. "
                        "IEC 62443-3-3 SR 1.13.\n",
                        count, r->from_zone, r->to_zone);
            }
            if (!r->require_authentication) {
                count++;
                if (pos < (int)bufsize - 140)
                    pos += snprintf(violations + pos, bufsize - pos,
                        "VIOLATION[%d]: Traffic 0x%02x<->0x%02x crosses "
                        "trust boundary without authentication. "
                        "IEC 62443-3-3 SR 1.13.\n",
                        count, r->from_zone, r->to_zone);
            }
        }
    }

    /* C5: SECLEVEL_CRITICAL zone internet isolation */
    for (int i = 0; i < topo->zone_count; i++) {
        if (topo->zones[i].security_level == SECLEVEL_CRITICAL &&
            topo->zones[i].allows_internet) {
            count++;
            if (pos < (int)bufsize - 140)
                pos += snprintf(violations + pos, bufsize - pos,
                    "VIOLATION[%d]: Zone '%s' at SECLEVEL_CRITICAL "
                    "allows internet access. Critical safety systems must "
                    "be isolated.\n",
                    count, topo->zones[i].name);
        }
    }

    return count;
}

/*
 * BFS-based security distance computation.
 * Distance = minimum number of firewall/gateway hops between zones.
 * Returns -1 if no path exists (effective air gap).
 */
int dmz_topology_security_distance(const dmz_topology_t *topo,
                                   zone_type_t src, zone_type_t dst) {
    if (!topo) return -1;
    if (src == dst) return 0;

    typedef struct { zone_type_t zone; int distance; } bfs_entry_t;
    bfs_entry_t queue[16];
    int front = 0, back = 0;
    int visited_mask = 0;

    queue[back].zone = src;
    queue[back].distance = 0;
    back++;
    visited_mask |= (int)src;

    while (front < back) {
        zone_type_t cur = queue[front].zone;
        int cur_dist = queue[front].distance;
        front++;

        for (int i = 0; i < topo->rule_count; i++) {
            const zone_connectivity_rule_t *r = &topo->connectivity_rules[i];
            if (r->default_action == TRAFFIC_DENY) continue;

            if (r->from_zone == cur && !(visited_mask & (int)r->to_zone)) {
                if (r->to_zone == dst) return cur_dist + 1;
                visited_mask |= (int)r->to_zone;
                if (back < 16) {
                    queue[back].zone = r->to_zone;
                    queue[back].distance = cur_dist + 1;
                    back++;
                }
            }
            if (r->to_zone == cur && !(visited_mask & (int)r->from_zone)) {
                if (r->from_zone == dst) return cur_dist + 1;
                visited_mask |= (int)r->from_zone;
                if (back < 16) {
                    queue[back].zone = r->from_zone;
                    queue[back].distance = cur_dist + 1;
                    back++;
                }
            }
        }
    }
    return -1;
}

/*
 * Longest Prefix Match (LPM) IP-to-zone lookup.
 *
 * Iterates all zone subnets; first matching prefix wins.
 * Complexity: O(Z * S) where Z=zones, S=avg subnets per zone.
 */
zone_type_t dmz_topology_lookup_zone(const dmz_topology_t *topo,
                                     uint32_t ip_addr) {
    if (!topo) return 0;
    int best_prefix = -1;
    zone_type_t best_zone = 0;
    for (int i = 0; i < topo->zone_count; i++) {
        for (int j = 0; j < topo->zones[i].subnet_count; j++) {
            uint8_t prefix = topo->zones[i].subnets[j].prefix_len;
            uint32_t mask;
            if (prefix == 0) mask = 0;
            else if (prefix >= 32) mask = 0xFFFFFFFFu;
            else mask = ~((1u << (32 - prefix)) - 1u);
            if ((ip_addr & mask) ==
                (topo->zones[i].subnets[j].network_addr & mask)) {
                if ((int)prefix > best_prefix) {
                    best_prefix = (int)prefix;
                    best_zone = topo->zones[i].type;
                }
            }
        }
    }
    return best_zone;
}

/* Pack non-DENY rules into uint64_t compact representation */
int dmz_topology_generate_rules(const dmz_topology_t *topo,
                                void *rule_array, int max_rules) {
    if (!topo || !rule_array) return 0;
    uint64_t *rules = (uint64_t *)rule_array;
    int count = 0;

    for (int i = 0; i < topo->rule_count && count < max_rules; i++) {
        const zone_connectivity_rule_t *r = &topo->connectivity_rules[i];
        if (r->default_action == TRAFFIC_DENY) continue;

        uint64_t packed = 0;
        packed |= ((uint64_t)(r->from_zone)       & 0xFF) << 56;
        packed |= ((uint64_t)(r->to_zone)         & 0xFF) << 48;
        packed |= ((uint64_t)(0)                   & 0xFF) << 40;
        packed |= ((uint64_t)(r->max_ports_allowed)& 0xFFFF) << 16;
        packed |= ((uint64_t)(r->default_action)   & 0xFF) << 8;
        packed |= ((uint64_t)(r->require_encryption ? 1 : 0) |
                   ((uint64_t)(r->require_authentication ? 1 : 0) << 1));
        rules[count] = packed;
        count++;
    }
    return count;
}

/* Check if traffic between two zones is permitted */
traffic_action_t dmz_topology_check_traffic(const dmz_topology_t *topo,
                                            zone_type_t src_zone,
                                            zone_type_t dst_zone,
                                            uint8_t protocol,
                                            uint16_t port) {
    if (!topo) return TRAFFIC_DENY;
    (void)protocol;
    (void)port;

    for (int i = 0; i < topo->rule_count; i++) {
        const zone_connectivity_rule_t *r = &topo->connectivity_rules[i];
        if (r->from_zone == src_zone && r->to_zone == dst_zone) {
            return r->default_action;
        }
        /* Stateful: response traffic implicitly allowed */
        if (r->from_zone == dst_zone && r->to_zone == src_zone) {
            if (r->default_action == TRAFFIC_ALLOW ||
                r->default_action == TRAFFIC_INSPECT) {
                return TRAFFIC_ALLOW;
            }
        }
    }
    return TRAFFIC_DENY;
}