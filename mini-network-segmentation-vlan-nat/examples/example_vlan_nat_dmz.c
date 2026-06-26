/**
 * @file example_vlan_nat_dmz.c
 * @brief End-to-end example: VLAN + NAT for DMZ configuration in ICS.
 *
 * Demonstrates a typical DMZ setup for an oil and gas SCADA system:
 *   - VLAN 20: DMZ segment (historian mirror, AV, patch server)
 *   - VLAN 30: Manufacturing (plant historian, engineering)
 *   - VLAN 50: Control (PLC/RTU polling)
 *   - NAT boundary between DMZ and enterprise
 *   - Policy rules allowing only specific DMZ access
 *
 * The DMZ serves as a buffer between the untrusted enterprise
 * network and the trusted control network. All data exchange
 * goes through the DMZ; no direct enterprise-to-control access.
 *
 * Reference: NIST SP 800-82 Section 5.2.3 (DMZ Architecture)
 * Reference: IEC 62443-3-3 SR 5.1 (Network Segmentation)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vlan_8021q.h"
#include "nat_translation.h"
#include "segmentation_policy.h"
#include "subnet_allocation.h"

int main(void)
{
    printf("=========================================\n");
    printf("  VLAN + NAT + DMZ for SCADA System\n");
    printf("=========================================\n\n");

    /* ── VLAN Setup ── */
    printf("--- VLAN Configuration ---\n");
    vlan_bridge_t* dmz_switch = vlan_bridge_create("DMZ-SW-01", 8192);

    /* DMZ VLAN */
    vlan_bridge_create_vlan(dmz_switch, 20, "DMZ-Segment", false);
    dmz_switch->vlans[0].ip_subnet = 0xAC101400; /* 172.20.0.0 */
    dmz_switch->vlans[0].subnet_mask = 0xFFFF0000;

    /* Manufacturing VLAN */
    vlan_bridge_create_vlan(dmz_switch, 30, "Manufacturing", false);

    /* Control VLAN */
    vlan_bridge_create_vlan(dmz_switch, 50, "Control-Network", false);

    /* Safety VLAN (fully isolated) */
    vlan_bridge_create_vlan(dmz_switch, 99, "Safety-SIS", true);

    /* Ports */
    vlan_bridge_add_port(dmz_switch, "Gi1/0/1", PORT_TYPE_TRUNK, 1);
    vlan_bridge_add_port(dmz_switch, "Gi1/0/2", PORT_TYPE_TRUNK, 1);
    vlan_bridge_add_port(dmz_switch, "Gi1/0/20", PORT_TYPE_ACCESS, 20);
    vlan_bridge_add_port(dmz_switch, "Gi1/0/30", PORT_TYPE_ACCESS, 30);
    vlan_bridge_add_port(dmz_switch, "Gi1/0/50", PORT_TYPE_ACCESS, 50);
    vlan_bridge_add_port(dmz_switch, "Gi1/0/99", PORT_TYPE_ACCESS, 99);

    /* Trunk all VLANs */
    uint16_t all_vlans[] = {20, 30, 50, 99};
    for (int i = 0; i < 4; i++) {
        vlan_port_add_tagged(dmz_switch, 0, all_vlans[i]);
        vlan_port_add_tagged(dmz_switch, 1, all_vlans[i]);
    }

    printf("VLANs configured: ");
    for (uint32_t i = 0; i < dmz_switch->vlan_count; i++) {
        printf("VLAN%u ", dmz_switch->vlans[i].vlan_id);
    }
    printf("\n\n");

    /* ── NAT Configuration ── */
    printf("--- NAT Gateway for DMZ ---\n");
    nat_gateway_t* dmz_nat = nat_gateway_create("DMZ-NAT-GW",
        NAT_MAP_APDM, NAT_FILTER_APDF);

    /* Pool for DMZ outbound PAT */
    nat_pool_add(dmz_nat, 0xAC101401, 20000, 50); /* 172.20.0.1:20000-20049 */

    /* Static DNAT: historian mirror in DMZ accessible from enterprise */
    nat_flow_key_t historian_internal;
    memset(&historian_internal, 0, sizeof(historian_internal));
    historian_internal.src_ip = 0xAC10140A; /* 172.20.0.10 */
    historian_internal.src_port = 443;
    historian_internal.dst_ip = 0x0A0A0005; /* Enterprise server */
    historian_internal.dst_port = 443;
    historian_internal.protocol = IP_PROTO_TCP;

    nat_binding_add_static(dmz_nat, &historian_internal, 0xC0A8010A, 443);

    /* Outbound PAT rule for manufacturing -> DMZ */
    nat_rule_t mfg_rule;
    memset(&mfg_rule, 0, sizeof(mfg_rule));
    mfg_rule.rule_id = 10;
    strcpy(mfg_rule.description, "Manufacturing outbound PAT");
    mfg_rule.nat_type = NAT_PAT;
    mfg_rule.direction = NAT_DIR_SNAT;
    mfg_rule.match_src_ip = 0x0A1E0000; /* 10.30.0.0/16 */
    mfg_rule.match_src_mask = 0xFFFF0000;
    mfg_rule.pool_index = 0;
    mfg_rule.enabled = true;
    nat_rule_add(dmz_nat, &mfg_rule);

    printf("Static DNAT: 192.168.1.10:443 -> 172.20.0.10:443 (Historian)\n");
    printf("PAT rule: Manufacturing/16 -> DMZ via pool\n\n");

    /* ── Policy Definition ── */
    printf("--- DMZ Access Policy ---\n");
    segmentation_policy_t* policy = policy_create("DMZ-POLICY", "1.0");

    /* Define segments */
    network_segment_t seg;
    memset(&seg, 0, sizeof(seg));

    seg.segment_id = 10; strcpy(seg.name, "Enterprise");
    seg.purdue_level = PURDUE_L4_BUSINESS;
    policy_add_segment(policy, &seg);

    seg.segment_id = 20; strcpy(seg.name, "DMZ");
    seg.purdue_level = PURDUE_L35_DMZ;
    seg.is_dmz = true;
    policy_add_segment(policy, &seg);

    seg.segment_id = 30; strcpy(seg.name, "Manufacturing");
    seg.purdue_level = PURDUE_L3_MANUFACTURING;
    policy_add_segment(policy, &seg);

    seg.segment_id = 50; strcpy(seg.name, "Control");
    seg.purdue_level = PURDUE_L1_CONTROL;
    policy_add_segment(policy, &seg);

    /* DMZ Access Rules */
    policy_rule_t rule;
    memset(&rule, 0, sizeof(rule));

    /* Enterprise can reach DMZ historian on HTTPS */
    rule.src_segment_id = 10; rule.dst_segment_id = 20;
    rule.protocol = IP_PROTO_TCP;
    rule.port_start = 443; rule.port_end = 443;
    rule.action = POLICY_ACTION_ALLOW;
    strcpy(rule.justification, "Enterprise access to DMZ historian mirror");
    policy_add_rule(policy, &rule);

    /* Manufacturing can send data to DMZ historian */
    rule.src_segment_id = 30; rule.dst_segment_id = 20;
    rule.protocol = IP_PROTO_TCP;
    rule.port_start = 1433; rule.port_end = 1433;
    rule.action = POLICY_ACTION_ALLOW;
    strcpy(rule.justification, "Historian data replication to DMZ");
    policy_add_rule(policy, &rule);

    /* Control -> Manufacturing (allowed for SCADA) */
    rule.src_segment_id = 50; rule.dst_segment_id = 30;
    rule.protocol = IP_PROTO_TCP;
    rule.port_start = 502; rule.port_end = 502;
    rule.action = POLICY_ACTION_ALLOW;
    rule.bidirectional = true;
    strcpy(rule.justification, "Modbus TCP for SCADA polling");
    policy_add_rule(policy, &rule);

    /* NO Enterprise -> Control rules - blocked by default! */

    printf("Rules defined: %u\n", policy->rule_count);
    printf("Enterprise->DMZ HTTPS: ALLOWED\n");
    printf("Enterprise->Control Modbus: DENIED (default deny)\n");

    int score = policy_security_score(policy);
    printf("Policy security score: %d/100\n\n", score);

    /* ── Verify DMZ Isolation ── */
    printf("--- DMZ Isolation Verification ---\n");

    /* Control zone should NOT be directly reachable from Enterprise */
    printf("Enterprise->Control reachable: %s\n",
           policy_is_reachable(policy, 10, 50) ? "YES [ISSUE!]" : "NO [OK]");

    /* DMZ should be reachable from both sides */
    printf("Enterprise->DMZ reachable: %s\n",
           policy_is_reachable(policy, 10, 20) ? "YES" : "NO");
    printf("Manufacturing->DMZ reachable: %s\n",
           policy_is_reachable(policy, 30, 20) ? "YES" : "NO");

    /* Safety check: DMZ should NOT be a bridge to control */
    printf("Enterprise->DMZ->Control: %s\n",
           policy_is_reachable(policy, 10, 50) ? "PATH EXISTS [ISSUE!]" : "NO PATH [OK]");

    printf("\n=== DMZ Configuration Complete ===\n");
    printf("The DMZ effectively isolates the control network from enterprise.\n");
    printf("All enterprise access to control data must go through the DMZ proxy.\n");

    /* Cleanup */
    policy_destroy(&policy);
    nat_gateway_destroy(&dmz_nat);
    vlan_bridge_destroy(&dmz_switch);

    return 0;
}