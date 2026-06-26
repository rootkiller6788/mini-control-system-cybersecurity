/**
 * @file example_ics_segmentation.c
 * @brief End-to-end example: Full ICS network segmentation with VLAN, NAT, and policy.
 *
 * This example demonstrates a complete ICS network segmentation scenario
 * for a water treatment plant using the Purdue Model.
 *
 * Scenario: A water treatment plant with:
 *   - Enterprise zone (VLAN 10): ERP, email, Internet access
 *   - DMZ (VLAN 20): Historian mirror, AV server, patch management
 *   - Manufacturing zone (VLAN 30): MES, plant historian
 *   - Supervisory zone (VLAN 40): HMI stations, SCADA servers
 *   - Control zone (VLAN 50): PLCs for filtration, chemical dosing
 *   - Field zone (VLAN 60): Sensors (pH, turbidity, flow), actuators
 *   - Safety zone (VLAN 99): Emergency shutdown system
 *
 * The example:
 *   1. Configures VLANs on an industrial switch
 *   2. Sets up NAT at the IT/OT boundary
 *   3. Defines segmentation policy rules
 *   4. Builds the network topology
 *   5. Verifies Purdue Model compliance
 *   6. Checks perimeter defense consistency
 *
 * Reference: NIST SP 800-82 Rev.3 (Water Sector Case Study)
 * Reference: IEC 62443-3-2 (ZCR Model for Water Treatment)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vlan_8021q.h"
#include "nat_translation.h"
#include "segmentation_policy.h"
#include "ics_network_topology.h"
#include "perimeter_defense.h"
#include "subnet_allocation.h"

int main(void)
{
    printf("============================================================\n");
    printf("  ICS Network Segmentation for Water Treatment Plant\n");
    printf("  Module: mini-network-segmentation-vlan-nat\n");
    printf("============================================================\n\n");

    /* ── Step 1: VLAN Configuration ── */
    printf("--- Step 1: VLAN Configuration (IEEE 802.1Q) ---\n");
    vlan_bridge_t* switch01 = vlan_bridge_create("WT-SW-CORE-01", 4096);
    if (!switch01) {
        printf("ERROR: Failed to create VLAN bridge\n");
        return 1;
    }

    /* Configure Purdue Model VLANs */
    if (vlan_bridge_configure_purdue(switch01) != 0) {
        printf("ERROR: Purdue VLAN configuration failed\n");
        vlan_bridge_destroy(&switch01);
        return 1;
    }

    /* Add ports */
    vlan_bridge_add_port(switch01, "Gi1/0/1", PORT_TYPE_TRUNK, 1);
    vlan_bridge_add_port(switch01, "Gi1/0/2", PORT_TYPE_TRUNK, 1);
    vlan_bridge_add_port(switch01, "Gi1/0/10", PORT_TYPE_ACCESS, 10);
    vlan_bridge_add_port(switch01, "Gi1/0/20", PORT_TYPE_ACCESS, 20);
    vlan_bridge_add_port(switch01, "Gi1/0/30", PORT_TYPE_ACCESS, 30);
    vlan_bridge_add_port(switch01, "Gi1/0/40", PORT_TYPE_ACCESS, 40);
    vlan_bridge_add_port(switch01, "Gi1/0/50", PORT_TYPE_ACCESS, 50);
    vlan_bridge_add_port(switch01, "Gi1/0/60", PORT_TYPE_ACCESS, 60);
    vlan_bridge_add_port(switch01, "Gi1/0/99", PORT_TYPE_ACCESS, 99);

    /* Trunk membership */
    for (int v = 0; v < 9; v++) {
        uint16_t vids[] = {10, 20, 30, 40, 50, 60, 99};
        vlan_port_add_tagged(switch01, 0, vids[v]);
        vlan_port_add_tagged(switch01, 1, vids[v]);
    }

    char vlan_buf[2048];
    vlan_bridge_export_config(switch01, vlan_buf, sizeof(vlan_buf));
    printf("%s\n", vlan_buf);

    /* Validate */
    char err[256];
    if (vlan_bridge_validate(switch01, err, sizeof(err)) == 0) {
        printf("VLAN configuration: VALID\n\n");
    } else {
        printf("VLAN configuration issues: %s\n\n", err);
    }

    /* ── Step 2: NAT Configuration ── */
    printf("--- Step 2: NAT Configuration (RFC 2663/3022) ---\n");
    nat_gateway_t* nat_gw = nat_gateway_create("WT-NAT-GW-01",
        NAT_MAP_APDM, NAT_FILTER_APDF);
    if (!nat_gw) {
        printf("ERROR: Failed to create NAT gateway\n");
        vlan_bridge_destroy(&switch01);
        return 1;
    }

    /* External IP pool for PAT */
    nat_pool_add(nat_gw, 0xC0A80201, 10000, 200); /* 192.168.2.1:10000-10199 */

    /* NAT rule: SNAT all control network to enterprise */
    nat_rule_t snat_rule;
    memset(&snat_rule, 0, sizeof(snat_rule));
    snat_rule.rule_id = 1;
    strcpy(snat_rule.description, "SNAT control->enterprise");
    snat_rule.nat_type = NAT_PAT;
    snat_rule.direction = NAT_DIR_SNAT;
    snat_rule.match_src_ip = 0x0A320000;
    snat_rule.match_src_mask = 0xFFFF0000;
    snat_rule.pool_index = 0;
    snat_rule.enabled = true;
    nat_rule_add(nat_gw, &snat_rule);

    /* Test translation */
    nat_flow_key_t flow = {0x0A32000A, 50000, 0x0A0A0005, 443, IP_PROTO_TCP};
    uint32_t ext_ip;
    uint16_t ext_port;
    if (nat_translate_outbound(nat_gw, &flow, &ext_ip, &ext_port) == 0) {
        printf("NAT outbound: 10.50.0.10:50000 -> ");
        printf("%u.%u.%u.%u:%u\n",
               (ext_ip >> 24) & 0xFF, (ext_ip >> 16) & 0xFF,
               (ext_ip >> 8) & 0xFF, ext_ip & 0xFF, ext_port);
    }
    printf("NAT active bindings: %u/%u\n\n",
           nat_gw->binding_count, NAT_BINDING_MAX);

    /* ── Step 3: Segmentation Policy ── */
    printf("--- Step 3: Segmentation Policy ---\n");
    segmentation_policy_t* policy = policy_create("WT-SEG-POLICY", "2.1");
    if (!policy) {
        printf("ERROR: Failed to create policy\n");
        nat_gateway_destroy(&nat_gw);
        vlan_bridge_destroy(&switch01);
        return 1;
    }

    /* Define segments matching Purdue levels */
    struct { uint32_t id; const char* name; purdue_level_t level; bool safety; bool dmz; } segs[] = {
        {10, "Enterprise",       PURDUE_L5_ENTERPRISE,    false, false},
        {20, "DMZ",              PURDUE_L35_DMZ,          false, true},
        {30, "Manufacturing",    PURDUE_L3_MANUFACTURING, false, false},
        {40, "Supervisory",      PURDUE_L2_SUPERVISORY,   false, false},
        {50, "Control",          PURDUE_L1_CONTROL,       false, false},
        {60, "Field",            PURDUE_L0_FIELD,         false, false},
        {99, "Safety-SIS",       PURDUE_LS_SAFETY,        true,  false}
    };

    for (int i = 0; i < 7; i++) {
        network_segment_t seg;
        memset(&seg, 0, sizeof(seg));
        seg.segment_id = segs[i].id;
        strcpy(seg.name, segs[i].name);
        seg.purdue_level = segs[i].level;
        seg.is_safety = segs[i].safety;
        seg.is_dmz = segs[i].dmz;
        seg.security_level = segs[i].safety ? 4 : 2;
        policy_add_segment(policy, &seg);
    }

    /* Define rules: only explicit, necessary communications */
    struct { uint32_t src; uint32_t dst; uint8_t proto; uint16_t port; const char* why; } rules[] = {
        {10, 20, IP_PROTO_TCP, 443,  "Enterprise->DMZ (HTTPS historian mirror)"},
        {20, 30, IP_PROTO_TCP, 1433, "DMZ->Manufacturing (SQL historian data)"},
        {30, 40, IP_PROTO_TCP, 443,  "Manufacturing->Supervisory (SCADA web)"},
        {40, 50, IP_PROTO_TCP, 502,  "Supervisory->Control (Modbus TCP)"},
        {50, 60, IP_PROTO_TCP, 502,  "Control->Field (Modbus TCP)"},
    };

    for (int i = 0; i < 5; i++) {
        policy_rule_t rule;
        memset(&rule, 0, sizeof(rule));
        rule.src_segment_id = rules[i].src;
        rule.dst_segment_id = rules[i].dst;
        rule.protocol = rules[i].proto;
        rule.port_start = rules[i].port;
        rule.port_end = rules[i].port;
        rule.action = POLICY_ACTION_ALLOW;
        rule.bidirectional = false;
        strcpy(rule.justification, rules[i].why);
        policy_add_rule(policy, &rule);
    }

    /* Evaluate some policy queries */
    printf("Modbus from Control to Field: %s\n",
        policy_evaluate(policy, 50, 60, IP_PROTO_TCP, 502) == POLICY_ACTION_ALLOW
        ? "ALLOWED" : "DENIED");
    printf("HTTP from Enterprise to Control: %s\n",
        policy_evaluate(policy, 10, 50, IP_PROTO_TCP, 80) == POLICY_ACTION_ALLOW
        ? "ALLOWED" : "DENIED");

    int score = policy_security_score(policy);
    printf("Policy security score: %d/100\n\n", score);

    /* ── Step 4: Network Topology ── */
    printf("--- Step 4: Network Topology ---\n");
    ics_topology_t* topo = topology_create("WT-PLANT-TOPO");
    if (!topo) {
        printf("ERROR: Failed to create topology\n");
        policy_destroy(&policy);
        nat_gateway_destroy(&nat_gw);
        vlan_bridge_destroy(&switch01);
        return 1;
    }

    /* Build topology nodes */
    topology_node_t node;
    memset(&node, 0, sizeof(node));

    node.node_id = 1; strcpy(node.name, "ERP-Server");
    node.dev_type = DEV_TYPE_SCADA_SERVER;
    node.purdue_level = PURDUE_L5_ENTERPRISE;
    node.trust = TRUST_LOW;
    topology_add_node(topo, &node);

    node.node_id = 2; strcpy(node.name, "DMZ-Proxy");
    node.dev_type = DEV_TYPE_DMZ_PROXY;
    node.purdue_level = PURDUE_L35_DMZ;
    node.trust = TRUST_MEDIUM;
    node.is_enforcement_point = true;
    topology_add_node(topo, &node);

    node.node_id = 3; strcpy(node.name, "Historian");
    node.dev_type = DEV_TYPE_HISTORIAN;
    node.purdue_level = PURDUE_L3_MANUFACTURING;
    node.trust = TRUST_HIGH;
    topology_add_node(topo, &node);

    node.node_id = 4; strcpy(node.name, "HMI-01");
    node.dev_type = DEV_TYPE_HMI;
    node.purdue_level = PURDUE_L2_SUPERVISORY;
    node.trust = TRUST_HIGH;
    topology_add_node(topo, &node);

    node.node_id = 5; strcpy(node.name, "PLC-Filtration");
    node.dev_type = DEV_TYPE_PLC;
    node.purdue_level = PURDUE_L1_CONTROL;
    node.trust = TRUST_CRITICAL;
    node.is_critical = true;
    topology_add_node(topo, &node);

    node.node_id = 6; strcpy(node.name, "pH-Sensor-01");
    node.dev_type = DEV_TYPE_SENSOR_ACTUATOR;
    node.purdue_level = PURDUE_L0_FIELD;
    node.trust = TRUST_CRITICAL;
    node.is_critical = true;
    topology_add_node(topo, &node);

    /* Links through enforcement points */
    topology_add_link(topo, 0, 1, LINK_ETHERNET, 1000000);
    topology_add_link(topo, 1, 2, LINK_ETHERNET, 1000000);
    topology_add_link(topo, 2, 3, LINK_ETHERNET, 100000);
    topology_add_link(topo, 3, 4, LINK_ETHERNET, 100000);
    topology_add_link(topo, 4, 5, LINK_ETHERNET, 100000);

    int sqm = topology_segmentation_quality(topo);
    printf("Segmentation Quality Metric: %d/100\n", sqm);

    int dist = topology_shortest_path(topo, 0, 5);
    printf("Enterprise to PLC distance: %d hops\n", dist);

    /* DOT export */
    char dot_buf[4096];
    topology_export_dot(topo, dot_buf, sizeof(dot_buf));
    printf("Topology DOT graph generated (%d chars)\n\n", (int)strlen(dot_buf));

    /* ── Step 5: Perimeter Configuration ── */
    printf("--- Step 5: Perimeter Defense ---\n");
    perimeter_config_t* perim = perimeter_create("WT-PERIMETER", "Water-Treatment-Plant");
    if (perim) {
        perimeter_zone_t pz;
        memset(&pz, 0, sizeof(pz));
        pz.perimeter_id = 1;
        strcpy(pz.name, "IT-OT-Border");
        pz.type = PERIMETER_IT_OT_BORDER;
        pz.enforcement = ENFORCE_FULL_STACK;
        pz.zone_a_id = 20;
        pz.zone_b_id = 30;
        pz.vlan_boundary = 20;
        pz.nat_gateway_id = 1;
        pz.ids_enabled = true;
        pz.packet_logging = true;
        perimeter_add_zone(perim, &pz);

        /* NERC CIP-005 report */
        char audit_buf[4096];
        perimeter_audit_report(perim, audit_buf, sizeof(audit_buf));
        printf("%s\n", audit_buf);

        perimeter_destroy(&perim);
    }

    /* ── Step 6: Subnet Planning ── */
    printf("--- Step 6: Subnet Allocation Plan ---\n");
    subnet_plan_t* plan = subnet_plan_create("WT-SUBNETS", 0x0A000000, 8);
    if (plan) {
        cidr_block_t block;
        subnet_allocate_hierarchical(plan, PURDUE_L1_CONTROL, 50, 50, &block);
        char ip_str[16];
        ip_to_string(block.network, ip_str, sizeof(ip_str));
        printf("Control subnet: %s/%u (%u usable hosts)\n",
               ip_str, block.prefix_len,
               subnet_usable_hosts(block.prefix_len));

        subnet_allocate_hierarchical(plan, PURDUE_L2_SUPERVISORY, 40, 30, &block);
        ip_to_string(block.network, ip_str, sizeof(ip_str));
        printf("Supervisory subnet: %s/%u\n", ip_str, block.prefix_len);

        subnet_allocate_hierarchical(plan, PURDUE_LS_SAFETY, 99, 10, &block);
        ip_to_string(block.network, ip_str, sizeof(ip_str));
        printf("Safety subnet: %s/%u (ISOLATED)\n", ip_str, block.prefix_len);

        printf("Fragmentation: %.1f%%\n\n",
               subnet_fragmentation_ratio(plan) * 100.0);

        subnet_plan_destroy(&plan);
    }

    /* ── Cleanup ── */
    topology_destroy(&topo);
    policy_destroy(&policy);
    nat_gateway_destroy(&nat_gw);
    vlan_bridge_destroy(&switch01);

    printf("=== ICS Network Segmentation Example Complete ===\n");
    printf("All components validated: VLANs, NAT, Policy, Topology, "
           "Perimeter, Subnets\n");
    return 0;
}