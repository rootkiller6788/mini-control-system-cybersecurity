/**
 * @file example_purdue_segmentation.c
 * @brief End-to-end example: Complete Purdue Model network segmentation.
 *
 * This example creates a full Purdue Model ICS network for a
 * chemical processing plant and runs comprehensive compliance checks.
 *
 * Architecture:
 *   L5: Enterprise (ERP, Email, Internet) - VLAN 10
 *   L4: Business (Business systems, planning) - VLAN 15
 *   L3.5: DMZ (AV, patch, historian mirror) - VLAN 20
 *   L3: Manufacturing (MES, LIMS, plant historian) - VLAN 30
 *   L2: Supervisory (HMI, SCADA, engineering) - VLAN 40
 *   L1: Control (PLC, DCS, RTU) - VLAN 50
 *   L0: Field (sensors, actuators, I/O) - VLAN 60
 *   LS: Safety (ESD, F&G, BMS) - VLAN 99 (air-gapped)
 *
 * Demonstrates:
 *   - Purdue Model VLAN layout
 *   - Hierarchical IP subnet allocation
 *   - Inter-level policy rules
 *   - Attack path analysis
 *   - IEC 62443 SL compliance check
 *
 * Reference: ISA-95 / IEC 62264 (Purdue Model)
 * Reference: NIST SP 800-82 Section 5.2 (ICS Architecture)
 * Reference: NERC CIP-005-7 (Electronic Security Perimeter)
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
    printf("===========================================================\n");
    printf("  Purdue Model ICS Network Segmentation\n");
    printf("  Chemical Processing Plant\n");
    printf("===========================================================\n\n");

    /* ── VLAN Configuration (Purdue Model) ── */
    printf("--- Purdue Model VLAN Configuration ---\n");
    vlan_bridge_t* core_sw = vlan_bridge_create("CHEM-CORE-SW", 4096);
    vlan_bridge_configure_purdue(core_sw);

    printf("Purdue VLANs created:\n");
    for (uint32_t i = 0; i < core_sw->vlan_count; i++) {
        printf("  VLAN %-4u %-30s [%s]\n",
               core_sw->vlans[i].vlan_id,
               core_sw->vlans[i].name,
               core_sw->vlans[i].is_safety_vlan ? "SAFETY-ISOLATED" : "normal");
    }
    printf("\n");

    /* ── Hierarchical Subnet Allocation ── */
    printf("--- Hierarchical IP Subnet Allocation ---\n");
    subnet_plan_t* ip_plan = subnet_plan_create("CHEM-IP-PLAN", 0x0A000000, 8);

    struct { purdue_level_t level; uint16_t vlan; uint32_t hosts; const char* name; } allocs[] = {
        {PURDUE_L0_FIELD,         60, 100, "L0-Field-IO"},
        {PURDUE_L1_CONTROL,       50, 200, "L1-Control-PLC"},
        {PURDUE_L2_SUPERVISORY,   40, 100, "L2-Supervisory-HMI"},
        {PURDUE_L3_MANUFACTURING, 30, 50,  "L3-Manufacturing-MES"},
        {PURDUE_L35_DMZ,          20, 20,  "L3.5-DMZ-Services"},
        {PURDUE_L4_BUSINESS,      15, 50,  "L4-Business-Systems"},
        {PURDUE_LS_SAFETY,        99, 10,  "LS-Safety-SIS"},
    };

    for (int i = 0; i < 7; i++) {
        cidr_block_t block;
        if (subnet_allocate_hierarchical(ip_plan, allocs[i].level,
                                          allocs[i].vlan, allocs[i].hosts,
                                          &block) == 0) {
            char ip_str[16];
            ip_to_string(block.network, ip_str, sizeof(ip_str));
            printf("  %-25s %s/%u (VLAN %u, %u hosts)\n",
                   allocs[i].name, ip_str, block.prefix_len,
                   allocs[i].vlan, allocs[i].hosts);
        }
    }
    printf("Fragmentation: %.1f%%\n\n",
           subnet_fragmentation_ratio(ip_plan) * 100.0);

    /* ── Segmentation Policy ── */
    printf("--- Segmentation Policy Definition ---\n");
    segmentation_policy_t* policy = policy_create("CHEM-SEG-POLICY", "3.0");

    /* Add all Purdue segments */
    network_segment_t seg;
    memset(&seg, 0, sizeof(seg));

    struct { uint32_t id; const char* name; purdue_level_t lvl; bool dmz; bool safety; } segs[] = {
        {1, "Enterprise",    PURDUE_L5_ENTERPRISE,    false, false},
        {2, "Business",      PURDUE_L4_BUSINESS,      false, false},
        {3, "DMZ",           PURDUE_L35_DMZ,          true,  false},
        {4, "Manufacturing", PURDUE_L3_MANUFACTURING, false, false},
        {5, "Supervisory",   PURDUE_L2_SUPERVISORY,   false, false},
        {6, "Control",       PURDUE_L1_CONTROL,       false, false},
        {7, "Field",         PURDUE_L0_FIELD,         false, false},
        {8, "Safety",        PURDUE_LS_SAFETY,        false, true},
    };

    for (int i = 0; i < 8; i++) {
        network_segment_t s;
        memset(&s, 0, sizeof(s));
        s.segment_id = segs[i].id;
        strcpy(s.name, segs[i].name);
        s.purdue_level = segs[i].lvl;
        s.is_dmz = segs[i].dmz;
        s.is_safety = segs[i].safety;
        s.security_level = segs[i].safety ? 4 : 2;
        policy_add_segment(policy, &s);
    }

    /* Define inter-level rules (only north-to-south allowed channels) */
    policy_rule_t rule;
    memset(&rule, 0, sizeof(rule));

    /* Enterprise -> DMZ (HTTPS) */
    rule.src_segment_id = 1; rule.dst_segment_id = 3;
    rule.protocol = IP_PROTO_TCP; rule.port_start = 443; rule.port_end = 443;
    rule.action = POLICY_ACTION_ALLOW;
    strcpy(rule.justification, "Enterprise data access via DMZ");
    policy_add_rule(policy, &rule);

    /* DMZ -> Manufacturing (SQL replication) */
    rule.src_segment_id = 3; rule.dst_segment_id = 4;
    rule.protocol = IP_PROTO_TCP; rule.port_start = 1433; rule.port_end = 1433;
    rule.action = POLICY_ACTION_ALLOW;
    strcpy(rule.justification, "Historian data via DMZ");
    policy_add_rule(policy, &rule);

    /* Manufacturing -> Supervisory (OPC UA) */
    rule.src_segment_id = 4; rule.dst_segment_id = 5;
    rule.protocol = IP_PROTO_TCP; rule.port_start = 4840; rule.port_end = 4840;
    rule.action = POLICY_ACTION_ALLOW;
    strcpy(rule.justification, "SCADA data to supervisory (OPC UA)");
    policy_add_rule(policy, &rule);

    /* Supervisory -> Control (Modbus TCP) */
    rule.src_segment_id = 5; rule.dst_segment_id = 6;
    rule.protocol = IP_PROTO_TCP; rule.port_start = 502; rule.port_end = 502;
    rule.action = POLICY_ACTION_ALLOW;
    rule.bidirectional = true;
    strcpy(rule.justification, "HMI to PLC polling (Modbus)");
    policy_add_rule(policy, &rule);

    /* Control -> Field (EtherNet/IP or Profinet) */
    rule.src_segment_id = 6; rule.dst_segment_id = 7;
    rule.protocol = IP_PROTO_TCP; rule.port_start = 44818; rule.port_end = 44818;
    rule.action = POLICY_ACTION_ALLOW;
    rule.bidirectional = true;
    strcpy(rule.justification, "PLC to field I/O (EtherNet/IP)");
    policy_add_rule(policy, &rule);

    printf("Policy rules: %u | Security score: %d/100\n",
           policy->rule_count, policy_security_score(policy));

    /* ── Purdue Model Compliance ── */
    printf("--- Purdue Model Compliance Check ---\n");
    char purdue_report[2048] = {0};
    int purdue_violations = policy_verify_purdue(policy, purdue_report,
                                                  sizeof(purdue_report));
    if (purdue_violations == 0) {
        printf("Purdue Model: COMPLIANT (no violations)\n");
    } else {
        printf("Purdue Model: %d VIOLATIONS\n%s\n", purdue_violations, purdue_report);
    }

    /* ── IEC 62443 SL Check ── */
    printf("\n--- IEC 62443 SL Compliance ---\n");
    uint8_t sl_targets[8] = {2, 2, 3, 3, 3, 3, 2, 4};
    char sl_report[2048] = {0};
    int sl_gaps = policy_verify_sl_compliance(policy, sl_targets, 8,
                                               sl_report, sizeof(sl_report));
    printf("SL gaps found: %d\n", sl_gaps);

    /* ── Policy Conflict Check ── */
    printf("\n--- Policy Conflict Detection ---\n");
    char conflict_report[1024] = {0};
    int conflicts = policy_detect_conflicts(policy, conflict_report,
                                             sizeof(conflict_report));
    if (conflicts == 0) {
        printf("No policy conflicts detected.\n");
    } else {
        printf("%d conflicts:\n%s\n", conflicts, conflict_report);
    }

    /* ── Policy Reachability Analysis ── */
    printf("\n--- Reachability Analysis ---\n");
    printf("Enterprise -> Control: %s\n",
           policy_is_reachable(policy, 1, 6) ? "REACHABLE [ISSUE]" : "NOT REACHABLE [OK]");
    printf("Enterprise -> DMZ: %s\n",
           policy_is_reachable(policy, 1, 3) ? "REACHABLE [OK]" : "NOT REACHABLE");
    printf("Supervisory -> Field: %s\n",
           policy_is_reachable(policy, 5, 7) ? "REACHABLE [OK]" : "NOT REACHABLE");
    printf("Enterprise -> Safety: %s\n",
           policy_is_reachable(policy, 1, 8) ? "REACHABLE [CRITICAL ISSUE]" : "NOT REACHABLE [OK]");

    /* ── Summary ── */
    printf("\n===========================================================\n");
    printf("  Purdue Model Segmentation Summary\n");
    printf("===========================================================\n");
    printf("  VLANs:           %u (7 Purdue + 1 Safety)\n", core_sw->vlan_count);
    printf("  Subnets:         %u allocated\n", ip_plan->alloc_count);
    printf("  Policy Rules:    %u\n", policy->rule_count);
    printf("  Policy Score:    %d/100\n", policy_security_score(policy));
    printf("  Purdue Check:    %s\n", purdue_violations == 0 ? "PASS" : "FAIL");
    printf("  SL Gaps:         %d\n", sl_gaps);
    printf("  Conflicts:       %d\n", conflicts);
    printf("  Defense Posture:  %s\n",
           policy->deny_by_default ? "DENY-BY-DEFAULT [OK]" : "PERMISSIVE [ISSUE]");
    printf("===========================================================\n");

    /* Cleanup */
    policy_destroy(&policy);
    subnet_plan_destroy(&ip_plan);
    vlan_bridge_destroy(&core_sw);

    return 0;
}