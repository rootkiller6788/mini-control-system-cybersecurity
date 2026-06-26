/**
 * @file example_zone_segmentation.c
 * @brief L6 Example: Network Segmentation per IEC 62443-3-3 SR 5.1
 *
 * Demonstrates a complete Purdue model-based network segmentation
 * with zone/conduit topology, firewall rule analysis, and
 * defense-in-depth verification.
 *
 * This example models a real-world IACS architecture for a
 * natural gas processing plant.
 */

#include <stdio.h>
#include <string.h>
#include "../include/iec62443_defs.h"
#include "../include/iec62443_zone_conduit.h"
#include "../include/iec62443_defense.h"

int main(void)
{
    printf("╔══════════════════════════════════════════════════════════════╗\n");
    printf("║  IEC 62443-3-3 SR 5.1: Network Segmentation (Gas Plant)      ║\n");
    printf("╚══════════════════════════════════════════════════════════════╝\n\n");

    /* ── Step 1: Define Purdue Model Zones ── */
    printf("── Step 1: Purdue Model Zone Definition ──\n");

    iec62443_topology_t topo;
    iec62443_topology_init(&topo);

    iec62443_zone_t zones[7];
    iec62443_zone_init(&zones[0], 1, "Enterprise (ERP/Email)",
                       IEC62443_ZONE_ENTERPRISE, IEC62443_ZONE_LOW);
    zones[0].sl_target = IEC62443_SL1; zones[0].sl_achieved = IEC62443_SL1;

    iec62443_zone_init(&zones[1], 2, "Industrial DMZ",
                       IEC62443_ZONE_DMZ, IEC62443_ZONE_MEDIUM);
    zones[1].sl_target = IEC62443_SL2; zones[1].sl_achieved = IEC62443_SL2;

    iec62443_zone_init(&zones[2], 3, "Manufacturing Ops (MES/Historian)",
                       IEC62443_ZONE_MANUFACTURING, IEC62443_ZONE_MEDIUM);
    zones[2].sl_target = IEC62443_SL2; zones[2].sl_achieved = IEC62443_SL2;

    iec62443_zone_init(&zones[3], 4, "Supervisory (HMI/SCADA)",
                       IEC62443_ZONE_SUPERVISORY, IEC62443_ZONE_HIGH);
    zones[3].sl_target = IEC62443_SL2; zones[3].sl_achieved = IEC62443_SL2;

    iec62443_zone_init(&zones[4], 5, "Basic Control (DCS/PLC)",
                       IEC62443_ZONE_BASIC_CTRL, IEC62443_ZONE_HIGH);
    zones[4].sl_target = IEC62443_SL2; zones[4].sl_achieved = IEC62443_SL3;

    iec62443_zone_init(&zones[5], 6, "Safety Zone (SIS/ESD)",
                       IEC62443_ZONE_SAFETY, IEC62443_ZONE_CRITICAL);
    zones[5].sl_target = IEC62443_SL3; zones[5].sl_achieved = IEC62443_SL3;

    iec62443_zone_init(&zones[6], 7, "Fieldbus (HART/Modbus TCP)",
                       IEC62443_ZONE_FIELDBUS, IEC62443_ZONE_MEDIUM);
    zones[6].sl_target = IEC62443_SL2; zones[6].sl_achieved = IEC62443_SL1;

    for (int i = 0; i < 7; i++) {
        iec62443_topology_add_zone(&topo, &zones[i]);
        const iec62443_zone_type_desc_t* desc = iec62443_zone_type_descriptor(
            zones[i].zone_type);
        printf("  Zone %u: %-30s %s [%s]\n",
               zones[i].zone_id, zones[i].name,
               desc ? desc->name : "Unknown",
               iec62443_zone_is_compliant(&zones[i]) ? "COMPLIANT" : "NON-COMPLIANT");
    }
    printf("\n");

    /* ── Step 2: Define Conduits ── */
    printf("── Step 2: Conduit Definition ──\n");

    iec62443_conduit_t conduits[6];
    memset(conduits, 0, sizeof(conduits));

    /* Enterprise ↔ DMZ */
    conduits[0].conduit_id = 101; conduits[0].zone_a_id = 1; conduits[0].zone_b_id = 2;
    conduits[0].direction = IEC62443_CONDUIT_BIDIRECTIONAL;
    conduits[0].sl_target = IEC62443_SL2; conduits[0].sl_achieved = IEC62443_SL2;
    conduits[0].is_compliant = 1;
    strcpy(conduits[0].name, "Enterprise-DMZ Firewall");

    /* DMZ ↔ Manufacturing */
    conduits[1].conduit_id = 102; conduits[1].zone_a_id = 2; conduits[1].zone_b_id = 3;
    conduits[1].direction = IEC62443_CONDUIT_BIDIRECTIONAL;
    conduits[1].sl_target = IEC62443_SL2; conduits[1].sl_achieved = IEC62443_SL2;
    conduits[1].is_compliant = 1;
    strcpy(conduits[1].name, "DMZ-Mfg Firewall");

    /* Manufacturing ↔ Supervisory */
    conduits[2].conduit_id = 103; conduits[2].zone_a_id = 3; conduits[2].zone_b_id = 4;
    conduits[2].direction = IEC62443_CONDUIT_BIDIRECTIONAL;
    conduits[2].sl_target = IEC62443_SL2; conduits[2].sl_achieved = IEC62443_SL2;
    conduits[2].is_compliant = 1;
    strcpy(conduits[2].name, "Mfg-SCADA Switch");

    /* Supervisory ↔ Basic Control */
    conduits[3].conduit_id = 104; conduits[3].zone_a_id = 4; conduits[3].zone_b_id = 5;
    conduits[3].direction = IEC62443_CONDUIT_BIDIRECTIONAL;
    conduits[3].sl_target = IEC62443_SL2; conduits[3].sl_achieved = IEC62443_SL2;
    conduits[3].is_compliant = 1;
    strcpy(conduits[3].name, "SCADA-DCS Backbone");

    /* Basic Control ↔ Safety */
    conduits[4].conduit_id = 105; conduits[4].zone_a_id = 5; conduits[4].zone_b_id = 6;
    conduits[4].direction = IEC62443_CONDUIT_UNIDIRECTIONAL;
    conduits[4].sl_target = IEC62443_SL3; conduits[4].sl_achieved = IEC62443_SL3;
    conduits[4].is_compliant = 1;
    strcpy(conduits[4].name, "DCS-to-SIS Gateway (unidirectional)");

    /* Basic Control ↔ Fieldbus */
    conduits[5].conduit_id = 106; conduits[5].zone_a_id = 5; conduits[5].zone_b_id = 7;
    conduits[5].direction = IEC62443_CONDUIT_BIDIRECTIONAL;
    conduits[5].sl_target = IEC62443_SL2; conduits[5].sl_achieved = IEC62443_SL1;
    conduits[5].is_compliant = 0; /* NON-COMPLIANT: SL-A < SL-T */
    strcpy(conduits[5].name, "Fieldbus Segment");

    for (int i = 0; i < 6; i++) {
        iec62443_topology_add_conduit(&topo, &conduits[i]);
        int ck = iec62443_conduit_compliance_check(&conduits[i]);
        printf("  Conduit %u: %-20s  %s\n",
               conduits[i].conduit_id, conduits[i].name,
               (ck == 0) ? "COMPLIANT" :
               iec62443_conduit_compliance_error(ck));
    }
    printf("\n");

    /* ── Step 3: Path Analysis ── */
    printf("── Step 3: Path Analysis ──\n");
    uint32_t path[IEC62443_MAX_PATH_LEN];
    uint32_t path_len = 0;

    int found = iec62443_topology_find_path(&topo, 1, 7, path, &path_len,
                                            IEC62443_MAX_PATH_LEN);
    if (found) {
        printf("  Enterprise → Fieldbus path: ");
        for (uint32_t i = 0; i < path_len; i++) {
            printf("%u", path[i]);
            if (i < path_len - 1) printf(" → ");
        }
        printf("\n");

        int layers = iec62443_topology_defense_layers(&topo, 1, 7);
        printf("  Defense layers traversed: %d Purdue levels\n\n", layers);
    } else {
        printf("  No path found (segmentation working)\n\n");
    }

    /* ── Step 4: Segmentation Verification ── */
    printf("── Step 4: Network Segmentation Audit ──\n");
    uint32_t violations = iec62443_topology_verify_segmentation(&topo);
    printf("  Cross-Purdue conduit violations: %u\n", violations);

    uint32_t isolated = 0;
    uint32_t isolated_count = iec62443_topology_find_isolated(&topo, &isolated);
    printf("  Isolated zones (no path to enterprise): ");
    if (isolated == 0) {
        printf("NONE — all zones connected\n");
    } else {
        printf("%u zones\n", isolated_count);
    }
    printf("\n");

    /* ── Step 5: Firewall Rule Modeling ── */
    printf("── Step 5: Firewall Policy Analysis ──\n");
    iec62443_fw_rule_set_t fw;
    iec62443_fw_ruleset_init(&fw);

    iec62443_fw_rule_t rules[6];

    memset(&rules[0], 0, sizeof(rules[0]));
    rules[0].rule_id = 1; rules[0].action = IEC62443_FW_ALLOW;
    rules[0].protocol = IEC62443_PROTO_OPC_UA;
    rules[0].src_zone = 4; rules[0].dst_zone = 5;
    rules[0].dst_port_start = 4840; rules[0].dst_port_end = 4840;
    rules[0].is_enabled = 1; rules[0].priority = 10;
    strcpy(rules[0].comment, "OPC UA: SCADA → DCS");

    memset(&rules[1], 0, sizeof(rules[1]));
    rules[1].rule_id = 2; rules[1].action = IEC62443_FW_ALLOW;
    rules[1].protocol = IEC62443_PROTO_MODBUS;
    rules[1].src_zone = 5; rules[1].dst_zone = 7;
    rules[1].dst_port_start = 502; rules[1].dst_port_end = 502;
    rules[1].is_enabled = 1; rules[1].priority = 20;
    strcpy(rules[1].comment, "Modbus TCP: DCS → Field Devices");

    memset(&rules[2], 0, sizeof(rules[2]));
    rules[2].rule_id = 3; rules[2].action = IEC62443_FW_DENY;
    rules[2].protocol = IEC62443_PROTO_TCP;
    rules[2].src_zone = 4; rules[2].dst_zone = 5;
    rules[2].dst_port_start = 22; rules[2].dst_port_end = 22;
    rules[2].is_enabled = 1; rules[2].priority = 30;
    strcpy(rules[2].comment, "SSH: SCADA → DCS (BLOCKED)");

    memset(&rules[3], 0, sizeof(rules[3]));
    rules[3].rule_id = 4; rules[3].action = IEC62443_FW_ALLOW;
    rules[3].protocol = IEC62443_PROTO_PROFINET;
    rules[3].src_zone = 5; rules[3].dst_zone = 6;
    rules[3].is_enabled = 1; rules[3].priority = 5;
    strcpy(rules[3].comment, "PROFINET: DCS → SIS (Safety comms)");

    memset(&rules[4], 0, sizeof(rules[4]));
    rules[4].rule_id = 5; rules[4].action = IEC62443_FW_ALLOW;
    rules[4].protocol = IEC62443_PROTO_TCP;
    rules[4].src_zone = 3; rules[4].dst_zone = 2;
    rules[4].dst_port_start = 443; rules[4].dst_port_end = 443;
    rules[4].is_enabled = 1; rules[4].priority = 15;
    strcpy(rules[4].comment, "HTTPS: MES → DMZ Historian mirror");

    memset(&rules[5], 0, sizeof(rules[5]));
    rules[5].rule_id = 6; rules[5].action = IEC62443_FW_DENY;
    rules[5].protocol = IEC62443_PROTO_NUM;
    rules[5].src_zone = 0xFFFFFFFF; rules[5].dst_zone = 0xFFFFFFFF;
    rules[5].src_port_start = 0; rules[5].src_port_end = 65535;
    rules[5].dst_port_start = 0; rules[5].dst_port_end = 65535;
    rules[5].is_enabled = 1; rules[5].priority = 1000;
    strcpy(rules[5].comment, "DEFAULT DENY ALL");

    for (int i = 0; i < 6; i++) iec62443_fw_add_rule(&fw, &rules[i]);

    printf("  Rule set: %u rules\n", fw.num_rules);
    printf("  Default deny present: %s\n",
           iec62443_fw_has_default_deny(&fw) ? "YES" : "NO");

    /* Test some packets */
    iec62443_fw_action_t a1 = iec62443_fw_evaluate(
        &fw, IEC62443_PROTO_OPC_UA, 4, 5, 50000, 4840);
    printf("  SCADA→DCS OPC UA port 4840: %s\n",
           a1 == IEC62443_FW_ALLOW ? "ALLOW" : "DENY");

    iec62443_fw_action_t a2 = iec62443_fw_evaluate(
        &fw, IEC62443_PROTO_TCP, 4, 5, 50000, 22);
    printf("  SCADA→DCS SSH port 22:    %s\n",
           a2 == IEC62443_FW_ALLOW ? "ALLOW" : "DENY");

    iec62443_fw_action_t a3 = iec62443_fw_evaluate(
        &fw, IEC62443_PROTO_TCP, 1, 7, 12345, 80);
    printf("  Enterprise→Field HTTP:    %s\n",
           a3 == IEC62443_FW_ALLOW ? "ALLOW" : "DENY");

    /* Shadow detection */
    uint32_t shadowed[10];
    uint32_t sh_count = iec62443_fw_detect_shadowed(&fw, shadowed, 10);
    printf("  Shadowed rules detected:  %u\n\n", sh_count);

    /* ── Step 6: Defense-in-Depth Assessment ── */
    printf("── Step 6: Defense-in-Depth Assessment ──\n");
    const iec62443_defense_layer_desc_t* layers[7];
    for (int i = 0; i < 7; i++) {
        layers[i] = iec62443_defense_layer_get((iec62443_defense_layer_t)i);
        if (layers[i] != NULL) {
            printf("  L%u: %-20s (min SL-%d)\n",
                   i, layers[i]->name, (int)layers[i]->min_sl);
        }
    }
    uint32_t eff_layers = iec62443_defense_assess(layers, 7, IEC62443_SL2);
    printf("  Effective layers at SL-2: %u of 7\n\n", eff_layers);

    /* ── Step 7: IDMZ Assessment ── */
    printf("── Step 7: Industrial DMZ Readiness ──\n");
    iec62443_idmz_component_t idmz_comps[6];
    memset(idmz_comps, 0, sizeof(idmz_comps));
    idmz_comps[0].service = IEC62443_IDMZ_TERMINAL_SERVER;
    idmz_comps[0].is_deployed = 1; idmz_comps[0].is_patched = 1;
    idmz_comps[0].requires_mfa = 1;
    idmz_comps[1].service = IEC62443_IDMZ_PATCH_MANAGEMENT;
    idmz_comps[1].is_deployed = 1; idmz_comps[1].is_patched = 1;
    idmz_comps[2].service = IEC62443_IDMZ_AV_MIRROR;
    idmz_comps[2].is_deployed = 1; idmz_comps[2].is_patched = 1;
    idmz_comps[3].service = IEC62443_IDMZ_HISTORIAN_MIRROR;
    idmz_comps[3].is_deployed = 1; idmz_comps[3].is_patched = 0;
    idmz_comps[4].service = IEC62443_IDMZ_REMOTE_ACCESS;
    idmz_comps[4].is_deployed = 1; idmz_comps[4].is_patched = 1;
    idmz_comps[4].requires_mfa = 1;
    idmz_comps[5].service = IEC62443_IDMZ_DOMAIN_CONTROLLER;
    idmz_comps[5].is_deployed = 1; idmz_comps[5].is_patched = 1;

    double idmz_score = iec62443_idmz_assess(idmz_comps, 6);
    printf("  IDMZ readiness score: %.1f%%\n", idmz_score * 100.0);
    printf("  Issues: Historian mirror not patched\n\n");

    printf("✓ Network segmentation analysis complete.\n");
    return 0;
}