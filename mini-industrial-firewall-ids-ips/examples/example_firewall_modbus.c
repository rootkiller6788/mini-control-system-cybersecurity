/**
 * example_firewall_modbus.c — Industrial Firewall protecting Modbus/TCP traffic
 *
 * Demonstrates:
 *   1. Purdue Model zone-based firewall configuration
 *   2. Modbus/TCP write protection
 *   3. Connection tracking and rule enforcement
 *   4. Traffic statistics
 *
 * Scenario: A water treatment plant uses Modbus/TCP between
 * PLCs (L1) and RTUs (L0). The firewall protects critical coils
 * from unauthorized writes and logs all traffic.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "../include/firewall_engine.h"
#include "../include/modbus_inspection.h"
#include "../include/packet_filter.h"

int main() {
    printf("=== Industrial Firewall — Modbus/TCP Protection ===\n\n");

    /* 1. Initialize firewall with Purdue Model zones */
    fw_engine_t fw;
    int zones = fw_engine_init(&fw);
    printf("Firewall initialized: %d security zones (Purdue L0-L5 + DMZ)\n", zones);

    /* Create specific zone for water treatment */
    fw_zone_t wt_zone;
    memset(&wt_zone, 0, sizeof(wt_zone));
    wt_zone.zone_id = 10;
    strcpy(wt_zone.zone_name, "Water-Treatment-L1");
    wt_zone.purdue_level = 1;
    wt_zone.min_sl = SL_3;
    wt_zone.subnet = 0xC0A80100; /* 192.168.1.0/24 */
    wt_zone.subnet_mask = 0xFFFFFF00;
    fw_zone_add(&fw, &wt_zone);

    /* 2. Add specific firewall rules */
    fw_rule_t rules[] = {
        { .rule_id=10, .priority=5, .action=FW_ACTION_ALLOW, .direction=FW_DIR_ANY,
          .src_zone=10, .dst_zone=10, .dst_port_min=502, .dst_port_max=502,
          .protocol=PROTO_MODBUS_TCP, .enabled=1,
          .description="Allow Modbus within Water Treatment L1" },
        { .rule_id=11, .priority=10, .action=FW_ACTION_DENY, .direction=FW_DIR_INBOUND,
          .src_ip=0x08080808, .src_mask=0xFFFFFFFF,
          .dst_port_min=502, .dst_port_max=502,
          .protocol=PROTO_MODBUS_TCP, .enabled=1,
          .description="Block Modbus from external IP 8.8.8.8" },
        { .rule_id=12, .priority=100, .action=FW_ACTION_LOG, .direction=FW_DIR_ANY,
          .dst_port_min=502, .dst_port_max=502,
          .protocol=PROTO_MODBUS_TCP, .enabled=1,
          .description="Log all Modbus traffic" },
    };
    for (int i = 0; i < 3; i++) fw_rule_add(&fw, &rules[i]);

    /* 3. Simulate Modbus traffic */
    printf("\nSimulating Modbus/TCP traffic:\n");

    struct {
        const char *desc;
        uint32_t src_ip, dst_ip;
        int expected;
    } scenarios[] = {
        {"PLC reads RTU",           0xC0A8010A, 0xC0A8010B, (int)FW_ACTION_ALLOW},
        {"External scan (8.8.8.8)", 0x08080808, 0xC0A8010A, (int)FW_ACTION_DENY},
        {"HMI reads PLC (L2→L1)",   0xC0A80205, 0xC0A8010A, (int)FW_ACTION_ALLOW},
        {"Internet probe",          0x01020304, 0xC0A8010A, (int)FW_ACTION_DENY},
        {"Engineering station",     0xC0A80310, 0xC0A8010A, (int)FW_ACTION_ALLOW},
    };

    for (int i = 0; i < 5; i++) {
        fw_action_t act = fw_process_packet(&fw,
            scenarios[i].src_ip, scenarios[i].dst_ip,
            12345, 502, IP_PROTO_TCP, NULL, 0);

        printf("  %-35s → %s [%s]\n",
               scenarios[i].desc,
               (act == FW_ACTION_ALLOW) ? "ALLOW" :
               (act == FW_ACTION_DENY)  ? "DENY"  : "OTHER",
               (act == (fw_action_t)scenarios[i].expected) ? "OK" : "UNEXPECTED");
    }

    /* 4. Print statistics */
    size_t total_rules, total_zones, total_conns;
    double allow_pct;
    fw_get_stats(&fw, &total_rules, &total_zones, &total_conns, &allow_pct);
    printf("\nStatistics:\n");
    printf("  Rules:      %zu\n", total_rules);
    printf("  Zones:      %zu\n", total_zones);
    printf("  Connections:%zu\n", total_conns);
    printf("  Allow rate: %.1f%%\n", allow_pct);
    printf("  Processed:  %llu packets\n",
           (unsigned long long)fw.total_packets_processed);
    printf("  Allowed:    %llu\n",
           (unsigned long long)fw.total_packets_allowed);
    printf("  Denied:     %llu\n",
           (unsigned long long)fw.total_packets_denied);

    /* 5. Modbus deep inspection */
    printf("\nModbus Deep Packet Inspection:\n");
    mb_inspector_t insp;
    mb_inspector_init(&insp);

    /* Simulate a write to protected coil */
    modbus_adu_t adu;
    memset(&adu, 0, sizeof(adu));
    adu.pdu.function_code = MODBUS_FC_WRITE_SINGLE_COIL;
    adu.pdu.payload.write_single.start_addr = 5; /* Protected coil */
    adu.pdu.payload.write_single.value = 0xFF00;

    int blocked = 0;
    (void)mb_inspect_request(&insp, &adu, 0xC0A8010A, &blocked);
    printf("  Write to coil 5: %s\n", blocked ? "BLOCKED (protected)" : "ALLOWED");

    /* Write to unprotected coil */
    adu.pdu.payload.write_single.start_addr = 500;
    blocked = 0;
    allowed = mb_inspect_request(&insp, &adu, 0xC0A8010A, &blocked);
    printf("  Write to coil 500: %s\n", blocked ? "BLOCKED" : "ALLOWED");

    uint64_t reqs, blocked_w, blocked_r, ex;
    mb_inspector_stats(&insp, &reqs, &blocked_w, &blocked_r, &ex);
    printf("  Requests: %llu, Blocked writes: %llu\n",
           (unsigned long long)reqs, (unsigned long long)blocked_w);

    printf("\n=== Firewall Demo Complete ===\n");
    return 0;
}
