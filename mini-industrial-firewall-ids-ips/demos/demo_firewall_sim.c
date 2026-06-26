/**
 * demo_firewall_sim.c — Firewall/IDS/IPS Simulation Demo
 *
 * End-to-end simulation of a firewall + IDS + IPS protecting
 * a small industrial control system network.
 */
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "../include/firewall_engine.h"
#include "../include/ids_engine.h"
#include "../include/ips_actions.h"
#include "../include/modbus_inspection.h"
#include "../include/anomaly_detector.h"
#include "../include/packet_filter.h"

int main() {
    printf("═══════════════════════════════════════════════\n");
    printf("  ICS Firewall + IDS + IPS Simulation\n");
    printf("  Purdue Model: L0-L5 with DMZ\n");
    printf("═══════════════════════════════════════════════\n\n");

    /* Initialize all engines */
    fw_engine_t fw;
    ids_engine_t ids;
    ips_engine_t ips;
    mb_inspector_t mb;
    ad_engine_t ad;

    fw_engine_init(&fw);
    ids_engine_init(&ids);
    ips_engine_init(&ips);
    mb_inspector_init(&mb);
    ad_engine_init(&ad);

    printf("[INIT] All engines started\n");
    printf("       Zones: %zu | Signatures: %zu | Policies: %zu\n",
           fw.zone_count, ids.sig_count, mb.policy_count);

    /* Simulate traffic scenarios */
    printf("\n═══════ Traffic Simulation ═══════\n");

    struct TrafficScenario {
        const char *label;
        uint32_t src_ip, dst_ip;
        uint16_t dst_port;
        int expected_allow;
    } scenarios[] = {
        {"PLC reads sensor (L1→L0)",   0xC0A80101, 0xC0A8000A, 502, 1},
        {"HMI requests data (L2→L1)",  0xC0A80201, 0xC0A80101, 502, 1},
        {"Internet scan (EXT→L0)",     0x08080808, 0xC0A80001, 502, 0},
        {"OPC UA client (L3.5→L3)",    0xC0A80401, 0xC0A80301, 4840, 1},
        {"S7 STOP command (EXT→L1)",   0x01020304, 0xC0A80101, 102, 0},
        {"Engineer upload (L3→L1)",    0xC0A80301, 0xC0A8010A, 102, 1},
        {"DDoS probe (random→L0)",      0x0A000001, 0xC0A80001, 20000, 0},
    };

    int total_allowed = 0;
    int total_blocked = 0;

    for (int i = 0; i < 7; i++) {
        fw_action_t act = fw_process_packet(&fw,
            scenarios[i].src_ip, scenarios[i].dst_ip,
            12345, scenarios[i].dst_port, IP_PROTO_TCP,
            NULL, 0);

        int allowed = (act == FW_ACTION_ALLOW);
        if (allowed) total_allowed++; else total_blocked++;

        /* Check IPS blocks */
        int blocked_by_ips = ips_is_blocked(&ips,
            scenarios[i].src_ip, scenarios[i].dst_ip, 12345, scenarios[i].dst_port);

        printf("  [%d] %-32s → %-7s %s\n",
               i + 1, scenarios[i].label,
               allowed ? "ALLOW" : "BLOCK",
               blocked_by_ips ? "(IPS-override)" : "");
    }

    /* Anomaly detection */
    printf("\n═══════ Anomaly Detection ═══════\n");

    /* Build baseline */
    for (int i = 0; i < 100; i++) {
        ad_detect(&ad, 0xC0A80101, 100.0 + (i % 5), 0.5, 200.0, time(NULL), NULL);
    }
    printf("  Baseline built for 0xC0A80101 (100 samples)\n");

    /* Test anomalous traffic */
    anomaly_event_t evt;
    int detected = ad_detect(&ad, 0xC0A80101, 500.0, 0.1, 5000.0, time(NULL), &evt);
    printf("  Anomalous packet (size=500, bps=5000): %s\n",
           detected ? "DETECTED" : "NOT detected");

    /* IDS inspection */
    printf("\n═══════ IDS Inspection ═══════\n");
    uint8_t modbus_pkt[] = {0x00,0x01,0x00,0x00,0x00,0x06,0x01,0x0F,0x00,0x00,0x00,0x01};
    int alerts = ids_inspect_packet(&ids, modbus_pkt, sizeof(modbus_pkt),
                                     0xC0A80101, 0xC0A80001, 12345, 502, 6);
    printf("  Modbus write multiple coils: %d IDS alert(s)\n", alerts);

    /* Summary */
    printf("\n═══════ Summary ═══════\n");
    printf("  Firewall: %d allowed, %d blocked (%llu total processed)\n",
           total_allowed, total_blocked,
           (unsigned long long)fw.total_packets_processed);
    printf("  IDS:      %llu alerts from %llu packets\n",
           (unsigned long long)ids.alerts_generated,
           (unsigned long long)ids.packets_inspected);
    printf("  Anomaly:  %llu anomalies from %llu events\n",
           (unsigned long long)ad.total_anomalies,
           (unsigned long long)ad.total_events);
    printf("  Modbus:   %llu requests, %llu blocked writes\n",
           (unsigned long long)mb.total_requests,
           (unsigned long long)mb.blocked_writes);

    printf("\n═══════ Simulation Complete ═══════\n");
    return 0;
}
