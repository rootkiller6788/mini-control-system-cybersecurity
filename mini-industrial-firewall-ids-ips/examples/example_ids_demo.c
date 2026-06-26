/**
 * example_ids_demo.c — ICS Intrusion Detection System Demo
 *
 * Demonstrates signature-based and anomaly-based detection for
 * industrial protocol traffic, including:
 *   - Modbus write storm detection
 *   - Port scanning detection
 *   - Entropy-based payload analysis
 *   - Behavioral baseline deviation
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>
#include "../include/ids_engine.h"

int main() {
    printf("=== ICS Intrusion Detection System Demo ===\n\n");

    /* 1. Initialize IDS engine */
    ids_engine_t ids;
    int sigs = ids_engine_init(&ids);
    printf("IDS initialized: %d signatures loaded\n", sigs);

    /* 2. Print loaded signatures */
    printf("\nLoaded Signatures:\n");
    for (size_t i = 0; i < ids.sig_count; i++) {
        printf("  SIG-%u: %s [%s] severity=%d\n",
               ids.signatures[i].sig_id,
               ids.signatures[i].name,
               ids.signatures[i].enabled ? "ENABLED" : "DISABLED",
               ids.signatures[i].severity);
    }

    /* 3. Simulate Modbus write storm (signature: MODBUS_FUNC_0F_UNSAFE) */
    printf("\nSimulating Modbus Write Storm:\n");
    uint8_t modbus_write[] = {
        0x00, 0x0A, 0x00, 0x00, 0x00, 0x09, 0x01,
        0x0F, 0x00, 0x00, 0x00, 0x01, 0x02, 0xFF, 0x00
    };
    for (int i = 0; i < 5; i++) {
        int a = ids_inspect_packet(&ids, modbus_write, sizeof(modbus_write),
                                    0xC0A80101, 0xC0A80102, 34567, 502, 6);
        if (a > 0) printf("  Packet %d: %d alert(s) generated\n", i + 1, a);
    }

    /* 4. Simulate port scan (signature: PORT_SCAN_ICS) */
    printf("\nSimulating ICS Port Scan:\n");
    uint16_t ics_ports[] = {502, 20000, 44818, 4840, 34964, 2404, 102, 47808};
    uint8_t scan_payload[] = {0x00};
    int scan_alerts = 0;
    for (int i = 0; i < (int)(sizeof(ics_ports)/sizeof(ics_ports[0])); i++) {
        scan_alerts += ids_inspect_packet(&ids, scan_payload, 1,
                                           0x0A000001, 0xC0A80101,
                                           50000 + i, ics_ports[i], 6);
    }
    printf("  8 ports scanned: %d alert(s) generated\n", scan_alerts);

    /* 5. Entropy analysis */
    printf("\nPayload Entropy Analysis:\n");
    /* Normal Modbus read: low entropy */
    uint8_t normal_modbus[] = {
        0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01,
        0x03, 0x00, 0x00, 0x00, 0x0A
    };
    double ent_normal = ids_compute_entropy(normal_modbus, sizeof(normal_modbus));
    printf("  Normal Modbus read:  entropy = %.3f bits\n", ent_normal);

    /* Encrypted / obfuscated payload: high entropy */
    uint8_t random_data[64];
    for (int i = 0; i < 64; i++) random_data[i] = (uint8_t)(rand() % 256);
    double ent_random = ids_compute_entropy(random_data, 64);
    printf("  Random payload:      entropy = %.3f bits\n", ent_random);

    /* Uniform payload: maximum entropy */
    uint8_t uniform[256];
    for (int i = 0; i < 256; i++) uniform[i] = (uint8_t)i;
    double ent_uniform = ids_compute_entropy(uniform, 256);
    printf("  Uniform distribution:entropy = %.3f bits (max: 8.0)\n", ent_uniform);

    /* 6. Behavioral baseline demo */
    printf("\nBehavioral Baseline Deviation:\n");
    /* Build baseline: 100 samples with mean 50, small variance */
    for (int i = 0; i < 100; i++) {
        ids_behavioral_baseline_update(&ids, 0xC0A80101, 50.0 + (double)(i % 5));
    }
    /* Normal traffic */
    double dev = ids_behavioral_deviation(&ids, 0xC0A80101, 52.0);
    printf("  Normal traffic (52 pkt/s): deviation = %.2f sigma\n", dev);
    /* Anomalous traffic */
    dev = ids_behavioral_deviation(&ids, 0xC0A80101, 500.0);
    printf("  Anomalous traffic (500 pkt/s): deviation = %.2f sigma\n", dev);

    /* 7. Statistics */
    uint64_t inspected, alerts, anomalies;
    ids_get_stats(&ids, &inspected, &alerts, &anomalies);
    printf("\nIDS Statistics:\n");
    printf("  Packets inspected: %llu\n", (unsigned long long)inspected);
    printf("  Alerts generated:  %llu\n", (unsigned long long)alerts);
    printf("  Anomalies detected: %llu\n", (unsigned long long)anomalies);

    printf("\n=== IDS Demo Complete ===\n");
    return 0;
}
