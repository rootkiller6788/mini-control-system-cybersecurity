#include "firewall_rules.h"
#include <stdio.h>
#include <string.h>
#include <time.h>
int main(void) {
    firewall_config_t fw;
    fw_init(&fw);
    for (int i = 0; i < 100; i++) {
        fw_rule_t r; memset(&r, 0, sizeof(r));
        r.enabled = 1; r.action = (i % 3 == 0) ? FW_DROP : FW_ACCEPT;
        r.dst_port_min = (uint16_t)(i * 100); r.dst_port_max = (uint16_t)(i * 100 + 99);
        r.protocol = (i % 2 == 0) ? PROTO_TCP : PROTO_UDP;
        r.priority = (uint32_t)i;
        fw_add_rule(&fw, &r);
    }
    printf("Benchmark: 100 rules, 100000 packets...\n");
    clock_t start = clock();
    for (int i = 0; i < 100000; i++) {
        fw_process_packet(&fw, 0x0A000001u + (i % 256), (uint16_t)(1024 + i),
                          0xC0A80101u + (i % 128), (uint16_t)(80 + (i % 1000)),
                          (i % 2 == 0) ? PROTO_TCP : PROTO_UDP, NULL, 0);
    }
    clock_t end = clock();
    double elapsed = (double)(end - start) / CLOCKS_PER_SEC;
    printf("Elapsed: %.3f sec (%.0f pps)\n", elapsed, 100000.0 / elapsed);
    printf("Packets: %llu, Bytes: %llu\n",
           (unsigned long long)fw.total_packets_processed,
           (unsigned long long)fw.total_bytes_filtered);
    return 0;
}