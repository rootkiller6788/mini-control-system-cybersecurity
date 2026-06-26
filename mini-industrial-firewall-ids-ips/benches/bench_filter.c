/**
 * bench_filter.c — Performance benchmark for firewall/IDS operations
 */
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "../include/firewall_engine.h"
#include "../include/ids_engine.h"
#include "../include/packet_filter.h"

static double time_diff_sec(clock_t start, clock_t end) {
    return (double)(end - start) / (double)CLOCKS_PER_SEC;
}

int main() {
    printf("=== Performance Benchmarks ===\n\n");

    /* Benchmark 1: FW packet processing throughput */
    fw_engine_t fw;
    fw_engine_init(&fw);
    const int N = 100000;
    clock_t t0 = clock();
    for (int i = 0; i < N; i++) {
        fw_process_packet(&fw, 0xC0A80001, 0xC0A80101, 12345, 502, 6, NULL, 0);
    }
    clock_t t1 = clock();
    double fw_rate = (double)N / time_diff_sec(t0, t1);
    printf("  FW process_packet: %d packets in %.3f sec (%.0f pkt/s)\n",
           N, time_diff_sec(t0, t1), fw_rate);

    /* Benchmark 2: Connection tracking */
    fw_engine_t fw2;
    fw_engine_init(&fw2);
    t0 = clock();
    fw_flow_key_t key;
    memset(&key, 0, sizeof(key));
    for (int i = 0; i < 50000; i++) {
        key.src_port = (uint16_t)i;
        key.dst_port = 502;
        fw_conn_lookup(&fw2, &key);
    }
    t1 = clock();
    printf("  Connection tracking: 50000 lookups in %.3f sec (%.0f ops/s)\n",
           time_diff_sec(t0, t1), 50000.0 / time_diff_sec(t0, t1));

    /* Benchmark 3: IDS signature matching */
    ids_engine_t ids;
    ids_engine_init(&ids);
    uint8_t pkt[] = {0x00,0x01,0x00,0x00,0x00,0x06,0x01,0x03,0x00,0x00,0x00,0x0A};
    t0 = clock();
    for (int i = 0; i < 10000; i++) {
        ids_inspect_packet(&ids, pkt, sizeof(pkt), 0xC0A80101, 0xC0A80102,
                           (uint16_t)i, 502, 6);
    }
    t1 = clock();
    printf("  IDS inspect: 10000 packets in %.3f sec (%.0f pkt/s)\n",
           time_diff_sec(t0, t1), 10000.0 / time_diff_sec(t0, t1));

    /* Benchmark 4: BPF execution */
    pf_program_t prog;
    pf_bpf_insn_t insns[] = {
        { .code = 0x0000, .jt = 0, .jf = 0, .k = 0 },      /* LD #0 */
        { .code = 0x0400 | PF_ALU_ADD, .jt = 0, .jf = 0, .k = 1 }, /* ADD #1 */
        { .code = 0x0500 | PF_JMP_JEQ, .jt = 1, .jf = 0, .k = 1 }, /* JEQ #1 → ret 1 */
        { .code = 0x0600, .jt = 0, .jf = 0, .k = 0 },              /* RET 0 */
    };
    pf_bpf_compile(&prog, insns, 4);
    uint8_t test_buf[64] = {0};
    t0 = clock();
    int sum = 0;
    for (int i = 0; i < 500000; i++) {
        sum += pf_bpf_execute(&prog, test_buf, 64);
    }
    t1 = clock();
    printf("  BPF execute: 500000 runs in %.3f sec (%.0f ops/s) [sum=%d]\n",
           time_diff_sec(t0, t1), 500000.0 / time_diff_sec(t0, t1), sum);

    /* Benchmark 5: Entropy calculation */
    uint8_t data[1024];
    for (int i = 0; i < 1024; i++) data[i] = (uint8_t)(i % 256);
    t0 = clock();
    double total_entropy = 0.0;
    for (int i = 0; i < 10000; i++) {
        total_entropy += ids_compute_entropy(data, 1024);
    }
    t1 = clock();
    printf("  Entropy: 10000 * 1KB in %.3f sec (%.0f MB/s) [sum=%.1f]\n",
           time_diff_sec(t0, t1),
           (10000.0 * 1024.0) / (1024.0 * 1024.0 * time_diff_sec(t0, t1)),
           total_entropy);

    printf("\n=== Benchmarks Complete ===\n");
    return 0;
}
