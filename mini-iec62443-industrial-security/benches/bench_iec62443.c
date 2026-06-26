/**
 * @file bench_iec62443.c
 * @brief Performance benchmarks for IEC 62443 Industrial Security operations
 *
 * Measures throughput of cryptographic primitives and
 * scalability of risk assessment and topology algorithms.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "../include/iec62443_crypto.h"
#include "../include/iec62443_risk.h"
#include "../include/iec62443_zone_conduit.h"
#include "../include/iec62443_defense.h"

#define BENCH_ITERATIONS 10000
#define BENCH_DATA_SIZE  4096

static double now_sec(void)
{
    return (double)clock() / (double)CLOCKS_PER_SEC;
}

static void bench_aes256_encrypt(void)
{
    uint8_t key[32] = {0};
    uint8_t in[16] = {0};
    uint8_t out[16];
    iec62443_aes256_ctx_t ctx;
    iec62443_aes256_init(&ctx, key);

    double start = now_sec();
    for (int i = 0; i < BENCH_ITERATIONS; i++) {
        in[0] = (uint8_t)(i & 0xFF);
        iec62443_aes256_encrypt_block(&ctx, in, out);
    }
    double elapsed = now_sec() - start;
    printf("  AES-256 block encrypt: %d ops in %.3f s = %.0f ops/s\n",
           BENCH_ITERATIONS, elapsed,
           (elapsed > 0 ? BENCH_ITERATIONS / elapsed : 0));
}

static void bench_sha256_hash(void)
{
    uint8_t data[BENCH_DATA_SIZE];
    uint8_t digest[32];
    memset(data, 0xAB, BENCH_DATA_SIZE);
    int n = BENCH_ITERATIONS / 10;
    if (n < 1) n = 1;

    double start = now_sec();
    for (int i = 0; i < n; i++) {
        data[0] = (uint8_t)(i & 0xFF);
        iec62443_sha256(data, BENCH_DATA_SIZE, digest);
    }
    double elapsed = now_sec() - start;
    double mb = (elapsed > 0 ? (n * BENCH_DATA_SIZE) / (elapsed * 1024 * 1024) : 0);
    printf("  SHA-256 (4KB): %d ops in %.3f s = %.1f MB/s\n", n, elapsed, mb);
}

static void bench_crc16(void)
{
    uint8_t data[BENCH_DATA_SIZE];
    memset(data, 0xCD, BENCH_DATA_SIZE);

    double start = now_sec();
    for (int i = 0; i < BENCH_ITERATIONS; i++) {
        data[0] = (uint8_t)(i & 0xFF);
        iec62443_crc16_ibm(data, BENCH_DATA_SIZE);
    }
    double elapsed = now_sec() - start;
    double mb = (elapsed > 0 ? (BENCH_ITERATIONS * BENCH_DATA_SIZE) / (elapsed * 1024 * 1024) : 0);
    printf("  CRC-16-IBM (4KB): %d ops in %.3f s = %.1f MB/s\n", BENCH_ITERATIONS, elapsed, mb);
}

static void bench_hmac(void)
{
    uint8_t key[32];
    uint8_t data[256];
    uint8_t hmac[32];
    memset(key, 0x42, 32);
    memset(data, 0xDE, 256);

    double start = now_sec();
    for (int i = 0; i < BENCH_ITERATIONS; i++) {
        iec62443_hmac_sha256(key, 32, data, 256, hmac);
    }
    double elapsed = now_sec() - start;
    printf("  HMAC-SHA256 (256B): %d ops in %.3f s = %.0f ops/s\n",
           BENCH_ITERATIONS, elapsed,
           (elapsed > 0 ? BENCH_ITERATIONS / elapsed : 0));
}

static void bench_risk_matrix(void)
{
    int n = BENCH_ITERATIONS * 10;
    double start = now_sec();
    for (int i = 0; i < n; i++) {
        iec62443_likelihood_t l = (iec62443_likelihood_t)(i % 5);
        iec62443_impact_t imp = (iec62443_impact_t)((i * 3) % 5);
        iec62443_risk_matrix_lookup(l, imp);
    }
    double elapsed = now_sec() - start;
    printf("  Risk matrix lookup: %d ops in %.3f s = %.0f ops/s\n",
           n, elapsed, (elapsed > 0 ? n / elapsed : 0));
}

static void bench_topology_pathfind(void)
{
    iec62443_topology_t topo;
    iec62443_topology_init(&topo);

    for (uint32_t i = 0; i < 50; i++) {
        iec62443_zone_t z;
        iec62443_zone_init(&z, i, "z", IEC62443_ZONE_BASIC_CTRL, IEC62443_ZONE_LOW);
        iec62443_topology_add_zone(&topo, &z);
    }
    for (uint32_t i = 0; i < 49; i++) {
        iec62443_conduit_t c;
        memset(&c, 0, sizeof(c));
        c.conduit_id = i; c.zone_a_id = i; c.zone_b_id = i + 1;
        c.direction = IEC62443_CONDUIT_BIDIRECTIONAL;
        c.sl_achieved = IEC62443_SL2; c.is_compliant = 1;
        iec62443_topology_add_conduit(&topo, &c);
    }

    int n = BENCH_ITERATIONS / 10;
    if (n < 1) n = 1;
    uint32_t path[64];
    uint32_t path_len;
    double start = now_sec();
    for (int i = 0; i < n; i++) {
        iec62443_topology_find_path(&topo, 0, 49, path, &path_len, 64);
    }
    double elapsed = now_sec() - start;
    printf("  BFS topology (50 nodes): %d ops in %.3f s = %.0f ops/s\n",
           n, elapsed, (elapsed > 0 ? n / elapsed : 0));
}

static void bench_firewall_eval(void)
{
    iec62443_fw_rule_set_t rs;
    iec62443_fw_ruleset_init(&rs);

    for (int i = 0; i < 100; i++) {
        iec62443_fw_rule_t r;
        memset(&r, 0, sizeof(r));
        r.rule_id = (uint32_t)i;
        r.action = (i % 10 == 0) ? IEC62443_FW_DENY : IEC62443_FW_ALLOW;
        r.protocol = (iec62443_protocol_t)(i % IEC62443_PROTO_NUM);
        r.src_zone = (uint32_t)(i % 10);
        r.dst_zone = (uint32_t)((i * 3) % 10);
        r.src_port_start = 0; r.src_port_end = 65535;
        r.dst_port_start = 0; r.dst_port_end = 65535;
        r.is_enabled = 1; r.priority = (uint32_t)i;
        iec62443_fw_add_rule(&rs, &r);
    }
    iec62443_fw_rule_t deny;
    memset(&deny, 0, sizeof(deny));
    deny.rule_id = 999; deny.action = IEC62443_FW_DENY;
    deny.protocol = IEC62443_PROTO_NUM;
    deny.src_zone = 0xFFFFFFFF; deny.dst_zone = 0xFFFFFFFF;
    deny.src_port_start = 0; deny.src_port_end = 65535;
    deny.dst_port_start = 0; deny.dst_port_end = 65535;
    deny.is_enabled = 1; deny.priority = 1000;
    iec62443_fw_add_rule(&rs, &deny);

    double start = now_sec();
    for (int i = 0; i < BENCH_ITERATIONS; i++) {
        iec62443_fw_evaluate(&rs, (iec62443_protocol_t)(i % IEC62443_PROTO_NUM),
                             (uint32_t)(i % 10), (uint32_t)((i * 5) % 10),
                             (uint16_t)(i % 65536), (uint16_t)((i * 7) % 65536));
    }
    double elapsed = now_sec() - start;
    printf("  Firewall eval (100 rules): %d ops in %.3f s = %.0f ops/s\n",
           BENCH_ITERATIONS, elapsed,
           (elapsed > 0 ? BENCH_ITERATIONS / elapsed : 0));
}

static void bench_pbkdf2(void)
{
    uint8_t password[] = "test";
    uint8_t salt[16] = {0};
    uint8_t dk[32];

    double start = now_sec();
    for (int i = 0; i < 100; i++) {
        iec62443_pbkdf2_hmac_sha256(password, 4, salt, 1000, dk, 32);
    }
    double elapsed = now_sec() - start;
    printf("  PBKDF2 (1K iter): 100 ops in %.3f s = %.1f ops/s\n",
           elapsed, (elapsed > 0 ? 100.0 / elapsed : 0));
}

int main(void)
{
    printf("IEC 62443 Industrial Security -- Performance Benchmarks\n");
    printf("Iterations per test: %d\n\n", BENCH_ITERATIONS);

    printf("Cryptographic Primitives:\n");
    bench_aes256_encrypt();
    bench_sha256_hash();
    bench_hmac();
    bench_crc16();
    bench_pbkdf2();

    printf("\nSecurity Algorithms:\n");
    bench_risk_matrix();
    bench_topology_pathfind();
    bench_firewall_eval();

    printf("\nBenchmarks complete.\n");
    return 0;
}
