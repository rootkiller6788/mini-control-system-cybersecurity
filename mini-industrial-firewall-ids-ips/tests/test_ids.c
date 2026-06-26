/**
 * test_ids.c — Tests for IDS engine
 */
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <math.h>
#include "../include/ids_engine.h"

static int tests_run = 0, tests_passed = 0;
#define T(n) do { tests_run++; printf("  %s... ", n); } while(0)
#define P() do { tests_passed++; printf("PASS\n"); } while(0)
#define F(m) do { printf("FAIL: %s\n", m); } while(0)

static void test_init() {
    T("ids_engine_init");
    ids_engine_t eng;
    int rc = ids_engine_init(&eng);
    assert(rc > 0);
    assert(eng.initialized == 1);
    assert(eng.sig_count >= 4);
    assert(eng.state == IDS_ENGINE_RUNNING);
    P();
}

static void test_signature_ops() {
    T("signature add/delete/enable");
    ids_engine_t eng;
    ids_engine_init(&eng);
    size_t initial = eng.sig_count;

    ids_signature_t sig;
    memset(&sig, 0, sizeof(sig));
    sig.sig_id = 1000;
    sig.type = IDS_SIG_EXACT_MATCH;
    sig.severity = IDS_SEV_HIGH;
    sig.enabled = 1;
    strcpy(sig.name, "TEST_SIG");
    memcpy(sig.pattern, "ATTACK", 6);
    sig.pattern_len = 6;

    assert(ids_signature_add(&eng, &sig) == 0);
    assert(eng.sig_count == initial + 1);
    assert(ids_signature_add(&eng, &sig) == -2);

    assert(ids_signature_enable(&eng, 1000, 0) == 0);
    assert(eng.signatures[eng.sig_count - 1].enabled == 0);

    assert(ids_signature_delete(&eng, 1000) == 0);
    assert(eng.sig_count == initial);
    P();
}

static void test_packet_inspection() {
    T("ids_inspect_packet");
    ids_engine_t eng;
    ids_engine_init(&eng);

    /* Modbus write multiple coils — should match sig_id=1 */
    uint8_t modbus_pkt[] = {
        0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x0F,
        0x00, 0x00, 0x00, 0x01, 0x01
    };
    int alerts = ids_inspect_packet(&eng, modbus_pkt, sizeof(modbus_pkt),
                                    0xC0A80001, 0xC0A80101, 12345, 502, 6);
    assert(alerts >= 0);
    assert(eng.packets_inspected == 1);
    P();
}

static void test_entropy() {
    T("ids_compute_entropy");
    /* Uniform distribution over 256 values: H = 8.0 bits */
    uint8_t uniform[256];
    for (int i = 0; i < 256; i++) uniform[i] = (uint8_t)i;
    double h = ids_compute_entropy(uniform, 256);
    assert(h > 7.9 && h < 8.1);
    /* All same byte: H = 0 */
    uint8_t same[100];
    memset(same, 0x42, 100);
    h = ids_compute_entropy(same, 100);
    assert(h < 0.01);
    P();
}

static void test_welford() {
    T("ids_welford_update/mean/variance");
    ids_welford_state_t ws;
    memset(&ws, 0, sizeof(ws));

    double vals[] = {2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0};
    for (int i = 0; i < 8; i++) ids_welford_update(&ws, vals[i]);

    double m = ids_welford_mean(&ws);
    assert(fabs(m - 5.0) < 0.01);
    double v = ids_welford_variance(&ws);
    assert(v > 3.0 && v < 6.0);
    P();
}

static void test_behavioral() {
    T("behavioral baseline");
    ids_engine_t eng;
    ids_engine_init(&eng);

    /* Build baseline */
    for (int i = 0; i < 100; i++) {
        ids_behavioral_baseline_update(&eng, 0xC0A80101, 50.0 + (i % 5));
    }
    double dev = ids_behavioral_deviation(&eng, 0xC0A80101, 50.0);
    assert(dev < 2.0); /* Should be close to mean */
    dev = ids_behavioral_deviation(&eng, 0xC0A80101, 200.0);
    assert(dev > 2.0); /* Far from mean */
    P();
}

static void test_snort_rule() {
    T("ids_load_snort_rule");
    ids_engine_t eng;
    ids_engine_init(&eng);
    int rc = ids_load_snort_rule(&eng, "alert tcp any any -> 192.168.1.0/24 502 (msg:\"MODBUS_SCAN\"; sid:1000001;)");
    assert(rc >= 0);
    P();
}

static void test_pause_resume() {
    T("engine pause/resume");
    ids_engine_t eng;
    ids_engine_init(&eng);
    assert(ids_get_state(&eng) == IDS_ENGINE_RUNNING);
    assert(ids_engine_pause(&eng) == 0);
    assert(ids_get_state(&eng) == IDS_ENGINE_PAUSED);
    assert(ids_engine_resume(&eng) == 0);
    assert(ids_get_state(&eng) == IDS_ENGINE_RUNNING);
    P();
}

int main() {
    printf("=== IDS Engine Tests ===\n");
    test_init();
    test_signature_ops();
    test_packet_inspection();
    test_entropy();
    test_welford();
    test_behavioral();
    test_snort_rule();
    test_pause_resume();
    printf("=== %d/%d tests passed ===\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
