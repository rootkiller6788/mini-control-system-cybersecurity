/**
 * test_anomaly.c — Tests for anomaly detection engine
 */
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <math.h>
#include "../include/anomaly_detector.h"

static int tests_run = 0, tests_passed = 0;
#define T(n) do { tests_run++; printf("  %s... ", n); } while(0)
#define P() do { tests_passed++; printf("PASS\n"); } while(0)

static void test_welford_math() {
    T("Welford online variance");
    ad_welford_t w;
    ad_welford_init(&w);
    assert(w.count == 0);

    double vals[] = {10.0, 12.0, 14.0, 16.0, 18.0};
    for (int i = 0; i < 5; i++) ad_welford_update(&w, vals[i]);
    double m = ad_welford_mean(&w);
    assert(fabs(m - 14.0) < 0.001);
    double v = ad_welford_variance(&w);
    /* Population: values are [10,12,14,16,18], var = 10 */
    assert(fabs(v - 10.0) < 0.01);
    double s = ad_welford_stddev(&w);
    assert(fabs(s - sqrt(10.0)) < 0.01);
    P();
}

static void test_welford_zscore() {
    T("Welford Z-score");
    ad_welford_t w;
    ad_welford_init(&w);
    for (int i = 0; i < 100; i++) ad_welford_update(&w, 50.0 + (i % 5));
    double z_near = ad_welford_zscore(&w, 52.0);
    assert(fabs(z_near) < 2.0);
    double z_far = ad_welford_zscore(&w, 100.0);
    assert(fabs(z_far) > 5.0);
    P();
}

static void test_ema() {
    T("EMA smoothing");
    ad_ema_t ema;
    ad_ema_init(&ema, 0.3, 0.1);
    for (int i = 0; i < 50; i++) ad_ema_update(&ema, 100.0);
    assert(fabs(ad_ema_get(&ema) - 100.0) < 1.0);
    ad_ema_update(&ema, 200.0);
    assert(ad_ema_get(&ema) > 100.0 && ad_ema_get(&ema) < 200.0);
    P();
}

static void test_cusum() {
    T("CUSUM change detection");
    ad_cusum_t c;
    ad_cusum_init(&c, 10.0, 0.5);
    time_t t = 1000;
    /* Feed baseline values: mean ~1.0, well below threshold */
    for (int i = 0; i < 50; i++) {
        (void)ad_cusum_update(&c, 1.0, t++);
    }
    /* Reset and feed values near zero to establish baseline */
    ad_cusum_reset(&c);
    for (int i = 0; i < 30; i++) {
        (void)ad_cusum_update(&c, 0.5, t++);
    }
    /* Now feed elevated values → should trigger */
    int triggered = 0;
    for (int i = 0; i < 10; i++) {
        if (ad_cusum_update(&c, 3.0, t++)) triggered = 1;
    }
    assert(triggered == 1);
    P();
}

static void test_mad() {
    T("Median Absolute Deviation");
    double vals[] = {1.0, 2.0, 2.0, 3.0, 4.0, 7.0, 9.0};
    double mad;
    double median = ad_mad_threshold(vals, 7, &mad);
    assert(fabs(median - 3.0) < 0.01);
    assert(mad > 0.0);
    P();
}

static void test_engine() {
    T("ad_engine full test");
    ad_engine_t eng;
    assert(ad_engine_init(&eng) == 0);
    assert(eng.initialized == 1);

    /* Establish baseline */
    for (int i = 0; i < 200; i++) {
        ad_detect(&eng, 0xC0A80101, 100.0 + (i % 10), 0.5, 200.0, time(NULL), NULL);
    }
    uint64_t anomalies, events;
    size_t profiles;
    ad_get_stats(&eng, &anomalies, &events, &profiles);
    assert(events > 0);
    assert(profiles > 0);
    P();
}

int main() {
    printf("=== Anomaly Detection Tests ===\n");
    test_welford_math();
    test_welford_zscore();
    test_ema();
    test_cusum();
    test_mad();
    test_engine();
    printf("=== %d/%d tests passed ===\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
