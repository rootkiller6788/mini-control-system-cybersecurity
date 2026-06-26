/**
 * test_firewall.c — Tests for firewall engine
 */
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <time.h>
#include "../include/firewall_engine.h"
#include "../include/packet_filter.h"

static int tests_run = 0;
static int tests_passed = 0;

#define TEST(name) do { tests_run++; printf("  %s... ", name); } while(0)
#define PASS() do { tests_passed++; printf("PASS\n"); } while(0)
#define FAIL(msg) do { printf("FAIL: %s\n", msg); } while(0)

static void test_init() {
    TEST("fw_engine_init");
    fw_engine_t eng;
    int rc = fw_engine_init(&eng);
    assert(rc > 0);
    assert(eng.initialized == 1);
    assert(eng.zone_count >= 3);
    assert(eng.rule_count >= 2);
    PASS();
}

static void test_null_check() {
    TEST("null pointer safety");
    assert(fw_engine_init(NULL) == -1);
    assert(fw_rule_add(NULL, NULL) == -1);
    assert(fw_rule_delete(NULL, 0) == -1);
    assert(fw_conn_lookup(NULL, NULL) == NULL);
    assert(fw_conn_expire(NULL, 0) == 0);
    PASS();
}

static void test_zone_add() {
    TEST("fw_zone_add");
    fw_engine_t eng;
    fw_engine_init(&eng);
    size_t initial = eng.zone_count;

    fw_zone_t z;
    memset(&z, 0, sizeof(z));
    z.zone_id = 100;
    strcpy(z.zone_name, "TestZone");
    z.purdue_level = 2;
    z.min_sl = SL_3;
    z.subnet = 0x0A000000;
    z.subnet_mask = 0xFF000000;
    assert(fw_zone_add(&eng, &z) == 0);
    assert(eng.zone_count == initial + 1);
    /* Duplicate name should fail */
    assert(fw_zone_add(&eng, &z) == -2);
    PASS();
}

static void test_rule_add_delete() {
    TEST("fw_rule_add / fw_rule_delete");
    fw_engine_t eng;
    fw_engine_init(&eng);
    size_t initial = eng.rule_count;

    fw_rule_t rule;
    memset(&rule, 0, sizeof(rule));
    rule.rule_id = 100;
    rule.priority = 5;
    rule.action = FW_ACTION_ALLOW;
    rule.protocol = PROTO_MODBUS_TCP;
    rule.enabled = 1;
    strcpy(rule.description, "TestModbusRule");

    int idx = fw_rule_add(&eng, &rule);
    assert(idx >= 0);
    assert(eng.rule_count == initial + 1);
    /* Duplicate rule_id should fail */
    assert(fw_rule_add(&eng, &rule) == -2);

    /* Delete */
    assert(fw_rule_delete(&eng, 100) == 0);
    assert(eng.rule_count == initial);
    /* Delete non-existent */
    assert(fw_rule_delete(&eng, 999) == -1);
    PASS();
}

static void test_conduit_check() {
    TEST("fw_conduit_check");
    fw_engine_t eng;
    fw_engine_init(&eng);

    /* L3→L3.5(DMZ) should be allowed with SL_3 */
    assert(fw_conduit_check(&eng, 4, 5, SL_3) == 1);
    /* L3→L3.5 with SL_1 should fail (need SL_3) */
    assert(fw_conduit_check(&eng, 4, 5, SL_1) == 0);
    /* No conduit between L0 and L4 */
    assert(fw_conduit_check(&eng, 1, 6, SL_3) == 0);
    PASS();
}

static void test_packet_processing() {
    TEST("fw_process_packet basic");
    fw_engine_t eng;
    fw_engine_init(&eng);

    /* Modbus TCP from L0 zone (192.168.0.x) to L1 zone (192.168.1.x) */
    fw_action_t act = fw_process_packet(&eng,
        0xC0A80001, 0xC0A80101,  /* 192.168.0.1 → 192.168.1.1 */
        12345, 502, IP_PROTO_TCP, /* Modbus TCP */
        NULL, 0);
    /* Should be ALLOW — Modbus L0→L1 is permitted by default rule */
    assert(act == FW_ACTION_ALLOW);

    /* Unknown protocol from internet to L0 should be denied */
    act = fw_process_packet(&eng,
        0x08080808, 0xC0A80001,  /* 8.8.8.8 → 192.168.0.1 */
        12345, 80, IP_PROTO_TCP,
        NULL, 0);
    assert(act == FW_ACTION_DENY);
    PASS();
}

static void test_connection_tracking() {
    TEST("fw_conn_lookup / fw_conn_expire");
    fw_engine_t eng;
    fw_engine_init(&eng);

    fw_flow_key_t key;
    memset(&key, 0, sizeof(key));
    key.src_ip = 0xC0A80001;
    key.dst_ip = 0xC0A80101;
    key.src_port = 12345;
    key.dst_port = 502;
    key.protocol = IP_PROTO_TCP;

    fw_conn_entry_t *entry = fw_conn_lookup(&eng, &key);
    assert(entry != NULL);
    assert(entry->packets == 1);

    /* Same flow should match */
    entry = fw_conn_lookup(&eng, &key);
    assert(entry != NULL);
    assert(entry->packets == 2);

    /* Expire should preserve active flows */
    size_t expired = fw_conn_expire(&eng, time(NULL));
    assert(expired < 10);
    PASS();
}

static void test_stats() {
    TEST("fw_get_stats / fw_stats_reset");
    fw_engine_t eng;
    fw_engine_init(&eng);

    fw_process_packet(&eng, 0xC0A80001, 0xC0A80101, 12345, 502, IP_PROTO_TCP, NULL, 0);
    fw_process_packet(&eng, 0xC0A80001, 0xC0A80101, 12345, 502, IP_PROTO_TCP, NULL, 0);
    fw_process_packet(&eng, 0x08080808, 0xC0A80001, 12345, 80, IP_PROTO_TCP, NULL, 0);

    size_t rules, zones, conns;
    double allow_pct;
    fw_get_stats(&eng, &rules, &zones, &conns, &allow_pct);
    assert(rules > 0);
    assert(zones > 0);
    assert(allow_pct >= 0.0);
    assert(eng.total_packets_processed == 3);

    fw_stats_reset(&eng);
    assert(eng.total_packets_processed == 0);
    PASS();
}

int main() {
    printf("=== Firewall Engine Tests ===\n");
    test_init();
    test_null_check();
    test_zone_add();
    test_rule_add_delete();
    test_conduit_check();
    test_packet_processing();
    test_connection_tracking();
    test_stats();
    printf("=== %d/%d tests passed ===\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
