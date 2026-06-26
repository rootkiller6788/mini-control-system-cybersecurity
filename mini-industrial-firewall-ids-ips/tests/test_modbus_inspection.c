/**
 * test_modbus_inspection.c — Tests for Modbus DPI
 */
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "../include/modbus_inspection.h"

static int tests_run = 0, tests_passed = 0;
#define T(n) do { tests_run++; printf("  %s... ", n); } while(0)
#define P() do { tests_passed++; printf("PASS\n"); } while(0)

static void test_mbap_parse() {
    T("mb_parse_mbap");
    uint8_t data[] = {0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01};
    modbus_mbap_t mbap;
    int len = mb_parse_mbap(data, 7, &mbap);
    assert(len == 7);
    assert(mbap.transaction_id == 1);
    assert(mbap.protocol_id == 0);
    assert(mbap.length == 6);
    assert(mbap.unit_id == 1);
    P();
}

static void test_pdu_parse_read() {
    T("mb_parse_pdu read coils");
    uint8_t data[] = {0x01, 0x00, 0x00, 0x00, 0x10};
    modbus_pdu_t pdu;
    int len = mb_parse_pdu(data, 5, &pdu);
    assert(len == 5);
    assert(pdu.function_code == 0x01);
    assert(pdu.payload.read_req.start_addr == 0);
    assert(pdu.payload.read_req.quantity == 16);
    P();
}

static void test_pdu_parse_write() {
    T("mb_parse_pdu write single coil");
    uint8_t data[] = {0x05, 0x00, 0x0A, 0xFF, 0x00};
    modbus_pdu_t pdu;
    int len = mb_parse_pdu(data, 5, &pdu);
    assert(len == 5);
    assert(pdu.function_code == 0x05);
    assert(pdu.payload.write_single.start_addr == 10);
    assert(pdu.payload.write_single.value == 0xFF00);
    P();
}

static void test_is_write_function() {
    T("mb_is_write_function");
    assert(mb_is_write_function(0x05) == 1);
    assert(mb_is_write_function(0x06) == 1);
    assert(mb_is_write_function(0x0F) == 1);
    assert(mb_is_write_function(0x10) == 1);
    assert(mb_is_write_function(0x01) == 0);
    assert(mb_is_write_function(0x03) == 0);
    P();
}

static void test_write_protect() {
    T("write protection");
    mb_write_protect_t wp;
    memset(&wp, 0, sizeof(wp));
    assert(mb_write_protect_set(&wp, 5, 1) == 0);
    assert(mb_write_protect_is_readonly_coil(&wp, 5) == 1);
    assert(mb_write_protect_is_readonly_coil(&wp, 10) == 0);
    assert(mb_write_protect_set_register(&wp, 100, 1) == 0);
    assert(mb_write_protect_is_readonly_register(&wp, 100) == 1);
    assert(mb_write_protect_is_readonly_register(&wp, 200) == 0);
    P();
}

static void test_inspector() {
    T("mb_inspector");
    mb_inspector_t insp;
    assert(mb_inspector_init(&insp) == 0);
    assert(insp.initialized == 1);
    assert(insp.policy_count >= 4);

    /* Read coils should be allowed */
    mb_policy_action_t pol = mb_check_policy(&insp, 0x01, 0, 10);
    assert(pol == MB_POLICY_ALLOW);

    /* Diagnostics should be denied */
    pol = mb_check_policy(&insp, 0x08, 0, 0);
    assert(pol == MB_POLICY_DENY);
    P();
}

static void test_inspect_request() {
    T("mb_inspect_request");
    mb_inspector_t insp;
    mb_inspector_init(&insp);

    /* Read request — should be allowed */
    modbus_adu_t adu;
    memset(&adu, 0, sizeof(adu));
    adu.pdu.function_code = 0x01;
    adu.pdu.payload.read_req.start_addr = 0;
    adu.pdu.payload.read_req.quantity = 10;
    int blocked = 0;
    assert(mb_inspect_request(&insp, &adu, 0x0A000001, &blocked) == 1);
    assert(blocked == 0);

    /* Write to protected coil — should be blocked */
    adu.pdu.function_code = 0x05;
    adu.pdu.payload.write_single.start_addr = 5; /* Protected */
    blocked = 0;
    assert(mb_inspect_request(&insp, &adu, 0x0A000001, &blocked) == 0);
    assert(blocked == 1);

    /* Write to unprotected coil — should be allowed */
    adu.pdu.payload.write_single.start_addr = 500;
    blocked = 0;
    assert(mb_inspect_request(&insp, &adu, 0x0A000001, &blocked) == 1);
    P();
}

static void test_function_code_names() {
    T("function code names");
    assert(strlen(mb_function_code_name(0x03)) > 0);
    assert(strlen(mb_function_code_name(0x10)) > 0);
    assert(strlen(mb_exception_name(0x02)) > 0);
    P();
}

int main() {
    printf("=== Modbus Inspection Tests ===\n");
    test_mbap_parse();
    test_pdu_parse_read();
    test_pdu_parse_write();
    test_is_write_function();
    test_write_protect();
    test_inspector();
    test_inspect_request();
    test_function_code_names();
    printf("=== %d/%d tests passed ===\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
