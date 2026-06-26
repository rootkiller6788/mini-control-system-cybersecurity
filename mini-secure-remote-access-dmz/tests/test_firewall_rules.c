#include "firewall_rules.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>
int main(void) {
    firewall_config_t fw; fw_init(&fw);
    assert(fw.default_policy == FW_DROP);
    fw_rule_t r; memset(&r, 0, sizeof(r));
    r.enabled = 1; r.action = FW_ACCEPT; r.dst_port_min = 80; r.dst_port_max = 80;
    r.protocol = PROTO_TCP; r.priority = 10;
    int idx = fw_add_rule(&fw, &r); assert(idx >= 0);
    fw_match_result_t res = fw_process_packet(&fw, 0x0A000001u, 12345, 0x0A000002u, 80, PROTO_TCP, (const uint8_t*)"GET", 3);
    assert(res.action == FW_ACCEPT);
    res = fw_process_packet(&fw, 0x0A000001u, 12345, 0x0A000002u, 22, PROTO_TCP, NULL, 0);
    assert(res.action == FW_DROP);
    fw_rule_t r2; memset(&r2, 0, sizeof(r2));
    r2.enabled = 1; r2.action = FW_ACCEPT; r2.dst_port_min = 80; r2.dst_port_max = 80;
    r2.protocol = PROTO_TCP; r2.priority = 20;
    rule_conflict_t c = fw_detect_conflict(&r, &r2); assert(c == CONFLICT_REDUNDANT);
    fw_rule_t r3; memset(&r3, 0, sizeof(r3));
    r3.enabled = 1; r3.action = FW_DROP; r3.dst_port_min = 443; r3.dst_port_max = 443;
    r3.protocol = PROTO_TCP;
    c = fw_detect_conflict(&r, &r3); assert(c == CONFLICT_NONE);
    fw_delete_rule(&fw, 0);
    double cx = fw_ruleset_complexity(&fw); assert(cx >= 0.0);
    fw_remove_redundant_rules(&fw);
    assert(fw_add_rule(NULL, NULL) == -1);
    printf("All firewall_rules tests PASSED\n");
    return 0;
}