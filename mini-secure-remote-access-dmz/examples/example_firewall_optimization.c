#include "firewall_rules.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>
int main(void) {
    printf("=== Example 4: Firewall Rule Optimization ===\n\n");
    firewall_config_t fw;
    fw_init(&fw);
    fw_rule_t r;
    for (int i = 0; i < 5; i++) {
        memset(&r, 0, sizeof(r));
        r.enabled = 1; r.action = (i % 2 == 0) ? FW_ACCEPT : FW_DROP;
        r.dst_port_min = 80 + i; r.dst_port_max = 80 + i;
        r.protocol = PROTO_TCP; r.priority = (uint32_t)(1000 - i * 100);
        fw_add_rule(&fw, &r);
    }
    printf("Rules before optimization: %d\n", fw.rule_count);
    double cx_before = fw_ruleset_complexity(&fw);
    printf("Complexity before: %.4f\n", cx_before);
    int removed = fw_remove_redundant_rules(&fw);
    printf("Removed %d redundant rules\n", removed);
    double cx_after = fw_ruleset_complexity(&fw);
    printf("Complexity after: %.4f\n", cx_after);
    char report[2048];
    int conflicts = fw_report_conflicts(&fw, report, sizeof(report));
    printf("Conflicts: %d\n%s\n", conflicts, report);
    printf("\n=== Firewall Optimization Complete ===\n");
    return 0;
}