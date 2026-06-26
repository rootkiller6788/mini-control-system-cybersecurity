#include "dmz_topology.h"
#include "firewall_rules.h"
#include <stdio.h>
int main(void) {
    printf("=== Example 1: Purdue Model DMZ Design ===\n\n");
    dmz_topology_t topo;
    dmz_topology_init(&topo);
    printf("DMZ Architecture: %s\n", topo.architecture == DMZ_DUAL_TIER ? "Dual-Tier" : "Other");
    printf("Zones defined: %d\n", topo.zone_count);
    for (int i = 0; i < topo.zone_count; i++) {
        printf("  Zone %d: %s (Type=0x%02x, Level=%d, SecLevel=%d)\n",
               i, topo.zones[i].name, topo.zones[i].type,
               topo.zones[i].purdue_level, topo.zones[i].security_level);
    }
    printf("\nConnectivity Rules: %d\n", topo.rule_count);
    for (int i = 0; i < topo.rule_count; i++) {
        printf("  Rule %d: 0x%02x -> 0x%02x action=%d enc=%d auth=%d\n",
               i, topo.connectivity_rules[i].from_zone,
               topo.connectivity_rules[i].to_zone,
               topo.connectivity_rules[i].default_action,
               topo.connectivity_rules[i].require_encryption,
               topo.connectivity_rules[i].require_authentication);
    }
    printf("\nSecurity Distance: Enterprise -> Control = %d hops\n",
           dmz_topology_security_distance(&topo, ZONE_ENTERPRISE, ZONE_CONTROL));
    char violations[4096];
    int v = dmz_topology_validate_iec62443(&topo, violations, sizeof(violations));
    printf("IEC 62443 Compliance Violations: %d\n", v);
    if (v > 0) printf("%s\n", violations);
    printf("\n=== DMZ Design Complete ===\n");
    return 0;
}