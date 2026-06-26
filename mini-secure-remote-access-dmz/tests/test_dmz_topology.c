#include "dmz_topology.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>
int main(void) {
    dmz_topology_t topo;
    dmz_topology_init(&topo);
    assert(topo.zone_count == 6);
    assert(topo.rule_count >= 6);
    assert(topo.architecture == DMZ_DUAL_TIER);
    assert(topo.outer_firewall_strict == 1);
    int dist = dmz_topology_security_distance(&topo, ZONE_ENTERPRISE, ZONE_CONTROL);
    assert(dist >= 1);
    dist = dmz_topology_security_distance(&topo, ZONE_CONTROL, ZONE_EXTERNAL);
    assert(dist >= 4); /* Must go through DMZ: CONTROL->SUPERVISORY->MANUFACTURING->DMZ->ENTERPRISE->EXTERNAL */
    char violations[4096];
    assert(dmz_topology_validate_iec62443(&topo, violations, sizeof(violations)) == 0);
    assert(dmz_topology_lookup_zone(&topo, 0xC0A80205u) == ZONE_CONTROL);
    assert(dmz_topology_lookup_zone(&topo, 0x0A000001u) == ZONE_ENTERPRISE);
    assert(dmz_topology_check_traffic(&topo, ZONE_CONTROL, ZONE_ENTERPRISE, 6, 80) == TRAFFIC_DENY);
    assert(topo.service_count == 4);
    assert(dmz_topology_add_zone(NULL, NULL) == -1);
    assert(dmz_topology_lookup_zone(&topo, 0x01020304u) == 0);
    printf("All dmz_topology tests PASSED\n");
    return 0;
}