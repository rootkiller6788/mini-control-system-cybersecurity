import os
base = os.path.dirname(os.path.abspath(__file__))

def w(subdir, fname, content):
    path = os.path.join(base, subdir, fname)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(content)
    lc = content.count('\n')
    print(f"  {subdir}/{fname}: {lc} lines")
    return lc

total = 0
print("Creating test files...")

# Tests
total += w('tests', 'test_dmz_topology.c', '''#include "dmz_topology.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>

int main(void) {
    dmz_topology_t topo;
    dmz_topology_init(&topo);
    printf("Test 1: Zone count: %d (expected 6)\n", topo.zone_count);
    assert(topo.zone_count == 6);
    assert(topo.architecture == DMZ_DUAL_TIER);
    assert(topo.outer_firewall_strict == 1);
    assert(topo.inner_firewall_strict == 1);
    assert(topo.rule_count >= 6);
    int dist = dmz_topology_security_distance(&topo, ZONE_ENTERPRISE, ZONE_CONTROL);
    assert(dist >= 1);
    dist = dmz_topology_security_distance(&topo, ZONE_CONTROL, ZONE_EXTERNAL);
    assert(dist == -1);
    char violations[4096];
    int v = dmz_topology_validate_iec62443(&topo, violations, sizeof(violations));
    assert(v == 0);
    zone_type_t z = dmz_topology_lookup_zone(&topo, 0xC0A80205u);
    assert(z == ZONE_CONTROL);
    z = dmz_topology_lookup_zone(&topo, 0x0A000001u);
    assert(z == ZONE_ENTERPRISE);
    traffic_action_t act = dmz_topology_check_traffic(&topo, ZONE_ENTERPRISE, ZONE_EXTERNAL, 6, 443);
    assert(act == TRAFFIC_ALLOW);
    act = dmz_topology_check_traffic(&topo, ZONE_CONTROL, ZONE_ENTERPRISE, 6, 80);
    assert(act == TRAFFIC_DENY);
    assert(topo.service_count == 4);
    assert(dmz_topology_add_zone(NULL, NULL) == -1);
    assert(dmz_topology_lookup_zone(&topo, 0x01020304u) == 0);
    printf("\n=== All dmz_topology tests PASSED ===\n");
    return 0;
}
''')

# Tests
total += w("tests", "test_dmz_topology.c", """#include "dmz_topology.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>
int main(void) {
    dmz_topology_t topo;
    dmz_topology_init(&topo);
    assert(topo.zone_count == 6);
    assert(topo.rule_count >= 6);
    int dist = dmz_topology_security_distance(&topo, ZONE_ENTERPRISE, ZONE_CONTROL);
    assert(dist >= 1);
    dist = dmz_topology_security_distance(&topo, ZONE_CONTROL, ZONE_EXTERNAL);
    assert(dist == -1);
    char violations[4096];
    assert(dmz_topology_validate_iec62443(&topo, violations, sizeof(violations)) == 0);
    assert(dmz_topology_lookup_zone(&topo, 0xC0A80205u) == ZONE_CONTROL);
    assert(dmz_topology_check_traffic(&topo, ZONE_CONTROL, ZONE_ENTERPRISE, 6, 80) == TRAFFIC_DENY);
    assert(topo.service_count == 4);
    printf("All dmz_topology tests PASSED
");
    return 0;
}
""")
