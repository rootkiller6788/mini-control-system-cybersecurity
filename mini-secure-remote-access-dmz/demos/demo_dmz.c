#include "dmz_topology.h"
#include "firewall_rules.h"
#include "access_control.h"
#include "vpn_tunnel.h"
#include "secure_auth.h"
#include "ids_inspection.h"
#include <stdio.h>
#include <time.h>
int main(void) {
    printf("========================================\n");
    printf(" ICS Secure Remote Access DMZ Demo\n");
    printf(" IEC 62443-3-3 Compliant Architecture\n");
    printf("========================================\n\n");

    printf("[1] Initializing Purdue Model DMZ Topology...\n");
    dmz_topology_t topo;
    dmz_topology_init(&topo);
    printf("    Zones: %d, Rules: %d, Services: %d\n", topo.zone_count, topo.rule_count, topo.service_count);

    printf("[2] Validating against IEC 62443-3-3...\n");
    char violations[4096];
    int v = dmz_topology_validate_iec62443(&topo, violations, sizeof(violations));
    printf("    Violations: %d (0 = compliant)\n", v);

    printf("[3] Firewall rule processing...\n");
    firewall_config_t fw;
    fw_init(&fw);
    printf("    Default policy: %s\n", fw.default_policy == FW_DROP ? "DENY" : "ALLOW");

    printf("[4] Access control initialization...\n");
    access_control_system_t acs;
    acs_init(&acs);
    printf("    Roles defined: %d\n", acs.role_def_count);

    printf("[5] VPN tunnel establishment...\n");
    vpn_tunnel_t vpn;
    vpn_tunnel_init(&vpn, "dmz-vpn-01", TUNNEL_IPSEC_ESP);
    printf("    Tunnel state: %s\n", vpn.state == TUNNEL_CLOSED ? "CLOSED" : "OTHER");

    printf("[6] Security distance: Enterprise -> Control = %d hops\n",
           dmz_topology_security_distance(&topo, ZONE_ENTERPRISE, ZONE_CONTROL));

    printf("[7] IDS initialized with anomaly detection...\n");
    ids_config_t ids;
    ids_init(&ids);
    printf("    Signature detection: %s, Anomaly detection: %s\n",
           ids.signature_detection_enabled ? "ON" : "OFF",
           ids.anomaly_detection_enabled ? "ON" : "OFF");

    printf("\n=== DMZ Demo Complete ===\n");
    return 0;
}