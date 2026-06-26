/**
 * dmz_topology.h — DMZ (Demilitarized Zone) Topology for ICS/SCADA
 *
 * Implements the Purdue Enterprise Reference Architecture (PERA) model
 * for industrial control system network segmentation with secure DMZ.
 *
 * Reference: IEC 62443-3-3, NIST SP 800-82 Rev.2, Purdue Model (ISA-95)
 * Course: Purdue ECE 602, CMU 24-677, RWTH Aachen Industrial Control Systems
 * Knowledge Level: L1 (Definitions) + L3 (Engineering Structures)
 */

#ifndef DMZ_TOPOLOGY_H
#define DMZ_TOPOLOGY_H

#include <stdint.h>
#include <stddef.h>

/* ─── Purdue Model Levels (ISA-95 / IEC 62264) ────────────────────── */

typedef enum {
    PURDUE_LEVEL_0 = 0,  /* Physical Process: sensors, actuators */
    PURDUE_LEVEL_1 = 1,  /* Basic Control: PLC, RTU, VFD */
    PURDUE_LEVEL_2 = 2,  /* Area Supervisory: HMI, SCADA, local historians */
    PURDUE_LEVEL_3 = 3,  /* Site Manufacturing: MES, batch, plant historian */
    PURDUE_LEVEL_3_5 = 4,/* DMZ: jump servers, AV, patch management, remote access */
    PURDUE_LEVEL_4 = 5,  /* Enterprise: ERP, email, internet */
    PURDUE_LEVEL_5 = 6   /* External: cloud, third-party, VPN endpoints */
} purdue_level_t;

typedef enum {
    ZONE_ENTERPRISE    = 0x01,
    ZONE_DMZ           = 0x02,
    ZONE_MANUFACTURING = 0x04,
    ZONE_SUPERVISORY   = 0x08,
    ZONE_CONTROL       = 0x10,
    ZONE_FIELD         = 0x20,
    ZONE_EXTERNAL      = 0x40
} zone_type_t;

typedef enum {
    DMZ_SINGLE_TIER  = 0,
    DMZ_DUAL_TIER    = 1,
    DMZ_MULTI_TIER   = 2,
    DMZ_SERVICE_TIER = 3
} dmz_architecture_t;

typedef enum {
    SECLEVEL_UNCLASSIFIED = 0,
    SECLEVEL_RESTRICTED   = 1,
    SECLEVEL_CONFIDENTIAL = 2,
    SECLEVEL_SECRET       = 3,
    SECLEVEL_CRITICAL     = 4
} security_level_t;

#define MAX_ZONE_NAME    64
#define MAX_ZONE_SUBNETS  8
#define MAX_IPV4_LEN      16

typedef struct {
    uint32_t network_addr;
    uint8_t  prefix_len;
    char     description[48];
} subnet_t;

typedef struct {
    char             name[MAX_ZONE_NAME];
    zone_type_t      type;
    purdue_level_t   purdue_level;
    security_level_t security_level;
    subnet_t         subnets[MAX_ZONE_SUBNETS];
    uint8_t          subnet_count;
    uint8_t          requires_dmz;
    uint8_t          allows_internet;
    uint32_t         zone_id;
} network_zone_t;

typedef enum {
    DMZ_SERVICE_JUMP_SERVER       = 0,
    DMZ_SERVICE_PATCH_MANAGEMENT  = 1,
    DMZ_SERVICE_AV_SERVER         = 2,
    DMZ_SERVICE_HISTORIAN_REPLICA = 3,
    DMZ_SERVICE_VPN_TERMINATION   = 4,
    DMZ_SERVICE_REMOTE_DESKTOP    = 5,
    DMZ_SERVICE_DOMAIN_CONTROLLER = 6,
    DMZ_SERVICE_WEB_PORTAL        = 7,
    DMZ_SERVICE_FILE_TRANSFER     = 8,
    DMZ_SERVICE_IDS_SENSOR        = 9
} dmz_service_type_t;

typedef struct {
    dmz_service_type_t type;
    char               hostname[64];
    uint32_t           ip_address;
    uint16_t           listen_port;
    uint8_t            requires_mfa;
    uint8_t            allows_direct_control;
    uint8_t            log_all_sessions;
} dmz_service_t;

typedef enum {
    TRAFFIC_ALLOW    = 0,
    TRAFFIC_DENY     = 1,
    TRAFFIC_INSPECT  = 2,
    TRAFFIC_LOG_ONLY = 3
} traffic_action_t;

typedef struct {
    zone_type_t      from_zone;
    zone_type_t      to_zone;
    traffic_action_t default_action;
    uint16_t         max_ports_allowed;
    uint8_t          require_encryption;
    uint8_t          require_authentication;
    const char      *rationale;
} zone_connectivity_rule_t;

#define DMZ_MAX_ZONES    8
#define DMZ_MAX_SERVICES 16
#define DMZ_MAX_RULES   32

typedef struct {
    dmz_architecture_t        architecture;
    network_zone_t            zones[DMZ_MAX_ZONES];
    uint8_t                   zone_count;
    dmz_service_t             dmz_services[DMZ_MAX_SERVICES];
    uint8_t                   service_count;
    zone_connectivity_rule_t  connectivity_rules[DMZ_MAX_RULES];
    uint8_t                   rule_count;
    uint8_t                   outer_firewall_strict;
    uint8_t                   inner_firewall_strict;
    uint8_t                   air_gapped;
} dmz_topology_t;

void dmz_topology_init(dmz_topology_t *topo);
int dmz_topology_add_zone(dmz_topology_t *topo, const network_zone_t *zone);
int dmz_topology_add_service(dmz_topology_t *topo, const dmz_service_t *svc);
int dmz_topology_add_rule(dmz_topology_t *topo,
                          const zone_connectivity_rule_t *rule);
int dmz_topology_validate_iec62443(const dmz_topology_t *topo,
                                   char *violations, size_t bufsize);
int dmz_topology_security_distance(const dmz_topology_t *topo,
                                   zone_type_t src, zone_type_t dst);
zone_type_t dmz_topology_lookup_zone(const dmz_topology_t *topo,
                                     uint32_t ip_addr);
int dmz_topology_generate_rules(const dmz_topology_t *topo,
                                void *rule_array, int max_rules);
traffic_action_t dmz_topology_check_traffic(const dmz_topology_t *topo,
                                            zone_type_t src_zone,
                                            zone_type_t dst_zone,
                                            uint8_t protocol,
                                            uint16_t port);

#endif /* DMZ_TOPOLOGY_H */
