/**
 * @file vlan_8021q.h
 * @brief IEEE 802.1Q Virtual LAN (VLAN) for ICS Network Segmentation
 *
 * Implements the core VLAN concepts defined in IEEE 802.1Q-2022:
 * Bridges and Bridged Networks. In industrial control systems, VLANs
 * are the primary Layer 2 mechanism for implementing network segmentation
 * between safety zones, control zones, and supervisory zones.
 *
 * The 802.1Q tag (4 bytes) is inserted between the Source MAC and EtherType/
 * Length fields, containing:
 *   - TPID (Tag Protocol Identifier): 0x8100 (2 bytes)
 *   - PCP (Priority Code Point): 3 bits
 *   - DEI (Drop Eligible Indicator): 1 bit
 *   - VID (VLAN Identifier): 12 bits (1-4094, 0=no VLAN, 4095=reserved)
 *
 * Reference: IEEE 802.1Q-2022 Section 9 - VLAN Bridge Operation
 * Reference: IEC 62443-3-2:2020 - Zone segmentation via VLAN
 * Reference: NIST SP 800-82 Rev.3 - ICS Network Segmentation
 *
 * Knowledge Coverage:
 *   L1 (Definitions): VLAN ID, Tag, Trunk Port, Access Port, Native VLAN, PVID
 *   L2 (Core Concepts): VLAN isolation, broadcast domain separation, trunking
 *   L3 (Structures): 802.1Q tag frame format, VLAN membership table
 *   L4 (Standards): IEEE 802.1Q, IEEE 802.1D (STP with VLAN), IEC 62443
 *   L5 (Algorithms): VLAN pruning, VTP synchronization, MSTP instance mapping
 */

#ifndef VLAN_8021Q_H
#define VLAN_8021Q_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

/* ============================================================
 * L1: IEEE 802.1Q Constants and Definitions
 * ============================================================ */

/** Valid VLAN ID range per IEEE 802.1Q-2022 Table 9-2 */
#define VLAN_ID_MIN      1
#define VLAN_ID_MAX      4094
#define VLAN_ID_NONE     0
#define VLAN_ID_RESERVED 4095

/** 802.1Q Tag constants */
#define VLAN_TPID         0x8100
#define VLAN_TPID_QinQ    0x88A8
#define VLAN_PCP_MAX      7
#define VLAN_VID_MASK     0x0FFF
#define VLAN_PCP_SHIFT    13
#define VLAN_DEI_MASK     0x1000

/** IEEE 802.1Q PCP to traffic class mapping */
#define PCP_NUM_LEVELS    8

typedef enum {
    PCP_BACKGROUND        = 0,
    PCP_BEST_EFFORT       = 1,
    PCP_EXCELLENT_EFFORT  = 2,
    PCP_CRITICAL_APP      = 3,
    PCP_VIDEO             = 4,
    PCP_VOICE             = 5,
    PCP_INTERNETWORK_CTRL = 6,
    PCP_NETWORK_CTRL      = 7
} vlan_pcp_t;

extern const char* const vlan_pcp_names[PCP_NUM_LEVELS];

/* ============================================================
 * L1: Port Types for VLAN-aware bridges (IEEE 802.1Q-2022 Sec 8.6)
 * ============================================================ */
typedef enum {
    PORT_TYPE_ACCESS      = 0,
    PORT_TYPE_TRUNK       = 1,
    PORT_TYPE_HYBRID      = 2
} vlan_port_type_t;

extern const char* const vlan_port_type_names[];

/* ============================================================
 * L3: IEEE 802.1Q Tag Control Information (TCI) structure
 *
 * TCI is 16 bits: PCP[15:13] | DEI[12] | VID[11:0]
 * Reference: IEEE 802.1Q-2022 Figure 9-2
 * ============================================================ */
typedef struct {
    uint16_t pcp     : 3;
    uint16_t dei     : 1;
    uint16_t vid     : 12;
} vlan_tci_t;

typedef struct {
    uint16_t    tpid;
    vlan_tci_t  tci;
} vlan_tag_t;

/* ============================================================
 * L1: VLAN port configuration (IEEE 802.1Q-2022 Sec 8.6.2)
 * ============================================================ */
#define MAX_VLAN_MEMBERSHIP 256
#define PORT_NAME_MAX       32

typedef struct {
    uint32_t    port_id;
    char        name[PORT_NAME_MAX];
    vlan_port_type_t type;
    uint16_t    pvid;
    uint16_t    untagged_vlans[MAX_VLAN_MEMBERSHIP];
    uint16_t    untagged_count;
    uint16_t    tagged_vlans[MAX_VLAN_MEMBERSHIP];
    uint16_t    tagged_count;
    bool        ingress_filtering_enabled;
    bool        acceptable_frame_types_all;
} vlan_port_config_t;

/* ============================================================
 * L1: VLAN instance (logical network segment)
 * ============================================================ */
#define VLAN_NAME_MAX 64

typedef struct {
    uint16_t    vlan_id;
    char        name[VLAN_NAME_MAX];
    uint32_t    member_ports[64];
    uint32_t    member_count;
    bool        is_management_vlan;
    bool        is_voice_vlan;
    bool        is_safety_vlan;
    vlan_pcp_t  default_priority;
    uint32_t    ip_subnet;
    uint32_t    subnet_mask;
} vlan_instance_t;

/* ============================================================
 * L3: VLAN-aware Bridge (industrial Ethernet switch)
 * ============================================================ */
#define MAX_BRIDGE_PORTS    48
#define MAX_BRIDGE_VLANS    256
#define BRIDGE_NAME_MAX     64

typedef struct {
    char                name[BRIDGE_NAME_MAX];
    uint16_t            bridge_priority;
    uint8_t             bridge_mac[6];
    vlan_port_config_t  ports[MAX_BRIDGE_PORTS];
    uint32_t            port_count;
    vlan_instance_t     vlans[MAX_BRIDGE_VLANS];
    uint32_t            vlan_count;
    uint16_t            management_vlan_id;
    bool                mstp_enabled;
    bool                vtp_enabled;
    bool                gvrp_enabled;
} vlan_bridge_t;

/* ============================================================
 * L2: VLAN Management API
 * ============================================================ */

vlan_bridge_t* vlan_bridge_create(const char* name, uint16_t bridge_prio);
void vlan_bridge_destroy(vlan_bridge_t** bridge);
int vlan_bridge_add_port(vlan_bridge_t* bridge, const char* port_name,
                         vlan_port_type_t type, uint16_t pvid);
int vlan_bridge_create_vlan(vlan_bridge_t* bridge, uint16_t vlan_id,
                            const char* name, bool is_safety_vlan);
int vlan_port_add_tagged(vlan_bridge_t* bridge, uint32_t port_idx, uint16_t vlan_id);
int vlan_port_add_untagged(vlan_bridge_t* bridge, uint32_t port_idx, uint16_t vlan_id);

/**
 * Encode an 802.1Q tag from PCP, DEI, and VID.
 * tag = (0x8100 << 16) | ((pcp & 0x7) << 13) | ((dei & 0x1) << 12) | (vid & 0xFFF)
 */
uint32_t vlan_tag_encode(uint8_t pcp, uint8_t dei, uint16_t vid);

/**
 * Decode an 802.1Q tag into TCI components.
 * @return TPID value (0x8100 standard, 0x88A8 Q-in-Q).
 */
uint16_t vlan_tag_decode(uint32_t tag, vlan_tci_t* tci_out);

bool vlan_port_is_member(const vlan_bridge_t* bridge, uint32_t port_idx, uint16_t vlan_id);
int vlan_bridge_validate(const vlan_bridge_t* bridge, char* err_buf, size_t buf_sz);

/**
 * VLAN pruning per IEEE 802.1Q-2022 Section 8.8.7.
 * Removes ports from VLANs where they are not needed.
 * Complexity: O(V * P)
 */
int vlan_bridge_prune(vlan_bridge_t* bridge, const uint8_t* active_ports,
                      size_t active_mask_len);

/**
 * Configure Purdue Model VLAN layout:
 *   VLAN 10: L4/5 Enterprise
 *   VLAN 20: L3.5 DMZ
 *   VLAN 30: L3 Manufacturing Ops
 *   VLAN 40: L2 Supervisory Control
 *   VLAN 50: L1 Basic Control
 *   VLAN 60: L0 Field Devices
 *   VLAN 99: Safety (SIS isolated)
 */
int vlan_bridge_configure_purdue(vlan_bridge_t* bridge);
int vlan_bridge_export_config(const vlan_bridge_t* bridge, char* buf, size_t bufsz);
uint16_t vlan_ingress_vlan_for_port(const vlan_bridge_t* bridge, uint32_t port_idx);
bool vlan_are_isolated(const vlan_bridge_t* bridge, uint16_t vlan_a, uint16_t vlan_b);
void vlan_bridge_print_summary(const vlan_bridge_t* bridge);

#endif /* VLAN_8021Q_H */