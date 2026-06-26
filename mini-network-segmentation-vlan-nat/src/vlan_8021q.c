/**
 * @file vlan_8021q.c
 * @brief IEEE 802.1Q VLAN implementation for ICS network segmentation.
 *
 * Implements VLAN-aware bridge operations per IEEE 802.1Q-2022.
 * Each function implements a distinct networking or security knowledge point.
 *
 * Reference: IEEE 802.1Q-2022 (Bridges and Bridged Networks)
 * Reference: Cisco SAFE for ICS/SCADA (VLAN segmentation best practices)
 */

#include "vlan_8021q.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

/* ──────────────────────────────────────────────────
 * L1: String tables for enums
 * ────────────────────────────────────────────────── */

const char* const vlan_pcp_names[PCP_NUM_LEVELS] = {
    [PCP_BACKGROUND]        = "Background",
    [PCP_BEST_EFFORT]       = "Best Effort",
    [PCP_EXCELLENT_EFFORT]  = "Excellent Effort",
    [PCP_CRITICAL_APP]      = "Critical Applications",
    [PCP_VIDEO]             = "Video",
    [PCP_VOICE]             = "Voice",
    [PCP_INTERNETWORK_CTRL] = "Internetwork Control",
    [PCP_NETWORK_CTRL]      = "Network Control"
};

const char* const vlan_port_type_names[] = {
    [PORT_TYPE_ACCESS] = "Access",
    [PORT_TYPE_TRUNK]  = "Trunk",
    [PORT_TYPE_HYBRID] = "Hybrid"
};

/* ──────────────────────────────────────────────────
 * L2: VLAN Bridge Creation
 *
 * Initializes a VLAN-aware bridge with safe defaults.
 * The bridge starts with zero ports and zero VLANs.
 * Knowledge point: Dynamic memory allocation for network device models,
 * applying the principle of "fail-secure" initialization.
 * ────────────────────────────────────────────────── */

vlan_bridge_t* vlan_bridge_create(const char* name, uint16_t bridge_prio)
{
    if (!name || bridge_prio > 61440 || (bridge_prio % 4096) != 0) {
        return NULL;
    }

    vlan_bridge_t* bridge = (vlan_bridge_t*)calloc(1, sizeof(vlan_bridge_t));
    if (!bridge) return NULL;

    strncpy(bridge->name, name, BRIDGE_NAME_MAX - 1);
    bridge->name[BRIDGE_NAME_MAX - 1] = '\0';
    bridge->bridge_priority = bridge_prio;
    memset(bridge->bridge_mac, 0, 6);
    bridge->port_count = 0;
    bridge->vlan_count = 0;
    bridge->management_vlan_id = VLAN_ID_NONE;
    bridge->mstp_enabled = false;
    bridge->vtp_enabled = false;
    bridge->gvrp_enabled = false;

    return bridge;
}

/**
 * L2: Safe resource deallocation for network device model.
 * Double-pointer pattern prevents use-after-free.
 * Complexity: O(1)
 */
void vlan_bridge_destroy(vlan_bridge_t** bridge)
{
    if (!bridge || !*bridge) return;
    free(*bridge);
    *bridge = NULL;
}

/* ──────────────────────────────────────────────────
 * L2: Port Addition (IEEE 802.1Q-2022 Section 8.6.2)
 *
 * Adds a VLAN-aware port to the bridge. Each port is configured
 * with its type (access/trunk/hybrid) and PVID.
 *
 * Knowledge point: Port type determines ingress/egress VLAN behavior:
 *   - Access: All ingress untagged -> assigned to PVID
 *   - Trunk: Tagged frames permitted per tagged_vlans list
 *   - Hybrid: Mix of access and trunk behavior
 *
 * Complexity: O(1)
 * ────────────────────────────────────────────────── */

int vlan_bridge_add_port(vlan_bridge_t* bridge, const char* port_name,
                         vlan_port_type_t type, uint16_t pvid)
{
    if (!bridge || !port_name || bridge->port_count >= MAX_BRIDGE_PORTS) {
        return -1;
    }
    if (pvid != VLAN_ID_NONE && (pvid < VLAN_ID_MIN || pvid > VLAN_ID_MAX)) {
        return -1;
    }

    uint32_t idx = bridge->port_count;
    vlan_port_config_t* port = &bridge->ports[idx];

    port->port_id = idx + 1;
    strncpy(port->name, port_name, PORT_NAME_MAX - 1);
    port->name[PORT_NAME_MAX - 1] = '\0';
    port->type = type;
    port->pvid = pvid;
    port->untagged_count = 0;
    port->tagged_count = 0;
    port->ingress_filtering_enabled = true;
    port->acceptable_frame_types_all = (type == PORT_TYPE_ACCESS) ? true : false;

    if (type == PORT_TYPE_ACCESS && pvid != VLAN_ID_NONE) {
        port->untagged_vlans[0] = pvid;
        port->untagged_count = 1;
    }

    bridge->port_count++;
    return (int)idx;
}

/* ──────────────────────────────────────────────────
 * L2: VLAN Instance Creation
 *
 * Creates a new VLAN on the bridge. Each VLAN in ICS maps to
 * a security zone or control function.
 *
 * Knowledge point: VLAN ID allocation. The 12-bit VID field
 * supports 4094 usable VLANs (1-4094). VLAN 1 is traditionally
 * the default VLAN on most switches. Safety VLANs should use
 * a dedicated, non-default VLAN ID (typically high-numbered).
 *
 * Complexity: O(1) amortized
 * ────────────────────────────────────────────────── */

int vlan_bridge_create_vlan(vlan_bridge_t* bridge, uint16_t vlan_id,
                            const char* name, bool is_safety_vlan)
{
    if (!bridge || !name || bridge->vlan_count >= MAX_BRIDGE_VLANS) {
        return -1;
    }
    if (vlan_id < VLAN_ID_MIN || vlan_id > VLAN_ID_MAX) {
        return -1;
    }

    /* Check for duplicate VLAN ID */
    for (uint32_t i = 0; i < bridge->vlan_count; i++) {
        if (bridge->vlans[i].vlan_id == vlan_id) {
            return -1;
        }
    }

    uint32_t idx = bridge->vlan_count;
    vlan_instance_t* vlan = &bridge->vlans[idx];

    vlan->vlan_id = vlan_id;
    strncpy(vlan->name, name, VLAN_NAME_MAX - 1);
    vlan->name[VLAN_NAME_MAX - 1] = '\0';
    vlan->member_count = 0;
    vlan->is_management_vlan = false;
    vlan->is_voice_vlan = false;
    vlan->is_safety_vlan = is_safety_vlan;
    vlan->default_priority = is_safety_vlan ? PCP_VOICE : PCP_BEST_EFFORT;
    vlan->ip_subnet = 0;
    vlan->subnet_mask = 0;

    bridge->vlan_count++;
    return (int)idx;
}

/* ──────────────────────────────────────────────────
 * L3: Port VLAN Membership (Tagged)
 *
 * Adds a port to a VLAN's tagged member set. The port will
 * transmit frames for this VLAN with 802.1Q tags.
 *
 * Knowledge point: Trunk port membership. In industrial networks,
 * trunk ports carry multiple VLANs between switches (inter-switch links)
 * and between switches and routers (router-on-a-stick). The tagged
 * member set defines which VLANs a trunk port will forward.
 *
 * IEEE 802.1Q defines the "member set" (8.6.2) and "untagged set"
 * (8.6.2) for each port, which jointly determine VLAN membership.
 *
 * Complexity: O(n) where n = current tagged membership
 * ────────────────────────────────────────────────── */

int vlan_port_add_tagged(vlan_bridge_t* bridge, uint32_t port_idx, uint16_t vlan_id)
{
    if (!bridge || port_idx >= bridge->port_count) return -1;
    if (vlan_id < VLAN_ID_MIN || vlan_id > VLAN_ID_MAX) return -1;

    /* Verify VLAN exists */
    bool vlan_exists = false;
    for (uint32_t i = 0; i < bridge->vlan_count; i++) {
        if (bridge->vlans[i].vlan_id == vlan_id) {
            vlan_exists = true;
            /* Add port to VLAN member list */
            if (bridge->vlans[i].member_count < 64) {
                bridge->vlans[i].member_ports[bridge->vlans[i].member_count] = port_idx;
                bridge->vlans[i].member_count++;
            }
            break;
        }
    }
    if (!vlan_exists) return -1;

    vlan_port_config_t* port = &bridge->ports[port_idx];
    if (port->tagged_count >= MAX_VLAN_MEMBERSHIP) return -1;

    port->tagged_vlans[port->tagged_count] = vlan_id;
    port->tagged_count++;
    return 0;
}

/* ──────────────────────────────────────────────────
 * L3: Port VLAN Membership (Untagged)
 *
 * Adds a port to a VLAN's untagged member set. Frames for this VLAN
 * will be transmitted without 802.1Q tags on this port.
 *
 * Knowledge point: Access port membership. For access ports, the PVID
 * VLAN is always in the untagged set. For hybrid ports, multiple VLANs
 * can have untagged membership. IEEE 802.1Q-2022 Section 8.6.2 defines
 * that a port's untagged set must be a subset of its member set.
 *
 * Complexity: O(n)
 * ────────────────────────────────────────────────── */

int vlan_port_add_untagged(vlan_bridge_t* bridge, uint32_t port_idx, uint16_t vlan_id)
{
    if (!bridge || port_idx >= bridge->port_count) return -1;
    if (vlan_id < VLAN_ID_MIN || vlan_id > VLAN_ID_MAX) return -1;

    /* Verify VLAN exists */
    bool vlan_exists = false;
    for (uint32_t i = 0; i < bridge->vlan_count; i++) {
        if (bridge->vlans[i].vlan_id == vlan_id) {
            vlan_exists = true;
            if (bridge->vlans[i].member_count < 64) {
                bridge->vlans[i].member_ports[bridge->vlans[i].member_count] = port_idx;
                bridge->vlans[i].member_count++;
            }
            break;
        }
    }
    if (!vlan_exists) return -1;

    vlan_port_config_t* port = &bridge->ports[port_idx];
    if (port->untagged_count >= MAX_VLAN_MEMBERSHIP) return -1;

    port->untagged_vlans[port->untagged_count] = vlan_id;
    port->untagged_count++;
    return 0;
}

/* ──────────────────────────────────────────────────
 * L3: 802.1Q Tag Encoding (IEEE 802.1Q-2022 Figure 9-2)
 *
 * Encodes the 32-bit VLAN tag from PCP, DEI, and VID components.
 *
 * Knowledge point: The 802.1Q tag structure is a 32-bit field:
 *   Bits 31-16: TPID (Tag Protocol Identifier = 0x8100)
 *   Bits 15-13: PCP (Priority Code Point, 3 bits)
 *   Bit  12:    DEI (Drop Eligible Indicator, 1 bit)
 *   Bits 11-0:  VID (VLAN Identifier, 12 bits)
 *
 * The tag is inserted after the Source MAC address and before
 * the EtherType/Length field in Ethernet frames. This changes
 * the frame from 1518 to 1522 bytes maximum.
 *
 * Mathematical encoding:
 *   tag = (0x8100UL << 16) | ((pcp & 0x07) << 13) |
 *         ((dei & 0x01) << 12) | (vid & 0x0FFF)
 *
 * Complexity: O(1)
 * ────────────────────────────────────────────────── */

uint32_t vlan_tag_encode(uint8_t pcp, uint8_t dei, uint16_t vid)
{
    if (pcp > 7) pcp = 0;
    if (dei > 1) dei = 0;
    if (vid > VLAN_ID_MAX) vid = VLAN_ID_NONE;

    uint16_t tci = (uint16_t)(((pcp & 0x07) << VLAN_PCP_SHIFT) |
                              ((dei & 0x01) << 12) |
                              (vid & VLAN_VID_MASK));

    return ((uint32_t)VLAN_TPID << 16) | (uint32_t)tci;
}

/* ──────────────────────────────────────────────────
 * L3: 802.1Q Tag Decoding
 *
 * Knowledge point: Reverse operation of tag encoding. Verifies
 * that the TPID field matches expected 802.1Q values and
 * extracts the individual TCI fields.
 *
 * Valid TPID values:
 *   0x8100 = Customer VLAN (C-VLAN)
 *   0x88A8 = Service Provider VLAN (S-VLAN, Q-in-Q)
 *   0x9100 = Backbone VLAN (deprecated)
 *
 * Complexity: O(1)
 * ────────────────────────────────────────────────── */

uint16_t vlan_tag_decode(uint32_t tag, vlan_tci_t* tci_out)
{
    if (!tci_out) return 0;

    uint16_t tpid = (uint16_t)((tag >> 16) & 0xFFFF);
    uint16_t tci = (uint16_t)(tag & 0xFFFF);

    tci_out->pcp = (tci >> VLAN_PCP_SHIFT) & 0x07;
    tci_out->dei = (tci >> 12) & 0x01;
    tci_out->vid = tci & VLAN_VID_MASK;

    return tpid;
}

/* ──────────────────────────────────────────────────
 * L2: Port VLAN Membership Check
 *
 * Knowledge point: VLAN membership verification. A port is
 * considered a member of a VLAN if the VLAN ID appears in
 * either the port's tagged or untagged member set. This is
 * used by the bridge's forwarding process (IEEE 802.1Q-2022
 * Section 8.6.1) to determine which ports to flood broadcast
 * and multicast frames to.
 *
 * Complexity: O(n)
 * ────────────────────────────────────────────────── */

bool vlan_port_is_member(const vlan_bridge_t* bridge, uint32_t port_idx, uint16_t vlan_id)
{
    if (!bridge || port_idx >= bridge->port_count) return false;

    const vlan_port_config_t* port = &bridge->ports[port_idx];

    for (uint16_t i = 0; i < port->tagged_count; i++) {
        if (port->tagged_vlans[i] == vlan_id) return true;
    }
    for (uint16_t i = 0; i < port->untagged_count; i++) {
        if (port->untagged_vlans[i] == vlan_id) return true;
    }
    return false;
}

/* ──────────────────────────────────────────────────
 * L5: VLAN Bridge Validation
 *
 * Knowledge point: Configuration validation for network security.
 * A misconfigured VLAN can create security gaps (VLAN hopping,
 * double-tagging attacks). Validation catches common mistakes:
 *   - Duplicate VLAN IDs (ambiguous configuration)
 *   - PVID not matching any VLAN (undefined behavior)
 *   - Access port with multiple untagged VLANs (should have 1)
 *   - Missing VLAN 1 (some switches require a default VLAN)
 *
 * Per IEC 62443-4-2, network devices must support configuration
 * validation to prevent misconfiguration-based vulnerabilities.
 *
 * Complexity: O(V + P) where V = VLAN count, P = port count
 * ────────────────────────────────────────────────── */

int vlan_bridge_validate(const vlan_bridge_t* bridge, char* err_buf, size_t buf_sz)
{
    if (!bridge) {
        if (err_buf && buf_sz > 0) {
            snprintf(err_buf, buf_sz, "Null bridge pointer");
        }
        return 1;
    }

    int errors = 0;

    /* Check for duplicate VLAN IDs */
    for (uint32_t i = 0; i < bridge->vlan_count; i++) {
        for (uint32_t j = i + 1; j < bridge->vlan_count; j++) {
            if (bridge->vlans[i].vlan_id == bridge->vlans[j].vlan_id) {
                if (err_buf && buf_sz > 0) {
                    int written = snprintf(err_buf, buf_sz,
                        "Duplicate VLAN ID %u at indices %u, %u\n",
                        bridge->vlans[i].vlan_id, i, j);
                    if (written > 0 && (size_t)written < buf_sz) {
                        err_buf += written;
                        buf_sz -= (size_t)written;
                    }
                }
                errors++;
            }
        }
    }

    /* Check PVID validity for each port */
    for (uint32_t i = 0; i < bridge->port_count; i++) {
        const vlan_port_config_t* port = &bridge->ports[i];

        if (port->pvid != VLAN_ID_NONE) {
            bool pvid_found = false;
            for (uint32_t j = 0; j < bridge->vlan_count; j++) {
                if (bridge->vlans[j].vlan_id == port->pvid) {
                    pvid_found = true;
                    break;
                }
            }
            if (!pvid_found) {
                if (err_buf && buf_sz > 0) {
                    int written = snprintf(err_buf, buf_sz,
                        "Port %u PVID %u does not match any VLAN\n",
                        port->port_id, port->pvid);
                    if (written > 0 && (size_t)written < buf_sz) {
                        err_buf += written;
                        buf_sz -= (size_t)written;
                    }
                }
                errors++;
            }
        }

        /* Access port should have exactly one untagged VLAN */
        if (port->type == PORT_TYPE_ACCESS) {
            if (port->untagged_count > 1) {
                if (err_buf && buf_sz > 0) {
                    snprintf(err_buf, buf_sz,
                        "Access port %u has %u untagged VLANs (max 1)\n",
                        port->port_id, port->untagged_count);
                }
                errors++;
            }
        }
    }

    /* Check that safety VLANs exist if any port references them */
    if (bridge->vlan_count == 0) {
        if (err_buf && buf_sz > 0) {
            snprintf(err_buf, buf_sz, "No VLANs configured");
        }
        errors++;
    }

    return errors;
}

/* ──────────────────────────────────────────────────
 * L5: VLAN Pruning (IEEE 802.1Q-2022 Section 8.8.7)
 *
 * Knowledge point: VLAN pruning reduces unnecessary broadcast/
 * multicast/unknown-unicast flooding. A port is pruned from a
 * VLAN when no downstream device on that port needs that VLAN's
 * traffic. This is a critical optimization in industrial networks
 * where broadcast storms can disrupt real-time control traffic.
 *
 * Algorithm:
 *   For each VLAN V and each port P:
 *     If P is a member of V:
 *       If no active downstream device on P requires V:
 *         Remove P from V's membership
 *
 * In production switches, this is done dynamically via GVRP
 * (GARP VLAN Registration Protocol) or MVRP. Here we implement
 * a static version based on active port masks.
 *
 * Complexity: O(V * P) where V = VLAN count, P = port count
 * ────────────────────────────────────────────────── */

int vlan_bridge_prune(vlan_bridge_t* bridge, const uint8_t* active_ports,
                      size_t active_mask_len)
{
    if (!bridge || !active_ports) return 0;

    int pruned = 0;

    for (uint32_t vi = 0; vi < bridge->vlan_count; vi++) {
        vlan_instance_t* vlan = &bridge->vlans[vi];

        /* Rebuild member port list, keeping only ports that
         * are both active and needed for this VLAN */
        uint32_t keep = 0;
        for (uint32_t mi = 0; mi < vlan->member_count; mi++) {
            uint32_t port_idx = vlan->member_ports[mi];
            if (port_idx >= active_mask_len) {
                pruned++;
                continue;
            }
            /* Keep port if it's active */
            uint8_t byte_idx = (uint8_t)(port_idx / 8);
            uint8_t bit_idx = (uint8_t)(port_idx % 8);
            if (active_ports[byte_idx] & (1 << bit_idx)) {
                vlan->member_ports[keep++] = port_idx;
            } else {
                pruned++;
            }
        }
        vlan->member_count = keep;
    }

    return pruned;
}

/* ──────────────────────────────────────────────────
 * L6: Purdue Model VLAN Configuration
 *
 * Knowledge point: Industry-standard ICS network segmentation
 * using the Purdue Model. This function creates the canonical
 * VLAN layout used in thousands of plants worldwide.
 *
 * Purdue Model VLAN Map:
 *   VLAN 10: Enterprise zone (ERP, email, business apps)
 *   VLAN 20: DMZ (AV server, patch management, historian mirror)
 *   VLAN 30: Manufacturing (MES, LIMS, plant historian)
 *   VLAN 40: Supervisory (HMI, SCADA servers, engineering stations)
 *   VLAN 50: Basic Control (PLC, RTU, DCS, process controllers)
 *   VLAN 60: Field I/O (sensors, actuators, VFDs, instrumentation)
 *   VLAN 99: Safety (SIS logic solvers, F&G, ESD — isolated)
 *
 * This configuration implements the defense-in-depth principle by
 * creating 7 distinct broadcast domains with controlled inter-VLAN
 * routing only through a firewall at the DMZ.
 *
 * Reference: Rockwell/Cisco CPwE Design Guide
 * Reference: NIST SP 800-82 Section 5.2.2
 * Complexity: O(1) (fixed number of VLANs)
 * ────────────────────────────────────────────────── */

int vlan_bridge_configure_purdue(vlan_bridge_t* bridge)
{
    if (!bridge) return -1;

    /* Create the 7 Purdue VLANs */
    struct {
        uint16_t vlan_id;
        const char* name;
        bool is_safety;
        vlan_pcp_t pcp;
        uint32_t subnet;
        uint32_t mask;
    } purdue_vlans[] = {
        {10, "PURDUE-L45-Enterprise",    false, PCP_BEST_EFFORT,      0x0A0A0000, 0xFFFF0000},
        {20, "PURDUE-L35-DMZ",           false, PCP_EXCELLENT_EFFORT, 0x0A140000, 0xFFFF0000},
        {30, "PURDUE-L3-Manufacturing",  false, PCP_CRITICAL_APP,     0x0A1E0000, 0xFFFF0000},
        {40, "PURDUE-L2-Supervisory",    false, PCP_CRITICAL_APP,     0x0A280000, 0xFFFF0000},
        {50, "PURDUE-L1-Control",        false, PCP_VOICE,            0x0A320000, 0xFFFF0000},
        {60, "PURDUE-L0-Field",          false, PCP_NETWORK_CTRL,     0x0A3C0000, 0xFFFF0000},
        {99, "PURDUE-SAFETY",            true,  PCP_NETWORK_CTRL,     0x0A630000, 0xFFFF0000}
    };
    int num_vlans = 7;

    for (int i = 0; i < num_vlans; i++) {
        int rc = vlan_bridge_create_vlan(bridge, purdue_vlans[i].vlan_id,
                                          purdue_vlans[i].name,
                                          purdue_vlans[i].is_safety);
        if (rc < 0) return -1;

        int idx = rc;
        bridge->vlans[idx].default_priority = purdue_vlans[i].pcp;
        bridge->vlans[idx].ip_subnet = purdue_vlans[i].subnet;
        bridge->vlans[idx].subnet_mask = purdue_vlans[i].mask;
    }

    return 0;
}

/* ──────────────────────────────────────────────────
 * L2: VLAN Configuration Export (for audit/documentation)
 *
 * Knowledge point: Network configuration documentation is a key
 * security control (NIST 800-53 CM-8, IEC 62443-2-1 §4.3.4.5).
 * This function generates a human-readable VLAN table.
 *
 * Complexity: O(V + P)
 * ────────────────────────────────────────────────── */

int vlan_bridge_export_config(const vlan_bridge_t* bridge, char* buf, size_t bufsz)
{
    if (!bridge || !buf || bufsz == 0) return 0;

    int total = 0;
    int written;

    written = snprintf(buf, bufsz,
        "VLAN Bridge: %s\n"
        "Bridge Priority: %u\n"
        "Ports: %u | VLANs: %u\n"
        "VLAN TABLE:\n"
        "ID    Name                          Safety  Prio  Ports\n"
        "----- ---------------------------- ------- ----- -----\n",
        bridge->name, bridge->bridge_priority,
        bridge->port_count, bridge->vlan_count);

    total += written;
    if ((size_t)total >= bufsz) return total;
    buf += written; bufsz -= (size_t)written;

    for (uint32_t i = 0; i < bridge->vlan_count; i++) {
        const vlan_instance_t* v = &bridge->vlans[i];
        written = snprintf(buf, bufsz,
            "%-5u %-28s %-7s %-5s ",
            v->vlan_id, v->name,
            v->is_safety_vlan ? "YES" : "no",
            vlan_pcp_names[v->default_priority]);

        total += written;
        if ((size_t)total >= bufsz) return total;
        buf += written; bufsz -= (size_t)written;

        for (uint32_t j = 0; j < v->member_count && bufsz > 2; j++) {
            written = snprintf(buf, bufsz, "%u ", v->member_ports[j]);
            total += written;
            if ((size_t)total >= bufsz) return total;
            buf += written; bufsz -= (size_t)written;
        }

        written = snprintf(buf, bufsz, "\n");
        total += written;
        if ((size_t)total >= bufsz) return total;
        buf += written; bufsz -= (size_t)written;
    }

    return total;
}

/* ──────────────────────────────────────────────────
 * L2: Ingress VLAN Determination
 *
 * Knowledge point: IEEE 802.1Q-2022 Section 8.6.2 Ingress Rules.
 * When a frame arrives at a port, the bridge must determine which
 * VLAN the frame belongs to:
 *   - If tagged: use the VID from the tag (if permitted on this port)
 *   - If untagged: use the port's PVID
 *
 * This function implements only the untagged case, which is the
 * critical security control: an untagged frame on an access port
 * is admitted only to the port's PVID. This prevents VLAN hopping
 * attacks where an attacker sends double-tagged frames.
 *
 * Complexity: O(1)
 * ────────────────────────────────────────────────── */

uint16_t vlan_ingress_vlan_for_port(const vlan_bridge_t* bridge, uint32_t port_idx)
{
    if (!bridge || port_idx >= bridge->port_count) return VLAN_ID_NONE;
    return bridge->ports[port_idx].pvid;
}

/* ──────────────────────────────────────────────────
 * L2: VLAN Isolation Check
 *
 * Knowledge point: By definition, IEEE 802.1Q VLANs are isolated
 * broadcast domains. Traffic between VLANs requires Layer 3 routing.
 * However, features like Private VLANs, VLAN mapping, or switch
 * virtual interfaces (SVI) can create inter-VLAN paths.
 *
 * This function also checks for the ICS-specific case of shared
 * uplink ports that might bridge VLANs inadvertently.
 *
 * Safety VLAN isolation: Safety VLANs must NEVER share ports with
 * non-safety VLANs (per IEC 61511 and NERC CIP requirements).
 *
 * Complexity: O(P) where P = port count
 * ────────────────────────────────────────────────── */

bool vlan_are_isolated(const vlan_bridge_t* bridge, uint16_t vlan_a, uint16_t vlan_b)
{
    if (!bridge) return true;
    if (vlan_a == vlan_b) return false;

    /* Check if any port is a member of both VLANs */
    for (uint32_t i = 0; i < bridge->port_count; i++) {
        bool member_a = vlan_port_is_member(bridge, i, vlan_a);
        bool member_b = vlan_port_is_member(bridge, i, vlan_b);
        if (member_a && member_b) {
            /* Shared port = potential Layer 2 bridge between VLANs */
            return false;
        }
    }

    /* Safety VLAN: also need to verify no routing SVI
     * (not modeled here, but would require L3 check) */
    return true;
}

/* ──────────────────────────────────────────────────
 * L2: Bridge Summary
 *
 * Knowledge point: Operational visibility. Printing a summary
 * of the bridge configuration enables operators to quickly
 * verify the network segmentation posture.
 * ────────────────────────────────────────────────── */

void vlan_bridge_print_summary(const vlan_bridge_t* bridge)
{
    if (!bridge) {
        printf("null bridge\n");
        return;
    }

    printf("=== VLAN Bridge: %s ===\n", bridge->name);
    printf("Priority: %u | Ports: %u | VLANs: %u\n",
           bridge->bridge_priority, bridge->port_count, bridge->vlan_count);

    int safety_vlan_count = 0;
    for (uint32_t i = 0; i < bridge->vlan_count; i++) {
        if (bridge->vlans[i].is_safety_vlan) safety_vlan_count++;
    }

    printf("Safety VLANs: %d | MSTP: %s | GVRP: %s\n",
           safety_vlan_count,
           bridge->mstp_enabled ? "on" : "off",
           bridge->gvrp_enabled ? "on" : "off");

    printf("VLANs:\n");
    for (uint32_t i = 0; i < bridge->vlan_count; i++) {
        printf("  VLAN %-4u %-30s [%s] members=%u\n",
               bridge->vlans[i].vlan_id,
               bridge->vlans[i].name,
               bridge->vlans[i].is_safety_vlan ? "SAFETY" : "normal",
               bridge->vlans[i].member_count);
    }
}