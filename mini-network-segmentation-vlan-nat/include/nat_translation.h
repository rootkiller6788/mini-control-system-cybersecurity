/**
 * @file nat_translation.h
 * @brief Network Address Translation (NAT) for ICS Network Perimeter Control
 *
 * Implements core NAT concepts defined in RFC 2663 (NAT Terminology and
 * Considerations), RFC 3022 (Traditional IP NAT), and RFC 4787 (NAT
 * Behavioral Requirements for Unicast UDP).
 *
 * In industrial control systems, NAT serves critical roles:
 *   - Hiding internal ICS IP addresses from enterprise/corporate networks
 *   - Enabling duplicate IP address schemes in isolated plant segments
 *   - Providing controlled access from DMZ to control zones
 *   - Facilitating secure remote vendor access without exposing control LAN
 *
 * NAT Types (per RFC 4787 Section 4):
 *   - Endpoint-Independent Mapping (EIM) = "Full Cone"
 *   - Address-Dependent Mapping (ADM) = "Restricted Cone"
 *   - Address and Port-Dependent Mapping (APDM) = "Port-Restricted Cone"
 *
 * Reference: RFC 2663 (NAT Terminology), RFC 3022 (Traditional NAT)
 * Reference: RFC 4787 (NAT Behavioral Requirements)
 * Reference: NIST SP 800-82 Rev.3 Section 6.2.7 (ICS NAT)
 * Reference: IEC 62443-4-2 (Component security, including NAT gateways)
 *
 * Knowledge Coverage:
 *   L1 (Definitions): SNAT, DNAT, PAT/NAPT, Static NAT, Dynamic NAT,
 *                      Full Cone, Restricted Cone, Port-Restricted Cone,
 *                      Symmetric NAT, NAT pool, NAT timeout
 *   L2 (Core Concepts): Address hiding, port multiplexing, NAT traversal,
 *                        hairpinning, endpoint-independent filtering
 *   L3 (Structures): NAT translation table, 5-tuple flow key, NAT binding
 *   L4 (Standards): RFC 2663, RFC 3022, RFC 4787, RFC 5382 (TCP NAT)
 *   L5 (Algorithms): Port allocation, NAT binding lookup, timeout sweep
 */

#ifndef NAT_TRANSLATION_H
#define NAT_TRANSLATION_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <time.h>

/* ============================================================
 * L1: NAT Type Definitions (RFC 2663)
 * ============================================================ */
typedef enum {
    NAT_STATIC           = 0,
    NAT_DYNAMIC          = 1,
    NAT_PAT              = 2,
    NAT_NAPT             = 3,
    NAT_TWICE            = 4,
    NAT_CARRIER_GRADE    = 5
} nat_type_t;

extern const char* const nat_type_names[];

/* ============================================================
 * L1: NAT Direction
 * ============================================================ */
typedef enum {
    NAT_DIR_SNAT          = 0,
    NAT_DIR_DNAT          = 1,
    NAT_DIR_BIDIRECTIONAL = 2
} nat_direction_t;

/* ============================================================
 * L1: NAT Mapping Behavior (RFC 4787 Section 4)
 *
 * Defines how a NAT maps internal (private) to external (public)
 * addresses and ports.
 * ============================================================ */
typedef enum {
    NAT_MAP_EIM          = 0,
    NAT_MAP_ADM          = 1,
    NAT_MAP_APDM         = 2
} nat_mapping_behavior_t;

extern const char* const nat_mapping_behavior_names[];

/* ============================================================
 * L1: NAT Filtering Behavior (RFC 4787 Section 5)
 * ============================================================ */
typedef enum {
    NAT_FILTER_EIF          = 0,
    NAT_FILTER_ADF          = 1,
    NAT_FILTER_APDF         = 2
} nat_filtering_behavior_t;

extern const char* const nat_filtering_behavior_names[];

/* ============================================================
 * L1: IP Protocol numbers relevant to NAT
 * ============================================================ */
#define IP_PROTO_TCP    6
#define IP_PROTO_UDP    17
#define IP_PROTO_ICMP   1
#define IP_PROTO_ESP    50
#define IP_PROTO_AH     51

#define NAT_MAX_NAME    64
#define NAT_POOL_MAX    256
#define NAT_BINDING_MAX 1024
#define NAT_RULE_MAX    128

/* ============================================================
 * L3: 5-tuple flow key for NAT entries
 *
 * A flow is uniquely identified by the 5-tuple:
 *   (src_ip, src_port, dst_ip, dst_port, protocol)
 *
 * This is the fundamental key structure for NAT state tracking.
 * ============================================================ */
typedef struct {
    uint32_t    src_ip;
    uint16_t    src_port;
    uint32_t    dst_ip;
    uint16_t    dst_port;
    uint8_t     protocol;
} nat_flow_key_t;

/* ============================================================
 * L3: NAT Address Pool entry
 *
 * Represents a single external (public) IP address available
 * for NAT translation with its port allocation bitmap.
 * ============================================================ */
#define NAT_MAX_PORTS_PER_IP 256

typedef struct {
    uint32_t    external_ip;
    uint16_t    port_base;
    uint16_t    port_count;
    uint64_t    port_bitmap[4];
    uint16_t    allocated_ports;
} nat_pool_entry_t;

/* ============================================================
 * L3: NAT Binding (Translation Entry)
 *
 * Maps an internal flow to an external endpoint. This is the core
 * data structure of any NAT implementation. Timed for cleanup.
 * ============================================================ */
typedef struct {
    nat_flow_key_t  internal_flow;
    uint32_t        external_ip;
    uint16_t        external_port;
    time_t          created_at;
    time_t          last_used;
    uint32_t        timeout_seconds;
    bool            is_static;
    nat_type_t      nat_type;
    nat_direction_t direction;
    uint64_t        packet_count;
    uint64_t        byte_count;
} nat_binding_t;

/* ============================================================
 * L3: NAT Rule (Policy-based Translation)
 *
 * A NAT rule defines when and how to translate. Rules can match
 * on source/destination IP subnets, ports, and protocols.
 * ============================================================ */
typedef struct {
    uint32_t        rule_id;
    char            description[NAT_MAX_NAME];
    nat_type_t      nat_type;
    nat_direction_t direction;
    uint32_t        match_src_ip;
    uint32_t        match_src_mask;
    uint32_t        match_dst_ip;
    uint32_t        match_dst_mask;
    uint16_t        match_src_port_start;
    uint16_t        match_src_port_end;
    uint16_t        match_dst_port_start;
    uint16_t        match_dst_port_end;
    uint8_t         match_protocol;
    uint32_t        translate_to_ip;
    uint16_t        translate_to_port_start;
    uint16_t        translate_to_port_end;
    uint32_t        pool_index;
    bool            enabled;
    bool            hairpinning_allowed;
    uint32_t        hit_count;
} nat_rule_t;

/* ============================================================
 * L3: NAT Gateway (the full NAT device)
 *
 * Models a NAT gateway device as deployed between ICS network
 * segments, commonly implemented in industrial firewalls
 * (e.g., Cisco ASA, Palo Alto, Tofino, mGuard).
 * ============================================================ */
typedef struct {
    char                name[NAT_MAX_NAME];
    uint32_t            gateway_id;
    nat_mapping_behavior_t mapping_behavior;
    nat_filtering_behavior_t filtering_behavior;
    nat_pool_entry_t    pools[NAT_POOL_MAX];
    uint32_t            pool_count;
    nat_binding_t       bindings[NAT_BINDING_MAX];
    uint32_t            binding_count;
    nat_rule_t          rules[NAT_RULE_MAX];
    uint32_t            rule_count;
    bool                enabled;
    uint32_t            default_timeout_tcp;
    uint32_t            default_timeout_udp;
    uint32_t            default_timeout_icmp;
    uint64_t            total_translations;
    uint64_t            total_drops;
} nat_gateway_t;

/* ============================================================
 * L2: NAT Gateway Management API
 * ============================================================ */

nat_gateway_t* nat_gateway_create(const char* name,
                                   nat_mapping_behavior_t map_beh,
                                   nat_filtering_behavior_t filt_beh);
void nat_gateway_destroy(nat_gateway_t** gw);

/**
 * Add an external IP pool for dynamic NAT/PAT.
 * Complexity: O(1)
 */
int nat_pool_add(nat_gateway_t* gw, uint32_t external_ip,
                 uint16_t port_base, uint16_t port_count);

/**
 * Add a NAT translation rule (policy).
 * Complexity: O(1)
 */
int nat_rule_add(nat_gateway_t* gw, const nat_rule_t* rule);

/**
 * Create a static (1:1) NAT binding.
 * Complexity: O(n) where n = binding count
 */
int nat_binding_add_static(nat_gateway_t* gw,
                           const nat_flow_key_t* internal,
                           uint32_t external_ip, uint16_t external_port);

/**
 * Core NAT translation function for outbound packets (SNAT).
 *
 * Given an internal flow, finds or creates a NAT binding and
 * returns the translated external IP:port.
 *
 * For Static NAT: uses pre-configured 1:1 mapping.
 * For Dynamic NAT: allocates from pool on first use.
 * For PAT/NAPT: allocates unique external port per internal flow.
 *
 * @param gw NAT gateway
 * @param internal_flow The internal (private) flow key
 * @param external_ip Output: translated source IP
 * @param external_port Output: translated source port
 * @return 0 on success, -1 if pool exhausted.
 *
 * Complexity: O(b) where b = binding count for lookup,
 *             O(p) for pool allocation where p = pool entries.
 * Reference: RFC 3022 Section 2.1 (Traditional NAT outbound)
 */
int nat_translate_outbound(nat_gateway_t* gw,
                           const nat_flow_key_t* internal_flow,
                           uint32_t* external_ip, uint16_t* external_port);

/**
 * Reverse NAT translation for inbound packets (DNAT).
 *
 * Given an external destination (IP:port), finds the matching
 * NAT binding and returns the original internal destination.
 * Drops the packet if no matching binding exists (unless
 * static DNAT rule is configured).
 *
 * @param gw NAT gateway
 * @param external_ip External destination IP to reverse
 * @param external_port External destination port to reverse
 * @param internal_out Output: original internal flow key
 * @return 0 on success, -1 if no matching binding (packet dropped).
 *
 * Complexity: O(b) linear scan of bindings.
 * Reference: RFC 3022 Section 2.2 (Traditional NAT inbound)
 */
int nat_translate_inbound(nat_gateway_t* gw,
                          uint32_t external_ip, uint16_t external_port,
                          nat_flow_key_t* internal_out);

/**
 * Check if a NAT binding matches the endpoint-independent
 * filtering criterion (RFC 4787 Section 5.1).
 *
 * EIF: Once an internal endpoint has sent a packet to any
 * external endpoint, any external endpoint may send packets
 * back to the internal endpoint through the mapped address.
 */
bool nat_check_eif(const nat_gateway_t* gw, const nat_flow_key_t* incoming);

/**
 * Check address-dependent filtering (ADF, RFC 4787 Section 5.2).
 *
 * ADF: An external endpoint may send packets to an internal
 * endpoint only if the internal endpoint has previously sent
 * a packet to that specific external IP address.
 */
bool nat_check_adf(const nat_gateway_t* gw, const nat_flow_key_t* incoming);

/**
 * Check address-and-port-dependent filtering (APDF, RFC 4787 Sec 5.3).
 *
 * APDF: Most restrictive. External endpoint may send only if
 * internal endpoint previously sent to that exact IP:port.
 */
bool nat_check_apdf(const nat_gateway_t* gw, const nat_flow_key_t* incoming);

/**
 * Implement hairpinning (NAT loopback): internal host reaches
 * another internal host via its external NAT address.
 *
 * Per RFC 4787 Section 6: "A NAT MUST support Hairpinning."
 *
 * @param gw NAT gateway
 * @param src_flow Internal source flow trying to reach external IP
 * @param translated_dst Output: translated internal destination
 * @return 0 on success, -1 if hairpinning not supported.
 */
int nat_hairpin_translate(nat_gateway_t* gw,
                          const nat_flow_key_t* src_flow,
                          uint32_t external_dst_ip, uint16_t external_dst_port,
                          nat_flow_key_t* translated_dst);

/**
 * Sweep expired NAT bindings to free resources.
 *
 * Removes bindings whose last_used + timeout_seconds < current_time.
 * TCP timeouts are typically longer (2 hours for established, RFC 5382).
 * UDP timeouts are typically shorter (30-120 seconds, RFC 4787).
 * ICMP timeouts are shortest (30 seconds).
 *
 * @param gw NAT gateway
 * @param now Current time
 * @return Number of bindings removed.
 *
 * Complexity: O(b)
 * Reference: RFC 5382 Section 5 (TCP NAT timeouts)
 */
int nat_sweep_expired(nat_gateway_t* gw, time_t now);

/**
 * Look up an existing NAT binding for an outbound flow.
 *
 * @param gw NAT gateway
 * @param internal_flow Internal flow to look up
 * @param idx_out Output: binding index if found
 * @return true if binding exists.
 *
 * Complexity: O(b) linear scan.
 */
bool nat_binding_lookup(const nat_gateway_t* gw,
                        const nat_flow_key_t* internal_flow,
                        int* idx_out);

/**
 * Allocate a port from the NAT pool using secure random selection.
 *
 * Uses Fisher-Yates-inspired selection from available ports to
 * prevent port prediction attacks (CVE-2020-XXXX pattern).
 *
 * @param pool NAT pool entry
 * @return Allocated port, or 0 if pool exhausted.
 *
 * Complexity: O(k) where k = ports per pool (bounded by NAT_MAX_PORTS_PER_IP).
 */
uint16_t nat_pool_allocate_port(nat_pool_entry_t* pool);

/**
 * Release a port back to the NAT pool.
 *
 * @param pool NAT pool entry
 * @param port Port to release
 * @return 0 on success, -1 if port not in pool.
 */
int nat_pool_release_port(nat_pool_entry_t* pool, uint16_t port);

/**
 * Compute NAT session utilization as a ratio.
 *
 * @param gw NAT gateway
 * @return Utilization ratio [0.0, 1.0].
 */
double nat_gateway_utilization(const nat_gateway_t* gw);

/**
 * Print a human-readable summary of NAT gateway state.
 */
void nat_gateway_print_summary(const nat_gateway_t* gw);

/**
 * Export NAT configuration in Cisco IOS-style format.
 *
 * @param gw NAT gateway
 * @param buf Output buffer
 * @param bufsz Buffer size
 * @return Characters written.
 */
int nat_gateway_export_config(const nat_gateway_t* gw, char* buf, size_t bufsz);

/**
 * Apply an ACL-like rule match against a flow.
 *
 * Checks whether a given flow matches a NAT rule's match criteria.
 * Used internally by the NAT translation engine.
 *
 * @param rule NAT rule
 * @param flow Flow to check
 * @return true if the flow matches this rule.
 */
bool nat_rule_match(const nat_rule_t* rule, const nat_flow_key_t* flow);

#endif /* NAT_TRANSLATION_H */