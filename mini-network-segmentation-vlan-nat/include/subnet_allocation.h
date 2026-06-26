/**
 * @file subnet_allocation.h
 * @brief IP Subnet Allocation and CIDR Planning for ICS Network Segmentation
 *
 * Implements IP subnet planning algorithms for industrial control system
 * networks. Proper subnet allocation is the Layer 3 complement to Layer 2
 * VLAN segmentation and a prerequisite for effective NAT and ACL rules.
 *
 * Key principles (L2):
 *   - Each Purdue level should have its own IP subnet(s)
 *   - Safety systems require dedicated, non-routable subnets
 *   - Subnet sizing must account for future expansion (I/O, IIoT devices)
 *   - RFC 1918 private address space (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
 *     is universally used in ICS networks
 *
 * Subnet allocation algorithms (L5):
 *   - First-Fit: Allocate from the first available block
 *   - Best-Fit: Allocate from the smallest block that fits
 *   - Hierarchical: Top-down allocation with level-based prefix
 *
 * Reference: RFC 1918 (Address Allocation for Private Internets)
 * Reference: RFC 1519 (Classless Inter-Domain Routing - CIDR)
 * Reference: NIST SP 800-82 Rev.3 Section 6.2.3 (IP Addressing)
 * Reference: Rockwell/Cisco CPwE Design Guide (IP Addressing for IACS)
 *
 * Knowledge Coverage:
 *   L1 (Definitions): CIDR, subnet mask, prefix length, network/broadcast addr,
 *                      RFC 1918 private ranges, VLSM, supernet
 *   L2 (Core Concepts): Hierarchical addressing, address conservation,
 *                        route summarization, subnet isolation
 *   L3 (Structures): CIDR block, allocation table, subnet tree
 *   L4 (Standards): RFC 1918, RFC 1519, RFC 4632, NIST 800-82
 *   L5 (Algorithms): First-fit, best-fit, hierarchical allocation,
 *                     fragmentation analysis, VLSM calculator
 */

#ifndef SUBNET_ALLOCATION_H
#define SUBNET_ALLOCATION_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "segmentation_policy.h"

/* ============================================================
 * L1: RFC 1918 Private Address Ranges
 * ============================================================ */
#define RFC1918_CLASS_A_NETWORK  0x0A000000  /* 10.0.0.0 */
#define RFC1918_CLASS_A_MASK     0xFF000000  /* /8 */
#define RFC1918_CLASS_B_NETWORK  0xAC100000  /* 172.16.0.0 */
#define RFC1918_CLASS_B_MASK     0xFFF00000  /* /12 */
#define RFC1918_CLASS_C_NETWORK  0xC0A80000  /* 192.168.0.0 */
#define RFC1918_CLASS_C_MASK     0xFFFF0000  /* /16 */

/* ============================================================
 * L1: CIDR Block representation
 *
 * A CIDR block is defined by a network address and prefix length.
 * For example, 192.168.1.0/24 represents addresses 192.168.1.0
 * through 192.168.1.255, with 254 usable host addresses.
 *
 * Properties of a CIDR block /P with network N:
 *   - Network address: N (lowest address)
 *   - Broadcast address: N + (2^(32-P) - 1)
 *   - Netmask: 0xFFFFFFFF << (32-P)
 *   - Usable hosts: 2^(32-P) - 2 (minus network and broadcast)
 *   - Wildcard mask: ~netmask
 *
 * Reference: RFC 4632 Section 3 (CIDR Address Blocks)
 * ============================================================ */
typedef struct {
    uint32_t    network;
    uint8_t     prefix_len;
} cidr_block_t;

/* ============================================================
 * L3: Subnet Allocation Entry
 *
 * Tracks an allocated subnet within a larger address space.
 * ============================================================ */
#define SUBNET_NAME_MAX     64
#define SUBNET_ALLOC_MAX    128

typedef struct {
    cidr_block_t    block;
    char            name[SUBNET_NAME_MAX];
    purdue_level_t  purdue_level;
    uint16_t        vlan_id;
    bool            is_safety;
    bool            is_reserved;
    bool            is_dmz;
    uint32_t        gateway;
    uint32_t        dhcp_start;
    uint32_t        dhcp_end;
    uint32_t        used_addresses;
} subnet_allocation_t;

/* ============================================================
 * L3: Subnet Allocation Plan
 *
 * Manages the allocation of IP subnets from one or more
 * private address pools for an entire ICS network.
 * ============================================================ */
typedef struct {
    char                name[SUBNET_NAME_MAX];
    cidr_block_t        root_block;
    subnet_allocation_t allocations[SUBNET_ALLOC_MAX];
    uint32_t            alloc_count;
    bool                vlsm_enabled;
    uint32_t            total_addresses;
    uint32_t            allocated_addresses;
    uint32_t            reserved_addresses;
} subnet_plan_t;

/* ============================================================
 * L2: Subnet Allocation API
 * ============================================================ */

subnet_plan_t* subnet_plan_create(const char* name, uint32_t root_network,
                                   uint8_t root_prefix);
void subnet_plan_destroy(subnet_plan_t** plan);

/**
 * Compute the netmask from a prefix length.
 *
 * Mathematical definition:
 *   mask = (prefix_len == 0) ? 0 : (0xFFFFFFFF << (32 - prefix_len))
 *
 * Examples: /24 -> 255.255.255.0, /16 -> 255.255.0.0
 *
 * @param prefix_len Prefix length (0-32)
 * @return Netmask in host byte order, or 0 on invalid input.
 */
uint32_t subnet_mask_from_prefix(uint8_t prefix_len);

/**
 * Compute the prefix length from a netmask.
 *
 * Counts consecutive 1-bits from MSB. Returns -1 if mask is
 * not a valid contiguous prefix mask.
 *
 * @param mask Netmask
 * @return Prefix length (0-32), or -1 if mask is non-contiguous.
 *
 * Complexity: O(32) bit counting.
 */
int subnet_prefix_from_mask(uint32_t mask);

/**
 * Compute the number of usable host addresses in a CIDR block.
 *
 * Usable hosts = 2^(32-prefix_len) - 2
 * (The -2 accounts for network address and broadcast address.)
 * Special case: /31 has 2 hosts (no network/broadcast, per RFC 3021).
 * Special case: /32 has 1 host (host route).
 *
 * @param prefix_len CIDR prefix length
 * @return Number of usable host addresses.
 *
 * Reference: RFC 3021 (Using 31-Bit Prefixes on IPv4 Point-to-Point Links)
 */
uint32_t subnet_usable_hosts(uint8_t prefix_len);

/**
 * Compute the broadcast address for a CIDR block.
 *
 * broadcast = network | (~netmask)
 *
 * @param block CIDR block
 * @return Broadcast address.
 */
uint32_t subnet_broadcast(const cidr_block_t* block);

/**
 * Check if a given IP address belongs to a CIDR block.
 *
 * ip is in block iff (ip & netmask) == network
 *
 * @param ip IP address to test
 * @param block CIDR block
 * @return true if ip is within the block.
 */
bool subnet_contains_ip(uint32_t ip, const cidr_block_t* block);

/**
 * Check if two CIDR blocks overlap.
 *
 * Two blocks overlap if one's network falls within the other,
 * or if they are identical.
 *
 * @param a First CIDR block
 * @param b Second CIDR block
 * @return true if blocks overlap.
 */
bool subnet_blocks_overlap(const cidr_block_t* a, const cidr_block_t* b);

/**
 * Split a CIDR block into two equal-sized subnets.
 *
 * Splits /N into two /(N+1) blocks: the lower half and upper half.
 *
 * @param block  CIDR block to split
 * @param lower  Output: lower half subnet
 * @param upper  Output: upper half subnet
 * @return 0 on success, -1 if prefix_len >= 32 (cannot split further).
 */
int subnet_split(const cidr_block_t* block, cidr_block_t* lower, cidr_block_t* upper);

/**
 * Find the smallest CIDR block containing two given blocks (supernet).
 *
 * @param a First CIDR block
 * @param b Second CIDR block
 * @param supernet Output: smallest supernet containing both
 * @return 0 on success, -1 on failure.
 */
int subnet_supernet(const cidr_block_t* a, const cidr_block_t* b,
                    cidr_block_t* supernet);

/**
 * First-fit subnet allocation.
 *
 * Scans the allocation table and allocates the first available block
 * that can accommodate the requested number of hosts.
 *
 * @param plan Subnet allocation plan
 * @param name Subnet name
 * @param requested_hosts Minimum number of hosts needed
 * @param allocated_block Output: the allocated CIDR block
 * @return 0 on success, -1 if no suitable block found.
 *
 * Complexity: O(n) where n = number of existing allocations
 */
int subnet_allocate_first_fit(subnet_plan_t* plan, const char* name,
                              uint32_t requested_hosts,
                              cidr_block_t* allocated_block);

/**
 * Best-fit subnet allocation.
 *
 * Finds the smallest available block that can accommodate the
 * requested number of hosts, minimizing wasted address space.
 *
 * @param plan Subnet allocation plan
 * @param name Subnet name
 * @param requested_hosts Minimum number of hosts needed
 * @param allocated_block Output: the allocated CIDR block
 * @return 0 on success, -1 if no suitable block found.
 *
 * Complexity: O(n) where n = number of existing allocations.
 * Requires more computation per candidate than first-fit
 * (must check block size for each candidate).
 */
int subnet_allocate_best_fit(subnet_plan_t* plan, const char* name,
                             uint32_t requested_hosts,
                             cidr_block_t* allocated_block);

/**
 * Hierarchical subnet allocation for ICS Purdue Model.
 *
 * Allocates subnets in a top-down fashion according to the Purdue
 * hierarchy. This is the recommended approach for ICS networks
 * because it creates a clean, predictable addressing scheme:
 *
 *   10.0.0.0/8   = entire plant
 *   10.L.0.0/16  = Purdue Level L (L = 0,1,2,3,4,5)
 *   10.L.V.0/24  = VLAN V at level L
 *
 * This allocation method makes firewall rules and route summarization
 * straightforward. For example, to block all Level 0 traffic from
 * reaching the enterprise, a single rule for 10.0.0.0/16 suffices.
 *
 * @param plan Subnet plan (root must be /8 or /16)
 * @param level Purdue level to allocate for
 * @param vlan_id VLAN ID to associate
 * @param host_count Minimum hosts needed
 * @param block_out Output: allocated CIDR block
 * @return 0 on success, -1 on failure.
 *
 * Reference: Rockwell/Cisco CPwE Design Guide (IACS IP Addressing)
 * Complexity: O(n) where n = existing allocations
 */
int subnet_allocate_hierarchical(subnet_plan_t* plan,
                                 purdue_level_t level, uint16_t vlan_id,
                                 uint32_t host_count,
                                 cidr_block_t* block_out);

/**
 * Deallocate a previously allocated subnet.
 *
 * @param plan Subnet plan
 * @param block CIDR block to deallocate
 * @return 0 on success, -1 if block not found.
 */
int subnet_deallocate(subnet_plan_t* plan, const cidr_block_t* block);

/**
 * Check for address space fragmentation.
 *
 * Fragmentation occurs when allocated blocks are scattered,
 * preventing allocation of larger contiguous blocks even if
 * sufficient total space exists.
 *
 * @param plan Subnet plan
 * @return Fragmentation ratio [0.0, 1.0] where 1.0 = fully fragmented.
 */
double subnet_fragmentation_ratio(const subnet_plan_t* plan);

/**
 * Validate the subnet plan for correctness.
 *
 * Checks:
 *   - No overlapping allocations
 *   - All allocations are within root block
 *   - Gateways are within their respective subnets
 *   - DHCP ranges are within their respective subnets
 *   - Safety subnets do not overlap with non-safety subnets
 *
 * @param plan Subnet plan
 * @param err_buf Output error buffer
 * @param buf_sz Buffer size
 * @return 0 if valid, positive error count otherwise.
 */
int subnet_plan_validate(const subnet_plan_t* plan, char* err_buf, size_t buf_sz);

/**
 * Export subnet plan in human-readable table format.
 */
int subnet_plan_export(const subnet_plan_t* plan, char* buf, size_t bufsz);

/**
 * Print summary of subnet plan.
 */
void subnet_plan_print_summary(const subnet_plan_t* plan);

/**
 * Format an IPv4 address as a dotted-decimal string.
 *
 * @param ip IPv4 address in network byte order
 * @param buf Output buffer (at least 16 bytes)
 * @param bufsz Buffer size
 * @return Characters written.
 */
int ip_to_string(uint32_t ip, char* buf, size_t bufsz);

/**
 * Parse a dotted-decimal IPv4 address string.
 *
 * @param str IPv4 address string
 * @param ip_out Output: IPv4 address in network byte order
 * @return 0 on success, -1 on parse error.
 */
int ip_from_string(const char* str, uint32_t* ip_out);

/**
 * Find the minimum CIDR prefix needed for a given number of hosts.
 *
 * min_prefix = 32 - ceil(log2(hosts + 2))
 *
 * Example: 50 hosts -> 32 - ceil(log2(52)) = 32 - 6 = /26
 *
 * @param hosts Number of hosts needed
 * @return Minimum prefix length, or 33 on overflow.
 */
uint8_t subnet_prefix_for_hosts(uint32_t hosts);

#endif /* SUBNET_ALLOCATION_H */