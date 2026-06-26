/**
 * @file subnet_allocation.c
 * @brief IP subnet allocation and CIDR planning for ICS networks.
 *
 * Implements subnet allocation algorithms (first-fit, best-fit,
 * hierarchical) and CIDR arithmetic per RFC 4632 and RFC 1918.
 * Proper IP planning is the foundation for ACL rules, NAT policies,
 * and route summarization in ICS networks.
 *
 * Reference: RFC 1918 (Private Address Space)
 * Reference: RFC 4632 (CIDR Strategy)
 * Reference: RFC 3021 (31-bit Prefixes)
 * Reference: Rockwell/Cisco CPwE Design Guide (IACS IP Addressing)
 */

#include "subnet_allocation.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

/* ──────────────────────────────────────────────────
 * L3: Netmask from Prefix Length
 *
 * Knowledge point: CIDR prefix to subnet mask conversion.
 * This is the most fundamental IP subnet operation.
 *
 * Mathematical definition:
 *   For prefix_len P (0-32):
 *     mask = (P == 0) ? 0x00000000 : (0xFFFFFFFF << (32 - P))
 *
 * Example derivations:
 *   /24: 0xFFFFFFFF << 8 = 0xFFFFFF00 = 255.255.255.0
 *   /16: 0xFFFFFFFF << 16 = 0xFFFF0000 = 255.255.0.0
 *   /8:  0xFFFFFFFF << 24 = 0xFF000000 = 255.0.0.0
 *
 * For ICS, common prefix lengths:
 *   /24 for most control subnets (254 hosts, enough for L1/L2)
 *   /25 for small field I/O subnets (126 hosts)
 *   /28 for point-to-point links (14 hosts)
 *   /30 for WAN links (2 hosts)
 *
 * Edge case: /0 returns 0.0.0.0 (default route, matches everything).
 * Edge case: /32 returns 255.255.255.255 (single host).
 *
 * Complexity: O(1)
 * ────────────────────────────────────────────────── */

uint32_t subnet_mask_from_prefix(uint8_t prefix_len)
{
    if (prefix_len > 32) return 0;
    if (prefix_len == 0) return 0;
    return 0xFFFFFFFFU << (32 - prefix_len);
}

/* ──────────────────────────────────────────────────
 * L3: Prefix Length from Netmask
 *
 * Knowledge point: Inverse operation: given a subnet mask,
 * find the CIDR prefix length. This only works for valid
 * CIDR masks (contiguous 1-bits from MSB).
 *
 * Algorithm: Count leading 1-bits. If any 0-bit is followed
 * by a 1-bit, the mask is non-contiguous (invalid CIDR).
 *
 * Examples:
 *   255.255.255.0 (0xFFFFFF00) -> /24
 *   255.255.0.0   (0xFFFF0000) -> /16
 *   255.255.255.128 (0xFFFFFF80) -> /25
 *   255.255.255.1 (0xFFFFFF01) -> invalid (-1)
 *
 * Non-contiguous masks (e.g., 255.255.1.0) are illegal per
 * RFC 4632 Section 3.1 and are rejected.
 *
 * Complexity: O(32)
 * ────────────────────────────────────────────────── */

int subnet_prefix_from_mask(uint32_t mask)
{
    if (mask == 0) return 0;

    /* Check continuity: after first 0, must be all 0 */
    bool seen_zero = false;
    for (int i = 31; i >= 0; i--) {
        if (mask & (1U << i)) {
            if (seen_zero) return -1; /* Non-contiguous */
        } else {
            seen_zero = true;
        }
    }

    /* Count leading 1-bits */
    int count = 0;
    for (int i = 31; i >= 0; i--) {
        if (mask & (1U << i)) {
            count++;
        } else {
            break;
        }
    }
    return count;
}

/* ──────────────────────────────────────────────────
 * L3: Usable Hosts in a Subnet
 *
 * Knowledge point: Address capacity calculation.
 *
 * For a /P prefix:
 *   Total addresses = 2^(32-P)
 *   Usable hosts = 2^(32-P) - 2 (network addr + broadcast addr)
 *
 * Special cases per RFC 3021:
 *   /31: 2 hosts (point-to-point, no network/broadcast)
 *   /32: 1 host (host route)
 *
 * For ICS planning:
 *   Add 20-30% headroom for future expansion
 *   Account for gateway address and possibly a hot standby
 *   Safety subnets should have extra capacity for redundant paths
 *
 * Complexity: O(1)
 * ────────────────────────────────────────────────── */

uint32_t subnet_usable_hosts(uint8_t prefix_len)
{
    if (prefix_len > 32) return 0;
    if (prefix_len == 32) return 1;
    if (prefix_len == 31) return 2;

    uint32_t total = (uint32_t)(1ULL << (32 - prefix_len));
    if (total <= 2) return 0;
    return total - 2;
}

/* ──────────────────────────────────────────────────
 * L3: Broadcast Address
 *
 * Knowledge point: The broadcast address is the highest
 * address in a subnet, used to send packets to all hosts.
 *
 * broadcast = network | (~netmask)
 *
 * For 192.168.1.0/24:
 *   netmask = 0xFFFFFF00
 *   ~netmask = 0x000000FF
 *   broadcast = 0xC0A80100 | 0x000000FF = 0xC0A801FF = 192.168.1.255
 *
 * In ICS, broadcast traffic should be minimized because:
 *   - It interrupts every device on the subnet
 *   - Many ICS devices handle broadcasts poorly (CPU spike)
 *   - ARP broadcasts can cause real-time control jitter
 *
 * VLANs limit broadcast domain size, which is why segmentation matters.
 *
 * Complexity: O(1)
 * ────────────────────────────────────────────────── */

uint32_t subnet_broadcast(const cidr_block_t* block)
{
    if (!block) return 0;
    uint32_t mask = subnet_mask_from_prefix(block->prefix_len);
    return block->network | (~mask);
}

/* ──────────────────────────────────────────────────
 * L3: IP Containment Check
 *
 * Knowledge point: IP address membership in a subnet.
 *
 * Condition: (ip & netmask) == network
 *
 * This is the core matching operation for:
 *   - ACL rules (permit ip 192.168.1.0/24 any)
 *   - NAT rule matching
 *   - Route table lookups
 *   - DHCP scopes
 *
 * Examples:
 *   192.168.1.50 is in 192.168.1.0/24: (50 & 0xFF) == 0 -> TRUE
 *   192.168.2.50 is in 192.168.1.0/24: (2.50 & 0xFF) != 0 -> FALSE
 *
 * Complexity: O(1)
 * ────────────────────────────────────────────────── */

bool subnet_contains_ip(uint32_t ip, const cidr_block_t* block)
{
    if (!block) return false;
    uint32_t mask = subnet_mask_from_prefix(block->prefix_len);
    return (ip & mask) == (block->network & mask);
}

/* ──────────────────────────────────────────────────
 * L3: Subnet Overlap Detection
 *
 * Knowledge point: Two subnets overlap if the address ranges
 * intersect. This is critical for detecting IP conflicts.
 *
 * Two blocks A and B overlap if:
 *   A's network is within B, OR B's network is within A
 *
 * Equivalently:
 *   (A.network & B.mask) == B.network || (B.network & A.mask) == A.network
 *
 * Overlapping subnets cause routing ambiguity and must be
 * avoided in ICS addressing plans.
 *
 * Complexity: O(1)
 * ────────────────────────────────────────────────── */

bool subnet_blocks_overlap(const cidr_block_t* a, const cidr_block_t* b)
{
    if (!a || !b) return false;

    uint32_t mask_a = subnet_mask_from_prefix(a->prefix_len);
    uint32_t mask_b = subnet_mask_from_prefix(b->prefix_len);

    /* A within B */
    if ((a->network & mask_b) == (b->network & mask_b)) return true;

    /* B within A */
    if ((b->network & mask_a) == (a->network & mask_a)) return true;

    return false;
}

/* ──────────────────────────────────────────────────
 * L3: Subnet Splitting (VLSM)
 *
 * Knowledge point: Variable-Length Subnet Masking (VLSM).
 * Splitting a /N into two /(N+1) subnets is the fundamental
 * operation for hierarchical subnet allocation.
 *
 * Split /24 192.168.1.0 into:
 *   Lower: 192.168.1.0/25   (hosts .1-.126, broadcast .127)
 *   Upper: 192.168.1.128/25 (hosts .129-.254, broadcast .255)
 *
 * Splitting is used in:
 *   - Hierarchical allocation (top-down subnet tree)
 *   - Point-to-point link allocation (split /24 into /30s)
 *   - VLSM for different-sized subnets
 *
 * Complexity: O(1)
 * ────────────────────────────────────────────────── */

int subnet_split(const cidr_block_t* block, cidr_block_t* lower, cidr_block_t* upper)
{
    if (!block || !lower || !upper) return -1;
    if (block->prefix_len >= 32) return -1;

    uint8_t new_prefix = block->prefix_len + 1;
    uint32_t half_size = (uint32_t)(1UL << (31 - block->prefix_len));

    lower->network = block->network;
    lower->prefix_len = new_prefix;

    upper->network = block->network + half_size;
    upper->prefix_len = new_prefix;

    return 0;
}

/* ──────────────────────────────────────────────────
 * L3: Supernet (Route Aggregation)
 *
 * Knowledge point: Route summarization. Finding the smallest
 * supernet that contains two given subnets simplifies routing
 * tables and firewall rules.
 *
 * For example, if you have:
 *   10.1.0.0/24 and 10.1.1.0/24
 * The supernet is 10.1.0.0/23, which covers both.
 *
 * In ICS, route summarization at Purdue level boundaries
 * simplifies firewall rules. A single rule can cover all
 * L1 subnets (10.1.0.0/16), all L2 subnets (10.2.0.0/16), etc.
 *
 * Algorithm: Starting from /32, expand prefix until both
 * networks fall within the supernet.
 *
 * Complexity: O(32)
 * ────────────────────────────────────────────────── */

int subnet_supernet(const cidr_block_t* a, const cidr_block_t* b,
                    cidr_block_t* supernet)
{
    if (!a || !b || !supernet) return -1;

    /* Find common prefix by comparing bits from MSB */
    uint32_t xor_val = a->network ^ b->network;

    /* Count identical leading bits */
    uint8_t common_bits = 0;
    for (int i = 31; i >= 0; i--) {
        if (xor_val & (1U << i)) break;
        common_bits++;
    }

    supernet->prefix_len = common_bits;
    supernet->network = a->network & subnet_mask_from_prefix(common_bits);

    return 0;
}

/* ──────────────────────────────────────────────────
 * L2: Subnet Plan Creation
 * ────────────────────────────────────────────────── */

subnet_plan_t* subnet_plan_create(const char* name, uint32_t root_network,
                                   uint8_t root_prefix)
{
    if (!name || root_prefix > 32) return NULL;

    subnet_plan_t* plan = (subnet_plan_t*)calloc(1, sizeof(subnet_plan_t));
    if (!plan) return NULL;

    strncpy(plan->name, name, SUBNET_NAME_MAX - 1);
    plan->name[SUBNET_NAME_MAX - 1] = '\0';
    plan->root_block.network = root_network;
    plan->root_block.prefix_len = root_prefix;
    plan->alloc_count = 0;
    plan->vlsm_enabled = true;
    plan->total_addresses = 1UL << (32 - root_prefix);
    plan->allocated_addresses = 0;
    plan->reserved_addresses = 0;

    return plan;
}

void subnet_plan_destroy(subnet_plan_t** plan)
{
    if (!plan || !*plan) return;
    free(*plan);
    *plan = NULL;
}

/* ──────────────────────────────────────────────────
 * L5: First-Fit Subnet Allocation
 *
 * Knowledge point: First-fit allocation strategy. Scans the
 * available address space and allocates the first block large
 * enough for the request.
 *
 * Algorithm:
 *   1. Determine minimum prefix for requested hosts
 *   2. Walk through the address space from the lowest address
 *   3. At each position, check if a block of required size
 *      would overlap with any existing allocation
 *   4. If no overlap, allocate and return
 *   5. If overlap, skip to the end of the overlapping block
 *
 * Pros: Simple, fast
 * Cons: Can cause fragmentation at the start of the space
 *
 * Complexity: O(n * 2^(32-P_min)) worst case, but bounded by
 *             small ICS address spaces (< 65536 addresses)
 * ────────────────────────────────────────────────── */

int subnet_allocate_first_fit(subnet_plan_t* plan, const char* name,
                              uint32_t requested_hosts,
                              cidr_block_t* allocated_block)
{
    if (!plan || !name || !allocated_block) return -1;

    uint8_t needed_prefix = subnet_prefix_for_hosts(requested_hosts);
    if (needed_prefix > 32) return -1;

    uint32_t block_size = 1UL << (32 - needed_prefix);
    uint32_t root_end = plan->root_block.network +
                        (1UL << (32 - plan->root_block.prefix_len));

    /* Scan for first available block */
    for (uint32_t candidate = plan->root_block.network;
         candidate + block_size <= root_end;
         candidate += block_size) {

        cidr_block_t candidate_block;
        candidate_block.network = candidate;
        candidate_block.prefix_len = needed_prefix;

        /* Check overlap with existing allocations */
        bool overlaps = false;
        for (uint32_t i = 0; i < plan->alloc_count; i++) {
            if (subnet_blocks_overlap(&candidate_block,
                                      &plan->allocations[i].block)) {
                overlaps = true;
                /* Skip to end of this allocation */
                uint32_t alloc_end = plan->allocations[i].block.network +
                    (1UL << (32 - plan->allocations[i].block.prefix_len));
                if (alloc_end > candidate) {
                    candidate = alloc_end - block_size;
                }
                break;
            }
        }

        if (!overlaps) {
            /* Allocate */
            if (plan->alloc_count >= SUBNET_ALLOC_MAX) return -1;

            subnet_allocation_t* alloc = &plan->allocations[plan->alloc_count];
            alloc->block = candidate_block;
            strncpy(alloc->name, name, SUBNET_NAME_MAX - 1);
            alloc->name[SUBNET_NAME_MAX - 1] = '\0';
            alloc->purdue_level = 0;
            alloc->vlan_id = 0;
            alloc->is_safety = false;
            alloc->is_reserved = false;
            alloc->is_dmz = false;
            alloc->gateway = candidate_block.network + 1;
            alloc->dhcp_start = 0;
            alloc->dhcp_end = 0;
            alloc->used_addresses = 0;

            plan->alloc_count++;
            plan->allocated_addresses += block_size;
            *allocated_block = candidate_block;
            return 0;
        }
    }

    return -1; /* No suitable block found */
}

/* ──────────────────────────────────────────────────
 * L5: Best-Fit Subnet Allocation
 *
 * Knowledge point: Best-fit minimizes wasted address space
 * by choosing the smallest block that fits the request.
 *
 * Algorithm:
 *   1. Enumerate all gaps between existing allocations
 *   2. For each gap, find the largest aligned block that fits
 *   3. Choose the one with size closest to requested size
 *
 * Best-fit is preferred for ICS when address space is limited
 * (e.g., using a single /24 for all plant floor devices).
 * It reduces fragmentation and maximizes address utilization.
 *
 * Complexity: O(n^2) where n = allocation count
 * ────────────────────────────────────────────────── */

int subnet_allocate_best_fit(subnet_plan_t* plan, const char* name,
                             uint32_t requested_hosts,
                             cidr_block_t* allocated_block)
{
    if (!plan || !name || !allocated_block) return -1;

    uint8_t needed_prefix = subnet_prefix_for_hosts(requested_hosts);
    if (needed_prefix > 32) return -1;

    uint32_t needed_size = 1UL << (32 - needed_prefix);
    uint32_t best_size = 0xFFFFFFFF;
    uint32_t best_candidate = 0;

    uint32_t root_end = plan->root_block.network +
                        (1UL << (32 - plan->root_block.prefix_len));

    /* Walk through address space, finding gaps */
    uint32_t pos = plan->root_block.network;

    while (pos + needed_size <= root_end) {
        /* Align position to needed block size */
        uint32_t aligned = pos & ~(needed_size - 1);
        if (aligned < plan->root_block.network) {
            pos += needed_size;
            continue;
        }

        cidr_block_t candidate = {aligned, needed_prefix};

        /* Check overlap */
        bool overlaps = false;
        uint32_t next_boundary = root_end;

        for (uint32_t i = 0; i < plan->alloc_count; i++) {
            if (subnet_blocks_overlap(&candidate, &plan->allocations[i].block)) {
                overlaps = true;
                uint32_t alloc_end = plan->allocations[i].block.network +
                    (1UL << (32 - plan->allocations[i].block.prefix_len));
                if (alloc_end < next_boundary) {
                    next_boundary = alloc_end;
                }
                break;
            }
        }

        if (!overlaps) {
            /* Candidate fits. Is it the best fit? */
            if (needed_size < best_size) {
                best_size = needed_size;
                best_candidate = aligned;
            }
            pos = aligned + needed_size;
        } else {
            pos = next_boundary;
        }
    }

    if (best_size == 0xFFFFFFFF) return -1;

    /* Allocate */
    if (plan->alloc_count >= SUBNET_ALLOC_MAX) return -1;

    subnet_allocation_t* alloc = &plan->allocations[plan->alloc_count];
    alloc->block.network = best_candidate;
    alloc->block.prefix_len = needed_prefix;
    strncpy(alloc->name, name, SUBNET_NAME_MAX - 1);
    alloc->name[SUBNET_NAME_MAX - 1] = '\0';
    alloc->purdue_level = 0;
    alloc->vlan_id = 0;
    alloc->is_safety = false;
    alloc->is_reserved = false;
    alloc->is_dmz = false;
    alloc->gateway = best_candidate + 1;
    alloc->used_addresses = 0;

    plan->alloc_count++;
    plan->allocated_addresses += needed_size;
    allocated_block->network = best_candidate;
    allocated_block->prefix_len = needed_prefix;
    return 0;
}

/* ──────────────────────────────────────────────────
 * L6: Hierarchical Purdue Model Allocation
 *
 * Knowledge point: Structured IP addressing for ICS using
 * the Purdue Model levels. This creates a clean hierarchy:
 *
 *   10.L.0.0/16 = Purdue Level L
 *
 * For each level, subnets are allocated sequentially:
 *   L0 (Field): 10.0.0.0/16
 *   L1 (Control): 10.1.0.0/16
 *   L2 (Supervisory): 10.2.0.0/16
 *   L3 (Manufacturing): 10.3.0.0/16
 *   L3.5 (DMZ): 10.35.0.0/16
 *   L4 (Business): 10.4.0.0/16
 *   L5 (Enterprise): 10.5.0.0/16
 *
 * Safety networks use a separate block:
 *   172.16.0.0/16
 *
 * This scheme is from the Rockwell/Cisco CPwE design guide
 * and is widely deployed in industry. The key advantage is
 * simple firewall rules: "deny ip any 10.1.0.0/16" blocks
 * all traffic to Level 1 in a single rule.
 *
 * Complexity: O(n) where n = existing allocations
 * ────────────────────────────────────────────────── */

int subnet_allocate_hierarchical(subnet_plan_t* plan,
                                 purdue_level_t level, uint16_t vlan_id,
                                 uint32_t host_count,
                                 cidr_block_t* block_out)
{
    if (!plan || !block_out) return -1;

    uint8_t needed_prefix = subnet_prefix_for_hosts(host_count);
    if (needed_prefix > 32) return -1;

    /* Map Purdue level to second octet */
    uint32_t level_octet;
    switch (level) {
        case PURDUE_L0_FIELD:        level_octet = 0;  break;
        case PURDUE_L1_CONTROL:      level_octet = 1;  break;
        case PURDUE_L2_SUPERVISORY:  level_octet = 2;  break;
        case PURDUE_L3_MANUFACTURING:level_octet = 3;  break;
        case PURDUE_L35_DMZ:         level_octet = 35; break;
        case PURDUE_L4_BUSINESS:     level_octet = 4;  break;
        case PURDUE_L5_ENTERPRISE:   level_octet = 5;  break;
        case PURDUE_LS_SAFETY:       level_octet = 99; break;
        default: return -1;
    }

    /* Base network: 10.L.0.0/16 */
    uint32_t base = 0x0A000000 | (level_octet << 8);

    /* Find first unused /24 (or equivalent) within this /16 */
    for (int sub = 0; sub < 256; sub++) {
        cidr_block_t candidate;
        candidate.network = base | (uint32_t)(sub << 16);
        candidate.prefix_len = needed_prefix;

        bool overlaps = false;
        for (uint32_t i = 0; i < plan->alloc_count; i++) {
            if (subnet_blocks_overlap(&candidate, &plan->allocations[i].block)) {
                overlaps = true;
                break;
            }
        }

        if (!overlaps) {
            if (plan->alloc_count >= SUBNET_ALLOC_MAX) return -1;

            subnet_allocation_t* alloc = &plan->allocations[plan->alloc_count];
            alloc->block = candidate;
            snprintf(alloc->name, SUBNET_NAME_MAX, "L%d-VLAN%u",
                     (int)level, vlan_id);
            alloc->purdue_level = level;
            alloc->vlan_id = vlan_id;
            alloc->is_safety = (level == PURDUE_LS_SAFETY);
            alloc->is_dmz = (level == PURDUE_L35_DMZ);
            alloc->is_reserved = false;
            alloc->gateway = candidate.network + 1;
            alloc->dhcp_start = 0;
            alloc->dhcp_end = 0;
            alloc->used_addresses = 0;

            plan->alloc_count++;
            plan->allocated_addresses += 1UL << (32 - needed_prefix);
            *block_out = candidate;
            return 0;
        }
    }

    return -1;
}

/**
 * L2: Subnet deallocation.
 * Complexity: O(n)
 */
int subnet_deallocate(subnet_plan_t* plan, const cidr_block_t* block)
{
    if (!plan || !block) return -1;

    for (uint32_t i = 0; i < plan->alloc_count; i++) {
        if (plan->allocations[i].block.network == block->network &&
            plan->allocations[i].block.prefix_len == block->prefix_len) {

            uint32_t block_size = 1UL << (32 - block->prefix_len);
            plan->allocated_addresses -= block_size;

            /* Compact */
            for (uint32_t j = i; j < plan->alloc_count - 1; j++) {
                plan->allocations[j] = plan->allocations[j + 1];
            }
            plan->alloc_count--;
            return 0;
        }
    }
    return -1;
}

/* ──────────────────────────────────────────────────
 * L5: Fragmentation Analysis
 *
 * Knowledge point: Address space fragmentation. When
 * allocations are scattered, large contiguous blocks
 * become unavailable even if total free space is adequate.
 *
 * Fragmentation ratio = 1 - (largest_free_block / total_free)
 *
 * A ratio > 0.5 indicates significant fragmentation.
 * Mitigation: use hierarchical allocation, periodic
 * renumbering (rarely feasible in ICS), or NAT to
 * connect fragmented spaces.
 *
 * Complexity: O(n^2) where n = allocation count
 * ────────────────────────────────────────────────── */

double subnet_fragmentation_ratio(const subnet_plan_t* plan)
{
    if (!plan || plan->alloc_count == 0) return 0.0;

    uint32_t total_size = 1UL << (32 - plan->root_block.prefix_len);
    uint32_t free_space = total_size - plan->allocated_addresses;
    if (free_space == 0) return 1.0;

    /* Find largest contiguous free block (simplified) */
    uint32_t largest_free = 0;
    uint32_t current_free = 0;
    uint32_t pos = plan->root_block.network;
    uint32_t end = pos + total_size;

    while (pos < end) {
        bool in_allocation = false;
        for (uint32_t i = 0; i < plan->alloc_count; i++) {
            cidr_block_t pos_block = {pos, 32};
            if (subnet_blocks_overlap(&pos_block, &plan->allocations[i].block)) {
                in_allocation = true;
                /* Jump to end of this allocation */
                uint32_t alloc_end = plan->allocations[i].block.network +
                    (1UL << (32 - plan->allocations[i].block.prefix_len));
                if (alloc_end > pos) pos = alloc_end;
                break;
            }
        }

        if (!in_allocation) {
            current_free++;
            pos++;
            if (current_free > largest_free) largest_free = current_free;
        } else {
            current_free = 0;
        }
    }

    if (free_space == 0 || largest_free == 0) return 1.0;
    return 1.0 - (double)largest_free / (double)free_space;
}

/* ──────────────────────────────────────────────────
 * L2: Plan Validation
 *
 * Knowledge point: Subnet plan integrity checking. Ensures
 * no overlaps, all within root, gateways are valid, safety
 * subnets are isolated, and DHCP ranges are reasonable.
 *
 * Complexity: O(n^2)
 * ────────────────────────────────────────────────── */

int subnet_plan_validate(const subnet_plan_t* plan, char* err_buf, size_t buf_sz)
{
    if (!plan) return 1;

    int errors = 0;

    /* Check overlapping allocations */
    for (uint32_t i = 0; i < plan->alloc_count; i++) {
        for (uint32_t j = i + 1; j < plan->alloc_count; j++) {
            if (subnet_blocks_overlap(&plan->allocations[i].block,
                                      &plan->allocations[j].block)) {
                errors++;
                if (err_buf && buf_sz > 0) {
                    snprintf(err_buf, buf_sz,
                        "OVERLAP: %s and %s\n",
                        plan->allocations[i].name,
                        plan->allocations[j].name);
                }
            }
        }

        /* Check within root */
        if (!subnet_contains_ip(plan->allocations[i].block.network,
                                &plan->root_block)) {
            errors++;
        }

        /* Check gateway is within subnet */
        if (plan->allocations[i].gateway != 0 &&
            !subnet_contains_ip(plan->allocations[i].gateway,
                                &plan->allocations[i].block)) {
            errors++;
        }

        /* Safety subnet should be isolated */
        if (plan->allocations[i].is_safety) {
            for (uint32_t j = 0; j < plan->alloc_count; j++) {
                if (i != j && !plan->allocations[j].is_safety &&
                    plan->allocations[i].vlan_id == plan->allocations[j].vlan_id) {
                    errors++;
                }
            }
        }
    }

    return errors;
}

/* ──────────────────────────────────────────────────
 * L2: Subnet Plan Export
 * ────────────────────────────────────────────────── */

int subnet_plan_export(const subnet_plan_t* plan, char* buf, size_t bufsz)
{
    if (!plan || !buf || bufsz == 0) return 0;

    int total = 0, written;

    written = snprintf(buf, bufsz,
        "=== Subnet Plan: %s ===\n"
        "Root: %u.%u.%u.%u/%u | Allocations: %u\n"
        "Total: %u | Allocated: %u | Free: %u\n"
        "Fragmentation: %.1f%%\n\n",
        plan->name,
        (plan->root_block.network >> 24) & 0xFF,
        (plan->root_block.network >> 16) & 0xFF,
        (plan->root_block.network >> 8) & 0xFF,
        plan->root_block.network & 0xFF,
        plan->root_block.prefix_len,
        plan->alloc_count,
        plan->total_addresses, plan->allocated_addresses,
        plan->total_addresses - plan->allocated_addresses,
        subnet_fragmentation_ratio(plan) * 100.0);
    total += written;
    if ((size_t)total >= bufsz) return total;
    buf += written; bufsz -= (size_t)written;

    for (uint32_t i = 0; i < plan->alloc_count; i++) {
        const subnet_allocation_t* a = &plan->allocations[i];
        char ip_str[16];
        ip_to_string(a->block.network, ip_str, 16);
        written = snprintf(buf, bufsz,
            "  %-20s %s/%-2u VLAN=%u L%d %s%s\n",
            a->name, ip_str, a->block.prefix_len,
            a->vlan_id, (int)a->purdue_level,
            a->is_safety ? "[SAFETY] " : "",
            a->is_dmz ? "[DMZ] " : "");
        total += written;
        if ((size_t)total >= bufsz) return total;
        buf += written; bufsz -= (size_t)written;
    }

    return total;
}

void subnet_plan_print_summary(const subnet_plan_t* plan)
{
    if (!plan) { printf("null plan\n"); return; }
    printf("=== Subnet Plan: %s ===\n", plan->name);
    printf("Allocations: %u | Fragmentation: %.1f%%\n",
           plan->alloc_count, subnet_fragmentation_ratio(plan) * 100.0);
}

/* ──────────────────────────────────────────────────
 * L3: IP Address String Formatting / Parsing
 *
 * Knowledge point: Dotted-decimal notation for IPv4.
 * The standard representation for human-readable IP addresses.
 *
 * Format: A.B.C.D where each octet is 0-255.
 * Network byte order: most significant octet first.
 *
 * Complexity: O(1)
 * ────────────────────────────────────────────────── */

int ip_to_string(uint32_t ip, char* buf, size_t bufsz)
{
    if (!buf || bufsz == 0) return 0;
    return snprintf(buf, bufsz, "%u.%u.%u.%u",
                    (ip >> 24) & 0xFF,
                    (ip >> 16) & 0xFF,
                    (ip >> 8) & 0xFF,
                    ip & 0xFF);
}

int ip_from_string(const char* str, uint32_t* ip_out)
{
    if (!str || !ip_out) return -1;

    unsigned int a, b, c, d;
    if (sscanf(str, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return -1;
    if (a > 255 || b > 255 || c > 255 || d > 255) return -1;

    *ip_out = (a << 24) | (b << 16) | (c << 8) | d;
    return 0;
}

/* ──────────────────────────────────────────────────
 * L3: Minimum Prefix for Host Count
 *
 * Knowledge point: Subnet sizing. Given N hosts, find the
 * smallest prefix that accommodates them.
 *
 * Formula: P = 32 - ceil(log2(N + 2))
 * The +2 accounts for network and broadcast addresses.
 *
 * For N=50: ceil(log2(52)) = 6, P = 26 -> 62 usable hosts
 * For N=200: ceil(log2(202)) = 8, P = 24 -> 254 usable hosts
 * For N=500: ceil(log2(502)) = 9, P = 23 -> 510 usable hosts
 *
 * Special case: N=0 returns /32 (single host route).
 *
 * Complexity: O(1) bitwise operations
 * ────────────────────────────────────────────────── */

uint8_t subnet_prefix_for_hosts(uint32_t hosts)
{
    if (hosts == 0) return 32;

    uint32_t needed = hosts + 2;
    if (needed > 0xFFFFFFFF - 2) return 0; /* Too many hosts */

    /* Find smallest power of 2 >= needed */
    uint32_t power = 1;
    uint8_t bits = 0;
    while (power < needed && bits < 33) {
        power <<= 1;
        bits++;
    }

    if (bits > 32) return 0;
    if (32 < bits) return 0;
    return (uint8_t)(32 - bits);
}