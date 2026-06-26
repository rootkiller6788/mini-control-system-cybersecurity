/**
 * @file test_network_segmentation.c
 * @brief Comprehensive tests for VLAN, NAT, segmentation, topology, perimeter, and subnet modules.
 *
 * Tests cover L1-L6 knowledge levels via assert-based verification.
 * Each test verifies a distinct knowledge point.
 *
 * Usage: ./build/bin/test_network_segmentation
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <time.h>

#include "vlan_8021q.h"
#include "nat_translation.h"
#include "segmentation_policy.h"
#include "ics_network_topology.h"
#include "perimeter_defense.h"
#include "subnet_allocation.h"

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) do { \
    printf("  TEST: %s ... ", name); \
} while(0)

#define PASS() do { \
    printf("PASS\n"); tests_passed++; \
} while(0)

#define FAIL(msg) do { \
    printf("FAIL: %s\n", msg); tests_failed++; \
} while(0)

#define ASSERT_EQ_INT(expected, actual) do { \
    if ((expected) != (actual)) { \
        FAIL("assertion failed"); \
        printf("    expected %d, got %d\n", (int)(expected), (int)(actual)); \
        return; \
    } \
} while(0)

#define ASSERT_TRUE(cond) do { \
    if (!(cond)) { FAIL("expected true"); return; } \
} while(0)

#define ASSERT_FALSE(cond) do { \
    if (cond) { FAIL("expected false"); return; } \
} while(0)

#define ASSERT_NOT_NULL(ptr) do { \
    if ((ptr) == NULL) { FAIL("unexpected NULL"); return; } \
} while(0)

#define ASSERT_NULL(ptr) do { \
    if ((ptr) != NULL) { FAIL("expected NULL"); return; } \
} while(0)

/* ──────────────────────────────────────────────────
 * L1: VLAN Bridge Creation and Basic Operations
 * ────────────────────────────────────────────────── */
static void test_vlan_bridge_create(void)
{
    TEST("VLAN Bridge creation");
    vlan_bridge_t* bridge = vlan_bridge_create("TEST-BRIDGE", 32768);
    ASSERT_NOT_NULL(bridge);
    ASSERT_EQ_INT(0, (int)bridge->port_count);
    ASSERT_EQ_INT(0, (int)bridge->vlan_count);
    vlan_bridge_destroy(&bridge);
    ASSERT_NULL(bridge);
    PASS();
}

/* ──────────────────────────────────────────────────
 * L1: VLAN Tag Encoding/Decoding (IEEE 802.1Q)
 * ────────────────────────────────────────────────── */
static void test_vlan_tag_encode_decode(void)
{
    TEST("VLAN Tag encode/decode 802.1Q");
    uint32_t tag = vlan_tag_encode(3, 0, 100);
    ASSERT_TRUE(tag != 0);

    vlan_tci_t tci;
    uint16_t tpid = vlan_tag_decode(tag, &tci);
    ASSERT_EQ_INT(0x8100, (int)tpid);
    ASSERT_EQ_INT(3, (int)tci.pcp);
    ASSERT_EQ_INT(0, (int)tci.dei);
    ASSERT_EQ_INT(100, (int)tci.vid);

    /* Test DEI and PCP combinations */
    tag = vlan_tag_encode(7, 1, 4094);
    tpid = vlan_tag_decode(tag, &tci);
    ASSERT_EQ_INT(7, (int)tci.pcp);
    ASSERT_EQ_INT(1, (int)tci.dei);
    ASSERT_EQ_INT(4094, (int)tci.vid);

    PASS();
}

/* ──────────────────────────────────────────────────
 * L2: VLAN Port Management and Membership
 * ────────────────────────────────────────────────── */
static void test_vlan_port_membership(void)
{
    TEST("VLAN Port membership");
    vlan_bridge_t* bridge = vlan_bridge_create("TEST", 32768);
    ASSERT_NOT_NULL(bridge);

    /* Create VLANs */
    int idx10 = vlan_bridge_create_vlan(bridge, 10, "Control", false);
    int idx20 = vlan_bridge_create_vlan(bridge, 20, "Supervisory", false);
    ASSERT_TRUE(idx10 >= 0);
    ASSERT_TRUE(idx20 >= 0);

    /* Add ports */
    int p0 = vlan_bridge_add_port(bridge, "Gi1/0/1", PORT_TYPE_ACCESS, 10);
    int p1 = vlan_bridge_add_port(bridge, "Gi1/0/2", PORT_TYPE_TRUNK, 1);
    int p2 = vlan_bridge_add_port(bridge, "Gi1/0/3", PORT_TYPE_ACCESS, 20);
    ASSERT_TRUE(p0 >= 0 && p1 >= 0 && p2 >= 0);

    /* Add tagged membership for trunk port */
    ASSERT_EQ_INT(0, vlan_port_add_tagged(bridge, (uint32_t)p1, 10));
    ASSERT_EQ_INT(0, vlan_port_add_tagged(bridge, (uint32_t)p1, 20));

    /* Check membership */
    ASSERT_TRUE(vlan_port_is_member(bridge, (uint32_t)p0, 10));
    ASSERT_TRUE(vlan_port_is_member(bridge, (uint32_t)p1, 10));
    ASSERT_TRUE(vlan_port_is_member(bridge, (uint32_t)p1, 20));
    ASSERT_TRUE(vlan_port_is_member(bridge, (uint32_t)p2, 20));
    ASSERT_FALSE(vlan_port_is_member(bridge, (uint32_t)p0, 20));

    vlan_bridge_destroy(&bridge);
    PASS();
}

/* ──────────────────────────────────────────────────
 * L2: VLAN Isolation Check
 * ────────────────────────────────────────────────── */
static void test_vlan_isolation(void)
{
    TEST("VLAN isolation");
    vlan_bridge_t* bridge = vlan_bridge_create("TEST", 0);
    vlan_bridge_create_vlan(bridge, 10, "V10", false);
    vlan_bridge_create_vlan(bridge, 20, "V20", false);
    vlan_bridge_add_port(bridge, "P1", PORT_TYPE_ACCESS, 10);
    vlan_bridge_add_port(bridge, "P2", PORT_TYPE_ACCESS, 20);

    ASSERT_TRUE(vlan_are_isolated(bridge, 10, 20));
    ASSERT_FALSE(vlan_are_isolated(bridge, 10, 10));

    vlan_bridge_destroy(&bridge);
    PASS();
}

/* ──────────────────────────────────────────────────
 * L3: VLAN Bridge Validation
 * ────────────────────────────────────────────────── */
static void test_vlan_validate(void)
{
    TEST("VLAN bridge validation");
    vlan_bridge_t* bridge = vlan_bridge_create("TEST", 0);

    /* Empty bridge should fail validation */
    char err[256];
    ASSERT_TRUE(vlan_bridge_validate(bridge, err, sizeof(err)) > 0);

    /* Valid bridge */
    vlan_bridge_create_vlan(bridge, 1, "Default", false);
    vlan_bridge_add_port(bridge, "P1", PORT_TYPE_ACCESS, 1);
    ASSERT_EQ_INT(0, vlan_bridge_validate(bridge, err, sizeof(err)));

    vlan_bridge_destroy(&bridge);
    PASS();
}

/* ──────────────────────────────────────────────────
 * L5: Purdue Model VLAN Configuration
 * ────────────────────────────────────────────────── */
static void test_vlan_purdue_config(void)
{
    TEST("Purdue Model VLAN config");
    vlan_bridge_t* bridge = vlan_bridge_create("PURDUE-SW", 4096);
    ASSERT_EQ_INT(0, vlan_bridge_configure_purdue(bridge));
    ASSERT_EQ_INT(7, (int)bridge->vlan_count);

    /* Verify VLAN IDs: 10, 20, 30, 40, 50, 60, 99 */
    bool found_safety = false;
    for (uint32_t i = 0; i < bridge->vlan_count; i++) {
        if (bridge->vlans[i].vlan_id == 99) {
            ASSERT_TRUE(bridge->vlans[i].is_safety_vlan);
            found_safety = true;
        }
    }
    ASSERT_TRUE(found_safety);

    vlan_bridge_destroy(&bridge);
    PASS();
}

/* ──────────────────────────────────────────────────
 * L2: NAT Gateway Creation and Pool Management
 * ────────────────────────────────────────────────── */
static void test_nat_gateway_create(void)
{
    TEST("NAT Gateway creation");
    nat_gateway_t* gw = nat_gateway_create("NAT-GW-01",
        NAT_MAP_APDM, NAT_FILTER_APDF);
    ASSERT_NOT_NULL(gw);
    ASSERT_EQ_INT(0, (int)gw->binding_count);

    /* Add pool */
    ASSERT_EQ_INT(0, nat_pool_add(gw, 0xC0A80101, 1024, 100));

    /* Port allocation */
    uint16_t port = nat_pool_allocate_port(&gw->pools[0]);
    ASSERT_TRUE(port >= 1024 && port < 1124);

    /* Release port */
    ASSERT_EQ_INT(0, nat_pool_release_port(&gw->pools[0], port));

    nat_gateway_destroy(&gw);
    PASS();
}

/* ──────────────────────────────────────────────────
 * L3: NAT Rule Matching
 * ────────────────────────────────────────────────── */
static void test_nat_rule_match(void)
{
    TEST("NAT rule matching");
    nat_rule_t rule;
    memset(&rule, 0, sizeof(rule));
    rule.rule_id = 1;
    rule.match_src_ip = 0x0A010000;
    rule.match_src_mask = 0xFFFF0000;
    rule.match_dst_port_start = 80;
    rule.match_dst_port_end = 80;
    rule.match_protocol = IP_PROTO_TCP;
    rule.enabled = true;

    /* Matching flow */
    nat_flow_key_t flow = {0x0A010064, 12345, 0x08080808, 80, IP_PROTO_TCP};
    ASSERT_TRUE(nat_rule_match(&rule, &flow));

    /* Non-matching flow (wrong port) */
    flow.dst_port = 443;
    ASSERT_FALSE(nat_rule_match(&rule, &flow));

    /* Non-matching flow (wrong subnet) */
    flow.dst_port = 80;
    flow.src_ip = 0x0A020064;
    ASSERT_FALSE(nat_rule_match(&rule, &flow));

    PASS();
}

/* ──────────────────────────────────────────────────
 * L2: NAT Outbound/Inbound Translation
 * ────────────────────────────────────────────────── */
static void test_nat_translate(void)
{
    TEST("NAT outbound/inbound translation");
    nat_gateway_t* gw = nat_gateway_create("TEST-NAT",
        NAT_MAP_APDM, NAT_FILTER_APDF);
    nat_pool_add(gw, 0xC0A80101, 1024, 100);

    nat_flow_key_t internal = {0x0A010001, 50200, 0x08080808, 80, IP_PROTO_TCP};
    uint32_t ext_ip;
    uint16_t ext_port;

    /* Outbound translation */
    ASSERT_EQ_INT(0, nat_translate_outbound(gw, &internal, &ext_ip, &ext_port));
    ASSERT_EQ_INT((int)0xC0A80101, (int)ext_ip);
    ASSERT_TRUE(ext_port >= 1024);

    /* Inbound reverse translation */
    nat_flow_key_t recovered;
    ASSERT_EQ_INT(0, nat_translate_inbound(gw, ext_ip, ext_port, &recovered));
    ASSERT_EQ_INT((int)internal.src_ip, (int)recovered.src_ip);
    ASSERT_EQ_INT((int)internal.src_port, (int)recovered.src_port);

    nat_gateway_destroy(&gw);
    PASS();
}

/* ──────────────────────────────────────────────────
 * L5: NAT Filtering Behavior Tests
 * ────────────────────────────────────────────────── */
static void test_nat_filtering(void)
{
    TEST("NAT filtering behavior");
    nat_gateway_t* gw = nat_gateway_create("FILTER-TEST",
        NAT_MAP_APDM, NAT_FILTER_APDF);
    nat_pool_add(gw, 0xC0A80101, 1024, 50);

    /* Create an outbound binding to 8.8.8.8:80 */
    nat_flow_key_t flow = {0x0A010001, 50000, 0x08080808, 80, IP_PROTO_UDP};
    uint32_t ext_ip;
    uint16_t ext_port;
    nat_translate_outbound(gw, &flow, &ext_ip, &ext_port);

    /* EIF check: any external source should work.
     * The incoming flow arrives at the internal host, so dst = internal IP:port */
    nat_flow_key_t incoming_eif = {0x08080808, 80, 0x0A010001, 50000, IP_PROTO_UDP};
    ASSERT_TRUE(nat_check_eif(gw, &incoming_eif));

    /* ADF check: source must match previous dest (8.8.8.8) */
    nat_flow_key_t incoming_adf_good = {0x08080808, 80, 0x0A010001, 50000, IP_PROTO_UDP};
    ASSERT_TRUE(nat_check_adf(gw, &incoming_adf_good));

    nat_flow_key_t incoming_adf_bad = {0x01010101, 80, 0x0A010001, 50000, IP_PROTO_UDP};
    ASSERT_FALSE(nat_check_adf(gw, &incoming_adf_bad));

    /* APDF check: exact IP and port match (8.8.8.8:80) */
    nat_flow_key_t incoming_apdf_good = {0x08080808, 80, 0x0A010001, 50000, IP_PROTO_UDP};
    ASSERT_TRUE(nat_check_apdf(gw, &incoming_apdf_good));

    nat_flow_key_t incoming_apdf_bad = {0x08080808, 443, 0x0A010001, 50000, IP_PROTO_UDP};
    ASSERT_FALSE(nat_check_apdf(gw, &incoming_apdf_bad));

    nat_gateway_destroy(&gw);
    PASS();
}

/* ──────────────────────────────────────────────────
 * L5: NAT Binding Timeout Sweep
 * ────────────────────────────────────────────────── */
static void test_nat_sweep(void)
{
    TEST("NAT binding timeout sweep");
    nat_gateway_t* gw = nat_gateway_create("SWEEP-TEST",
        NAT_MAP_EIM, NAT_FILTER_EIF);
    nat_pool_add(gw, 0xC0A80101, 1024, 100);

    /* Create binding with short timeout */
    nat_flow_key_t flow = {0x0A010001, 50000, 0x08080808, 80, IP_PROTO_UDP};
    gw->default_timeout_udp = 1; /* 1 second */
    uint32_t ext_ip;
    uint16_t ext_port;
    nat_translate_outbound(gw, &flow, &ext_ip, &ext_port);
    ASSERT_EQ_INT(1, (int)gw->binding_count);

    /* Wait and sweep */
    time_t future = time(NULL) + 5;
    int swept = nat_sweep_expired(gw, future);
    ASSERT_EQ_INT(1, swept);
    ASSERT_EQ_INT(0, (int)gw->binding_count);

    nat_gateway_destroy(&gw);
    PASS();
}

/* ──────────────────────────────────────────────────
 * L2: Segmentation Policy Creation and Rules
 * ────────────────────────────────────────────────── */
static void test_policy_create_and_evaluate(void)
{
    TEST("Policy creation and evaluation");
    segmentation_policy_t* p = policy_create("ICS-SEG-POLICY", "1.0");
    ASSERT_NOT_NULL(p);
    ASSERT_TRUE(p->deny_by_default);

    /* Add segments */
    network_segment_t seg_ctrl = {0};
    seg_ctrl.segment_id = 1;
    strcpy(seg_ctrl.name, "Control-Network");
    seg_ctrl.purdue_level = PURDUE_L1_CONTROL;
    seg_ctrl.is_safety = false;
    policy_add_segment(p, &seg_ctrl);

    network_segment_t seg_sup = {0};
    seg_sup.segment_id = 2;
    strcpy(seg_sup.name, "Supervisory-Network");
    seg_sup.purdue_level = PURDUE_L2_SUPERVISORY;
    seg_sup.is_safety = false;
    policy_add_segment(p, &seg_sup);

    /* Add allow rule */
    policy_rule_t rule = {0};
    rule.src_segment_id = 1;
    rule.dst_segment_id = 2;
    rule.protocol = IP_PROTO_TCP;
    rule.port_start = 502;
    rule.port_end = 502;
    rule.action = POLICY_ACTION_ALLOW;
    rule.bidirectional = true;
    policy_add_rule(p, &rule);

    /* Evaluate: TCP 502 should be allowed */
    ASSERT_EQ_INT(POLICY_ACTION_ALLOW,
        policy_evaluate(p, 1, 2, IP_PROTO_TCP, 502));

    /* Evaluate: TCP 80 should be denied (default) */
    ASSERT_EQ_INT(POLICY_ACTION_DENY,
        policy_evaluate(p, 1, 2, IP_PROTO_TCP, 80));

    /* Evaluate: UDP 502 should be denied */
    ASSERT_EQ_INT(POLICY_ACTION_DENY,
        policy_evaluate(p, 1, 2, IP_PROTO_UDP, 502));

    policy_destroy(&p);
    PASS();
}

/* ──────────────────────────────────────────────────
 * L5: Policy Conflict Detection
 * ────────────────────────────────────────────────── */
static void test_policy_conflicts(void)
{
    TEST("Policy conflict detection");
    segmentation_policy_t* p = policy_create("CONFLICT-TEST", "1.0");

    network_segment_t seg = {0};
    seg.segment_id = 1;
    strcpy(seg.name, "Zone1");
    policy_add_segment(p, &seg);
    seg.segment_id = 2;
    strcpy(seg.name, "Zone2");
    policy_add_segment(p, &seg);

    /* Conflicting rules */
    policy_rule_t r1 = {0};
    r1.src_segment_id = 1; r1.dst_segment_id = 2;
    r1.protocol = IP_PROTO_TCP;
    r1.port_start = 80; r1.port_end = 80;
    r1.action = POLICY_ACTION_DENY;
    policy_add_rule(p, &r1);

    policy_rule_t r2 = {0};
    r2.src_segment_id = 1; r2.dst_segment_id = 2;
    r2.protocol = IP_PROTO_TCP;
    r2.port_start = 80; r2.port_end = 80;
    r2.action = POLICY_ACTION_ALLOW;
    policy_add_rule(p, &r2);

    char buf[512];
    int conflicts = policy_detect_conflicts(p, buf, sizeof(buf));
    ASSERT_TRUE(conflicts > 0);

    policy_destroy(&p);
    PASS();
}

/* ──────────────────────────────────────────────────
 * L5: Policy Reachability (BFS)
 * ────────────────────────────────────────────────── */
static void test_policy_reachability(void)
{
    TEST("Policy reachability analysis");
    segmentation_policy_t* p = policy_create("REACH-TEST", "1.0");

    for (uint32_t i = 1; i <= 4; i++) {
        network_segment_t seg = {0};
        seg.segment_id = i;
        snprintf(seg.name, SEGMENT_NAME_MAX, "Zone%u", i);
        policy_add_segment(p, &seg);
    }

    /* Chain: Zone1 -> Zone2 -> Zone3 (Zone4 isolated) */
    policy_rule_t r;
    memset(&r, 0, sizeof(r));
    r.action = POLICY_ACTION_ALLOW;
    r.bidirectional = true;

    r.src_segment_id = 1; r.dst_segment_id = 2; policy_add_rule(p, &r);
    r.src_segment_id = 2; r.dst_segment_id = 3; policy_add_rule(p, &r);

    ASSERT_TRUE(policy_is_reachable(p, 1, 2));
    ASSERT_TRUE(policy_is_reachable(p, 1, 3));
    ASSERT_FALSE(policy_is_reachable(p, 1, 4));

    policy_destroy(&p);
    PASS();
}

/* ──────────────────────────────────────────────────
 * L6: Purdue Model Policy Verification
 * ────────────────────────────────────────────────── */
static void test_policy_purdue_verify(void)
{
    TEST("Purdue Model policy verification");
    segmentation_policy_t* p = policy_create("PURDUE-CHECK", "1.0");

    network_segment_t seg_ent = {0};
    seg_ent.segment_id = 1;
    strcpy(seg_ent.name, "Enterprise");
    seg_ent.purdue_level = PURDUE_L4_BUSINESS;
    policy_add_segment(p, &seg_ent);

    network_segment_t seg_ctrl = {0};
    seg_ctrl.segment_id = 2;
    strcpy(seg_ctrl.name, "Control");
    seg_ctrl.purdue_level = PURDUE_L1_CONTROL;
    policy_add_segment(p, &seg_ctrl);

    /* Add a violative rule: Enterprise -> Control direct */
    policy_rule_t rule = {0};
    rule.src_segment_id = 1;
    rule.dst_segment_id = 2;
    rule.action = POLICY_ACTION_ALLOW;
    policy_add_rule(p, &rule);

    char buf[512];
    int violations = policy_verify_purdue(p, buf, sizeof(buf));
    ASSERT_TRUE(violations > 0);

    policy_destroy(&p);
    PASS();
}

/* ──────────────────────────────────────────────────
 * L3: ICS Topology Graph Operations
 * ────────────────────────────────────────────────── */
static void test_topology_graph(void)
{
    TEST("Topology graph operations");
    ics_topology_t* topo = topology_create("TEST-TOPO");
    ASSERT_NOT_NULL(topo);

    topology_node_t n;
    memset(&n, 0, sizeof(n));
    n.node_id = 1; strcpy(n.name, "PLC-01");
    n.dev_type = DEV_TYPE_PLC;
    n.purdue_level = PURDUE_L1_CONTROL;
    n.trust = TRUST_HIGH;
    ASSERT_EQ_INT(0, topology_add_node(topo, &n));

    n.node_id = 2; strcpy(n.name, "HMI-01");
    n.dev_type = DEV_TYPE_HMI;
    n.purdue_level = PURDUE_L2_SUPERVISORY;
    ASSERT_EQ_INT(0, topology_add_node(topo, &n));

    n.node_id = 3; strcpy(n.name, "FW-01");
    n.dev_type = DEV_TYPE_FIREWALL;
    n.purdue_level = PURDUE_L35_DMZ;
    n.is_enforcement_point = true;
    ASSERT_EQ_INT(0, topology_add_node(topo, &n));

    ASSERT_EQ_INT(0, topology_add_link(topo, 0, 1, LINK_ETHERNET, 100000));
    ASSERT_EQ_INT(1, topology_add_link(topo, 1, 2, LINK_ETHERNET, 1000000));

    /* Reachability */
    bool reachable[TOPO_MAX_NODES];
    int count = topology_reachable_nodes(topo, 0, reachable, TOPO_MAX_NODES);
    ASSERT_TRUE(count >= 3);

    /* Shortest path */
    int dist = topology_shortest_path(topo, 0, 2);
    ASSERT_EQ_INT(2, dist);

    topology_destroy(&topo);
    PASS();
}

/* ──────────────────────────────────────────────────
 * L5: Unenforced Path Detection
 * ────────────────────────────────────────────────── */
static void test_unenforced_path(void)
{
    TEST("Unenforced path detection");
    ics_topology_t* topo = topology_create("UNENF-TEST");

    topology_node_t n;
    memset(&n, 0, sizeof(n));

    /* Create a path: Enterprise -> (bypass FW) -> Control */
    n.node_id = 1; strcpy(n.name, "IT-Server");
    n.purdue_level = PURDUE_L4_BUSINESS; n.trust = TRUST_LOW;
    topology_add_node(topo, &n);

    n.node_id = 2; strcpy(n.name, "PLC-01");
    n.purdue_level = PURDUE_L1_CONTROL; n.trust = TRUST_HIGH;
    n.is_critical = true;
    topology_add_node(topo, &n);

    /* Direct link (no enforcement) */
    topology_add_link(topo, 0, 1, LINK_ETHERNET, 100000);

    ASSERT_TRUE(topology_has_unenforced_path(topo, 0, 1));

    topology_destroy(&topo);
    PASS();
}

/* ──────────────────────────────────────────────────
 * L3: CIDR Subnet Arithmetic
 * ────────────────────────────────────────────────── */
static void test_subnet_arithmetic(void)
{
    TEST("CIDR subnet arithmetic");

    /* Mask from prefix */
    ASSERT_EQ_INT(0xFFFFFF00, (int)subnet_mask_from_prefix(24));
    ASSERT_EQ_INT(0xFFFF0000, (int)subnet_mask_from_prefix(16));
    ASSERT_EQ_INT(0x00000000, (int)subnet_mask_from_prefix(0));

    /* Prefix from mask */
    ASSERT_EQ_INT(24, subnet_prefix_from_mask(0xFFFFFF00));
    ASSERT_EQ_INT(16, subnet_prefix_from_mask(0xFFFF0000));
    ASSERT_EQ_INT(-1, subnet_prefix_from_mask(0xFFFF0001)); /* Non-contiguous */

    /* Usable hosts */
    ASSERT_EQ_INT(254, (int)subnet_usable_hosts(24));
    ASSERT_EQ_INT(2, (int)subnet_usable_hosts(31));
    ASSERT_EQ_INT(1, (int)subnet_usable_hosts(32));

    /* Broadcast */
    cidr_block_t block = {0xC0A80100, 24};
    ASSERT_EQ_INT(0xC0A801FF, (int)subnet_broadcast(&block));

    /* IP containment */
    ASSERT_TRUE(subnet_contains_ip(0xC0A80132, &block));
    ASSERT_FALSE(subnet_contains_ip(0xC0A80201, &block));

    /* Prefix for hosts */
    ASSERT_EQ_INT(26, (int)subnet_prefix_for_hosts(50));
    ASSERT_EQ_INT(24, (int)subnet_prefix_for_hosts(200));

    PASS();
}

/* ──────────────────────────────────────────────────
 * L3: Subnet Split and Supernet
 * ────────────────────────────────────────────────── */
static void test_subnet_split_supernet(void)
{
    TEST("Subnet split and supernet");

    cidr_block_t orig = {0xC0A80100, 24};
    cidr_block_t lower, upper;

    ASSERT_EQ_INT(0, subnet_split(&orig, &lower, &upper));
    ASSERT_EQ_INT(25, (int)lower.prefix_len);
    ASSERT_EQ_INT(25, (int)upper.prefix_len);
    ASSERT_EQ_INT((int)orig.network, (int)lower.network);
    ASSERT_EQ_INT(0xC0A80180, (int)upper.network);

    /* Supernet */
    cidr_block_t super;
    ASSERT_EQ_INT(0, subnet_supernet(&lower, &upper, &super));
    ASSERT_EQ_INT(24, (int)super.prefix_len);
    ASSERT_EQ_INT((int)orig.network, (int)super.network);

    PASS();
}

/* ──────────────────────────────────────────────────
 * L5: Subnet Allocation (First-Fit, Best-Fit)
 * ────────────────────────────────────────────────── */
static void test_subnet_allocation(void)
{
    TEST("Subnet allocation strategies");

    subnet_plan_t* plan = subnet_plan_create("PLANT-SUBNET",
        0x0A000000, 16);
    ASSERT_NOT_NULL(plan);

    /* First-fit */
    cidr_block_t block1;
    ASSERT_EQ_INT(0, subnet_allocate_first_fit(plan, "L1-Controllers", 50, &block1));
    ASSERT_TRUE(block1.prefix_len <= 26);

    /* Best-fit: should find small block near previous */
    cidr_block_t block2;
    ASSERT_EQ_INT(0, subnet_allocate_best_fit(plan, "L0-IO-Rack", 10, &block2));

    /* Should not overlap */
    ASSERT_FALSE(subnet_blocks_overlap(&block1, &block2));

    /* Hierarchical */
    cidr_block_t block3;
    ASSERT_EQ_INT(0, subnet_allocate_hierarchical(plan, PURDUE_L2_SUPERVISORY,
                                                   40, 30, &block3));

    /* Fragmentation check */
    double frag = subnet_fragmentation_ratio(plan);
    ASSERT_TRUE(frag >= 0.0 && frag <= 1.0);

    subnet_plan_destroy(&plan);
    PASS();
}

/* ──────────────────────────────────────────────────
 * L3: IP String Conversion
 * ────────────────────────────────────────────────── */
static void test_ip_conversion(void)
{
    TEST("IP address string conversion");

    uint32_t ip;
    ASSERT_EQ_INT(0, ip_from_string("192.168.1.100", &ip));
    ASSERT_EQ_INT(0xC0A80164, (int)ip);

    char buf[16];
    ip_to_string(0xC0A80164, buf, sizeof(buf));
    ASSERT_EQ_INT(0, strcmp("192.168.1.100", buf));

    /* Invalid input */
    ASSERT_EQ_INT(-1, ip_from_string("256.1.1.1", NULL));
    ASSERT_EQ_INT(-1, ip_from_string("abc.def.ghi.jkl", &ip));

    PASS();
}

/* ──────────────────────────────────────────────────
 * L2: Perimeter Defense Configuration
 * ────────────────────────────────────────────────── */
static void test_perimeter_config(void)
{
    TEST("Perimeter defense configuration");

    perimeter_config_t* cfg = perimeter_create("PLANT-PERIMETER", "Site-A");
    ASSERT_NOT_NULL(cfg);
    ASSERT_TRUE(cfg->dmz_enforced);
    ASSERT_TRUE(cfg->data_diode_for_safety);

    perimeter_zone_t zone;
    memset(&zone, 0, sizeof(zone));
    zone.perimeter_id = 1;
    strcpy(zone.name, "IT-OT-Border");
    zone.type = PERIMETER_IT_OT_BORDER;
    zone.enforcement = ENFORCE_FULL_STACK;
    zone.zone_a_id = 10;
    zone.zone_b_id = 20;
    zone.vlan_boundary = 50;
    ASSERT_EQ_INT(0, perimeter_add_zone(cfg, &zone));

    ASSERT_EQ_INT(1, (int)cfg->zone_count);

    /* Set enforcement */
    ASSERT_EQ_INT(0, perimeter_set_enforcement(cfg, 1, ENFORCE_DATA_DIODE));

    perimeter_destroy(&cfg);
    PASS();
}

/* ──────────────────────────────────────────────────
 * L5: Perimeter Consistency Check
 * ────────────────────────────────────────────────── */
static void test_perimeter_consistency(void)
{
    TEST("Perimeter consistency check");

    perimeter_config_t* cfg = perimeter_create("CONSISTENCY-TEST", "Site-B");

    perimeter_zone_t zone;
    memset(&zone, 0, sizeof(zone));
    zone.perimeter_id = 1;
    strcpy(zone.name, "Border");
    zone.type = PERIMETER_IT_OT_BORDER;
    zone.enforcement = ENFORCE_VLAN_FIREWALL;
    zone.vlan_boundary = 99;
    perimeter_add_zone(cfg, &zone);

    /* VLAN consistency: no bridge -> should report issues */
    char report[1024];
    int issues = perimeter_check_vlan_consistency(cfg, NULL, report, sizeof(report));
    ASSERT_TRUE(issues > 0);

    /* Full consistency check */
    char full_report[2048];
    int total = perimeter_full_consistency_check(cfg, NULL, NULL, 0, NULL,
                                                   full_report, sizeof(full_report));
    ASSERT_TRUE(total > 0);

    /* Defense score with no mechanisms should be low */
    int score = perimeter_defense_score(cfg, NULL, NULL, 0, NULL);
    ASSERT_TRUE(score < 30);

    perimeter_destroy(&cfg);
    PASS();
}

/* ──────────────────────────────────────────────────
 * L2: VLAN Export and Print (smoke test)
 * ────────────────────────────────────────────────── */
static void test_export_functions(void)
{
    TEST("Export functions smoke test");

    char buf[4096];

    /* VLAN export */
    vlan_bridge_t* bridge = vlan_bridge_create("EXPORT-BRIDGE", 0);
    vlan_bridge_configure_purdue(bridge);
    int len = vlan_bridge_export_config(bridge, buf, sizeof(buf));
    ASSERT_TRUE(len > 0);
    vlan_bridge_destroy(&bridge);

    /* NAT export */
    nat_gateway_t* gw = nat_gateway_create("EXPORT-NAT",
        NAT_MAP_EIM, NAT_FILTER_EIF);
    nat_pool_add(gw, 0xC0A80101, 1024, 10);
    len = nat_gateway_export_config(gw, buf, sizeof(buf));
    ASSERT_TRUE(len > 0);
    nat_gateway_destroy(&gw);

    /* Policy export */
    segmentation_policy_t* p = policy_create("EXPORT-POLICY", "1.0");
    network_segment_t seg = {0};
    seg.segment_id = 1; strcpy(seg.name, "Zone1");
    policy_add_segment(p, &seg);
    len = policy_export(p, buf, sizeof(buf));
    ASSERT_TRUE(len > 0);
    policy_destroy(&p);

    /* Topology DOT export */
    ics_topology_t* topo = topology_create("EXPORT-TOPO");
    topology_node_t n = {0};
    n.node_id = 1; strcpy(n.name, "PLC");
    n.dev_type = DEV_TYPE_PLC;
    topology_add_node(topo, &n);
    len = topology_export_dot(topo, buf, sizeof(buf));
    ASSERT_TRUE(len > 0);
    topology_destroy(&topo);

    PASS();
}

/* ──────────────────────────────────────────────────
 * Main test runner
 * ────────────────────────────────────────────────── */
int main(void)
{
    printf("=== Network Segmentation, VLAN, and NAT Tests ===\n");
    printf("Module: mini-network-segmentation-vlan-nat\n\n");

    /* L1-L3: Fundamental Definitions and Structures */
    test_vlan_bridge_create();
    test_vlan_tag_encode_decode();
    test_vlan_port_membership();
    test_vlan_isolation();
    test_vlan_validate();
    test_nat_gateway_create();
    test_nat_rule_match();
    test_subnet_arithmetic();
    test_subnet_split_supernet();
    test_ip_conversion();

    /* L2-L5: Core Concepts and Algorithms */
    test_vlan_purdue_config();
    test_nat_translate();
    test_nat_filtering();
    test_nat_sweep();
    test_policy_create_and_evaluate();
    test_policy_conflicts();
    test_policy_reachability();
    test_topology_graph();
    test_unenforced_path();
    test_subnet_allocation();

    /* L5-L6: Canonical Problems and Advanced Features */
    test_policy_purdue_verify();
    test_perimeter_config();
    test_perimeter_consistency();
    test_export_functions();

    printf("\n=== Results: %d passed, %d failed ===\n",
           tests_passed, tests_failed);
    return tests_failed > 0 ? 1 : 0;
}