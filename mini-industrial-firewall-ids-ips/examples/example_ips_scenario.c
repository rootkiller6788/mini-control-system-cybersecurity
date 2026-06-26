/**
 * example_ips_scenario.c — IPS Response Scenario
 *
 * Demonstrates automated intrusion prevention actions:
 *   1. Rate limiting with token bucket
 *   2. Source IP blocking after repeated violations
 *   3. TCP RST injection for session termination
 *   4. Honeypot redirection
 *
 * Scenario: A DNP3 unsolicited response flood is detected,
 * the IPS blocks the source, rate-limits DNP3 traffic,
 * and redirects suspicious packets to a honeypot.
 */
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "../include/ips_actions.h"
#include "../include/ics_protocol_parser.h"
#include <assert.h>

int main() {
    printf("=== IPS Automated Response Scenario ===\n\n");

    /* 1. Initialize IPS engine */
    ips_engine_t ips;
    ips_engine_init(&ips);
    printf("IPS engine initialized\n");
    printf("  Auto-block:   %s\n", ips.auto_block_enabled ? "ENABLED" : "DISABLED");
    printf("  Quarantine VLAN: %u\n", ips.quarantine_vlan_id);
    printf("  Honeypot IP: 0x%08X\n", ips.honeypot_ip);

    /* 2. Rate limiting demo */
    printf("\n--- Rate Limiting (Token Bucket) ---\n");
    uint32_t attacker_ip = 0x0A000064; /* 10.0.0.100 */

    /* Configure rate limit: 5 packets per second */
    int passed = 0, blocked = 0;
    for (int i = 0; i < 10; i++) {
        int ok = ips_rate_limit_check(&ips, attacker_ip, 5.0, (uint32_t)time(NULL) + i);
        if (ok) passed++; else blocked++;
    }
    printf("  Rate limit 5 pkt/s: %d allowed, %d blocked (out of 10 attempts)\n",
           passed, blocked);

    /* 3. Source blocking */
    printf("\n--- Source IP Blocking ---\n");
    int rc = ips_block_source(&ips, attacker_ip, IPS_BLOCK_DURATION, 3600,
                               1001, "DNP3 unsolicited flood detected");
    printf("  Block %u: %s\n", attacker_ip, (rc == 0) ? "SUCCESS" : "FAILED/DUPLICATE");

    /* Check if blocked */
    assert(ips_is_blocked(&ips, attacker_ip, 0xC0A80101, 20000, 20000) == 1);
    printf("  Is blocked:  YES\n");

    /* Check legitimate traffic */
    assert(ips_is_blocked(&ips, 0xC0A8010A, 0xC0A8010B, 502, 502) == 0);
    printf("  Legitimate traffic: NOT blocked\n");

    /* 4. TCP RST injection */
    printf("\n--- TCP RST Injection ---\n");
    ips_initiate_tcp_rst(&ips, attacker_ip, 0xC0A80101, 20000, 20000, 0x12345678);
    ips_initiate_tcp_rst(&ips, attacker_ip, 0xC0A80102, 20000, 20000, 0x23456789);
    printf("  2 TCP RST packets sent to terminate malicious sessions\n");

    /* 5. Honeypot redirection */
    printf("\n--- Honeypot Redirection ---\n");
    ips_redirect_to_honeypot(&ips, attacker_ip, 0xC0A8FFFE);
    printf("  Suspect traffic redirected to honeypot at 0x%08X\n", ips.honeypot_ip);

    /* 6. Unblock and expire */
    printf("\n--- Block Expiration ---\n");
    /* Force expiration by manipulating time */
    ips_unblock_source(&ips, attacker_ip);
    assert(ips_is_blocked(&ips, attacker_ip, 0xC0A80101, 20000, 20000) == 0);
    printf("  Block removed: traffic restored\n");

    /* 7. ICS protocol identification */
    printf("\n--- ICS Protocol Identification ---\n");
    uint8_t dnp3_pkt[] = {0x05, 0x64, 0x14, 0xC4, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x82};
    ics_protocol_t proto = ics_detect_protocol(dnp3_pkt, sizeof(dnp3_pkt), 20000, 20000);
    printf("  DNP3 packet detected as: %s\n", ics_protocol_name(proto));
    printf("  Description: %s\n", ics_protocol_description(proto));
    printf("  Default port: %d\n", ics_protocol_default_port(proto));

    uint8_t s7_pkt[] = {0x32, 0x01, 0x00, 0x00, 0x00, 0x00};
    proto = ics_detect_protocol(s7_pkt, sizeof(s7_pkt), 102, 102);
    printf("  S7 packet detected as: %s\n", ics_protocol_name(proto));

    /* 8. Statistics */
    uint64_t blocks, rst, limits, quars;
    ips_get_stats(&ips, &blocks, &rst, &limits, &quars);
    printf("\nIPS Statistics:\n");
    printf("  Total blocks:     %llu\n", (unsigned long long)blocks);
    printf("  TCP RST sent:     %llu\n", (unsigned long long)rst);
    printf("  Rate limits:      %llu\n", (unsigned long long)limits);
    printf("  Quarantines:      %llu\n", (unsigned long long)quars);

    printf("\n=== IPS Scenario Complete ===\n");
    return 0;
}
