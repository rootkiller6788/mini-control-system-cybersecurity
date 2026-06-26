/**
 * packet_filter.c — Deep Packet Inspection & BPF Filter Engine
 *
 * Implements Berkeley Packet Filter (BPF) compatible virtual machine
 * and protocol-aware packet parsing for ICS firewall filtering.
 *
 * References:
 *   - McCanne & Jacobson (1993): The BSD Packet Filter
 *   - RFC 791: Internet Protocol (IPv4)
 *   - RFC 793: Transmission Control Protocol (TCP)
 */

#include <stdio.h>
#include <string.h>

#include "packet_filter.h"

/*
 * pf_bpf_compile — Load BPF instructions into program.
 * Validates instruction count.
 * Complexity: O(n) where n = instruction count
 */
int pf_bpf_compile(pf_program_t *prog, const pf_bpf_insn_t *insns, size_t count) {
    if (!prog || !insns) return -1;
    if (count > PF_MAX_INSNS) return -1;
    memcpy(prog->insns, insns, count * sizeof(pf_bpf_insn_t));
    prog->insn_count = count;
    prog->compiled = 1;
    prog->accepted_count = 0;
    prog->rejected_count = 0;
    return 0;
}

/*
 * pf_bpf_add_insn — Append single BPF instruction.
 * Complexity: O(1)
 */
int pf_bpf_add_insn(pf_program_t *prog, uint16_t code, uint8_t jt, uint8_t jf, uint32_t k) {
    if (!prog || prog->insn_count >= PF_MAX_INSNS) return -1;
    prog->insns[prog->insn_count].code = code;
    prog->insns[prog->insn_count].jt = jt;
    prog->insns[prog->insn_count].jf = jf;
    prog->insns[prog->insn_count].k = k;
    prog->insn_count++;
    return 0;
}

void pf_bpf_reset(pf_program_t *prog) {
    if (!prog) return;
    prog->insn_count = 0;
    prog->accepted_count = 0;
    prog->rejected_count = 0;
    prog->compiled = 0;
}

/*
 * pf_bpf_execute — Execute BPF program against packet data.
 * Implements classic BPF virtual machine (32-bit accumulator + index register).
 * Supports: LD, LDX, ST, STX, ALU (add/sub/mul/div/and/or/lsh/rsh/neg/mod/xor),
 *           JMP (jeq/jgt/jge/jset), RET, MISC (tax/txa).
 *
 * The BPF VM uses:
 *   - A: 32-bit accumulator
 *   - X: 32-bit index register
 *   - scratch[16]: 32-bit temporary storage
 *
 * Complexity: O(n) where n = instruction count (bounded by PF_MAX_INSNS)
 */
int pf_bpf_execute(const pf_program_t *prog, const uint8_t *packet, size_t len) {
    if (!prog || !prog->compiled || !packet) return 0;

    uint32_t A = 0, X = 0;
    uint32_t scratch[16] = {0};
    size_t pc = 0;

    while (pc < prog->insn_count) {
        const pf_bpf_insn_t *insn = &prog->insns[pc];
        uint16_t opcode = insn->code & 0xFF00;
        uint16_t src    = insn->code & 0x00FF;

        switch (opcode) {
            case 0x0000: /* LD */
                switch (src) {
                    case 0x00: /* LD #k */     A = insn->k; break;
                    case 0x01: /* LD abs[k] */ if (insn->k < len) A = (uint32_t)packet[insn->k]; else A = 0; break;
                    case 0x02: /* LD ind[k] */ if (insn->k < len) A = (uint32_t)packet[(insn->k + X) % len]; else A = 0; break;
                    case 0x03: /* LD mem[k] */ A = scratch[insn->k & 0x0F]; break;
                    case 0x04: /* LD len */    A = (uint32_t)len; break;
                    case 0x05: /* LD M[k] */   if (insn->k < len) A = (uint32_t)((packet[insn->k] << 8) | (insn->k+1 < len ? packet[insn->k+1] : 0)); break;
                    default: break;
                }
                break;

            case 0x0100: /* LDX */
                switch (src) {
                    case 0x00: X = insn->k; break;
                    case 0x01: /* LDX MSH */ if (insn->k < len) X = 4 * (packet[insn->k] & 0x0F); break;
                    case 0x03: X = scratch[insn->k & 0x0F]; break;
                    case 0x04: X = (uint32_t)len; break;
                    default: break;
                }
                break;

            case 0x0200: /* ST  mem[k] = A */ scratch[insn->k & 0x0F] = A; break;
            case 0x0300: /* STX mem[k] = X */ scratch[insn->k & 0x0F] = X; break;

            case 0x0400: /* ALU */
                switch (src) {
                    case PF_ALU_ADD: A += insn->k; break;
                    case PF_ALU_SUB: A -= insn->k; break;
                    case PF_ALU_MUL: A *= insn->k; break;
                    case PF_ALU_DIV: A = (insn->k != 0) ? A / insn->k : 0; break;
                    case PF_ALU_OR:  A |= insn->k; break;
                    case PF_ALU_AND: A &= insn->k; break;
                    case PF_ALU_LSH: A <<= insn->k; break;
                    case PF_ALU_RSH: A >>= insn->k; break;
                    case PF_ALU_NEG: A = -A; break;
                    case PF_ALU_MOD: A = (insn->k != 0) ? A % insn->k : 0; break;
                    case PF_ALU_XOR: A ^= insn->k; break;
                    default: break;
                }
                break;

            case 0x0500: { /* JMP */
                int take_jump = 0;
                switch (src & 0xF0) {
                    case PF_JMP_JEQ:  take_jump = (A == insn->k); break;
                    case PF_JMP_JGT:  take_jump = (A > insn->k); break;
                    case PF_JMP_JGE:  take_jump = (A >= insn->k); break;
                    case PF_JMP_JSET: take_jump = ((A & insn->k) != 0); break;
                    default: break;
                }
                if (insn->code == 0x0500) { /* unconditional jump */
                    pc += insn->k;
                    continue;
                }
                pc += take_jump ? insn->jt : insn->jf;
                continue;
            }

            case 0x0600: /* RET */
                return (int)A; /* Return accumulator as match result (0=reject, >0=accept) */

            case 0x0700: /* MISC */
                switch (src) {
                    case 0x00: /* TAX: A → X */ X = A; break;
                    case 0x01: /* TXA: X → A */ A = X; break;
                    default: break;
                }
                break;

            default:
                return 0;
        }
        pc++;
    }
    return 0;
}

/*
 * pf_parse_ethernet — Parse Ethernet II frame header.
 * Extracts MAC addresses, EtherType, and returns offset to L3 payload.
 * Complexity: O(1)
 */
int pf_parse_ethernet(const uint8_t *frame, size_t len, pf_packet_info_t *info) {
    if (!frame || !info || len < ETH_HDR_LEN) return -1;
    memcpy(info->eth_dst, frame, 6);
    memcpy(info->eth_src, frame + 6, 6);
    info->eth_type = ((uint16_t)frame[12] << 8) | frame[13];
    return ETH_HDR_LEN; /* Offset to next header */
}

/*
 * pf_parse_ipv4 — Parse IPv4 header.
 * Handles minimum 20-byte header, validates version and header length.
 * Complexity: O(1)
 */
int pf_parse_ipv4(const uint8_t *ip_pkt, size_t len, pf_packet_info_t *info) {
    if (!ip_pkt || !info || len < IP_HDR_MIN_LEN) return -1;
    uint8_t version_ihl = ip_pkt[0];
    if ((version_ihl >> 4) != 4) return -1; /* Only IPv4 supported */
    uint8_t ihl = version_ihl & 0x0F;
    if (ihl < 5) return -1;

    info->ip_tos = ip_pkt[1];
    uint16_t total_len = ((uint16_t)ip_pkt[2] << 8) | ip_pkt[3];
    info->ip_id = ((uint16_t)ip_pkt[4] << 8) | ip_pkt[5];
    info->frag_off = ((uint16_t)ip_pkt[6] << 8) | ip_pkt[7];
    info->ip_ttl = ip_pkt[8];
    info->ip_proto = ip_pkt[9];
    /* Header checksum (2 bytes at offset 10) — skip validation for speed */
    info->ip_src = ((uint32_t)ip_pkt[12] << 24) | ((uint32_t)ip_pkt[13] << 16) |
                   ((uint32_t)ip_pkt[14] << 8)  | ip_pkt[15];
    info->ip_dst = ((uint32_t)ip_pkt[16] << 24) | ((uint32_t)ip_pkt[17] << 16) |
                   ((uint32_t)ip_pkt[18] << 8)  | ip_pkt[19];

    /* Handle options if IHL > 5 */
    uint16_t hdr_len = (uint16_t)(ihl * 4);
    if (hdr_len > total_len || total_len > len) return -1;
    return (int)hdr_len;
}

/*
 * pf_parse_tcp — Parse TCP header.
 * Extracts ports, flags, sequence numbers.
 * Complexity: O(1)
 */
int pf_parse_tcp(const uint8_t *tcp_seg, size_t len, pf_packet_info_t *info) {
    if (!tcp_seg || !info || len < 20) return -1;
    info->tcp_src_port = ((uint16_t)tcp_seg[0] << 8) | tcp_seg[1];
    info->tcp_dst_port = ((uint16_t)tcp_seg[2] << 8) | tcp_seg[3];
    info->tcp_seq = ((uint32_t)tcp_seg[4] << 24) | ((uint32_t)tcp_seg[5] << 16) |
                    ((uint32_t)tcp_seg[6] << 8)  | tcp_seg[7];
    info->tcp_ack = ((uint32_t)tcp_seg[8] << 24) | ((uint32_t)tcp_seg[9] << 16) |
                    ((uint32_t)tcp_seg[10] << 8) | tcp_seg[11];
    uint8_t data_offset = (tcp_seg[12] >> 4) & 0x0F;
    info->tcp_flags = tcp_seg[13];
    info->tcp_window = ((uint16_t)tcp_seg[14] << 8) | tcp_seg[15];
    return (int)(data_offset * 4);
}

/*
 * pf_parse_udp — Parse UDP header.
 * Complexity: O(1)
 */
int pf_parse_udp(const uint8_t *udp_datagram, size_t len, pf_packet_info_t *info) {
    if (!udp_datagram || !info || len < 8) return -1;
    info->udp_src_port = ((uint16_t)udp_datagram[0] << 8) | udp_datagram[1];
    info->udp_dst_port = ((uint16_t)udp_datagram[2] << 8) | udp_datagram[3];
    info->udp_length    = ((uint16_t)udp_datagram[4] << 8) | udp_datagram[5];
    return 8; /* UDP header is always 8 bytes */
}

/*
 * pf_parse_icmp — Parse ICMP header.
 * Complexity: O(1)
 */
int pf_parse_icmp(const uint8_t *icmp_pkt, size_t len, pf_packet_info_t *info) {
    if (!icmp_pkt || !info || len < 8) return -1;
    info->icmp_type = icmp_pkt[0];
    info->icmp_code = icmp_pkt[1];
    return 8;
}

/*
 * pf_parse_packet — Full packet parse pipeline.
 * Parses: Ethernet → IPv4 → TCP/UDP/ICMP → Application payload.
 * Attempts to detect ICS protocol based on destination port.
 * Complexity: O(1) — fixed header parsing
 */
int pf_parse_packet(const uint8_t *frame, size_t len, pf_packet_info_t *info) {
    if (!frame || !info || len < ETH_HDR_LEN) return -1;
    memset(info, 0, sizeof(*info));
    info->parse_ok = 0;

    /* Layer 2: Ethernet */
    int l3_offset = pf_parse_ethernet(frame, len, info);
    if (l3_offset < 0) return -1;

    /* Layer 3: IPv4 */
    if (info->eth_type != 0x0800) {
        /* Not IPv4 — could be ARP, VLAN, etc. */
        return -1;
    }

    const uint8_t *ip_hdr = frame + l3_offset;
    size_t ip_len = len - (size_t)l3_offset;
    int l4_offset = pf_parse_ipv4(ip_hdr, ip_len, info);
    if (l4_offset < 0) return -1;

    /* Layer 4: TCP/UDP/ICMP */
    const uint8_t *l4_hdr = ip_hdr + l4_offset;
    size_t l4_len = ip_len - (size_t)l4_offset;
    int transport_hdr_len = 0;

    switch (info->ip_proto) {
        case IP_PROTO_TCP:
            transport_hdr_len = pf_parse_tcp(l4_hdr, l4_len, info);
            info->udp_src_port = info->tcp_src_port;
            info->udp_dst_port = info->tcp_dst_port;
            break;
        case IP_PROTO_UDP:
            transport_hdr_len = pf_parse_udp(l4_hdr, l4_len, info);
            break;
        case IP_PROTO_ICMP:
            transport_hdr_len = pf_parse_icmp(l4_hdr, l4_len, info);
            break;
        default:
            transport_hdr_len = 0;
            break;
    }

    /* Payload */
    if (transport_hdr_len > 0) {
        info->payload = l4_hdr + transport_hdr_len;
        size_t payload_off = (size_t)transport_hdr_len;
        info->payload_len = (l4_len > payload_off) ? (l4_len - payload_off) : 0;
    } else {
        info->payload = l4_hdr;
        info->payload_len = l4_len;
    }

    /* ICS protocol detection */
    uint16_t dport = info->udp_dst_port;
    switch (dport) {
        case 502:  info->ics_protocol = PROTO_MODBUS_TCP; break;
        case 20000: info->ics_protocol = PROTO_DNP3; break;
        case 44818: info->ics_protocol = PROTO_ETH_IP; break;
        case 4840:  info->ics_protocol = PROTO_OPC_UA; break;
        case 34964: info->ics_protocol = PROTO_PROFINET; break;
        case 2404:  info->ics_protocol = PROTO_IEC104; break;
        case 102:   info->ics_protocol = PROTO_ENGINEERING; break;
        default:    info->ics_protocol = PROTO_ANY; break;
    }

    info->parse_ok = 1;
    return 0;
}

/*
 * pf_match_ip_range — Check if IP matches network/mask.
 * Complexity: O(1)
 */
int pf_match_ip_range(uint32_t ip, uint32_t network, uint32_t mask) {
    return (ip & mask) == (network & mask);
}

/*
 * pf_match_port_range — Check if port is within [min, max].
 * Complexity: O(1)
 */
int pf_match_port_range(uint16_t port, uint16_t min, uint16_t max) {
    if (min == 0 && max == 0) return 1;
    return port >= min && port <= max;
}

void pf_packet_info_clear(pf_packet_info_t *info) {
    if (!info) return;
    memset(info, 0, sizeof(*info));
}
