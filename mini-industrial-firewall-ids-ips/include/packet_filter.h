/**
 * packet_filter.h — Deep Packet Inspection & Packet Filtering Engine
 *
 * Provides protocol-aware packet filtering for ICS protocols,
 * implementing BPF-like filter expressions and protocol field extraction.
 *
 * Knowledge Coverage:
 *   L1: Packet filter types (BPF, netfilter, DPI), Berkeley Packet Filter
 *   L2: Deep packet inspection, protocol field extraction
 *   L3: BPF virtual machine bytecode, filter expression AST
 *   L4: RFC 1166 Internet Numbers, IANA protocol/port registrations
 *   L5: BPF-style filter compilation, filter tree optimization
 *   L6: Modbus function code filtering, DNP3 object group filtering
 *   L7: tcpdump/libpcap BPF, Linux netfilter/iptables
 *   L8: JIT-compiled packet filters (BPF JIT)
 *   L9: eBPF for industrial protocol inspection
 */

#ifndef PACKET_FILTER_H
#define PACKET_FILTER_H

#include <stdint.h>
#include <stddef.h>
#include "firewall_engine.h"

/* Ethernet frame constants */
#define ETH_HDR_LEN     14
#define ETH_TYPE_IPV4   0x0800
#define ETH_TYPE_ARP    0x0806
#define ETH_TYPE_VLAN   0x8100

/* IP header offsets */
#define IP_HDR_MIN_LEN  20
#define IP_PROTO_TCP    6
#define IP_PROTO_UDP    17
#define IP_PROTO_ICMP   1

/* TCP flag bits */
#define TCP_FLAG_FIN    0x01
#define TCP_FLAG_SYN    0x02
#define TCP_FLAG_RST    0x04
#define TCP_FLAG_PSH    0x08
#define TCP_FLAG_ACK    0x10
#define TCP_FLAG_URG    0x20

/* L1: Filter expression operation codes */

typedef enum {
    PF_OP_NOP     = 0,
    PF_OP_LD      = 1,
    PF_OP_LDX     = 2,
    PF_OP_ST      = 3,
    PF_OP_STX     = 4,
    PF_OP_ALU     = 5,
    PF_OP_JMP     = 6,
    PF_OP_RET     = 7,
    PF_OP_MISC    = 8
} pf_opcode_t;

typedef enum {
    PF_ALU_ADD    = 0x00,
    PF_ALU_SUB    = 0x10,
    PF_ALU_MUL    = 0x20,
    PF_ALU_DIV    = 0x30,
    PF_ALU_OR     = 0x40,
    PF_ALU_AND    = 0x50,
    PF_ALU_LSH    = 0x60,
    PF_ALU_RSH    = 0x70,
    PF_ALU_NEG    = 0x80,
    PF_ALU_MOD    = 0x90,
    PF_ALU_XOR    = 0xa0
} pf_alu_op_t;

typedef enum {
    PF_JMP_JEQ    = 0x00,
    PF_JMP_JGT    = 0x20,
    PF_JMP_JGE    = 0x30,
    PF_JMP_JSET   = 0x40
} pf_jmp_cond_t;

/* L3: BPF instruction (64-bit, compatible with classic BPF) */
typedef struct {
    uint16_t code;
    uint8_t  jt;
    uint8_t  jf;
    uint32_t k;
} pf_bpf_insn_t;

#define PF_MAX_INSNS  4096

typedef struct {
    pf_bpf_insn_t insns[PF_MAX_INSNS];
    size_t        insn_count;
    uint32_t      accepted_count;
    uint32_t      rejected_count;
    uint8_t       compiled;
} pf_program_t;

/* L2: Protocol field extraction result */
typedef struct {
    uint8_t  eth_dst[6];
    uint8_t  eth_src[6];
    uint16_t eth_type;
    uint32_t ip_src;
    uint32_t ip_dst;
    uint8_t  ip_proto;
    uint8_t  ip_ttl;
    uint16_t ip_id;
    uint16_t frag_off;
    uint8_t  ip_tos;
    uint16_t tcp_src_port;
    uint16_t tcp_dst_port;
    uint32_t tcp_seq;
    uint32_t tcp_ack;
    uint8_t  tcp_flags;
    uint16_t tcp_window;
    uint16_t udp_src_port;
    uint16_t udp_dst_port;
    uint16_t udp_length;
    uint8_t  icmp_type;
    uint8_t  icmp_code;
    const uint8_t *payload;
    size_t   payload_len;
    proto_id_t ics_protocol;
    uint16_t ics_func_code;
    uint8_t  parse_ok;
} pf_packet_info_t;

/* API */

int pf_bpf_compile(pf_program_t *prog, const pf_bpf_insn_t *insns, size_t count);
int pf_bpf_execute(const pf_program_t *prog, const uint8_t *packet, size_t len);
int pf_parse_ethernet(const uint8_t *frame, size_t len, pf_packet_info_t *info);
int pf_parse_ipv4(const uint8_t *ip_pkt, size_t len, pf_packet_info_t *info);
int pf_parse_tcp(const uint8_t *tcp_seg, size_t len, pf_packet_info_t *info);
int pf_parse_udp(const uint8_t *udp_datagram, size_t len, pf_packet_info_t *info);
int pf_parse_icmp(const uint8_t *icmp_pkt, size_t len, pf_packet_info_t *info);
int pf_parse_packet(const uint8_t *frame, size_t len, pf_packet_info_t *info);
int pf_match_ip_range(uint32_t ip, uint32_t network, uint32_t mask);
int pf_match_port_range(uint16_t port, uint16_t min, uint16_t max);
int pf_bpf_add_insn(pf_program_t *prog, uint16_t code, uint8_t jt, uint8_t jf, uint32_t k);
void pf_bpf_reset(pf_program_t *prog);
void pf_packet_info_clear(pf_packet_info_t *info);

#endif /* PACKET_FILTER_H */
