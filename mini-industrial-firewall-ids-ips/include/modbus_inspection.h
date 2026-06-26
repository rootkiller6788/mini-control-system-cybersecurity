/**
 * modbus_inspection.h — Modbus/TCP Deep Packet Inspection
 *
 * Protocol-aware inspection of Modbus/TCP traffic for ICS firewalls.
 * Implements IEC 62443-4-2 requirements for protocol filtering.
 *
 * Knowledge Coverage:
 *   L1: Modbus/TCP frame structure, MBAP header, function codes
 *   L2: Modbus function code filtering, coil/register write protection
 *   L3: Modbus/TCP ADU parsing, exception code handling
 *   L4: NIST SP 800-82 ICS protocol security, Modbus security guidelines
 *   L5: Whitelist-based write protection, coil address range filtering
 *   L6: Unauthorized Modbus write detection, coil storm prevention
 *   L7: Modbus in SCADA (Siemens, Rockwell, Schneider)
 *   L8: Modbus traffic anomaly via PCA/statistical profiling
 *   L9: Modbus/TCP security extensions (Modbus Security v1.0)
 *
 * References:
 *   - MODBUS Application Protocol Specification V1.1b3
 *   - MODBUS Messaging on TCP/IP Implementation Guide V1.0b
 *   - IEC 62443-4-2: Security for IACS components
 */

#ifndef MODBUS_INSPECTION_H
#define MODBUS_INSPECTION_H

#include <stdint.h>
#include <stddef.h>

/* MBAP Header: 7 bytes */
#define MODBUS_MBAP_LEN     7
#define MODBUS_TCP_PORT     502

/* Modbus function codes (subset) */
#define MODBUS_FC_READ_COILS           0x01
#define MODBUS_FC_READ_DISCRETE_INPUTS 0x02
#define MODBUS_FC_READ_HOLDING_REGS    0x03
#define MODBUS_FC_READ_INPUT_REGS      0x04
#define MODBUS_FC_WRITE_SINGLE_COIL    0x05
#define MODBUS_FC_WRITE_SINGLE_REG     0x06
#define MODBUS_FC_WRITE_MULTIPLE_COILS 0x0F
#define MODBUS_FC_WRITE_MULTIPLE_REGS  0x10
#define MODBUS_FC_READ_FILE_RECORD     0x14
#define MODBUS_FC_WRITE_FILE_RECORD    0x15
#define MODBUS_FC_MASK_WRITE_REG       0x16
#define MODBUS_FC_RW_MULTIPLE_REGS     0x17
#define MODBUS_FC_READ_FIFO_QUEUE      0x18
#define MODBUS_FC_DIAGNOSTICS          0x08
#define MODBUS_FC_GET_COMM_EVENT_CNTR  0x0B
#define MODBUS_FC_GET_COMM_EVENT_LOG   0x0C
#define MODBUS_FC_REPORT_SLAVE_ID      0x11

/* Exception codes */
#define MODBUS_EX_NONE          0x00
#define MODBUS_EX_ILLEGAL_FUNC  0x01
#define MODBUS_EX_ILLEGAL_ADDR  0x02
#define MODBUS_EX_ILLEGAL_DATA  0x03
#define MODBUS_EX_SLAVE_FAILURE 0x04
#define MODBUS_EX_ACKNOWLEDGE   0x05
#define MODBUS_EX_SLAVE_BUSY    0x06
#define MODBUS_EX_GATEWAY_PATH  0x0A
#define MODBUS_EX_GATEWAY_TGT   0x0B

/* L1: MBAP Header */
typedef struct {
    uint16_t transaction_id;
    uint16_t protocol_id;
    uint16_t length;
    uint8_t  unit_id;
} modbus_mbap_t;

/* L1: Modbus PDU */
typedef struct {
    uint8_t  function_code;
    uint8_t  exception_code;
    union {
        struct { uint16_t start_addr; uint16_t quantity; } read_req;
        struct { uint16_t start_addr; uint16_t value; } write_single;
        struct { uint16_t start_addr; uint16_t quantity; uint8_t byte_count; const uint8_t *data; } write_multiple;
        struct { uint16_t start_addr; uint16_t and_mask; uint16_t or_mask; } mask_write;
        struct { uint8_t sub_func; uint16_t data; } diagnostics;
    } payload;
} modbus_pdu_t;

/* L3: Full ADU */
typedef struct {
    modbus_mbap_t mbap;
    modbus_pdu_t  pdu;
    uint8_t       is_exception;
    uint8_t       raw_data[260];
    size_t        raw_len;
} modbus_adu_t;

/* L2: Function code access policy */
typedef enum {
    MB_POLICY_ALLOW    = 0,
    MB_POLICY_DENY     = 1,
    MB_POLICY_READONLY = 2,
    MB_POLICY_LOGGED   = 3
} mb_policy_action_t;

typedef struct {
    uint8_t  function_code;
    mb_policy_action_t policy;
    uint16_t addr_start;
    uint16_t addr_end;
    char     description[64];
} mb_policy_rule_t;

/* L2: Coil/register write protection state */
typedef struct {
    uint8_t  read_only_coils[8192];
    uint8_t  read_only_registers[8192];
    uint16_t coil_count;
    uint16_t register_count;
} mb_write_protect_t;

#define MB_MAX_POLICY_RULES 256

/* L5: Modbus inspection engine */
typedef struct {
    mb_policy_rule_t  policies[MB_MAX_POLICY_RULES];
    size_t            policy_count;
    mb_write_protect_t write_protect;
    uint64_t          total_requests;
    uint64_t          blocked_writes;
    uint64_t          blocked_reads;
    uint64_t          exception_responses;
    uint64_t          unknown_func_codes;
    uint32_t          rate_limit_window;
    uint32_t          max_requests_per_window;
    uint8_t           initialized;
} mb_inspector_t;

/* API */

int mb_inspector_init(mb_inspector_t *insp);
int mb_policy_add(mb_inspector_t *insp, const mb_policy_rule_t *rule);
int mb_policy_delete(mb_inspector_t *insp, uint8_t function_code);
mb_policy_action_t mb_check_policy(const mb_inspector_t *insp, uint8_t func_code,
                                    uint16_t addr_start, uint16_t addr_end);
int mb_parse_mbap(const uint8_t *data, size_t len, modbus_mbap_t *mbap);
int mb_parse_pdu(const uint8_t *data, size_t len, modbus_pdu_t *pdu);
int mb_parse_adu(const uint8_t *data, size_t len, modbus_adu_t *adu);
int mb_is_write_function(uint8_t function_code);
int mb_is_read_function(uint8_t function_code);
int mb_inspect_request(mb_inspector_t *insp, const modbus_adu_t *adu,
                       uint32_t src_ip, int *blocked);
int mb_write_protect_set(mb_write_protect_t *wp, uint16_t coil_addr, uint8_t readonly);
int mb_write_protect_set_register(mb_write_protect_t *wp, uint16_t reg_addr, uint8_t readonly);
int mb_write_protect_is_readonly_coil(const mb_write_protect_t *wp, uint16_t addr);
int mb_write_protect_is_readonly_register(const mb_write_protect_t *wp, uint16_t addr);
const char *mb_function_code_name(uint8_t fc);
const char *mb_exception_name(uint8_t ex_code);
void mb_inspector_stats(const mb_inspector_t *insp, uint64_t *reqs, uint64_t *blocked_w,
                         uint64_t *blocked_r, uint64_t *exceptions);

#endif /* MODBUS_INSPECTION_H */
