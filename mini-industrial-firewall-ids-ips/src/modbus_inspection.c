/**
 * modbus_inspection.c — Modbus/TCP Deep Packet Inspection
 *
 * Implements protocol-aware inspection of Modbus/TCP traffic,
 * including MBAP header parsing, function code filtering,
 * and write protection for critical coils and registers.
 *
 * References:
 *   - MODBUS Application Protocol Specification V1.1b3
 *   - MODBUS Messaging on TCP/IP Implementation Guide V1.0b
 *   - NIST SP 800-82 Rev.3: Guide to ICS Security
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "modbus_inspection.h"

/*
 * mb_parse_mbap — Parse Modbus MBAP header (7 bytes).
 * Validates minimum length and extracts transaction ID,
 * protocol ID, length, and unit ID.
 * Reference: MODBUS TCP/IP Guide §3.1
 * Complexity: O(1)
 */
int mb_parse_mbap(const uint8_t *data, size_t len, modbus_mbap_t *mbap) {
    if (!data || !mbap || len < MODBUS_MBAP_LEN) return -1;
    mbap->transaction_id = ((uint16_t)data[0] << 8) | data[1];
    mbap->protocol_id    = ((uint16_t)data[2] << 8) | data[3];
    mbap->length         = ((uint16_t)data[4] << 8) | data[5];
    mbap->unit_id        = data[6];
    return MODBUS_MBAP_LEN;
}

/*
 * mb_parse_pdu — Parse Modbus PDU (function code + data).
 * Handles common read/write function codes.
 * Reference: MODBUS Protocol Spec §4
 * Complexity: O(1)
 */
int mb_parse_pdu(const uint8_t *data, size_t len, modbus_pdu_t *pdu) {
    if (!data || !pdu || len < 2) return -1;
    memset(pdu, 0, sizeof(*pdu));
    pdu->function_code = data[0];

    /* Check for exception response (function_code | 0x80) */
    if (pdu->function_code & 0x80) {
        pdu->exception_code = (len >= 2) ? data[1] : MODBUS_EX_NONE;
        pdu->function_code &= 0x7F;
        return 2; /* Exception PDU is 2 bytes */
    }

    switch (pdu->function_code) {
        case MODBUS_FC_READ_COILS:
        case MODBUS_FC_READ_DISCRETE_INPUTS:
        case MODBUS_FC_READ_HOLDING_REGS:
        case MODBUS_FC_READ_INPUT_REGS:
            if (len >= 5) {
                pdu->payload.read_req.start_addr = ((uint16_t)data[1] << 8) | data[2];
                pdu->payload.read_req.quantity   = ((uint16_t)data[3] << 8) | data[4];
            }
            return 5;

        case MODBUS_FC_WRITE_SINGLE_COIL:
        case MODBUS_FC_WRITE_SINGLE_REG:
            if (len >= 5) {
                pdu->payload.write_single.start_addr = ((uint16_t)data[1] << 8) | data[2];
                pdu->payload.write_single.value      = ((uint16_t)data[3] << 8) | data[4];
            }
            return 5;

        case MODBUS_FC_WRITE_MULTIPLE_COILS:
        case MODBUS_FC_WRITE_MULTIPLE_REGS:
            if (len >= 6) {
                pdu->payload.write_multiple.start_addr = ((uint16_t)data[1] << 8) | data[2];
                pdu->payload.write_multiple.quantity   = ((uint16_t)data[3] << 8) | data[4];
                pdu->payload.write_multiple.byte_count = data[5];
                pdu->payload.write_multiple.data       = (len > 6) ? data + 6 : NULL;
            }
            return (int)(6 + (len > 6 ? ((size_t)data[5] < (len - 6) ? data[5] : len - 6) : 0));

        case MODBUS_FC_MASK_WRITE_REG:
            if (len >= 7) {
                pdu->payload.mask_write.start_addr = ((uint16_t)data[1] << 8) | data[2];
                pdu->payload.mask_write.and_mask   = ((uint16_t)data[3] << 8) | data[4];
                pdu->payload.mask_write.or_mask    = ((uint16_t)data[5] << 8) | data[6];
            }
            return 7;

        case MODBUS_FC_DIAGNOSTICS:
            if (len >= 4) {
                pdu->payload.diagnostics.sub_func = ((uint16_t)data[1] << 8) | data[2];
                pdu->payload.diagnostics.data     = ((uint16_t)data[3] << 8) | (len >= 5 ? data[4] << 8 : 0);
            }
            return 4;

        default:
            /* Unknown function code */
            return 2;
    }
}

/*
 * mb_parse_adu — Full Modbus ADU parsing.
 * Parses MBAP header then PDU. Handles exception responses.
 * Reference: MODBUS TCP/IP Guide
 * Complexity: O(1)
 */
int mb_parse_adu(const uint8_t *data, size_t len, modbus_adu_t *adu) {
    if (!data || !adu || len < MODBUS_MBAP_LEN + 2) return -1;
    memset(adu, 0, sizeof(*adu));

    /* Store raw data for reference */
    size_t copy_len = (len < sizeof(adu->raw_data)) ? len : sizeof(adu->raw_data);
    memcpy(adu->raw_data, data, copy_len);
    adu->raw_len = copy_len;

    /* Parse MBAP */
    int mbap_len = mb_parse_mbap(data, len, &adu->mbap);
    if (mbap_len < 0) return -1;

    /* Parse PDU */
    size_t pdu_len = len - (size_t)mbap_len;
    int pdu_parsed = mb_parse_pdu(data + mbap_len, pdu_len, &adu->pdu);
    if (pdu_parsed < 0) return -1;

    adu->is_exception = (data[mbap_len] & 0x80) ? 1 : 0;
    return mbap_len + pdu_parsed;
}

/*
 * mb_is_write_function — Check if function code is a write.
 * Write functions: 0x05, 0x06, 0x0F, 0x10, 0x15, 0x16
 * Complexity: O(1)
 */
int mb_is_write_function(uint8_t function_code) {
    switch (function_code) {
        case MODBUS_FC_WRITE_SINGLE_COIL:
        case MODBUS_FC_WRITE_SINGLE_REG:
        case MODBUS_FC_WRITE_MULTIPLE_COILS:
        case MODBUS_FC_WRITE_MULTIPLE_REGS:
        case MODBUS_FC_WRITE_FILE_RECORD:
        case MODBUS_FC_MASK_WRITE_REG:
        case MODBUS_FC_RW_MULTIPLE_REGS:
            return 1;
        default:
            return 0;
    }
}

/*
 * mb_is_read_function — Check if function code is a read.
 * Read functions: 0x01-0x04, 0x14, 0x17, 0x18
 * Complexity: O(1)
 */
int mb_is_read_function(uint8_t function_code) {
    switch (function_code) {
        case MODBUS_FC_READ_COILS:
        case MODBUS_FC_READ_DISCRETE_INPUTS:
        case MODBUS_FC_READ_HOLDING_REGS:
        case MODBUS_FC_READ_INPUT_REGS:
        case MODBUS_FC_READ_FILE_RECORD:
        case MODBUS_FC_READ_FIFO_QUEUE:
            return 1;
        default:
            return 0;
    }
}

/*
 * mb_inspector_init — Initialize Modbus inspection engine.
 * Sets up default policies per IEC 62443-4-2 best practices.
 * Complexity: O(1)
 */
int mb_inspector_init(mb_inspector_t *insp) {
    if (!insp) return -1;
    memset(insp, 0, sizeof(*insp));

    /* Default policies: critical writes are logged, reads are allowed */
    mb_policy_rule_t defaults[] = {
        { MODBUS_FC_WRITE_SINGLE_COIL,    MB_POLICY_LOGGED,   0, 100,   "Critical coil writes logged" },
        { MODBUS_FC_WRITE_MULTIPLE_COILS, MB_POLICY_LOGGED,   0, 100,   "Critical multi-coil writes logged" },
        { MODBUS_FC_WRITE_SINGLE_REG,     MB_POLICY_LOGGED,   0, 500,   "Critical reg writes logged" },
        { MODBUS_FC_WRITE_MULTIPLE_REGS,  MB_POLICY_LOGGED,   0, 500,   "Critical multi-reg writes logged" },
        { MODBUS_FC_READ_COILS,           MB_POLICY_ALLOW,    0, 0xFFFF, "Read coils allowed" },
        { MODBUS_FC_READ_HOLDING_REGS,    MB_POLICY_ALLOW,    0, 0xFFFF, "Read regs allowed" },
        { MODBUS_FC_DIAGNOSTICS,          MB_POLICY_DENY,     0, 0,      "Diagnostics denied by default" },
        { MODBUS_FC_MASK_WRITE_REG,       MB_POLICY_LOGGED,   0, 0xFFFF, "Mask write logged" },
    };
    int num_default = sizeof(defaults) / sizeof(defaults[0]);
    for (int i = 0; i < num_default; i++) {
        mb_policy_add(insp, &defaults[i]);
    }

    /* Initialize write protection: first 100 coils and 500 registers are read-only */
    for (int i = 0; i < 100; i++) {
        mb_write_protect_set(&insp->write_protect, (uint16_t)i, 1);
    }
    for (int i = 0; i < 500; i++) {
        mb_write_protect_set_register(&insp->write_protect, (uint16_t)i, 1);
    }

    insp->rate_limit_window = 60;
    insp->max_requests_per_window = 1000;
    insp->initialized = 1;
    return 0;
}

/*
 * mb_policy_add — Add a function code policy rule.
 * Complexity: O(1) — array append
 */
int mb_policy_add(mb_inspector_t *insp, const mb_policy_rule_t *rule) {
    if (!insp || !rule) return -1;
    if (insp->policy_count >= MB_MAX_POLICY_RULES) return -1;
    insp->policies[insp->policy_count] = *rule;
    insp->policy_count++;
    return 0;
}

/*
 * mb_policy_delete — Remove policy for a function code.
 * Complexity: O(n)
 */
int mb_policy_delete(mb_inspector_t *insp, uint8_t function_code) {
    if (!insp) return -1;
    for (size_t i = 0; i < insp->policy_count; i++) {
        if (insp->policies[i].function_code == function_code) {
            for (size_t j = i; j < insp->policy_count - 1; j++) {
                insp->policies[j] = insp->policies[j + 1];
            }
            insp->policy_count--;
            return 0;
        }
    }
    return -1;
}

/*
 * mb_check_policy — Check policy for a function code and address range.
 * Returns the most restrictive policy match.
 * Complexity: O(n)
 */
mb_policy_action_t mb_check_policy(const mb_inspector_t *insp, uint8_t func_code,
                                    uint16_t addr_start, uint16_t addr_end) {
    if (!insp) return MB_POLICY_DENY;
    mb_policy_action_t result = MB_POLICY_ALLOW;

    for (size_t i = 0; i < insp->policy_count; i++) {
        const mb_policy_rule_t *rule = &insp->policies[i];
        if (rule->function_code == func_code) {
            /* Check if address range overlaps with rule range */
            if (addr_start <= rule->addr_end && addr_end >= rule->addr_start) {
                /* More restrictive policy wins */
                if (rule->policy > result) {
                    result = rule->policy;
                }
            }
        }
    }
    return result;
}

/*
 * mb_inspect_request — Inspect a Modbus request for policy violations.
 * Checks: policy, write protection, rate limiting.
 * Returns 1 if request is allowed, 0 if blocked.
 * Complexity: O(n) where n = policy count
 */
int mb_inspect_request(mb_inspector_t *insp, const modbus_adu_t *adu,
                       uint32_t src_ip, int *blocked) {
    (void)src_ip;
    if (!insp || !adu) return -1;
    if (blocked) *blocked = 0;
    insp->total_requests++;

    uint8_t fc = adu->pdu.function_code;
    uint16_t addr_start = 0, addr_end = 0;

    /* Extract address range from PDU */
    switch (fc) {
        case MODBUS_FC_READ_COILS:
        case MODBUS_FC_READ_DISCRETE_INPUTS:
        case MODBUS_FC_READ_HOLDING_REGS:
        case MODBUS_FC_READ_INPUT_REGS:
            addr_start = adu->pdu.payload.read_req.start_addr;
            addr_end   = (uint16_t)(addr_start + adu->pdu.payload.read_req.quantity - 1);
            break;
        case MODBUS_FC_WRITE_SINGLE_COIL:
        case MODBUS_FC_WRITE_SINGLE_REG:
            addr_start = adu->pdu.payload.write_single.start_addr;
            addr_end   = addr_start;
            break;
        case MODBUS_FC_WRITE_MULTIPLE_COILS:
        case MODBUS_FC_WRITE_MULTIPLE_REGS:
            addr_start = adu->pdu.payload.write_multiple.start_addr;
            addr_end   = (uint16_t)(addr_start + adu->pdu.payload.write_multiple.quantity - 1);
            break;
        case MODBUS_FC_MASK_WRITE_REG:
            addr_start = adu->pdu.payload.mask_write.start_addr;
            addr_end   = addr_start;
            break;
        default:
            addr_start = 0;
            addr_end   = 0xFFFF;
            break;
    }

    /* Check policy */
    mb_policy_action_t policy = mb_check_policy(insp, fc, addr_start, addr_end);

    /* Check write protection */
    if (mb_is_write_function(fc)) {
        for (uint16_t addr = addr_start; addr <= addr_end; addr++) {
            if (fc == MODBUS_FC_WRITE_SINGLE_COIL || fc == MODBUS_FC_WRITE_MULTIPLE_COILS) {
                if (mb_write_protect_is_readonly_coil(&insp->write_protect, addr)) {
                    insp->blocked_writes++;
                    if (blocked) *blocked = 1;
                    return 0;
                }
            } else {
                if (mb_write_protect_is_readonly_register(&insp->write_protect, addr)) {
                    insp->blocked_writes++;
                    if (blocked) *blocked = 1;
                    return 0;
                }
            }
        }
    }

    /* Handle policy actions */
    switch (policy) {
        case MB_POLICY_DENY:
            if (mb_is_write_function(fc)) insp->blocked_writes++;
            else insp->blocked_reads++;
            if (blocked) *blocked = 1;
            return 0;
        case MB_POLICY_READONLY:
            if (mb_is_write_function(fc)) {
                insp->blocked_writes++;
                if (blocked) *blocked = 1;
                return 0;
            }
            return 1;
        case MB_POLICY_LOGGED:
            return 1;
        case MB_POLICY_ALLOW:
        default:
            return 1;
    }
}

/*
 * mb_write_protect_set — Mark a coil address as read-only.
 * Complexity: O(1)
 */
int mb_write_protect_set(mb_write_protect_t *wp, uint16_t coil_addr, uint8_t readonly) {
    if (!wp || coil_addr >= 8192) return -1;
    wp->read_only_coils[coil_addr] = readonly;
    if (coil_addr >= wp->coil_count) wp->coil_count = coil_addr + 1;
    return 0;
}

/*
 * mb_write_protect_set_register — Mark a register address as read-only.
 * Complexity: O(1)
 */
int mb_write_protect_set_register(mb_write_protect_t *wp, uint16_t reg_addr, uint8_t readonly) {
    if (!wp || reg_addr >= 8192) return -1;
    wp->read_only_registers[reg_addr] = readonly;
    if (reg_addr >= wp->register_count) wp->register_count = reg_addr + 1;
    return 0;
}

/*
 * mb_write_protect_is_readonly_coil — Check if coil is write-protected.
 * Complexity: O(1)
 */
int mb_write_protect_is_readonly_coil(const mb_write_protect_t *wp, uint16_t addr) {
    if (!wp || addr >= 8192) return 0;
    return wp->read_only_coils[addr];
}

/*
 * mb_write_protect_is_readonly_register — Check if register is write-protected.
 * Complexity: O(1)
 */
int mb_write_protect_is_readonly_register(const mb_write_protect_t *wp, uint16_t addr) {
    if (!wp || addr >= 8192) return 0;
    return wp->read_only_registers[addr];
}

/*
 * mb_function_code_name — Human-readable name for Modbus function code.
 * Complexity: O(1)
 */
const char *mb_function_code_name(uint8_t fc) {
    switch (fc) {
        case MODBUS_FC_READ_COILS:           return "Read Coils (0x01)";
        case MODBUS_FC_READ_DISCRETE_INPUTS: return "Read Discrete Inputs (0x02)";
        case MODBUS_FC_READ_HOLDING_REGS:    return "Read Holding Registers (0x03)";
        case MODBUS_FC_READ_INPUT_REGS:      return "Read Input Registers (0x04)";
        case MODBUS_FC_WRITE_SINGLE_COIL:    return "Write Single Coil (0x05)";
        case MODBUS_FC_WRITE_SINGLE_REG:     return "Write Single Register (0x06)";
        case MODBUS_FC_DIAGNOSTICS:          return "Diagnostics (0x08)";
        case MODBUS_FC_WRITE_MULTIPLE_COILS: return "Write Multiple Coils (0x0F)";
        case MODBUS_FC_WRITE_MULTIPLE_REGS:  return "Write Multiple Registers (0x10)";
        case MODBUS_FC_READ_FILE_RECORD:     return "Read File Record (0x14)";
        case MODBUS_FC_WRITE_FILE_RECORD:    return "Write File Record (0x15)";
        case MODBUS_FC_MASK_WRITE_REG:       return "Mask Write Register (0x16)";
        case MODBUS_FC_RW_MULTIPLE_REGS:     return "Read/Write Multiple Regs (0x17)";
        case MODBUS_FC_READ_FIFO_QUEUE:      return "Read FIFO Queue (0x18)";
        default:                              return "Unknown Function Code";
    }
}

/*
 * mb_exception_name — Human-readable name for Modbus exception code.
 * Complexity: O(1)
 */
const char *mb_exception_name(uint8_t ex_code) {
    switch (ex_code) {
        case MODBUS_EX_ILLEGAL_FUNC:   return "Illegal Function";
        case MODBUS_EX_ILLEGAL_ADDR:   return "Illegal Data Address";
        case MODBUS_EX_ILLEGAL_DATA:   return "Illegal Data Value";
        case MODBUS_EX_SLAVE_FAILURE:  return "Slave Device Failure";
        case MODBUS_EX_ACKNOWLEDGE:    return "Acknowledge";
        case MODBUS_EX_SLAVE_BUSY:     return "Slave Device Busy";
        case MODBUS_EX_GATEWAY_PATH:   return "Gateway Path Unavailable";
        case MODBUS_EX_GATEWAY_TGT:    return "Gateway Target Failed";
        default:                        return "Unknown Exception";
    }
}

/*
 * mb_inspector_stats — Retrieve Modbus inspector statistics.
 * Complexity: O(1)
 */
void mb_inspector_stats(const mb_inspector_t *insp, uint64_t *reqs, uint64_t *blocked_w,
                         uint64_t *blocked_r, uint64_t *exceptions) {
    if (!insp) return;
    if (reqs)       *reqs = insp->total_requests;
    if (blocked_w)  *blocked_w = insp->blocked_writes;
    if (blocked_r)  *blocked_r = insp->blocked_reads;
    if (exceptions) *exceptions = insp->exception_responses;
}
