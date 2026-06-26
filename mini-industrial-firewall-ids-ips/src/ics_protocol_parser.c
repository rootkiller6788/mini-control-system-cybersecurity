/**
 * ics_protocol_parser.c — Multi-Protocol ICS Parser Implementation
 *
 * Implements protocol detection and field extraction for DNP3,
 * Ethernet/IP, OPC UA, IEC 60870-5-104, and Siemens S7 protocols.
 *
 * References:
 *   - IEEE 1815-2012: DNP3 Specification
 *   - ODVA CIP Specification Vol.1 & Vol.2
 *   - OPC UA Part 6: Mappings (IEC 62541-6)
 *   - IEC 60870-5-104: Telecontrol equipment
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "ics_protocol_parser.h"

/*
 * ics_detect_protocol — Identify ICS protocol from port and payload.
 * Uses well-known port numbers + payload heuristics.
 * Priority: payload signature > destination port > source port.
 * Complexity: O(1)
 */
ics_protocol_t ics_detect_protocol(const uint8_t *data, size_t len,
                                    uint16_t src_port, uint16_t dst_port) {
    if (!data || len == 0) return ICS_PROTO_UNKNOWN;

    /* Protocol signatures in payload */
    /* IEC 104: starts with 0x68 */
    if (data[0] == IEC104_START_BYTE && len >= 2 && data[1] > 0 && data[1] <= 253) {
        return ICS_PROTO_IEC104;
    }

    /* DNP3: starts with 0x0564 */
    if (len >= 2) {
        uint16_t start = ((uint16_t)data[0] << 8) | data[1];
        if (start == DNP3_START_BYTES) {
            return ICS_PROTO_DNP3;
        }
    }

    /* OPC UA: "HEL", "ACK", "OPN", "MSG", "CLO" at offset */
    if (len >= 4) {
        uint32_t msg_type = ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
                            ((uint32_t)data[2] << 8)  | data[3];
        if (msg_type == OPC_UA_HELLO || msg_type == OPC_UA_ACK ||
            msg_type == OPC_UA_OPEN  || msg_type == OPC_UA_CLOSE ||
            msg_type == OPC_UA_MSG) {
            return ICS_PROTO_OPC_UA;
        }
    }

    /* Siemens S7: protocol ID 0x32 at offset 0 */
    if (len >= 4 && data[0] == S7_PROTO_ID && data[1] <= 0x07) {
        return ICS_PROTO_SIEMENS_S7;
    }

    /* Modbus/TCP: MBAP header protocol_id should be 0x0000 */
    if (len >= 7) {
        uint16_t proto_id = ((uint16_t)data[2] << 8) | data[3];
        uint16_t mbap_len = ((uint16_t)data[4] << 8) | data[5];
        if (proto_id == 0x0000 && mbap_len > 0 && mbap_len <= 260) {
            /* Additional check: unit_id after length makes sense */
            return ICS_PROTO_MODBUS_TCP;
        }
    }

    /* Port-based fallback detection */
    uint16_t port = dst_port ? dst_port : src_port;
    switch (port) {
        case 502:   return ICS_PROTO_MODBUS_TCP;
        case 20000: return ICS_PROTO_DNP3;
        case 44818: return ICS_PROTO_ETH_IP;
        case 4840:  return ICS_PROTO_OPC_UA;
        case 34964: return ICS_PROTO_PROFINET;
        case 2404:  return ICS_PROTO_IEC104;
        case 102:   return ICS_PROTO_SIEMENS_S7;
        default:    return ICS_PROTO_UNKNOWN;
    }
}

/*
 * ics_parse_dnp3 — Parse DNP3 frame header.
 * DNP3 frame structure: Start(2) + Length(1) + Control(1) + Dest(2) + Src(2) + CRC(2)
 * Reference: IEEE 1815-2012 §4.2
 * Complexity: O(1)
 */
int ics_parse_dnp3(const uint8_t *data, size_t len, ics_dnp3_info_t *info) {
    if (!data || !info || len < 10) return -1;
    memset(info, 0, sizeof(*info));

    info->start_bytes = ((uint16_t)data[0] << 8) | data[1];
    info->length      = data[2];
    info->control     = data[3];
    info->destination = ((uint16_t)data[4] << 8) | data[5];
    info->source      = ((uint16_t)data[6] << 8) | data[7];
    info->crc         = ((uint16_t)data[8] << 8) | data[9];

    info->is_unsolicited = (info->control & DNP3_CTRL_UNSOL) ? 1 : 0;
    info->is_request     = (info->control & DNP3_CTRL_DIR) ? 0 : 1;

    /* Function code is in the first byte after CRC (byte 10) */
    if (len > 10) {
        info->function_code = data[10];
        info->data_offset = 11;
        info->data_length = (len > 11) ? (len - 11) : 0;
    }

    return 0;
}

/*
 * ics_parse_eth_ip — Parse Ethernet/IP CIP header.
 * Reference: ODVA CIP Vol.2 §2
 * Complexity: O(1)
 */
int ics_parse_eth_ip(const uint8_t *data, size_t len, ics_eth_ip_info_t *info) {
    if (!data || !info || len < 24) return -1;
    memset(info, 0, sizeof(*info));

    /* ENIP header: ItemCount(2) + TypeID(2) + Length(2) ... */
    /* Simplified parsing of common fields */
    info->command    = ((uint16_t)data[0] << 8) | data[1];
    info->item_count = 1;
    info->session_handle = ((uint32_t)data[4] << 24) | ((uint32_t)data[5] << 16) |
                            ((uint32_t)data[6] << 8)  | data[7];
    info->sender_context = ((uint32_t)data[12] << 24) | ((uint32_t)data[13] << 16) |
                            ((uint32_t)data[14] << 8) | data[15];

    /* If there's a CIP payload after ENIP header (~24 bytes) */
    if (len >= 26) {
        info->cip_service = data[24];
        if (len >= 28) {
            info->cip_class_id    = ((uint16_t)data[26] << 8) | data[27];
            info->cip_instance_id = ((uint16_t)data[28] << 8) | data[29];
            if (len >= 30) {
                info->cip_attribute_id = ((uint16_t)data[30] << 8) | data[31];
            }
        }

        /* Classify service */
        switch (info->cip_service) {
            case CIP_CMD_GET_ATTR_SINGLE:
            case CIP_CMD_GET_ATTR_ALL:
                info->is_read = 1;
                break;
            case CIP_CMD_SET_ATTR_SINGLE:
            case CIP_CMD_SET_ATTR_ALL:
                info->is_write = 1;
                break;
            case CIP_CMD_CREATE:
            case CIP_CMD_DELETE:
            case CIP_CMD_RESET:
            case CIP_CMD_START:
            case CIP_CMD_STOP:
                info->is_connection_related = 1;
                break;
            default:
                break;
        }
    }

    return 0;
}

/*
 * ics_parse_opc_ua — Parse OPC UA Binary header.
 * Reference: IEC 62541-6 §6
 * Complexity: O(1)
 */
int ics_parse_opc_ua(const uint8_t *data, size_t len, ics_opc_ua_info_t *info) {
    if (!data || !info || len < 12) return -1;
    memset(info, 0, sizeof(*info));

    info->message_type = ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
                          ((uint32_t)data[2] << 8)  | data[3];
    info->message_size = ((uint32_t)data[4] << 24) | ((uint32_t)data[5] << 16) |
                          ((uint32_t)data[6] << 8)  | data[7];

    /* Check message type */
    if (info->message_type == OPC_UA_HELLO) {
        info->is_hello_message = 1;
    }

    /* Secure channel ID and token ID appear after message header */
    if (len >= 20) {
        info->secure_channel_id = ((uint32_t)data[8] << 24)  | ((uint32_t)data[9] << 16) |
                                   ((uint32_t)data[10] << 8) | data[11];
        info->token_id = ((uint32_t)data[12] << 24) | ((uint32_t)data[13] << 16) |
                          ((uint32_t)data[14] << 8) | data[15];
    }

    if (len >= 24) {
        info->sequence_number = ((uint64_t)data[16] << 56) | ((uint64_t)data[17] << 48) |
                                 ((uint64_t)data[18] << 40) | ((uint64_t)data[19] << 32) |
                                 ((uint64_t)data[20] << 24) | ((uint64_t)data[21] << 16) |
                                 ((uint64_t)data[22] << 8)  | data[23];
    }

    if (len >= 28) {
        info->request_id = ((uint64_t)data[24] << 56) | ((uint64_t)data[25] << 48) |
                            ((uint64_t)data[26] << 40) | ((uint64_t)data[27] << 32);
    }

    info->is_secure = (info->secure_channel_id != 0);
    return 0;
}

/*
 * ics_parse_iec104 — Parse IEC 60870-5-104 APCI/ASDU.
 * Reference: IEC 60870-5-104 §7
 * Complexity: O(1)
 */
int ics_parse_iec104(const uint8_t *data, size_t len, ics_iec104_info_t *info) {
    if (!data || !info || len < 6) return -1;
    memset(info, 0, sizeof(*info));

    info->start_byte  = data[0];
    info->apdu_length = data[1];

    if (info->start_byte != IEC104_START_BYTE) return -1;

    /* Determine frame type from control field */
    uint8_t ctrl_byte1 = data[2];
    uint8_t ctrl_byte2 = data[3];
    uint8_t ctrl_byte3 = data[4];
    uint8_t ctrl_byte4 = data[5];

    if ((ctrl_byte1 & 0x01) == 0) {
        info->frame_type = IEC104_I_FRAME;
        info->send_seq = ((uint16_t)(ctrl_byte1 & 0xFE) >> 1) | ((uint16_t)ctrl_byte2 << 7);
        info->recv_seq = ((uint16_t)(ctrl_byte3 & 0xFE) >> 1) | ((uint16_t)ctrl_byte4 << 7);
    } else if ((ctrl_byte1 & 0x03) == 0x01) {
        info->frame_type = IEC104_S_FRAME;
        info->recv_seq = ((uint16_t)(ctrl_byte3 & 0xFE) >> 1) | ((uint16_t)ctrl_byte4 << 7);
    } else if ((ctrl_byte1 & 0x03) == 0x03) {
        info->frame_type = IEC104_U_FRAME;
        info->u_func = ctrl_byte1;
        info->is_test_frame = (ctrl_byte1 & IEC104_U_TESTFR) ? 1 : 0;
        info->is_start_dt   = (ctrl_byte1 & IEC104_U_STARTDT) ? 1 : 0;
        info->is_stop_dt    = (ctrl_byte1 & IEC104_U_STOPDT) ? 1 : 0;
    }

    /* ASDU header (if I-frame and enough data) */
    if (info->frame_type == IEC104_I_FRAME && len >= 13) {
        info->type_id     = data[6];
        info->vsq         = data[7];
        info->cot         = ((uint16_t)data[8] << 8)  | data[9];
        info->common_addr = ((uint16_t)data[10] << 8) | data[11];
    }

    return 0;
}

/*
 * ics_parse_s7 — Parse Siemens S7 protocol header.
 * Reference: S7 Communication Protocol (proprietary, reverse-engineered)
 * Complexity: O(1)
 */
int ics_parse_s7(const uint8_t *data, size_t len, ics_s7_info_t *info) {
    if (!data || !info || len < S7_HEADER_LEN) return -1;
    memset(info, 0, sizeof(*info));

    info->protocol_id       = data[0];
    info->rosctr            = data[1];
    info->redundancy_id     = ((uint16_t)data[2] << 8) | data[3];
    info->protocol_data_ref = ((uint16_t)data[4] << 8) | data[5];

    if (len >= 8) {
        info->param_length = ((uint16_t)data[6] << 8) | data[7];
    }
    if (len >= 10) {
        info->data_length = ((uint16_t)data[8] << 8) | data[9];
    }

    /* Analyze ROSCTR */
    switch (info->rosctr) {
        case S7_ROSCTR_JOB:
            info->is_write = 1;
            break;
        case S7_ROSCTR_ACK_DATA:
            info->is_read = 1;
            break;
        case S7_ROSCTR_USERDATA:
            break;
        default:
            break;
    }

    /* Check for dangerous functions (after header) */
    if (len > 10) {
        size_t func_offset = (info->rosctr == S7_ROSCTR_JOB) ? 19 : 14;
        if (len > func_offset) {
            info->function = data[func_offset];
            if (len > func_offset + 1) {
                info->function_group = data[func_offset + 1];
            }
            /* S7 STOP command: function 0x29 */
            info->is_stop_plc = (info->function == S7_FUNC_STOP) ? 1 : 0;
        }
    }

    return 0;
}

/*
 * ics_parse_protocol — Unified protocol parser.
 * Detects protocol type, then dispatches to specific parser.
 * Complexity: O(1) — single pass detection + single parse
 */
int ics_parse_protocol(const uint8_t *data, size_t len,
                       uint16_t src_port, uint16_t dst_port,
                       ics_proto_info_t *info) {
    if (!data || !info || len == 0) return -1;
    memset(info, 0, sizeof(*info));

    info->protocol = ics_detect_protocol(data, len, src_port, dst_port);
    info->parse_success = 0;

    switch (info->protocol) {
        case ICS_PROTO_DNP3:
            if (ics_parse_dnp3(data, len, &info->detail.dnp3) == 0) info->parse_success = 1;
            break;
        case ICS_PROTO_ETH_IP:
            if (ics_parse_eth_ip(data, len, &info->detail.eth_ip) == 0) info->parse_success = 1;
            break;
        case ICS_PROTO_OPC_UA:
            if (ics_parse_opc_ua(data, len, &info->detail.opc_ua) == 0) info->parse_success = 1;
            break;
        case ICS_PROTO_IEC104:
            if (ics_parse_iec104(data, len, &info->detail.iec104) == 0) info->parse_success = 1;
            break;
        case ICS_PROTO_SIEMENS_S7:
            if (ics_parse_s7(data, len, &info->detail.s7) == 0) info->parse_success = 1;
            break;
        case ICS_PROTO_MODBUS_TCP:
            info->parse_success = 1;
            break;
        default:
            break;
    }

    return info->parse_success ? 0 : -1;
}

/*
 * ics_is_critical_operation — Check if parsed data indicates a critical operation.
 * Critical ops: DNP3 operate/direct operate, S7 STOP, CIP write to safety.
 * Complexity: O(1)
 */
int ics_is_critical_operation(const ics_proto_info_t *info) {
    if (!info || !info->parse_success) return 0;

    switch (info->protocol) {
        case ICS_PROTO_DNP3:
            if (info->detail.dnp3.function_code == DNP3_FC_OPERATE ||
                info->detail.dnp3.function_code == DNP3_FC_DIR_OPERATE) {
                return 1;
            }
            break;
        case ICS_PROTO_SIEMENS_S7:
            if (info->detail.s7.is_stop_plc) return 1;
            break;
        case ICS_PROTO_ETH_IP:
            if (info->detail.eth_ip.is_write &&
                (info->detail.eth_ip.cip_class_id == CIP_CLASS_ASSEMBLY ||
                 info->detail.eth_ip.cip_class_id == CIP_CLASS_ANALOG_OUTPUT)) {
                return 1; /* Write to safety-critical class */
            }
            break;
        default:
            break;
    }
    return 0;
}

/*
 * ics_protocol_name — Human-readable protocol name.
 * Complexity: O(1)
 */
const char *ics_protocol_name(ics_protocol_t proto) {
    switch (proto) {
        case ICS_PROTO_MODBUS_TCP: return "Modbus/TCP";
        case ICS_PROTO_DNP3:       return "DNP3";
        case ICS_PROTO_ETH_IP:     return "Ethernet/IP";
        case ICS_PROTO_OPC_UA:     return "OPC UA";
        case ICS_PROTO_PROFINET:   return "PROFINET";
        case ICS_PROTO_IEC104:     return "IEC 60870-5-104";
        case ICS_PROTO_SIEMENS_S7: return "Siemens S7";
        case ICS_PROTO_BACNET:     return "BACnet";
        case ICS_PROTO_ETHERCAT:   return "EtherCAT";
        case ICS_PROTO_HART_IP:    return "HART-IP";
        default:                   return "Unknown";
    }
}

/*
 * ics_protocol_description — Detailed protocol description.
 * Complexity: O(1)
 */
const char *ics_protocol_description(ics_protocol_t proto) {
    switch (proto) {
        case ICS_PROTO_MODBUS_TCP: return "Modbus Application Protocol over TCP/IP (IANA port 502), de facto standard for PLC/RTU communication";
        case ICS_PROTO_DNP3:       return "Distributed Network Protocol 3 (IEEE 1815), used in electric power and water utilities";
        case ICS_PROTO_ETH_IP:     return "EtherNet/IP (Common Industrial Protocol), ODVA standard for Rockwell, Omron, etc.";
        case ICS_PROTO_OPC_UA:     return "OPC Unified Architecture (IEC 62541), platform-independent industrial communication";
        case ICS_PROTO_PROFINET:   return "PROFINET, Siemens industrial Ethernet standard for factory automation";
        case ICS_PROTO_IEC104:     return "IEC 60870-5-104, telecontrol protocol for electric power SCADA systems";
        case ICS_PROTO_SIEMENS_S7: return "Siemens S7 Communication (ISO-on-TCP port 102), proprietary PLC protocol";
        case ICS_PROTO_BACNET:     return "BACnet (ISO 16484-5), building automation and control networks";
        case ICS_PROTO_ETHERCAT:   return "EtherCAT, high-performance real-time Ethernet for motion control";
        case ICS_PROTO_HART_IP:    return "HART-IP, Highway Addressable Remote Transducer over IP";
        default:                   return "Unknown industrial protocol";
    }
}

/*
 * ics_protocol_default_port — Return default TCP port.
 * Complexity: O(1)
 */
int ics_protocol_default_port(ics_protocol_t proto) {
    switch (proto) {
        case ICS_PROTO_MODBUS_TCP: return 502;
        case ICS_PROTO_DNP3:       return 20000;
        case ICS_PROTO_ETH_IP:     return 44818;
        case ICS_PROTO_OPC_UA:     return 4840;
        case ICS_PROTO_PROFINET:   return 34964;
        case ICS_PROTO_IEC104:     return 2404;
        case ICS_PROTO_SIEMENS_S7: return 102;
        case ICS_PROTO_BACNET:     return 47808;
        case ICS_PROTO_ETHERCAT:   return 34980;
        case ICS_PROTO_HART_IP:    return 5094;
        default:                   return 0;
    }
}

/*
 * ics_dnp3_unsolicited_flood_check — Check for DNP3 unsolicited flood.
 * Returns 1 if threshold exceeded.
 * Complexity: O(1)
 */
int ics_dnp3_unsolicited_flood_check(const ics_dnp3_info_t *info, uint32_t *count, uint32_t window_sec) {
    if (!info || !count) return 0;
    if (info->is_unsolicited) {
        (*count)++;
        if (*count > window_sec) return 1;
    }
    return 0;
}

/*
 * ics_s7_is_dangerous_function — Check for dangerous S7 commands.
 * Dangerous: STOP, WRITE_VAR to DB, START
 * Complexity: O(1)
 */
int ics_s7_is_dangerous_function(const ics_s7_info_t *info) {
    if (!info) return 0;
    switch (info->function) {
        case S7_FUNC_STOP:
        case S7_FUNC_START:
            return 1;
        case S7_FUNC_WRITE_VAR:
            return 1;
        default:
            return 0;
    }
}
