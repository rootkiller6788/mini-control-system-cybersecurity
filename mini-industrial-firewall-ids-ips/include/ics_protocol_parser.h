/**
 * ics_protocol_parser.h — Multi-Protocol ICS Parser
 *
 * Protocol identification and field extraction for industrial protocols
 * commonly used in control systems. Supports DNP3, Ethernet/IP, OPC UA,
 * PROFINET, IEC 60870-5-104, and Siemens S7.
 *
 * Knowledge Coverage:
 *   L1: ICS protocol identifiers, well-known ports, protocol semantics
 *   L2: Multi-protocol demultiplexing, protocol fingerprinting
 *   L3: Variable-length ASN.1/BER parsing, TLV (Type-Length-Value)
 *   L4: IANA port registry, ODVA CIP specification, OPC Foundation specs
 *   L5: Protocol detection via port + heuristics, banner grabbing
 *   L6: DNP3 object group filtering, Ethernet/IP CIP service filtering
 *   L7: Siemens S7-1500 protocol, Rockwell ControlLogix CIP
 *   L8: Protocol fuzzing detection, grammar-based anomaly detection
 *   L9: OPC UA PubSub over 5G/TSN
 */

#ifndef ICS_PROTOCOL_PARSER_H
#define ICS_PROTOCOL_PARSER_H

#include <stdint.h>
#include <stddef.h>

/* DNP3 constants (IEEE 1815-2012) */
#define DNP3_START_BYTES    0x0564
#define DNP3_CTRL_DIR       0x80
#define DNP3_CTRL_UNSOL     0x10
#define DNP3_FC_CONFIRM     0x00
#define DNP3_FC_READ        0x01
#define DNP3_FC_WRITE       0x02
#define DNP3_FC_SELECT      0x03
#define DNP3_FC_OPERATE     0x04
#define DNP3_FC_DIR_OPERATE 0x05
#define DNP3_FC_DIR_NODELAY 0x06
#define DNP3_FC_RESPONSE    0x81
#define DNP3_FC_UNSOL_RESP  0x82

/* Ethernet/IP CIP constants */
#define CIP_CMD_NOP                 0x0000
#define CIP_CMD_LIST_SERVICES       0x0004
#define CIP_CMD_LIST_IDENTITY       0x0063
#define CIP_CMD_GET_ATTR_SINGLE     0x000E
#define CIP_CMD_SET_ATTR_SINGLE     0x0010
#define CIP_CMD_GET_ATTR_ALL        0x0001
#define CIP_CMD_SET_ATTR_ALL        0x0002
#define CIP_CMD_RESET               0x0005
#define CIP_CMD_START               0x0006
#define CIP_CMD_STOP                0x0007
#define CIP_CMD_CREATE              0x0008
#define CIP_CMD_DELETE              0x0009

#define CIP_CLASS_IDENTITY          0x0001
#define CIP_CLASS_MSG_ROUTER        0x0002
#define CIP_CLASS_ASSEMBLY          0x0004
#define CIP_CLASS_CONNECTION        0x0005
#define CIP_CLASS_ANALOG_INPUT      0x000A
#define CIP_CLASS_ANALOG_OUTPUT     0x000B

/* OPC UA constants */
#define OPC_UA_HELLO                0x0048454C  /* "HEL" */
#define OPC_UA_ACK                  0x0041434B  /* "ACK" */
#define OPC_UA_OPEN                 0x004F504E  /* "OPN" */
#define OPC_UA_CLOSE                0x00434C4F  /* "CLO" */
#define OPC_UA_MSG                  0x004D5347  /* "MSG" */

/* IEC 60870-5-104 constants (IEC 104) */
#define IEC104_START_BYTE           0x68
#define IEC104_APCI_LEN             6
#define IEC104_I_FRAME              (0x00)
#define IEC104_S_FRAME              (0x01)
#define IEC104_U_FRAME              (0x03)
#define IEC104_U_STARTDT            0x07
#define IEC104_U_STOPDT             0x13
#define IEC104_U_TESTFR             0x43

/* Siemens S7 constants */
#define S7_HEADER_LEN               4
#define S7_PROTO_ID                 0x32
#define S7_ROSCTR_JOB               0x01
#define S7_ROSCTR_ACK               0x02
#define S7_ROSCTR_ACK_DATA          0x03
#define S7_ROSCTR_USERDATA          0x07
#define S7_FUNC_READ_VAR            0x04
#define S7_FUNC_WRITE_VAR           0x05
#define S7_FUNC_START               0x1A
#define S7_FUNC_STOP                0x29
#define S7_FUNC_SETUP_COMM          0xF0

/* L1: Detected protocol type */
typedef enum {
    ICS_PROTO_UNKNOWN    = 0,
    ICS_PROTO_MODBUS_TCP = 1,
    ICS_PROTO_DNP3       = 2,
    ICS_PROTO_ETH_IP     = 3,
    ICS_PROTO_OPC_UA     = 4,
    ICS_PROTO_PROFINET   = 5,
    ICS_PROTO_IEC104     = 6,
    ICS_PROTO_SIEMENS_S7 = 7,
    ICS_PROTO_BACNET     = 8,
    ICS_PROTO_ETHERCAT   = 9,
    ICS_PROTO_FOUNDATION_FIELDBUS = 10,
    ICS_PROTO_HART_IP    = 11
} ics_protocol_t;

/* DNP3 parsed fields */
typedef struct {
    uint16_t start_bytes;
    uint8_t  length;
    uint8_t  control;
    uint16_t destination;
    uint16_t source;
    uint8_t  function_code;
    uint8_t  is_unsolicited;
    uint8_t  is_request;
    size_t   data_offset;
    size_t   data_length;
    uint16_t crc;
} ics_dnp3_info_t;

/* Ethernet/IP parsed fields */
typedef struct {
    uint16_t item_count;
    uint16_t command;
    uint32_t session_handle;
    uint32_t sender_context;
    uint16_t cip_service;
    uint16_t cip_class_id;
    uint16_t cip_instance_id;
    uint16_t cip_attribute_id;
    uint8_t  is_read;
    uint8_t  is_write;
    uint8_t  is_connection_related;
} ics_eth_ip_info_t;

/* OPC UA parsed fields */
typedef struct {
    uint32_t message_type;
    uint32_t message_size;
    uint32_t secure_channel_id;
    uint32_t token_id;
    uint64_t sequence_number;
    uint64_t request_id;
    uint8_t  is_secure;
    uint8_t  is_hello_message;
} ics_opc_ua_info_t;

/* IEC 104 parsed fields */
typedef struct {
    uint8_t  start_byte;
    uint8_t  apdu_length;
    uint8_t  frame_type;
    uint16_t send_seq;
    uint16_t recv_seq;
    uint8_t  u_func;
    uint8_t  type_id;
    uint8_t  vsq;
    uint16_t cot;
    uint16_t common_addr;
    uint8_t  is_test_frame;
    uint8_t  is_start_dt;
    uint8_t  is_stop_dt;
} ics_iec104_info_t;

/* Siemens S7 parsed fields */
typedef struct {
    uint8_t  protocol_id;
    uint8_t  rosctr;
    uint16_t redundancy_id;
    uint16_t protocol_data_ref;
    uint16_t param_length;
    uint16_t data_length;
    uint8_t  function;
    uint8_t  function_group;
    uint8_t  is_stop_plc;
    uint8_t  is_read;
    uint8_t  is_write;
} ics_s7_info_t;

/* Unified protocol parse result */
typedef struct {
    ics_protocol_t protocol;
    union {
        ics_dnp3_info_t     dnp3;
        ics_eth_ip_info_t   eth_ip;
        ics_opc_ua_info_t   opc_ua;
        ics_iec104_info_t   iec104;
        ics_s7_info_t       s7;
    } detail;
    uint8_t parse_success;
} ics_proto_info_t;

/* API */

ics_protocol_t ics_detect_protocol(const uint8_t *data, size_t len, uint16_t src_port, uint16_t dst_port);
int ics_parse_dnp3(const uint8_t *data, size_t len, ics_dnp3_info_t *info);
int ics_parse_eth_ip(const uint8_t *data, size_t len, ics_eth_ip_info_t *info);
int ics_parse_opc_ua(const uint8_t *data, size_t len, ics_opc_ua_info_t *info);
int ics_parse_iec104(const uint8_t *data, size_t len, ics_iec104_info_t *info);
int ics_parse_s7(const uint8_t *data, size_t len, ics_s7_info_t *info);
int ics_parse_protocol(const uint8_t *data, size_t len, uint16_t src_port, uint16_t dst_port, ics_proto_info_t *info);
int ics_is_critical_operation(const ics_proto_info_t *info);
const char *ics_protocol_name(ics_protocol_t proto);
const char *ics_protocol_description(ics_protocol_t proto);
int ics_protocol_default_port(ics_protocol_t proto);
int ics_dnp3_unsolicited_flood_check(const ics_dnp3_info_t *info, uint32_t *count, uint32_t window_sec);
int ics_s7_is_dangerous_function(const ics_s7_info_t *info);

#endif /* ICS_PROTOCOL_PARSER_H */
