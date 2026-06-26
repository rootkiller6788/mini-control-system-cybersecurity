#ifndef IDS_INSPECTION_H
#define IDS_INSPECTION_H
#include <stdint.h>
#include <stddef.h>
#include "firewall_rules.h"

typedef enum { ICS_PROTO_MODBUS=0, ICS_PROTO_DNP3=1, ICS_PROTO_ETHIP=2,
               ICS_PROTO_PROFINET=3, ICS_PROTO_OPCUA=4, ICS_PROTO_ETHERCAT=5,
               ICS_PROTO_S7COMM=6, ICS_PROTO_BACNET=7 } ics_protocol_t;
typedef enum { IDS_INFO=0, IDS_LOW=1, IDS_MEDIUM=2, IDS_HIGH=3, IDS_CRITICAL=4 } ids_severity_t;

#define MAX_SIG_NAME 64
#define MAX_SIG_PATTERN 256
typedef struct {
    char name[MAX_SIG_NAME]; uint8_t pattern[MAX_SIG_PATTERN];
    uint16_t pattern_len, offset; uint8_t depth;
    ics_protocol_t protocol; ids_severity_t severity;
    uint32_t sid; char reference[64]; uint8_t enabled;
} ids_signature_t;

typedef struct { uint16_t transaction_id, protocol_id, length;
    uint8_t unit_id, function_code; } modbus_tcp_header_t;
typedef struct { uint16_t start_bytes; uint8_t length, control;
    uint16_t destination, source; } dnp3_header_t;

#define MAX_ALERT_MSG 256
typedef struct {
    uint64_t timestamp; uint32_t signature_id; ids_severity_t severity;
    ics_protocol_t protocol; uint32_t src_ip, dst_ip;
    uint16_t src_port, dst_port; char message[MAX_ALERT_MSG];
    uint8_t packet_snippet[64];
} ids_alert_t;

typedef struct {
    uint32_t src_ip, dst_ip; ics_protocol_t protocol;
    uint8_t function_code; uint64_t window_start;
    uint32_t count_in_window; double baseline_rate, current_rate;
    double deviation_threshold; uint32_t anomaly_count; uint64_t last_anomaly_time;
} anomaly_entry_t;

#define MAX_SIGNATURES 256
#define MAX_IDS_ALERTS 1024
#define MAX_ANOMALY_ENTRIES 512
#define ANOMALY_WINDOW_SEC 60
typedef struct {
    ids_signature_t signatures[MAX_SIGNATURES]; int signature_count;
    ids_alert_t alerts[MAX_IDS_ALERTS]; int alert_count, alert_head;
    anomaly_entry_t anomaly_table[MAX_ANOMALY_ENTRIES]; int anomaly_count;
    double default_deviation_threshold; uint32_t rate_window_sec;
    uint8_t anomaly_detection_enabled, signature_detection_enabled;
    uint8_t alert_on_modbus_fc_restricted;
} ids_config_t;

void ids_init(ids_config_t *ids);
int ids_add_signature(ids_config_t *ids, const ids_signature_t *sig);
int ids_remove_signature(ids_config_t *ids, uint32_t sid);
int ids_enable_signature(ids_config_t *ids, uint32_t sid, int enable);
int ids_inspect_modbus(ids_config_t *ids, const modbus_tcp_header_t *hdr,
    const uint8_t *payload, size_t payload_len, uint32_t src_ip, uint32_t dst_ip);
int ids_inspect_dnp3(ids_config_t *ids, const dnp3_header_t *hdr,
    const uint8_t *payload, size_t payload_len, uint32_t src_ip, uint32_t dst_ip);
int ids_signature_match(ids_config_t *ids, ics_protocol_t proto,
    const uint8_t *packet, size_t packet_len, uint32_t src_ip, uint32_t dst_ip,
    uint16_t src_port, uint16_t dst_port);
int ids_check_rate_anomaly(ids_config_t *ids, uint32_t src_ip, uint32_t dst_ip,
    ics_protocol_t proto, uint8_t function_code, uint64_t timestamp);
void ids_reset_anomaly_baselines(ids_config_t *ids);
void ids_raise_alert(ids_config_t *ids, ids_severity_t severity, uint32_t sig_id,
    ics_protocol_t proto, uint32_t src_ip, uint32_t dst_ip,
    uint16_t src_port, uint16_t dst_port, const char *message);
int ids_get_alerts(const ids_config_t *ids, ids_alert_t *out, int max_out,
    uint64_t since_timestamp);
void ids_alert_statistics(const ids_config_t *ids, uint32_t *c, uint32_t *h,
    uint32_t *m, uint32_t *l);
#endif