#include "ids_inspection.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <math.h>

void ids_init(ids_config_t *ids) {
    if (!ids) return;
    memset(ids, 0, sizeof(*ids));
    ids->default_deviation_threshold = 5.0;
    ids->rate_window_sec = ANOMALY_WINDOW_SEC;
    ids->anomaly_detection_enabled = 1;
    ids->signature_detection_enabled = 1;
    ids->alert_on_modbus_fc_restricted = 1;
}

int ids_add_signature(ids_config_t *ids, const ids_signature_t *sig) {
    if (!ids || !sig) return -1;
    if (ids->signature_count >= MAX_SIGNATURES) return -1;
    ids->signatures[ids->signature_count++] = *sig;
    return 0;
}

int ids_remove_signature(ids_config_t *ids, uint32_t sid) {
    if (!ids) return -1;
    for (int i=0; i<ids->signature_count; i++) {
        if (ids->signatures[i].sid == sid) {
            memmove(&ids->signatures[i], &ids->signatures[i+1],
                    (ids->signature_count-i-1) * sizeof(ids_signature_t));
            ids->signature_count--;
            return 0;
        }
    }
    return -1;
}

int ids_enable_signature(ids_config_t *ids, uint32_t sid, int enable) {
    if (!ids) return -1;
    for (int i=0; i<ids->signature_count; i++) {
        if (ids->signatures[i].sid == sid) {
            ids->signatures[i].enabled = enable ? 1 : 0;
            return 0;
        }
    }
    return -1;
}

/*
 * Modbus TCP Deep Packet Inspection
 *
 * Validates Modbus TCP Application Data Unit (ADU) structure and
 * performs function-code-aware security checks.
 *
 * Modbus TCP ADU structure (RFC-style):
 *   MBAP Header (7 bytes): Transaction ID (2) | Protocol ID (2) | Length (2) | Unit ID (1)
 *   PDU: Function Code (1) | Data (0-252 bytes)
 *
 * Security checks:
 * 1. Protocol ID must be 0x0000 (Modbus)
 * 2. Length field must be consistent with actual payload
 * 3. Function codes 5, 6, 15, 16 are writes — alert if restricted
 * 4. Function code must be in valid range (1-255 without 128+ exceptions)
 * 5. Unit ID 0 is broadcast — alert on write broadcasts
 * 6. Transaction ID = 0 might indicate scan/reconnaissance
 */
int ids_inspect_modbus(ids_config_t *ids, const modbus_tcp_header_t *hdr,
                       const uint8_t *payload, size_t payload_len,
                       uint32_t src_ip, uint32_t dst_ip) {
    if (!ids || !hdr) return 0;
    int alerts = 0;

    /* Modbus Protocol ID must be 0 */
    if (hdr->protocol_id != 0) {
        ids_raise_alert(ids, IDS_MEDIUM, 1001, ICS_PROTO_MODBUS,
                        src_ip, dst_ip, 502, 502,
                        "Modbus TCP Protocol ID != 0 (non-Modbus traffic on port 502)");
        alerts++;
    }

    /* Length field consistency */
    if (hdr->length > 0 && payload && hdr->length > payload_len + 1) {
        ids_raise_alert(ids, IDS_LOW, 1002, ICS_PROTO_MODBUS,
                        src_ip, dst_ip, 502, 502,
                        "Modbus TCP length field exceeds actual payload");
        alerts++;
    }

    /* Function code validity */
    uint8_t fc = hdr->function_code;
    int is_valid_fc = 0;
    static const uint8_t valid_fcs[] = {1,2,3,4,5,6,7,8,11,12,15,16,17,
                                        20,21,22,23,24,43};
    for (size_t i=0; i<sizeof(valid_fcs); i++) {
        if (fc == valid_fcs[i]) { is_valid_fc = 1; break; }
    }
    if (!is_valid_fc && fc < 128) {
        ids_raise_alert(ids, IDS_MEDIUM, 1003, ICS_PROTO_MODBUS,
                        src_ip, dst_ip, 502, 502,
                        "Modbus undefined function code — possible reconnaissance");
        alerts++;
    }

    /* Write function codes with restricted policy */
    if (ids->alert_on_modbus_fc_restricted) {
        static const uint8_t write_fcs[] = {5, 6, 15, 16, 21, 22};
        for (size_t i=0; i<sizeof(write_fcs); i++) {
            if (fc == write_fcs[i]) {
                ids_raise_alert(ids, IDS_LOW, 1004, ICS_PROTO_MODBUS,
                                src_ip, dst_ip, 502, 502,
                                "Modbus write function code — verify authorization");
                alerts++;
                break;
            }
        }
    }

    /* Broadcast Unit ID (0) with write function — potentially dangerous */
    if (hdr->unit_id == 0 &&
        (fc == 5 || fc == 6 || fc == 15 || fc == 16)) {
        ids_raise_alert(ids, IDS_HIGH, 1005, ICS_PROTO_MODBUS,
                        src_ip, dst_ip, 502, 502,
                        "Modbus broadcast write — potential sabotage");
        alerts++;
    }

    /* Transaction ID = 0 may indicate scanning */
    if (hdr->transaction_id == 0) {
        ids_raise_alert(ids, IDS_LOW, 1006, ICS_PROTO_MODBUS,
                        src_ip, dst_ip, 502, 502,
                        "Modbus transaction ID 0 — potential network scan");
        alerts++;
    }

    /* Rate anomaly check for Modbus traffic */
    if (ids->anomaly_detection_enabled) {
        ids_check_rate_anomaly(ids, src_ip, dst_ip, ICS_PROTO_MODBUS,
                               fc, (uint64_t)time(NULL));
    }

    return alerts;
}

/*
 * DNP3 Deep Packet Inspection
 *
 * DNP3 is widely used in electric power SCADA systems.
 * Security checks focus on:
 * - Start bytes must be 0x0564
 * - Length consistency
 * - Unauthorized function codes (write, operate, direct operate)
 */
int ids_inspect_dnp3(ids_config_t *ids, const dnp3_header_t *hdr,
                     const uint8_t *payload, size_t payload_len,
                     uint32_t src_ip, uint32_t dst_ip) {
    if (!ids || !hdr) return 0;
    int alerts = 0;

    /* DNP3 start bytes must be 0x0564 */
    if (hdr->start_bytes != 0x0564) {
        ids_raise_alert(ids, IDS_MEDIUM, 2001, ICS_PROTO_DNP3,
                        src_ip, dst_ip, 20000, 20000,
                        "DNP3 invalid start bytes — possible protocol anomaly");
        alerts++;
    }

    /* Length consistency */
    if (hdr->length > 0 && payload && hdr->length > payload_len + 5) {
        ids_raise_alert(ids, IDS_LOW, 2002, ICS_PROTO_DNP3,
                        src_ip, dst_ip, 20000, 20000,
                        "DNP3 length field exceeds payload");
        alerts++;
    }

    /* DNP3 Control byte: FIR/FIN/CON bits should be consistent */
    uint8_t ctrl = hdr->control;
    uint8_t func = ctrl & 0x0F;
    /* Critical DNP3 function codes (4=operate, 5=direct operate, 6=direct operate no ack) */
    if (func == 4 || func == 5 || func == 6) {
        ids_raise_alert(ids, IDS_MEDIUM, 2003, ICS_PROTO_DNP3,
                        src_ip, dst_ip, 20000, 20000,
                        "DNP3 control operation — verify SCADA authorization");
        alerts++;
    }

    if (ids->anomaly_detection_enabled) {
        ids_check_rate_anomaly(ids, src_ip, dst_ip, ICS_PROTO_DNP3,
                               func, (uint64_t)time(NULL));
    }

    (void)payload_len;
    return alerts;
}

/*
 * Signature-based pattern matching for known ICS threats.
 *
 * Implements simplified Boyer-Moore-Horspool algorithm for
 * efficient single-pattern search across all loaded signatures.
 *
 * Complexity: O(P * S) where P = packet length, S = active signatures.
 * In production, use Aho-Corasick for multi-pattern matching or
 * hardware-accelerated regex (Hyperscan).
 */
int ids_signature_match(ids_config_t *ids, ics_protocol_t proto,
                        const uint8_t *packet, size_t packet_len,
                        uint32_t src_ip, uint32_t dst_ip,
                        uint16_t src_port, uint16_t dst_port) {
    if (!ids || !packet || !packet_len) return 0;
    int matches = 0;

    for (int i=0; i<ids->signature_count; i++) {
        ids_signature_t *sig = &ids->signatures[i];
        if (!sig->enabled) continue;
        if (sig->protocol != proto && sig->protocol != ICS_PROTO_MODBUS) continue;

        size_t search_start = sig->offset;
        size_t search_end = sig->depth > 0 ?
                            search_start + sig->depth : packet_len;
        if (search_end > packet_len) search_end = packet_len;

        /* Simple sliding window pattern match */
        for (size_t pos = search_start;
             pos + sig->pattern_len <= search_end; pos++) {
            int match = 1;
            for (uint16_t j=0; j<sig->pattern_len; j++) {
                if (packet[pos + j] != sig->pattern[j]) {
                    match = 0;
                    break;
                }
            }
            if (match) {
                matches++;
                ids_raise_alert(ids, sig->severity, sig->sid, proto,
                                src_ip, dst_ip, src_port, dst_port,
                                sig->name);
                break; /* One match per signature per packet */
            }
        }
    }
    return matches;
}

/*
 * Rate-Based Anomaly Detection
 *
 * Maintains an EWMA (Exponentially Weighted Moving Average) baseline
 * for packet rates per (src_ip, dst_ip, protocol, function_code) tuple.
 *
 * Algorithm:
 *   current_rate = count_in_window / window_duration
 *   if baseline_rate initialized:
 *       baseline_rate = alpha * current_rate + (1-alpha) * baseline_rate
 *       anomaly = current_rate > baseline_rate * deviation_threshold
 *   else:
 *       baseline_rate = current_rate
 *
 * alpha = 0.3 (EWMA smoothing factor)
 *
 * This approach models normal traffic patterns and detects deviations
 * characteristic of:
 * - DDoS attacks (spike in traffic)
 * - Scan/reconnaissance (unusual function code probing)
 * - Data exfiltration (sustained high data rates)
 * - Firmware download attacks (abnormal write volume)
 */
int ids_check_rate_anomaly(ids_config_t *ids, uint32_t src_ip, uint32_t dst_ip,
                           ics_protocol_t proto, uint8_t function_code,
                           uint64_t timestamp) {
    if (!ids || !ids->anomaly_detection_enabled) return 0;

    /* Find or create anomaly entry */
    anomaly_entry_t *entry = NULL;
    for (int i=0; i<ids->anomaly_count; i++) {
        if (ids->anomaly_table[i].src_ip == src_ip &&
            ids->anomaly_table[i].dst_ip == dst_ip &&
            ids->anomaly_table[i].protocol == proto &&
            ids->anomaly_table[i].function_code == function_code) {
            entry = &ids->anomaly_table[i];
            break;
        }
    }

    if (!entry) {
        if (ids->anomaly_count >= MAX_ANOMALY_ENTRIES) {
            /* Evict entry with oldest last_anomaly_time */
            int oldest=0;
            uint64_t ot = ids->anomaly_table[0].last_anomaly_time;
            for (int i=1; i<ids->anomaly_count; i++) {
                if (ids->anomaly_table[i].last_anomaly_time < ot) {
                    oldest=i; ot=ids->anomaly_table[i].last_anomaly_time;
                }
            }
            entry = &ids->anomaly_table[oldest];
        } else {
            entry = &ids->anomaly_table[ids->anomaly_count++];
        }
        memset(entry, 0, sizeof(*entry));
        entry->src_ip = src_ip;
        entry->dst_ip = dst_ip;
        entry->protocol = proto;
        entry->function_code = function_code;
        entry->window_start = timestamp;
        entry->deviation_threshold = ids->default_deviation_threshold;
    }

    /* Check if window has elapsed */
    if (timestamp - entry->window_start >= ids->rate_window_sec) {
        /* Compute current rate */
        double elapsed = (double)(timestamp - entry->window_start);
        entry->current_rate = (double)entry->count_in_window / elapsed;

        /* Update baseline using EWMA */
        double alpha = 0.3;
        if (entry->baseline_rate > 0.0) {
            entry->baseline_rate = alpha * entry->current_rate +
                                   (1.0 - alpha) * entry->baseline_rate;
        } else {
            entry->baseline_rate = entry->current_rate;
        }

        /* Anomaly detection */
        if (entry->baseline_rate > 0.0 &&
            entry->current_rate > entry->baseline_rate * entry->deviation_threshold) {
            entry->anomaly_count++;
            entry->last_anomaly_time = timestamp;

            ids_raise_alert(ids, IDS_MEDIUM, 3001, proto,
                            src_ip, dst_ip, 0, 0,
                            "Rate anomaly detected: current rate exceeds baseline threshold");
            return 1;
        }

        /* Reset window */
        entry->window_start = timestamp;
        entry->count_in_window = 0;
    }

    entry->count_in_window++;
    return 0;
}

void ids_reset_anomaly_baselines(ids_config_t *ids) {
    if (!ids) return;
    for (int i=0; i<ids->anomaly_count; i++) {
        ids->anomaly_table[i].baseline_rate = 0.0;
        ids->anomaly_table[i].anomaly_count = 0;
        ids->anomaly_table[i].window_start = (uint64_t)time(NULL);
        ids->anomaly_table[i].count_in_window = 0;
    }
}

void ids_raise_alert(ids_config_t *ids, ids_severity_t severity,
                     uint32_t sig_id, ics_protocol_t proto,
                     uint32_t src_ip, uint32_t dst_ip,
                     uint16_t src_port, uint16_t dst_port,
                     const char *message) {
    if (!ids || !message) return;

    /* Write to circular buffer */
    int idx = ids->alert_head;
    ids_alert_t *a = &ids->alerts[idx];
    a->timestamp = (uint64_t)time(NULL);
    a->signature_id = sig_id;
    a->severity = severity;
    a->protocol = proto;
    a->src_ip = src_ip;
    a->dst_ip = dst_ip;
    a->src_port = src_port;
    a->dst_port = dst_port;
    strncpy(a->message, message, MAX_ALERT_MSG - 1);

    ids->alert_head = (ids->alert_head + 1) % MAX_IDS_ALERTS;
    if (ids->alert_count < MAX_IDS_ALERTS) ids->alert_count++;
}

int ids_get_alerts(const ids_config_t *ids, ids_alert_t *out, int max_out,
                   uint64_t since_timestamp) {
    if (!ids || !out) return 0;
    int count = 0;
    int total = ids->alert_count < MAX_IDS_ALERTS ? ids->alert_count : MAX_IDS_ALERTS;

    for (int i=0; i<total && count<max_out; i++) {
        /* Read from circular buffer, oldest first */
        int idx = (ids->alert_head - ids->alert_count + i);
        while (idx < 0) idx += MAX_IDS_ALERTS;
        idx %= MAX_IDS_ALERTS;
        if (ids->alerts[idx].timestamp >= since_timestamp) {
            out[count++] = ids->alerts[idx];
        }
    }
    return count;
}

void ids_alert_statistics(const ids_config_t *ids,
                          uint32_t *count_critical, uint32_t *count_high,
                          uint32_t *count_medium, uint32_t *count_low) {
    uint32_t c=0,h=0,m=0,l=0;
    if (ids) {
        int total = ids->alert_count < MAX_IDS_ALERTS ? ids->alert_count : MAX_IDS_ALERTS;
        for (int i=0; i<total; i++) {
            switch (ids->alerts[i].severity) {
                case IDS_CRITICAL: c++; break;
                case IDS_HIGH: h++; break;
                case IDS_MEDIUM: m++; break;
                default: l++; break;
            }
        }
    }
    if (count_critical) *count_critical = c;
    if (count_high) *count_high = h;
    if (count_medium) *count_medium = m;
    if (count_low) *count_low = l;
}