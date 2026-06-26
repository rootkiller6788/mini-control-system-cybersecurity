/**
 * ids_engine.c — Industrial Intrusion Detection System Engine
 *
 * Implements signature-based and anomaly-based intrusion detection
 * for industrial control system network traffic.
 *
 * References:
 *   - NIST SP 800-94: Guide to Intrusion Detection and Prevention Systems
 *   - Roesch (1999): Snort — Lightweight Intrusion Detection
 *   - Scarfone & Mell (2007)
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>
#include "ids_engine.h"

/*
 * Boyer-Moore-Horspool pattern matching algorithm.
 * Searches for pattern in text using bad-character shift rule.
 * Reference: Horspool (1980), Practical fast searching in strings.
 * Complexity: O(n) average, O(n*m) worst-case where n=|text|, m=|pattern|
 */
static int bmh_search(const uint8_t *text, size_t text_len,
                      const uint8_t *pattern, size_t pattern_len) {
    if (pattern_len == 0) return 0;
    if (text_len < pattern_len) return -1;

    /* Build bad-character shift table */
    int shift[256];
    for (int i = 0; i < 256; i++) shift[i] = (int)pattern_len;
    for (size_t i = 0; i < pattern_len - 1; i++) {
        shift[pattern[i]] = (int)(pattern_len - 1 - i);
    }

    size_t i = pattern_len - 1;
    while (i < text_len) {
        int j = (int)pattern_len - 1;
        size_t k = i;
        while (j >= 0 && text[k] == pattern[(size_t)j]) {
            k--;
            j--;
        }
        if (j < 0) return (int)(k + 1);
        i += (size_t)shift[text[i]];
    }
    return -1;
}

/*
 * Naive exact-match signature scan (linear search).
 * Complexity: O(n * m) where n = pattern count, m = avg pattern length
 * Used for small signature databases (<100 patterns).
 */
static int exact_match_scan(const ids_signature_t *sig, const uint8_t *payload, size_t pay_len) {
    return bmh_search(payload, pay_len, sig->pattern, sig->pattern_len);
}

/*
 * Hex pattern parsing: converts hex string to byte array.
 * Supports spaces as separators; stops at first non-hex char.
 * Complexity: O(n) where n = input string length
 */
__attribute__((unused)) static size_t parse_hex_pattern(const char *hex_str, uint8_t *output, size_t max_len) {
    size_t out_len = 0;
    while (*hex_str && out_len < max_len) {
        /* Skip spaces */
        while (*hex_str == ' ') hex_str++;
        if (!*hex_str) break;

        char byte_str[3] = {0};
        byte_str[0] = *hex_str;
        if (*(hex_str + 1)) {
            byte_str[1] = *(hex_str + 1);
            byte_str[2] = '\0';
        } else {
            byte_str[1] = '\0';
        }

        char *endp = NULL;
        long val = strtol(byte_str, &endp, 16);
        if (endp == byte_str) break;

        output[out_len++] = (uint8_t)(val & 0xFF);
        hex_str += (*(hex_str + 1)) ? 2 : 1;
    }
    return out_len;
}

/*
 * ids_engine_init — Initialize IDS engine.
 * Sets up default ICS-focused signatures for common attack patterns.
 * Complexity: O(1) — fixed initialization
 */
int ids_engine_init(ids_engine_t *engine) {
    if (!engine) return -1;
    memset(engine, 0, sizeof(ids_engine_t));
    engine->state = IDS_ENGINE_RUNNING;
    engine->alert_threshold = 100;
    engine->anomaly_threshold = 2.5;
    engine->start_time = time(NULL);
    engine->initialized = 1;

    /* Default ICS signatures */
    ids_signature_t default_sigs[] = {
        /* Modbus write to unauthorized coil range */
        { .sig_id=1, .type=IDS_SIG_HEX_PATTERN, .severity=IDS_SEV_HIGH,
          .classification=IDS_CLASS_EXPLOIT, .pattern_len=5,
          .dst_port=502, .protocol_filter=6, .threshold_window=60,
          .enabled=1, .name="MODBUS_FUNC_0F_UNSAFE",
          .description="Modbus Write Multiple Coils to protected range" },
        /* DNP3 unsolicited response flood */
        { .sig_id=2, .type=IDS_SIG_THRESHOLD, .severity=IDS_SEV_MEDIUM,
          .classification=IDS_CLASS_DOS, .dst_port=20000,
          .threshold_count=50, .threshold_window=10,
          .enabled=1, .name="DNP3_UNSOLICITED_FLOOD",
          .description="DNP3 unsolicited response storm (>50/10s)" },
        /* Siemens S7 stop PLC command */
        { .sig_id=3, .type=IDS_SIG_HEX_PATTERN, .severity=IDS_SEV_CRITICAL,
          .classification=IDS_CLASS_EXPLOIT, .dst_port=102,
          .protocol_filter=6, .enabled=1,
          .name="S7_STOP_PLC",
          .description="Siemens S7 STOP PLC command detected" },
        /* OPC UA anonymous authentication attempt */
        { .sig_id=4, .type=IDS_SIG_PROTO_ANOMALY, .severity=IDS_SEV_HIGH,
          .classification=IDS_CLASS_RECON, .dst_port=4840,
          .enabled=1, .name="OPC_UA_ANON_AUTH",
          .description="OPC UA anonymous authentication" },
        /* Ethernet/IP CIP write to safety-critical class */
        { .sig_id=5, .type=IDS_SIG_BEHAVIORAL, .severity=IDS_SEV_CRITICAL,
          .classification=IDS_CLASS_POLICY, .dst_port=44818,
          .enabled=1, .name="CIP_SAFETY_WRITE",
          .description="CIP write to safety assembly object" },
        /* IEC 104 TESTFR storm */
        { .sig_id=6, .type=IDS_SIG_THRESHOLD, .severity=IDS_SEV_MEDIUM,
          .classification=IDS_CLASS_DOS, .dst_port=2404,
          .threshold_count=100, .threshold_window=30,
          .enabled=1, .name="IEC104_TESTFR_FLOOD",
          .description="IEC 104 TESTFR frame flooding" },
        /* Port scan detection (multiple ports in short time) */
        { .sig_id=7, .type=IDS_SIG_THRESHOLD, .severity=IDS_SEV_LOW,
          .classification=IDS_CLASS_RECON, .dst_port=0,
          .threshold_count=20, .threshold_window=5,
          .enabled=1, .name="PORT_SCAN_ICS",
          .description="Rapid ICS port scanning detected" },
        /* Modbus function code 0x08 diagnostics abuse */
        { .sig_id=8, .type=IDS_SIG_HEX_PATTERN, .severity=IDS_SEV_MEDIUM,
          .classification=IDS_CLASS_EXPLOIT, .dst_port=502,
          .protocol_filter=6, .enabled=1,
          .name="MODBUS_DIAG_ABUSE",
          .description="Modbus diagnostics function abuse" },
    };

    int num_default = sizeof(default_sigs) / sizeof(default_sigs[0]);
    for (int i = 0; i < num_default; i++) {
        /* Set hex patterns for signatures that need them */
        if (default_sigs[i].sig_id == 1) {
            default_sigs[i].pattern[0] = 0x00; default_sigs[i].pattern[1] = 0x00;
            default_sigs[i].pattern[2] = 0x00; default_sigs[i].pattern[3] = 0x00;
            default_sigs[i].pattern[4] = 0x0F;
            default_sigs[i].pattern_len = 5;
        } else if (default_sigs[i].sig_id == 3) {
            default_sigs[i].pattern[0] = 0x32; default_sigs[i].pattern[1] = 0x01;
            default_sigs[i].pattern[2] = 0x00; default_sigs[i].pattern[3] = 0x00;
            default_sigs[i].pattern[4] = 0x29;
            default_sigs[i].pattern_len = 5;
        } else if (default_sigs[i].sig_id == 8) {
            default_sigs[i].pattern[0] = 0x00; default_sigs[i].pattern[1] = 0x00;
            default_sigs[i].pattern[2] = 0x00; default_sigs[i].pattern[3] = 0x00;
            default_sigs[i].pattern[4] = 0x08;
            default_sigs[i].pattern_len = 5;
        }
        ids_signature_add(engine, &default_sigs[i]);
    }
    return (int)engine->sig_count;
}

/*
 * ids_signature_add — Register a new IDS signature.
 * Checks for duplicate sig_id.
 * Complexity: O(1) — array append
 */
int ids_signature_add(ids_engine_t *engine, const ids_signature_t *sig) {
    if (!engine || !sig) return -1;
    if (engine->sig_count >= IDS_MAX_SIGNATURES) return -1;
    for (size_t i = 0; i < engine->sig_count; i++) {
        if (engine->signatures[i].sig_id == sig->sig_id) return -2;
    }
    engine->signatures[engine->sig_count] = *sig;
    engine->sig_count++;
    return 0;
}

/*
 * ids_signature_delete — Remove signature by ID.
 * Complexity: O(n) — shift elements
 */
int ids_signature_delete(ids_engine_t *engine, uint32_t sig_id) {
    if (!engine) return -1;
    for (size_t i = 0; i < engine->sig_count; i++) {
        if (engine->signatures[i].sig_id == sig_id) {
            for (size_t j = i; j < engine->sig_count - 1; j++) {
                engine->signatures[j] = engine->signatures[j + 1];
            }
            engine->sig_count--;
            return 0;
        }
    }
    return -1;
}

/*
 * ids_signature_enable — Enable or disable a signature.
 * Complexity: O(n) — linear search by ID
 */
int ids_signature_enable(ids_engine_t *engine, uint32_t sig_id, uint8_t enable) {
    if (!engine) return -1;
    for (size_t i = 0; i < engine->sig_count; i++) {
        if (engine->signatures[i].sig_id == sig_id) {
            engine->signatures[i].enabled = enable;
            return 0;
        }
    }
    return -1;
}

/*
 * ids_push_alert — Internal: store alert in ring buffer.
 * Complexity: O(1)
 */
static void ids_push_alert(ids_engine_t *engine, const ids_alert_t *alert) {
    engine->alert_ring[engine->alert_ring_head] = (ids_alert_ring_entry_t){
        .alert_id = alert->alert_id,
        .timestamp = alert->timestamp,
        .severity = alert->severity,
        .signature_id = alert->signature_id,
        .src_ip = alert->src_ip,
        .anomaly_score = alert->anomaly_score,
    };
    engine->alert_ring_head = (engine->alert_ring_head + 1) % IDS_ALERT_RING_SIZE;
    if (engine->alert_ring_count < IDS_ALERT_RING_SIZE) engine->alert_ring_count++;
}

/*
 * ids_inspect_packet — Main packet inspection pipeline.
 * Runs all enabled signatures against the packet payload.
 * Generates alerts for matches meeting threshold criteria.
 * Complexity: O(n * m) where n = signatures, m = payload length
 */
int ids_inspect_packet(ids_engine_t *engine,
                       const uint8_t *payload, size_t pay_len,
                       uint32_t src_ip, uint32_t dst_ip,
                       uint16_t src_port, uint16_t dst_port,
                       uint16_t protocol) {
    if (!engine || !engine->initialized) return -1;
    if (engine->state != IDS_ENGINE_RUNNING) return 0;
    engine->packets_inspected++;

    int alerts_this_packet = 0;

    for (size_t i = 0; i < engine->sig_count; i++) {
        ids_signature_t *sig = &engine->signatures[i];
        if (!sig->enabled) continue;

        /* Protocol/port filtering */
        if (sig->protocol_filter != 0 && sig->protocol_filter != protocol) continue;
        if (sig->dst_port != 0 && sig->dst_port != dst_port) continue;
        if (sig->src_port != 0 && sig->src_port != src_port) continue;

        int matched = 0;

        switch (sig->type) {
            case IDS_SIG_EXACT_MATCH:
                if (payload && pay_len > 0) {
                    matched = (exact_match_scan(sig, payload, pay_len) >= 0);
                }
                break;

            case IDS_SIG_HEX_PATTERN:
                if (payload && pay_len > 0 && sig->pattern_len > 0) {
                    matched = (bmh_search(payload, pay_len, sig->pattern, sig->pattern_len) >= 0);
                }
                break;

            case IDS_SIG_THRESHOLD:
                /* Threshold is evaluated by accumulating match counts */
                sig->match_count++;
                if (sig->match_count >= sig->threshold_count) {
                    matched = 1;
                    sig->match_count = 0; /* Reset after alert */
                }
                break;

            case IDS_SIG_PROTO_ANOMALY:
            case IDS_SIG_BEHAVIORAL:
                /* These require deeper protocol analysis; marked for correlation */
                if (payload && pay_len > 0) {
                    matched = 1;
                }
                break;

            default:
                break;
        }

        if (matched) {
            sig->match_count++;
            engine->alerts_generated++;

            /* Create alert */
            ids_alert_t alert;
            memset(&alert, 0, sizeof(alert));
            alert.alert_id = engine->alerts_generated;
            alert.timestamp = time(NULL);
            alert.severity = sig->severity;
            alert.classification = sig->classification;
            alert.signature_id = sig->sig_id;
            alert.src_ip = src_ip;
            alert.src_port = src_port;
            alert.dst_ip = dst_ip;
            alert.dst_port = dst_port;
            alert.protocol = protocol;
            alert.anomaly_score = 0.0;
            alert.correlated = 0;

            if (payload && pay_len > 0) {
                alert.snippet_len = (pay_len < 64) ? pay_len : 64;
                memcpy(alert.raw_packet_snippet, payload, alert.snippet_len);
            }

            /* Store in alert table */
            if (engine->alert_count < IDS_MAX_ALERTS) {
                engine->alerts[engine->alert_count] = alert;
                engine->alert_count++;
            }

            ids_push_alert(engine, &alert);
            alerts_this_packet++;
        }
    }

    return alerts_this_packet;
}

/*
 * ids_alert_get — Retrieve alert by index.
 * Complexity: O(1)
 */
const ids_alert_t *ids_alert_get(const ids_engine_t *engine, size_t index) {
    if (!engine || index >= engine->alert_count) return NULL;
    return &engine->alerts[index];
}

size_t ids_alert_count(const ids_engine_t *engine) {
    if (!engine) return 0;
    return engine->alert_count;
}

void ids_alert_clear(ids_engine_t *engine) {
    if (!engine) return;
    engine->alert_count = 0;
    engine->alert_ring_head = 0;
    engine->alert_ring_count = 0;
}

/*
 * ids_load_snort_rule — Parse a Snort-style rule text.
 * Parses: action proto src_ip src_port -> dst_ip dst_port (msg:"..."; sid:N;)
 * Complexity: O(n) where n = rule text length
 */
int ids_load_snort_rule(ids_engine_t *engine, const char *rule_text) {
    if (!engine || !rule_text) return -1;

    ids_signature_t sig;
    memset(&sig, 0, sizeof(sig));
    sig.enabled = 1;
    sig.type = IDS_SIG_EXACT_MATCH;

    /* Parse action */
    if (strncmp(rule_text, "alert", 5) == 0) {
        sig.severity = IDS_SEV_HIGH;
    } else if (strncmp(rule_text, "log", 3) == 0) {
        sig.severity = IDS_SEV_LOW;
    } else {
        sig.severity = IDS_SEV_MEDIUM;
    }

    /* Extract SID from rule text */
    const char *sid_pos = strstr(rule_text, "sid:");
    if (sid_pos) {
        sig.sig_id = (uint32_t)strtoul(sid_pos + 4, NULL, 10);
    } else {
        sig.sig_id = (uint32_t)(engine->sig_count + 10000);
    }

    /* Extract message */
    const char *msg_pos = strstr(rule_text, "msg:");
    if (msg_pos) {
        const char *msg_start = msg_pos + 5; /* skip 'msg:"' */
        const char *msg_end = strchr(msg_start, '"');
        if (msg_end) {
            size_t msg_len = (size_t)(msg_end - msg_start);
            size_t copy_len = msg_len < 63 ? msg_len : 63;
            memcpy(sig.name, msg_start, copy_len);
            sig.name[copy_len] = '\0';
        } else {
            strncpy(sig.name, "snort_rule", sizeof(sig.name) - 1);
        }
    }

    /* Set classification */
    if (strstr(rule_text, "dos") || strstr(rule_text, "flood")) {
        sig.classification = IDS_CLASS_DOS;
    } else if (strstr(rule_text, "scan") || strstr(rule_text, "recon")) {
        sig.classification = IDS_CLASS_RECON;
    } else if (strstr(rule_text, "overflow") || strstr(rule_text, "exploit")) {
        sig.classification = IDS_CLASS_EXPLOIT;
    } else {
        sig.classification = IDS_CLASS_POLICY;
    }

    return ids_signature_add(engine, &sig);
}

/*
 * ids_compute_entropy — Shannon entropy of byte array.
 * H(X) = -Σ p(x) * log2(p(x))
 * Reference: Shannon (1948), A Mathematical Theory of Communication.
 * Complexity: O(n) where n = len
 */
double ids_compute_entropy(const uint8_t *data, size_t len) {
    if (!data || len == 0) return 0.0;
    uint32_t freq[256] = {0};
    for (size_t i = 0; i < len; i++) freq[data[i]]++;
    double entropy = 0.0;
    double inv_len = 1.0 / (double)len;
    for (int i = 0; i < 256; i++) {
        if (freq[i] > 0) {
            double p = (double)freq[i] * inv_len;
            entropy -= p * log2(p);
        }
    }
    return entropy;
}

/*
 * ids_welford_update — Welford online variance update.
 * Adds a new value; updates mean and M2 in O(1).
 * Reference: Welford (1962), Note on a method for calculating corrected sums.
 * Complexity: O(1) per update
 */
double ids_welford_update(ids_welford_state_t *state, double value) {
    if (!state) return 0.0;
    state->count++;
    double delta = value - state->mean;
    state->mean += delta / (double)state->count;
    double delta2 = value - state->mean;
    state->m2 += delta * delta2;
    return state->mean;
}

double ids_welford_mean(const ids_welford_state_t *state) {
    if (!state || state->count == 0) return 0.0;
    return state->mean;
}

double ids_welford_variance(const ids_welford_state_t *state) {
    if (!state || state->count < 2) return 0.0;
    return state->m2 / (double)(state->count - 1);
}

/*
 * ids_flow_rate_check — Check if packet rate exceeds baseline.
 * Uses Z-score: |current - mean| / sigma vs threshold.
 * Complexity: O(1)
 */
int ids_flow_rate_check(ids_engine_t *engine, uint32_t src_ip, double pkt_rate) {
    if (!engine) return 0;
    for (size_t i = 0; i < engine->flow_stats_count; i++) {
        ids_flow_stats_t *fs = &engine->flow_stats[i];
        if (fs->src_ip == src_ip && fs->active) {
            /* Compute Z-score from Welford stats */
            if (fs->sample_count > 2) {
                double sigma = sqrt(fs->packet_rate_var / (double)(fs->sample_count - 1));
                if (sigma > 0.0) {
                    double z = fabs(pkt_rate - fs->packet_rate_mean) / sigma;
                    if (z > engine->anomaly_threshold) {
                        engine->anomalies_detected++;
                        return 1; /* Flow is anomalous */
                    }
                }
            }
            return 0;
        }
    }
    /* New flow: add to tracking */
    if (engine->flow_stats_count < IDS_MAX_FLOW_STATS) {
        ids_flow_stats_t *fs = &engine->flow_stats[engine->flow_stats_count];
        memset(fs, 0, sizeof(*fs));
        fs->src_ip = src_ip;
        fs->packet_rate_mean = pkt_rate;
        fs->packet_rate_var = 0.0;
        fs->packet_rate_current = pkt_rate;
        fs->sample_count = 1;
        fs->last_update = time(NULL);
        fs->active = 1;
        engine->flow_stats_count++;
    }
    return 0;
}

/*
 * ids_behavioral_baseline_update — Update behavioral baseline for a source IP.
 * Uses Welford's online algorithm for mean and variance tracking.
 * Complexity: O(1) average
 */
int ids_behavioral_baseline_update(ids_engine_t *engine, uint32_t src_ip, double metric) {
    if (!engine) return -1;
    for (size_t i = 0; i < engine->flow_stats_count; i++) {
        ids_flow_stats_t *fs = &engine->flow_stats[i];
        if (fs->src_ip == src_ip && fs->active) {
            double old_mean = fs->packet_rate_mean;
            fs->sample_count++;
            double delta = metric - old_mean;
            fs->packet_rate_mean = old_mean + delta / (double)fs->sample_count;
            double delta2 = metric - fs->packet_rate_mean;
            fs->packet_rate_var += delta * delta2;
            fs->last_update = time(NULL);
            return 0;
        }
    }
    /* Create new flow stats entry */
    if (engine->flow_stats_count < IDS_MAX_FLOW_STATS) {
        ids_flow_stats_t *fs = &engine->flow_stats[engine->flow_stats_count];
        memset(fs, 0, sizeof(*fs));
        fs->src_ip = src_ip;
        fs->packet_rate_mean = metric;
        fs->packet_rate_var = 0.0;
        fs->packet_rate_current = metric;
        fs->sample_count = 1;
        fs->last_update = time(NULL);
        fs->active = 1;
        engine->flow_stats_count++;
    }
    return 0;
}

/*
 * ids_behavioral_deviation — Compute deviation from behavioral baseline.
 * Returns Z-score: (current - mean) / sigma.
 * Complexity: O(1)
 */
double ids_behavioral_deviation(const ids_engine_t *engine, uint32_t src_ip, double current) {
    if (!engine) return 0.0;
    for (size_t i = 0; i < engine->flow_stats_count; i++) {
        const ids_flow_stats_t *fs = &engine->flow_stats[i];
        if (fs->src_ip == src_ip && fs->active && fs->sample_count > 2) {
            double sigma = sqrt(fs->packet_rate_var / (double)(fs->sample_count - 1));
            if (sigma > 1e-9) {
                return fabs(current - fs->packet_rate_mean) / sigma;
            }
        }
    }
    return 0.0;
}

void ids_get_stats(const ids_engine_t *engine, uint64_t *inspected,
                   uint64_t *alerts, uint64_t *anomalies) {
    if (!engine) return;
    if (inspected) *inspected = engine->packets_inspected;
    if (alerts)    *alerts = engine->alerts_generated;
    if (anomalies) *anomalies = engine->anomalies_detected;
}

ids_engine_state_t ids_get_state(const ids_engine_t *engine) {
    if (!engine) return IDS_ENGINE_SHUTDOWN;
    return engine->state;
}

int ids_engine_pause(ids_engine_t *engine) {
    if (!engine) return -1;
    engine->state = IDS_ENGINE_PAUSED;
    return 0;
}

int ids_engine_resume(ids_engine_t *engine) {
    if (!engine) return -1;
    engine->state = IDS_ENGINE_RUNNING;
    return 0;
}
