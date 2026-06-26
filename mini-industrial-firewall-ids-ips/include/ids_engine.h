/**
 * ids_engine.h — Industrial Intrusion Detection System (IDS) Engine
 *
 * Implements signature-based and anomaly-based intrusion detection
 * for industrial control system (ICS) network traffic.
 *
 * Knowledge Coverage:
 *   L1: IDS types (NIDS/HIDS, signature/anomaly, protocol-aware)
 *   L2: Signature matching, anomaly scoring, alert correlation
 *   L3: Aho-Corasick automaton, sliding window, entropy calculation
 *   L4: IEC 62443-4-2 component security, NIST SP 800-94 IDS guide
 *   L5: Pattern matching, statistical anomaly detection, Bloom filter
 *   L6: Modbus write storm detection, DNP3 unsolicited flood
 *   L7: Snort/Suricata rule pattern, OPC Foundation security
 *   L8: Bayesian alert correlation, adaptive thresholding
 *   L9: AI-driven threat hunting for OT networks
 *
 * References:
 *   - Scarfone & Mell (2007): NIST SP 800-94 Guide to IDPS
 *   - Sommer & Paxson (2010): Outside the Closed World — ML in IDS
 *   - IEC 62443-4-2: Security for IACS components
 */

#ifndef IDS_ENGINE_H
#define IDS_ENGINE_H

#include <stdint.h>
#include <stddef.h>
#include <time.h>

/* L1: IDS Core Definitions */

typedef enum {
    IDS_SIG_EXACT_MATCH   = 0,
    IDS_SIG_REGEX         = 1,
    IDS_SIG_HEX_PATTERN   = 2,
    IDS_SIG_PROTO_ANOMALY = 3,
    IDS_SIG_THRESHOLD     = 4,
    IDS_SIG_BEHAVIORAL    = 5
} ids_sig_type_t;

typedef enum {
    IDS_SEV_INFO     = 0,
    IDS_SEV_LOW      = 1,
    IDS_SEV_MEDIUM   = 2,
    IDS_SEV_HIGH     = 3,
    IDS_SEV_CRITICAL = 4
} ids_severity_t;

typedef enum {
    IDS_CLASS_RECON      = 0,
    IDS_CLASS_EXPLOIT    = 1,
    IDS_CLASS_DOS        = 2,
    IDS_CLASS_MALWARE    = 3,
    IDS_CLASS_POLICY     = 4,
    IDS_CLASS_ANOMALY    = 5,
    IDS_CLASS_PROTO_VIOL = 6
} ids_class_t;

typedef enum {
    IDS_ENGINE_INIT      = 0,
    IDS_ENGINE_RUNNING   = 1,
    IDS_ENGINE_PAUSED    = 2,
    IDS_ENGINE_SHUTDOWN  = 3
} ids_engine_state_t;

typedef struct {
    uint32_t       sig_id;
    ids_sig_type_t type;
    ids_severity_t severity;
    ids_class_t    classification;
    uint8_t        pattern[256];
    size_t         pattern_len;
    uint16_t       src_port;
    uint16_t       dst_port;
    uint32_t       protocol_filter;
    uint32_t       threshold_count;
    uint32_t       threshold_window;
    uint64_t       match_count;
    uint8_t        enabled;
    char           name[64];
    char           description[256];
    uint32_t       cve_id;
    uint8_t        mitre_technique_id[16];
} ids_signature_t;

typedef struct {
    uint32_t     alert_id;
    time_t       timestamp;
    ids_severity_t severity;
    ids_class_t  classification;
    uint32_t     signature_id;
    uint32_t     src_ip;
    uint16_t     src_port;
    uint32_t     dst_ip;
    uint16_t     dst_port;
    uint32_t     protocol;
    uint8_t      raw_packet_snippet[64];
    size_t       snippet_len;
    double       anomaly_score;
    uint8_t      correlated;
    uint32_t     correlation_group;
} ids_alert_t;

#define IDS_MAX_SIGNATURES  1024
#define IDS_MAX_ALERTS      1024
#define IDS_ALERT_RING_SIZE  256

typedef struct {
    uint32_t alert_id;
    time_t   timestamp;
    ids_severity_t severity;
    uint32_t signature_id;
    uint32_t src_ip;
    double   anomaly_score;
} ids_alert_ring_entry_t;

/* L3: Statistical anomaly tracking */

typedef struct {
    uint32_t src_ip;
    double   packet_rate_mean;
    double   packet_rate_var;
    double   packet_rate_current;
    uint32_t sample_count;
    time_t   last_update;
    uint8_t  active;
} ids_flow_stats_t;

typedef struct {
    double mean;
    double m2;
    uint64_t count;
} ids_welford_state_t;

#define IDS_MAX_FLOW_STATS   1024

/* L5: IDS Engine State */

typedef struct {
    ids_signature_t signatures[IDS_MAX_SIGNATURES];
    size_t          sig_count;
    ids_alert_t     alerts[IDS_MAX_ALERTS];
    size_t          alert_count;
    ids_alert_ring_entry_t alert_ring[IDS_ALERT_RING_SIZE];
    size_t          alert_ring_head;
    size_t          alert_ring_count;
    ids_flow_stats_t flow_stats[IDS_MAX_FLOW_STATS];
    size_t          flow_stats_count;
    ids_engine_state_t state;
    uint64_t        packets_inspected;
    uint64_t        alerts_generated;
    uint64_t        anomalies_detected;
    uint32_t        alert_threshold;
    double          anomaly_threshold;
    time_t          start_time;
    uint8_t         initialized;
} ids_engine_t;

/* API */

int ids_engine_init(ids_engine_t *engine);
int ids_signature_add(ids_engine_t *engine, const ids_signature_t *sig);
int ids_signature_delete(ids_engine_t *engine, uint32_t sig_id);
int ids_inspect_packet(ids_engine_t *engine,
                       const uint8_t *payload, size_t pay_len,
                       uint32_t src_ip, uint32_t dst_ip,
                       uint16_t src_port, uint16_t dst_port,
                       uint16_t protocol);
const ids_alert_t *ids_alert_get(const ids_engine_t *engine, size_t index);
size_t ids_alert_count(const ids_engine_t *engine);
void ids_alert_clear(ids_engine_t *engine);
int ids_load_snort_rule(ids_engine_t *engine, const char *rule_text);
double ids_compute_entropy(const uint8_t *data, size_t len);
double ids_welford_update(ids_welford_state_t *state, double value);
double ids_welford_mean(const ids_welford_state_t *state);
double ids_welford_variance(const ids_welford_state_t *state);
int ids_flow_rate_check(ids_engine_t *engine, uint32_t src_ip, double pkt_rate);
int ids_behavioral_baseline_update(ids_engine_t *engine, uint32_t src_ip, double metric);
double ids_behavioral_deviation(const ids_engine_t *engine, uint32_t src_ip, double current);
void ids_get_stats(const ids_engine_t *engine, uint64_t *inspected,
                   uint64_t *alerts, uint64_t *anomalies);
ids_engine_state_t ids_get_state(const ids_engine_t *engine);
int ids_engine_pause(ids_engine_t *engine);
int ids_engine_resume(ids_engine_t *engine);
int ids_signature_enable(ids_engine_t *engine, uint32_t sig_id, uint8_t enable);

#endif /* IDS_ENGINE_H */
