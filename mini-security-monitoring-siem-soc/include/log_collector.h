/**
 * @file log_collector.h
 * @brief Log Collection, Parsing, and Normalization for ICS/OT — L3/L5
 *
 * Implements the log ingestion pipeline for industrial control
 * system log sources. Handles collection, parsing of multiple
 * formats (Syslog, Modbus audit, Windows Event Log, custom ICS),
 * and normalization into the unified SIEM event format.
 *
 * References:
 *   - NIST SP 800-92: Log Management Guide
 *   - RFC 5424: The Syslog Protocol
 *   - IEC 62443-3-3 SR 2.8: Auditable Events
 *
 * Knowledge Mapping:
 *   L3 - Engineering Structures: Log parsing pipeline, ring buffers
 *   L5 - Algorithms: Regex-free log parsing, timestamp normalization
 */

#ifndef LOG_COLLECTOR_H
#define LOG_COLLECTOR_H

#include "siem_defs.h"

/* ──────────────────────────────────────────────────
 * Log Collector Configuration
 * ────────────────────────────────────────────────── */
#define SIEM_MAX_LOG_SOURCES     32
#define SIEM_MAX_COLLECTOR_BUFFER 4096
#define SIEM_MAX_PARSER_RULES    32
#define SIEM_MAX_SYSLOG_FACILITY 24
#define SIEM_MAX_SYSLOG_SEVERITY  8

/* ──────────────────────────────────────────────────
 * Raw Log Format Types (L3)
 * ────────────────────────────────────────────────── */
typedef enum {
    SIEM_FMT_SYSLOG_RFC5424  = 0,
    SIEM_FMT_SYSLOG_RFC3164  = 1,
    SIEM_FMT_WINDOWS_EVT     = 2,
    SIEM_FMT_MODBUS_AUDIT    = 3,
    SIEM_FMT_OPC_UA_AUDIT    = 4,
    SIEM_FMT_PLC_DIAG        = 5,
    SIEM_FMT_DCS_ALARM       = 6,
    SIEM_FMT_FIREWALL_LOG    = 7,
    SIEM_FMT_IDS_ALERT       = 8,
    SIEM_FMT_JSON            = 9,
    SIEM_FMT_CEF             = 10,  /**< Common Event Format */
    SIEM_FMT_LEEF            = 11,  /**< Log Event Extended Format */
    SIEM_FMT_CUSTOM_CSV      = 12,
    SIEM_FMT_CUSTOM_KV       = 13,
    SIEM_FMT_RAW             = 14,
    SIEM_FMT_NUM             = 15
} siem_log_format_t;

const char* siem_log_format_name(siem_log_format_t fmt);

/* ──────────────────────────────────────────────────
 * Log Source Configuration (L3)
 *
 * Each log source in the ICS/OT environment is
 * registered with its type, format, and network
 * location. The collector manages active sources
 * and their connection states.
 * ────────────────────────────────────────────────── */
typedef enum {
    SIEM_CS_DISCONNECTED  = 0,
    SIEM_CS_CONNECTING    = 1,
    SIEM_CS_CONNECTED     = 2,
    SIEM_CS_ERROR         = 3,
    SIEM_CS_RATE_LIMITED  = 4
} siem_connection_state_t;

typedef struct {
    uint32_t          source_id;
    char              name[64];
    siem_source_type_t source_type;
    siem_log_format_t  format;
    uint32_t          zone_id;
    char              address[64];
    uint16_t          port;
    siem_connection_state_t conn_state;
    uint64_t          events_received;
    uint64_t          events_dropped;
    uint64_t          bytes_received;
    time_t            last_event_time;
    time_t            connected_since;
    double            eps_rate;         /**< Events per second (EMA) */
    int               enabled;
} siem_log_source_t;

/** Initialize a log source configuration */
void siem_log_source_init(siem_log_source_t* src);

/* ──────────────────────────────────────────────────
 * Field Mapping Table (L3)
 *
 * Maps source-specific field names to the normalized
 * siem_event_t structure. Each log format has a
 * standard field mapping.
 * ────────────────────────────────────────────────── */
#define SIEM_MAX_FIELD_MAPS  24

typedef struct {
    int field_index;        /**< 0=timestamp, 1=severity, 2=src_ip, etc. */
    const char* src_name;   /**< Field name in source log format */
    const char* description;
} siem_field_map_t;

typedef struct {
    siem_log_format_t format;
    uint32_t          map_count;
    siem_field_map_t  maps[SIEM_MAX_FIELD_MAPS];
} siem_format_map_t;

/* ──────────────────────────────────────────────────
 * Log Collector State (L3)
 *
 * Manages the full log collection subsystem:
 * active sources, parsing mappings, and event buffer.
 * ────────────────────────────────────────────────── */
#define SIEM_COLLECTOR_EVENT_BUFFER 8192

typedef struct {
    siem_log_source_t  sources[SIEM_MAX_LOG_SOURCES];
    uint32_t           source_count;
    siem_format_map_t  format_maps[SIEM_FMT_NUM];
    uint64_t           total_events_ingested;
    uint64_t           total_parse_errors;
    uint64_t           total_bytes_processed;
    double             ingest_rate_ema;   /**< Events/sec exponential moving avg */
    time_t             collector_start_time;
    int                running;
} siem_log_collector_t;

/** Initialize the log collector */
void siem_log_collector_init(siem_log_collector_t* col);

/**
 * @brief Register a new log source with the collector.
 * @return source_id on success, -1 if source table full
 */
int siem_log_collector_register_source(siem_log_collector_t* col,
                                        siem_source_type_t type,
                                        siem_log_format_t fmt,
                                        uint32_t zone,
                                        const char* name,
                                        const char* address,
                                        uint16_t port);

/**
 * @brief Update connection state for a log source.
 */
void siem_log_collector_set_state(siem_log_collector_t* col,
                                   uint32_t source_id,
                                   siem_connection_state_t state);

/**
 * @brief Get the format mapping table for a log format.
 */
const siem_format_map_t* siem_log_collector_get_mapping(siem_log_format_t fmt);

/* ──────────────────────────────────────────────────
 * Log Parsing Functions (L5)
 *
 * Parse raw log strings from various formats into
 * the normalized siem_event_t structure.
 * ────────────────────────────────────────────────── */

/**
 * @brief Parse a raw Syslog RFC 5424 message.
 *
 * Format: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MESSAGE
 * PRI = FACILITY * 8 + SEVERITY
 *
 * @return 0 on success, -1 on parse error
 */
int siem_parse_syslog5424(const char* raw, size_t len,
                           siem_event_t* out);

/**
 * @brief Parse a raw Syslog RFC 3164 (BSD Syslog) message.
 *
 * Format: <PRI>TIMESTAMP HOSTNAME MESSAGE
 *
 * @return 0 on success, -1 on parse error
 */
int siem_parse_syslog3164(const char* raw, size_t len,
                           siem_event_t* out);

/**
 * @brief Parse a Modbus TCP audit log line.
 *
 * Common format from industrial firewalls and IDS:
 *   TIMESTAMP SRC_IP:PORT -> DST_IP:PORT FC=N BYTES=N
 *
 * @return 0 on success, -1 on parse error
 */
int siem_parse_modbus_audit(const char* raw, size_t len,
                             siem_event_t* out);

/**
 * @brief Parse a Windows Event Log XML fragment.
 *
 * Simplified parser for the Event/System and Event/EventData
 * elements from Windows Event Log.
 *
 * @return 0 on success, -1 on parse error
 */
int siem_parse_windows_evt(const char* raw, size_t len,
                            siem_event_t* out);

/**
 * @brief Parse a firewall log line (iptables/cisco-like format).
 *
 * Format: TIMESTAMP ACTION PROTO SRC:PORT -> DST:PORT ...
 *
 * @return 0 on success, -1 on parse error
 */
int siem_parse_firewall_log(const char* raw, size_t len,
                             siem_event_t* out);

/**
 * @brief Parse a JSON-formatted log entry.
 *
 * Supports nested field extraction using simple path notation.
 * Expected top-level keys: timestamp, severity, source, message.
 *
 * @return 0 on success, -1 on parse error
 */
int siem_parse_json(const char* raw, size_t len,
                     siem_event_t* out);

/**
 * @brief Parse IDS/IPS alert log (Snort/Suricata-like).
 *
 * Format: [**] [1:alert_id:N] description [**]
 *         [Classification: ...] [Priority: N]
 *         TIMESTAMP SRC:PORT -> DST:PORT PROTO TTL:N TOS:0xNN ID:N ...
 *
 * @return 0 on success, -1 on parse error
 */
int siem_parse_ids_alert(const char* raw, size_t len,
                          siem_event_t* out);

/**
 * @brief Smart parser that auto-detects log format and parses.
 *
 * Attempts format detection in order of likelihood,
 * then delegates to the appropriate format-specific parser.
 *
 * @param fmt_hint  Format hint from source registration, or SIEM_FMT_RAW to auto-detect
 * @return 0 on success, -1 if no parser succeeded
 */
int siem_parse_auto(const char* raw, size_t len,
                     siem_log_format_t fmt_hint,
                     siem_event_t* out);

/* ──────────────────────────────────────────────────
 * Timestamp Normalization (L5)
 *
 * ICS environments use many timestamp formats.
 * These functions normalize them to UTC time_t.
 * ────────────────────────────────────────────────── */

/**
 * @brief Parse ISO 8601 timestamp to time_t.
 * Format: YYYY-MM-DDTHH:MM:SS[.fffffffff][+/-HH:MM]
 */
time_t siem_parse_iso8601(const char* ts);

/**
 * @brief Parse Unix epoch timestamp (seconds or milliseconds).
 */
time_t siem_parse_epoch(const char* ts);

/**
 * @brief Parse common ICS timestamp format: DD-MMM-YYYY HH:MM:SS.xxx
 */
time_t siem_parse_ics_timestamp(const char* ts);

/* ──────────────────────────────────────────────────
 * Log Aggregation Statistics (L5)
 * ────────────────────────────────────────────────── */

/**
 * @brief Compute events-per-second (EPS) rate using
 * exponential moving average.
 *
 * new_eps = alpha * current_rate + (1-alpha) * old_eps
 * where alpha = 2/(N+1), N = period length
 */
double siem_compute_eps_ema(double old_eps, double current_rate,
                             int period);

/**
 * @brief Estimate total daily ingestion volume in GB.
 *
 * volume_gb = (eps * avg_event_bytes * 86400) / (1024^3)
 */
double siem_estimate_daily_volume(double eps, double avg_event_bytes);

#endif /* LOG_COLLECTOR_H */
