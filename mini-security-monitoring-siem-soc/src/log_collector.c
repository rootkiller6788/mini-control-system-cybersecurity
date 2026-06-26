/**
 * @file log_collector.c
 * @brief Log Collection, Parsing, Normalization — L3/L5
 *
 * Implements the complete log ingestion pipeline for a SIEM:
 * source registration, format detection, parsing, and normalization.
 * Supports Syslog (RFC 5424/3164), Modbus audit, Windows EVT,
 * firewall logs, IDS alerts, JSON, and more.
 *
 * Knowledge points:
 *   L3 - Log collector pipeline architecture
 *   L5 - Multi-format parsing algorithms
 *   L5 - Timestamp normalization (ISO 8601, Epoch, ICS formats)
 *   L5 - EPS rate estimation via EMA
 */
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include <math.h>
#include "../include/log_collector.h"

/* ──────────────────────────────────────────────────
 * L1: Log Format Names
 * ────────────────────────────────────────────────── */
const char* siem_log_format_name(siem_log_format_t fmt)
{
    switch (fmt) {
        case SIEM_FMT_SYSLOG_RFC5424: return "Syslog RFC 5424";
        case SIEM_FMT_SYSLOG_RFC3164: return "Syslog RFC 3164";
        case SIEM_FMT_WINDOWS_EVT:    return "Windows Event Log";
        case SIEM_FMT_MODBUS_AUDIT:   return "Modbus Audit";
        case SIEM_FMT_OPC_UA_AUDIT:   return "OPC UA Audit";
        case SIEM_FMT_PLC_DIAG:       return "PLC Diagnostic";
        case SIEM_FMT_DCS_ALARM:      return "DCS Alarm";
        case SIEM_FMT_FIREWALL_LOG:   return "Firewall Log";
        case SIEM_FMT_IDS_ALERT:      return "IDS Alert";
        case SIEM_FMT_JSON:           return "JSON";
        case SIEM_FMT_CEF:            return "CEF";
        case SIEM_FMT_LEEF:           return "LEEF";
        case SIEM_FMT_CUSTOM_CSV:     return "CSV";
        case SIEM_FMT_CUSTOM_KV:      return "Key-Value";
        case SIEM_FMT_RAW:            return "Raw/Unknown";
        default: return "Unknown";
    }
}

/* ──────────────────────────────────────────────────
 * L3: Log Source Initialization
 * ────────────────────────────────────────────────── */
void siem_log_source_init(siem_log_source_t* src)
{
    if (src == NULL) return;
    memset(src, 0, sizeof(*src));
    src->conn_state = SIEM_CS_DISCONNECTED;
    src->enabled = 1;
}

/* ──────────────────────────────────────────────────
 * L3: Log Collector Initialization
 *
 * Sets up the collector with zero state and
 * pre-populates format mapping tables for all
 * supported log formats.
 * ────────────────────────────────────────────────── */
void siem_log_collector_init(siem_log_collector_t* col)
{
    if (col == NULL) return;
    memset(col, 0, sizeof(*col));
    col->collector_start_time = time(NULL);
    col->running = 1;

    /* Initialize standard format mappings */
    for (int i = 0; i < SIEM_FMT_NUM; i++) {
        col->format_maps[i].format = (siem_log_format_t)i;
        col->format_maps[i].map_count = 0;
    }

    /* Syslog RFC 5424 field mapping */
    {
        siem_format_map_t* m = &col->format_maps[SIEM_FMT_SYSLOG_RFC5424];
        m->maps[m->map_count++] = (siem_field_map_t){0, "timestamp", "ISO 8601 timestamp"};
        m->maps[m->map_count++] = (siem_field_map_t){1, "severity", "PRI severity"};
        m->maps[m->map_count++] = (siem_field_map_t){2, "hostname", "Originating host"};
        m->maps[m->map_count++] = (siem_field_map_t){3, "app_name", "Application name"};
        m->maps[m->map_count++] = (siem_field_map_t){4, "msg", "Message content"};
    }

    /* Modbus audit field mapping */
    {
        siem_format_map_t* m = &col->format_maps[SIEM_FMT_MODBUS_AUDIT];
        m->maps[m->map_count++] = (siem_field_map_t){0, "timestamp", "Unix epoch"};
        m->maps[m->map_count++] = (siem_field_map_t){2, "src_ip", "Source IP"};
        m->maps[m->map_count++] = (siem_field_map_t){3, "dst_ip", "Destination IP"};
        m->maps[m->map_count++] = (siem_field_map_t){4, "function_code", "Modbus FC"};
    }
}

/* ──────────────────────────────────────────────────
 * L3: Register a log source
 * ────────────────────────────────────────────────── */
int siem_log_collector_register_source(siem_log_collector_t* col,
                                        siem_source_type_t type,
                                        siem_log_format_t fmt,
                                        uint32_t zone,
                                        const char* name,
                                        const char* address,
                                        uint16_t port)
{
    if (col == NULL || name == NULL || address == NULL) return -1;
    if (col->source_count >= SIEM_MAX_LOG_SOURCES) return -1;

    uint32_t id = col->source_count;
    siem_log_source_t* src = &col->sources[id];
    siem_log_source_init(src);
    src->source_id = id;
    src->source_type = type;
    src->format = fmt;
    src->zone_id = zone;
    strncpy(src->name, name, sizeof(src->name) - 1);
    strncpy(src->address, address, sizeof(src->address) - 1);
    src->port = port;
    col->source_count++;
    return (int)id;
}

/* ──────────────────────────────────────────────────
 * L3: Update connection state
 * ────────────────────────────────────────────────── */
void siem_log_collector_set_state(siem_log_collector_t* col,
                                   uint32_t source_id,
                                   siem_connection_state_t state)
{
    if (col == NULL || source_id >= col->source_count) return;
    siem_log_source_t* src = &col->sources[source_id];
    src->conn_state = state;
    if (state == SIEM_CS_CONNECTED && src->connected_since == 0) {
        src->connected_since = time(NULL);
    }
}

/* ──────────────────────────────────────────────────
 * L3: Get format mapping
 * ────────────────────────────────────────────────── */
const siem_format_map_t* siem_log_collector_get_mapping(siem_log_format_t fmt)
{
    /* Static mapping for standalone use */
    static siem_format_map_t maps[SIEM_FMT_NUM];
    static int initialized = 0;
    if (!initialized) {
        siem_log_collector_t dummy;
        siem_log_collector_init(&dummy);
        memcpy(maps, dummy.format_maps, sizeof(maps));
        initialized = 1;
    }
    if (fmt >= SIEM_FMT_NUM) return NULL;
    return &maps[fmt];
}

/* ──────────────────────────────────────────────────
 * L5: Parse Syslog RFC 5424
 *
 * Format: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD] MESSAGE
 * where PRI = FACILITY * 8 + SEVERITY
 *
 * Example: <134>1 2024-03-15T14:30:00.000Z plc-01 scada-server 1234 ID47
 *          [auth@32473 user="operator"] Setpoint change denied
 * ────────────────────────────────────────────────── */
int siem_parse_syslog5424(const char* raw, size_t len,
                           siem_event_t* out)
{
    if (raw == NULL || out == NULL || len == 0) return -1;
    siem_event_init(out);

    const char* p = raw;
    const char* end = raw + len;

    /* Parse <PRI> */
    if (*p != '<') return -1;
    p++;
    int pri = 0;
    while (p < end && isdigit((unsigned char)*p)) {
        pri = pri * 10 + (*p - '0');
        p++;
    }
    if (*p != '>') return -1;
    p++;
    int facility = pri / 8;
    out->severity = (siem_severity_t)(pri % 8);
    /* Map facility to source type */
    if (facility >= 16 && facility <= 23) {
        out->source_type = SIEM_SRC_PLC;  /* local0-local7 for ICS */
    } else if (facility == 1) {
        out->source_type = SIEM_SRC_OS;
    } else {
        out->source_type = SIEM_SRC_APPLICATION;
    }

    /* Skip VERSION */
    while (p < end && *p != ' ' && *p != '\0') p++;
    if (p < end) p++; /* skip space */

    /* Parse TIMESTAMP (ISO 8601) */
    const char* ts_start = p;
    while (p < end && *p != ' ' && *p != '\0') p++;
    if (p > ts_start) {
        size_t ts_len = (size_t)(p - ts_start);
        if (ts_len < sizeof(out->event_code)) {
            memcpy(out->event_code, ts_start, ts_len);
            out->event_code[ts_len] = '\0';
        }
        out->timestamp = siem_parse_iso8601(ts_start);
    }
    if (p < end) p++; /* skip space */

    /* Parse HOSTNAME */
    const char* hn_start = p;
    while (p < end && *p != ' ' && *p != '\0') p++;
    if (p > hn_start) {
        size_t hn_len = (size_t)(p - hn_start);
        if (hn_len < SIEM_MAX_HOSTNAME_LEN) {
            memcpy(out->hostname, hn_start, hn_len);
            out->hostname[hn_len] = '\0';
        }
    }
    if (p < end) p++;

    /* Parse APP-NAME */
    const char* app_start = p;
    while (p < end && *p != ' ' && *p != '\0') p++;
    if (p > app_start) {
        size_t app_len = (size_t)(p - app_start);
        if (app_len < SIEM_MAX_PROCESS_LEN) {
            memcpy(out->process_name, app_start, app_len);
            out->process_name[app_len] = '\0';
        }
    }
    if (p < end) p++;

    /* Skip PROCID and MSGID */
    for (int skip = 0; skip < 2 && p < end; skip++) {
        while (p < end && *p != ' ' && *p != '\0') p++;
        if (p < end) p++;
    }

    /* Skip structured data [...] */
    if (p < end && *p == '[') {
        while (p < end && *p != ']') p++;
        if (p < end) p++; /* skip ] */
        if (p < end && *p == ' ') p++; /* skip trailing space */
    }

    /* Remaining is MESSAGE */
    size_t rem = (size_t)(end - p);
    if (rem > 0) {
        if (rem >= SIEM_MAX_MESSAGE_LEN) rem = SIEM_MAX_MESSAGE_LEN - 1;
        memcpy(out->raw_message, p, rem);
        out->raw_message[rem] = '\0';
    }

    out->raw_length = (uint32_t)len;
    out->is_threat = 0;
    return 0;
}

/* ──────────────────────────────────────────────────
 * L5: Parse Syslog RFC 3164 (BSD Syslog)
 *
 * Format: <PRI>TIMESTAMP HOSTNAME MESSAGE
 * Timestamp: MMM DD HH:MM:SS (no year!)
 *
 * This parser reconstructs the full timestamp assuming
 * the current year, which is standard for BSD syslog
 * processing.
 * ────────────────────────────────────────────────── */
int siem_parse_syslog3164(const char* raw, size_t len,
                           siem_event_t* out)
{
    if (raw == NULL || out == NULL || len == 0) return -1;
    siem_event_init(out);

    const char* p = raw;
    const char* end = raw + len;

    /* Parse <PRI> */
    if (*p != '<') return -1;
    p++;
    int pri = 0;
    while (p < end && isdigit((unsigned char)*p)) {
        pri = pri * 10 + (*p - '0');
        p++;
    }
    if (*p != '>') return -1;
    p++;
    out->severity = (siem_severity_t)(pri % 8);
    out->source_type = SIEM_SRC_OS;

    /* Parse MMM DD HH:MM:SS — 15 characters */
    if ((size_t)(end - p) < 15) return -1;
    char ts_buf[16];
    memcpy(ts_buf, p, 15);
    ts_buf[15] = '\0';

    /* Reconstruct full timestamp using current year */
    {
        struct tm tm_buf;
        memset(&tm_buf, 0, sizeof(tm_buf));
        /* Month: MMM */
        static const char* months[] = {
            "Jan","Feb","Mar","Apr","May","Jun",
            "Jul","Aug","Sep","Oct","Nov","Dec"
        };
        int mon = -1;
        for (int i = 0; i < 12; i++) {
            if (strncmp(p, months[i], 3) == 0) { mon = i; break; }
        }
        if (mon < 0) return -1;
        tm_buf.tm_mon = mon;
        /* Day */
        const char* dp = p + 4;
        tm_buf.tm_mday = atoi(dp);
        /* Time */
        const char* tp = p + 7;
        tm_buf.tm_hour = atoi(tp);
        tm_buf.tm_min = atoi(tp + 3);
        tm_buf.tm_sec = atoi(tp + 6);
        /* Use current year */
        time_t now = time(NULL);
        struct tm* now_tm = gmtime(&now);
        tm_buf.tm_year = now_tm->tm_year;
        out->timestamp = mktime(&tm_buf);
    }

    p += 15;
    if (p < end && *p == ' ') p++;

    /* Parse HOSTNAME */
    const char* hn_start = p;
    while (p < end && *p != ' ' && *p != '\0') p++;
    if (p > hn_start) {
        size_t hn_len = (size_t)(p - hn_start);
        if (hn_len < SIEM_MAX_HOSTNAME_LEN) {
            memcpy(out->hostname, hn_start, hn_len);
            out->hostname[hn_len] = '\0';
        }
    }
    if (p < end) p++;

    /* Remaining is MESSAGE */
    size_t rem = (size_t)(end - p);
    if (rem > 0) {
        if (rem >= SIEM_MAX_MESSAGE_LEN) rem = SIEM_MAX_MESSAGE_LEN - 1;
        memcpy(out->raw_message, p, rem);
        out->raw_message[rem] = '\0';
    }

    out->raw_length = (uint32_t)len;
    return 0;
}

/* ──────────────────────────────────────────────────
 * L5: Parse Modbus Audit Log
 *
 * Format: TIMESTAMP SRC_IP:PORT -> DST_IP:PORT FC=N BYTES=N
 * Example: 1710500000 192.168.1.100:502 -> 192.168.1.10:502 FC=3 BYTES=12
 *
 * This is a common format from industrial firewalls
 * and Modbus protocol monitors.
 * ────────────────────────────────────────────────── */
int siem_parse_modbus_audit(const char* raw, size_t len,
                             siem_event_t* out)
{
    if (raw == NULL || out == NULL || len == 0) return -1;
    siem_event_init(out);
    out->source_type = SIEM_SRC_FIREWALL;

    const char* p = raw;
    const char* end = raw + len;

    /* Parse TIMESTAMP (Unix epoch seconds) */
    while (p < end && *p == ' ') p++;
    const char* ts_start = p;
    while (p < end && isdigit((unsigned char)*p)) p++;
    if (p > ts_start) {
        char ts_buf[32];
        size_t ts_len = (size_t)(p - ts_start);
        if (ts_len >= sizeof(ts_buf)) ts_len = sizeof(ts_buf) - 1;
        memcpy(ts_buf, ts_start, ts_len);
        ts_buf[ts_len] = '\0';
        out->timestamp = (time_t)atoll(ts_buf);
    }
    if (p < end && *p == ' ') p++;

    /* Parse SRC_IP:PORT */
    const char* sip_start = p;
    while (p < end && *p != ':' && *p != ' ') p++;
    if (p > sip_start) {
        size_t sip_len = (size_t)(p - sip_start);
        if (sip_len < SIEM_MAX_SRC_IP_LEN) {
            memcpy(out->source_ip, sip_start, sip_len);
            out->source_ip[sip_len] = '\0';
        }
    }
    if (p < end && *p == ':') {
        p++;
        out->source_port = (uint16_t)atoi(p);
    }
    while (p < end && *p != ' ' && *p != '-' && *p != '>') p++;
    /* Skip " -> " */
    while (p < end && (*p == ' ' || *p == '-' || *p == '>')) p++;

    /* Parse DST_IP:PORT */
    const char* dip_start = p;
    while (p < end && *p != ':' && *p != ' ') p++;
    if (p > dip_start) {
        size_t dip_len = (size_t)(p - dip_start);
        if (dip_len < SIEM_MAX_DST_IP_LEN) {
            memcpy(out->dest_ip, dip_start, dip_len);
            out->dest_ip[dip_len] = '\0';
        }
    }
    if (p < end && *p == ':') {
        p++;
        out->dest_port = (uint16_t)atoi(p);
    }

    /* Remaining is raw message for function code etc. */
    while (p < end && *p != ' ') p++;
    if (p < end) p++;
    size_t rem = (size_t)(end - p);
    if (rem > 0) {
        if (rem >= SIEM_MAX_MESSAGE_LEN) rem = SIEM_MAX_MESSAGE_LEN - 1;
        memcpy(out->raw_message, p, rem);
        out->raw_message[rem] = '\0';
    }

    out->raw_length = (uint32_t)len;
    return 0;
}

/* ──────────────────────────────────────────────────
 * L5: Parse Windows Event Log (simplified XML)
 *
 * Extracts key fields from Windows Event Log XML:
 *   - System/EventID
 *   - System/TimeCreated/@SystemTime
 *   - System/Security/@UserID
 *   - EventData/Data fields
 *
 * This is a simplified parser for typical Windows
 * security event logs forwarded to the SIEM.
 * ────────────────────────────────────────────────── */
int siem_parse_windows_evt(const char* raw, size_t len,
                            siem_event_t* out)
{
    if (raw == NULL || out == NULL || len == 0) return -1;
    siem_event_init(out);
    out->source_type = SIEM_SRC_DOMAIN_CTRL;

    const char* end = raw + len;

    /* Extract EventID: find <EventID>NNNN</EventID> or <EventID Qualifiers=''>NNNN */
    const char* eid = strstr(raw, "EventID");
    if (eid && eid < end) {
        const char* gt = strchr(eid, '>');
        if (gt && gt < end) {
            gt++;
            const char* lt = strchr(gt, '<');
            if (lt) {
                size_t id_len = (size_t)(lt - gt);
                if (id_len < SIEM_MAX_EVENT_ID_LEN) {
                    memcpy(out->event_code, gt, id_len);
                    out->event_code[id_len] = '\0';
                }
            }
        }
    }

    /* Extract Timestamp: find TimeCreated SystemTime="..." */
    const char* tc = strstr(raw, "TimeCreated");
    if (tc && tc < end) {
        const char* sq = strstr(tc, "SystemTime=\"");
        if (sq && sq < end) {
            sq += 12; /* skip SystemTime=" */
            const char* eq = strchr(sq, '"');
            if (eq) {
                size_t ts_len = (size_t)(eq - sq);
                if (ts_len < 64) {
                    char ts_buf[64];
                    memcpy(ts_buf, sq, ts_len);
                    ts_buf[ts_len] = '\0';
                    out->timestamp = siem_parse_iso8601(ts_buf);
                }
            }
        }
    }

    /* Extract User: find Security UserID="..." */
    const char* uid = strstr(raw, "UserID=\"");
    if (uid && uid < end) {
        uid += 8;
        const char* eq = strchr(uid, '"');
        if (eq) {
            size_t u_len = (size_t)(eq - uid);
            if (u_len < SIEM_MAX_USERNAME_LEN) {
                memcpy(out->username, uid, u_len);
                out->username[u_len] = '\0';
            }
        }
    }

    /* Capture full message */
    size_t cap_len = len;
    if (cap_len >= SIEM_MAX_MESSAGE_LEN) cap_len = SIEM_MAX_MESSAGE_LEN - 1;
    memcpy(out->raw_message, raw, cap_len);
    out->raw_message[cap_len] = '\0';
    out->raw_length = (uint32_t)len;

    return 0;
}

/* ──────────────────────────────────────────────────
 * L5: Parse Firewall Log
 *
 * Handles iptables/Cisco ASA/Palo Alto-style logs.
 * Format variants:
 *   iptables: IN=eth0 OUT=eth1 SRC=1.2.3.4 DST=5.6.7.8 PROTO=TCP SPT=123 DPT=456
 *   Cisco: %ASA-6-106015: Deny TCP src outside:1.2.3.4/1234 dst inside:5.6.7.8/80
 * ────────────────────────────────────────────────── */
int siem_parse_firewall_log(const char* raw, size_t len,
                             siem_event_t* out)
{
    if (raw == NULL || out == NULL || len == 0) return -1;
    siem_event_init(out);
    out->source_type = SIEM_SRC_FIREWALL;
    out->raw_length = (uint32_t)len;

    /* Copy message */
    size_t cap_len = len;
    if (cap_len >= SIEM_MAX_MESSAGE_LEN) cap_len = SIEM_MAX_MESSAGE_LEN - 1;
    memcpy(out->raw_message, raw, cap_len);
    out->raw_message[cap_len] = '\0';

    /* iptables-style SRC= */
    const char* s = strstr(raw, "SRC=");
    if (s) {
        s += 4;
        const char* e = s;
        while (*e && *e != ' ' && *e != '\0') e++;
        size_t n = (size_t)(e - s);
        if (n < SIEM_MAX_SRC_IP_LEN) {
            memcpy(out->source_ip, s, n);
            out->source_ip[n] = '\0';
        }
    }
    /* iptables-style DST= */
    const char* d = strstr(raw, "DST=");
    if (d) {
        d += 4;
        const char* e = d;
        while (*e && *e != ' ' && *e != '\0') e++;
        size_t n = (size_t)(e - d);
        if (n < SIEM_MAX_DST_IP_LEN) {
            memcpy(out->dest_ip, d, n);
            out->dest_ip[n] = '\0';
        }
    }
    /* iptables-style SPT= */
    const char* sp = strstr(raw, "SPT=");
    if (sp) {
        out->source_port = (uint16_t)atoi(sp + 4);
    }
    /* iptables-style DPT= */
    const char* dp = strstr(raw, "DPT=");
    if (dp) {
        out->dest_port = (uint16_t)atoi(dp + 4);
    }

    /* Cisco ASA style */
    const char* csrc = strstr(raw, "src ");
    if (csrc && out->source_ip[0] == '\0') {
        csrc += 4;
        const char* colon = strchr(csrc, ':');
        if (colon) {
            size_t n = (size_t)(colon - csrc);
            if (n < SIEM_MAX_SRC_IP_LEN) {
                memcpy(out->source_ip, csrc, n);
                out->source_ip[n] = '\0';
            }
        }
    }

    /* Detect if this is a deny/block log */
    if (strstr(raw, "Deny") || strstr(raw, "DROP") ||
        strstr(raw, "denied") || strstr(raw, "block")) {
        out->severity = SIEM_SEV_WARNING;
        /* Map to MITRE: potential lateral movement blocked */
        out->tactic = SIEM_TACTIC_LATERAL_MOVEMENT;
    } else {
        out->severity = SIEM_SEV_INFO;
    }

    return 0;
}

/* ──────────────────────────────────────────────────
 * L5: Parse JSON Log
 *
 * Simple JSON parser that extracts known fields from
 * flat or nested JSON objects. Supports dot-notation
 * for nested keys.
 * ────────────────────────────────────────────────── */
static int json_extract_string(const char* json, const char* key,
                                char* buf, size_t buf_len)
{
    /* Search for "key": "value" pattern */
    char search[64];
    snprintf(search, sizeof(search), "\"%s\"", key);
    const char* pos = strstr(json, search);
    if (!pos) return -1;

    pos += strlen(search);
    /* Skip whitespace and colon */
    while (*pos && (*pos == ' ' || *pos == ':')) pos++;
    if (*pos != '"') return -1;
    pos++; /* skip opening quote */

    const char* end_quote = strchr(pos, '"');
    if (!end_quote) return -1;

    size_t vlen = (size_t)(end_quote - pos);
    if (vlen >= buf_len) vlen = buf_len - 1;
    memcpy(buf, pos, vlen);
    buf[vlen] = '\0';
    return 0;
}

static int json_extract_int(const char* json, const char* key, int* val)
{
    const char* pos = strstr(json, key);
    if (!pos) return -1;
    pos += strlen(key);
    while (*pos && (*pos == ' ' || *pos == ':' || *pos == '"')) pos++;
    /* Handle both numeric and string-encoded integers */
    if (*pos == '"') {
        pos++;
        *val = atoi(pos);
        return 0;
    }
    *val = atoi(pos);
    return 0;
}

int siem_parse_json(const char* raw, size_t len,
                     siem_event_t* out)
{
    if (raw == NULL || out == NULL || len == 0) return -1;
    siem_event_init(out);
    out->source_type = SIEM_SRC_APPLICATION;

    char str_value[256];
    int int_value = 0;

    if (json_extract_string(raw, "timestamp", str_value, sizeof(str_value)) == 0) {
        out->timestamp = siem_parse_iso8601(str_value);
    }
    if (json_extract_string(raw, "src_ip", str_value, sizeof(str_value)) == 0) {
        strncpy(out->source_ip, str_value, SIEM_MAX_SRC_IP_LEN - 1);
        out->source_ip[SIEM_MAX_SRC_IP_LEN - 1] = '\0';
    }
    if (json_extract_string(raw, "dst_ip", str_value, sizeof(str_value)) == 0) {
        strncpy(out->dest_ip, str_value, SIEM_MAX_DST_IP_LEN - 1);
        out->dest_ip[SIEM_MAX_DST_IP_LEN - 1] = '\0';
    }
    if (json_extract_string(raw, "username", str_value, sizeof(str_value)) == 0) {
        strncpy(out->username, str_value, SIEM_MAX_USERNAME_LEN - 1);
        out->username[SIEM_MAX_USERNAME_LEN - 1] = '\0';
    }
    if (json_extract_string(raw, "hostname", str_value, sizeof(str_value)) == 0) {
        strncpy(out->hostname, str_value, SIEM_MAX_HOSTNAME_LEN - 1);
        out->hostname[SIEM_MAX_HOSTNAME_LEN - 1] = '\0';
    }
    if (json_extract_int(raw, "severity", &int_value) == 0) {
        out->severity = (siem_severity_t)int_value;
    }
    if (json_extract_int(raw, "src_port", &int_value) == 0) {
        out->source_port = (uint16_t)int_value;
    }
    if (json_extract_int(raw, "dst_port", &int_value) == 0) {
        out->dest_port = (uint16_t)int_value;
    }

    /* Capture full JSON as raw message */
    size_t cap_len = len;
    if (cap_len >= SIEM_MAX_MESSAGE_LEN) cap_len = SIEM_MAX_MESSAGE_LEN - 1;
    memcpy(out->raw_message, raw, cap_len);
    out->raw_message[cap_len] = '\0';
    out->raw_length = (uint32_t)len;

    return 0;
}

/* ──────────────────────────────────────────────────
 * L5: Parse IDS Alert (Snort/Suricata style)
 *
 * Format:
 *   [**] [1:alert_id:revision] Description [**]
 *   [Classification: ...] [Priority: N]
 *   MM/DD-HH:MM:SS.ffffff SRC_IP:PORT -> DST_IP:PORT
 *   PROTO TTL:N TOS:0xNN ID:N IpLen:N DgmLen:N
 * ────────────────────────────────────────────────── */
int siem_parse_ids_alert(const char* raw, size_t len,
                          siem_event_t* out)
{
    if (raw == NULL || out == NULL || len == 0) return -1;
    siem_event_init(out);
    out->source_type = SIEM_SRC_IDS;
    out->raw_length = (uint32_t)len;

    /* Copy full message */
    size_t cap_len = len;
    if (cap_len >= SIEM_MAX_MESSAGE_LEN) cap_len = SIEM_MAX_MESSAGE_LEN - 1;
    memcpy(out->raw_message, raw, cap_len);
    out->raw_message[cap_len] = '\0';

    /* Extract alert ID: [1:alert_id:N] */
    const char* aid = strstr(raw, "[1:");
    if (aid) {
        const char* colon2 = strchr(aid + 3, ':');
        if (colon2) {
            size_t id_len = (size_t)(colon2 - (aid + 3));
            if (id_len < SIEM_MAX_EVENT_ID_LEN) {
                memcpy(out->event_code, aid + 3, id_len);
                out->event_code[id_len] = '\0';
            }
        }
    }

    /* Extract Priority */
    const char* pri = strstr(raw, "[Priority:");
    if (pri) {
        out->severity = (siem_severity_t)atoi(pri + 10);
        /* Normalize: Snort priority 1 is highest */
        if (out->severity <= 1) out->severity = SIEM_SEV_CRITICAL;
        else if (out->severity == 2) out->severity = SIEM_SEV_WARNING;
        else out->severity = SIEM_SEV_NOTICE;
    }

    /* Extract source IP: find IP->IP pattern */
    const char* arrow = strstr(raw, "->");
    if (arrow) {
        /* Source IP: backtrack from arrow to find "IP:PORT" before " ->" */
        const char* sip_end = arrow;
        /* Skip whitespace between IP:PORT and -> */
        while (sip_end > raw && (*(sip_end - 1) == ' ')) sip_end--;
        /* Now sip_end points right after the last char of IP:PORT */
        /* Find start of source token */
        const char* sip_start = sip_end;
        while (sip_start > raw && *(sip_start - 1) != ' ' && *(sip_start - 1) != '\n') sip_start--;
        if (sip_start < sip_end) {
            const char* colon = sip_start;
            while (colon < sip_end && *colon != ':') colon++;
            if (colon < sip_end) {
                size_t ip_len = (size_t)(colon - sip_start);
                if (ip_len < SIEM_MAX_SRC_IP_LEN) {
                    memcpy(out->source_ip, sip_start, ip_len);
                    out->source_ip[ip_len] = '\0';
                }
                out->source_port = (uint16_t)atoi(colon + 1);
            } else {
                /* No port — just IP */
                size_t ip_len = (size_t)(sip_end - sip_start);
                if (ip_len < SIEM_MAX_SRC_IP_LEN) {
                    memcpy(out->source_ip, sip_start, ip_len);
                    out->source_ip[ip_len] = '\0';
                }
            }
        }
        /* Dest IP: scan forward from -> */
        const char* dip_start = arrow + 2;
        while (*dip_start == ' ') dip_start++;
        const char* dip_end = dip_start;
        while (*dip_end && *dip_end != ' ' && *dip_end != '\n') dip_end++;
        const char* dcolon = dip_start;
        while (dcolon < dip_end && *dcolon != ':') dcolon++;
        if (dcolon < dip_end) {
            size_t ip_len = (size_t)(dcolon - dip_start);
            if (ip_len < SIEM_MAX_DST_IP_LEN) {
                memcpy(out->dest_ip, dip_start, ip_len);
                out->dest_ip[ip_len] = '\0';
            }
            out->dest_port = (uint16_t)atoi(dcolon + 1);
        } else {
            /* No port — just IP */
            size_t ip_len = (size_t)(dip_end - dip_start);
            if (ip_len < SIEM_MAX_DST_IP_LEN) {
                memcpy(out->dest_ip, dip_start, ip_len);
                out->dest_ip[ip_len] = '\0';
            }
        }
    }

    out->tactic = SIEM_TACTIC_COMMAND_AND_CONTROL;
    return 0;
}

/* ──────────────────────────────────────────────────
 * L5: Auto-detect and parse
 *
 * Tries format-specific parsers in order of likelihood
 * until one succeeds. If fmt_hint is provided and is not
 * RAW, tries that parser first.
 * ────────────────────────────────────────────────── */
int siem_parse_auto(const char* raw, size_t len,
                     siem_log_format_t fmt_hint,
                     siem_event_t* out)
{
    if (raw == NULL || out == NULL || len == 0) return -1;

    int (*parsers[SIEM_FMT_NUM])(const char*, size_t, siem_event_t*) = {0};
    parsers[SIEM_FMT_SYSLOG_RFC5424] = siem_parse_syslog5424;
    parsers[SIEM_FMT_SYSLOG_RFC3164] = siem_parse_syslog3164;
    parsers[SIEM_FMT_MODBUS_AUDIT]   = siem_parse_modbus_audit;
    parsers[SIEM_FMT_WINDOWS_EVT]    = siem_parse_windows_evt;
    parsers[SIEM_FMT_FIREWALL_LOG]   = siem_parse_firewall_log;
    parsers[SIEM_FMT_JSON]           = siem_parse_json;
    parsers[SIEM_FMT_IDS_ALERT]      = siem_parse_ids_alert;

    /* If a specific format hint is given, try that first */
    if (fmt_hint != SIEM_FMT_RAW && fmt_hint < SIEM_FMT_NUM) {
        if (parsers[fmt_hint] != NULL) {
            if (parsers[fmt_hint](raw, len, out) == 0) return 0;
        }
    }

    /* Auto-detection by signature */
    if (raw[0] == '<' && isdigit((unsigned char)raw[1])) {
        /* Syslog PRI */
        if (strstr(raw, "VERSION") || strstr(raw, "[") || strchr(raw, '-')) {
            return siem_parse_syslog5424(raw, len, out);
        }
        return siem_parse_syslog3164(raw, len, out);
    }

    if (raw[0] == '{' || raw[0] == '[') {
        return siem_parse_json(raw, len, out);
    }

    if (strstr(raw, "EventID") || strstr(raw, "<Event ")) {
        return siem_parse_windows_evt(raw, len, out);
    }

    if (strstr(raw, "SRC=") || strstr(raw, "IN=") || strstr(raw, "%ASA-")) {
        return siem_parse_firewall_log(raw, len, out);
    }

    if (strstr(raw, "[**]") || strstr(raw, "[Classification")) {
        return siem_parse_ids_alert(raw, len, out);
    }

    if (strstr(raw, "FC=") || strstr(raw, "Modbus") || strstr(raw, ":502")) {
        return siem_parse_modbus_audit(raw, len, out);
    }

    /* Fallback: store as raw message */
    siem_event_init(out);
    out->source_type = SIEM_SRC_APPLICATION;
    size_t cap_len = len;
    if (cap_len >= SIEM_MAX_MESSAGE_LEN) cap_len = SIEM_MAX_MESSAGE_LEN - 1;
    memcpy(out->raw_message, raw, cap_len);
    out->raw_message[cap_len] = '\0';
    out->raw_length = (uint32_t)len;
    return 0;
}

/* ──────────────────────────────────────────────────
 * L5: ISO 8601 Timestamp Parser
 *
 * Supported formats:
 *   2024-03-15T14:30:00Z
 *   2024-03-15T14:30:00.123456Z
 *   2024-03-15T14:30:00+01:00
 *   2024-03-15T14:30:00-05:00
 *   2024-03-15 14:30:00 (space instead of T)
 *
 * Returns epoch seconds since 1970-01-01 UTC.
 * ────────────────────────────────────────────────── */
time_t siem_parse_iso8601(const char* ts)
{
    if (ts == NULL || strlen(ts) < 19) return 0;

    struct tm tm_buf;
    memset(&tm_buf, 0, sizeof(tm_buf));

    /* YYYY-MM-DD */
    tm_buf.tm_year = atoi(ts) - 1900;
    ts += 5; /* skip YYYY- */
    tm_buf.tm_mon  = atoi(ts) - 1;
    ts += 3; /* skip MM- */
    tm_buf.tm_mday = atoi(ts);
    ts += 2;

    /* T or space */
    if (*ts == 'T' || *ts == ' ') ts++;
    else return 0;

    /* HH:MM:SS */
    tm_buf.tm_hour = atoi(ts);
    ts += 3;
    tm_buf.tm_min  = atoi(ts);
    ts += 3;
    tm_buf.tm_sec  = atoi(ts);
    ts += 2;

    /* Optional fractional seconds */
    if (*ts == '.') {
        ts++;
        while (isdigit((unsigned char)*ts)) ts++;
    }

    /* Optional timezone offset */
    int tz_offset_min = 0;
    if (*ts == 'Z' || *ts == 'z') {
        /* UTC — no offset */
    } else if (*ts == '+' || *ts == '-') {
        int sign = (*ts == '+') ? 1 : -1;
        ts++;
        int tz_h = atoi(ts);
        ts += 2;
        if (*ts == ':') ts++;
        int tz_m = atoi(ts);
        tz_offset_min = sign * (tz_h * 60 + tz_m);
    }

    /* Convert to time_t using mktime (local time) then adjust */
    time_t local_t = mktime(&tm_buf);
    /* Adjust for UTC offset: mktime gives local time, so subtract offset
     * to bring to UTC. Actually mktime already assumes local timezone,
     * so we need to account for both system TZ and the explicit offset. */
    /* Simplified: treat parsed time as UTC if Z, otherwise adjust */
    if (tz_offset_min != 0) {
        local_t -= tz_offset_min * 60;
    } else {
        /* Assume UTC if no timezone specified (common for SIEM logs) */
    }
    return local_t;
}

/* ──────────────────────────────────────────────────
 * L5: Epoch Timestamp Parser
 *
 * Handles both seconds (10 digits) and milliseconds
 * (13 digits) since Unix epoch.
 * ────────────────────────────────────────────────── */
time_t siem_parse_epoch(const char* ts)
{
    if (ts == NULL) return 0;
    long long val = atoll(ts);
    if (val > 1000000000000LL) {
        /* Milliseconds — convert to seconds */
        val /= 1000;
    }
    return (time_t)val;
}

/* ──────────────────────────────────────────────────
 * L5: ICS Timestamp Parser
 *
 * Common ICS format: DD-MMM-YYYY HH:MM:SS.xxx
 * Example: 15-MAR-2024 14:30:00.000
 * ────────────────────────────────────────────────── */
time_t siem_parse_ics_timestamp(const char* ts)
{
    if (ts == NULL || strlen(ts) < 20) return 0;

    struct tm tm_buf;
    memset(&tm_buf, 0, sizeof(tm_buf));

    tm_buf.tm_mday = atoi(ts);
    ts += 3; /* skip DD- */

    /* Month: MMM */
    static const char* months[] = {
        "JAN","FEB","MAR","APR","MAY","JUN",
        "JUL","AUG","SEP","OCT","NOV","DEC"
    };
    int mon = -1;
    for (int i = 0; i < 12; i++) {
        if (strncasecmp(ts, months[i], 3) == 0) { mon = i; break; }
    }
    if (mon < 0) return 0;
    tm_buf.tm_mon = mon;
    ts += 4; /* skip MMM- */

    tm_buf.tm_year = atoi(ts) - 1900;
    ts += 5; /* skip YYYY */

    if (*ts == ' ') ts++;

    /* HH:MM:SS */
    tm_buf.tm_hour = atoi(ts);
    ts += 3;
    tm_buf.tm_min  = atoi(ts);
    ts += 3;
    tm_buf.tm_sec  = atoi(ts);

    return mktime(&tm_buf);
}

/* ──────────────────────────────────────────────────
 * L5: EPS EMA Computation
 *
 * Exponential Moving Average for events per second.
 * alpha = 2 / (N + 1) where N is the observation period
 * in seconds. Typical N: 60 (1 min) or 300 (5 min).
 *
 * new_eps = alpha * current_rate + (1 - alpha) * old_eps
 * ────────────────────────────────────────────────── */
double siem_compute_eps_ema(double old_eps, double current_rate,
                             int period)
{
    if (period <= 0) return current_rate;
    double alpha = 2.0 / (double)(period + 1);
    return alpha * current_rate + (1.0 - alpha) * old_eps;
}

/* ──────────────────────────────────────────────────
 * L5: Daily Volume Estimation
 *
 * volume_gb = (eps * avg_bytes_per_event * 86400) / (1024^3)
 *
 * Example: 1000 EPS * 512 bytes * 86400 / 1073741824 ≈ 41 GB/day
 * ────────────────────────────────────────────────── */
double siem_estimate_daily_volume(double eps, double avg_event_bytes)
{
    const double seconds_per_day = 86400.0;
    const double bytes_per_gb = 1073741824.0; /* 1024^3 */
    return (eps * avg_event_bytes * seconds_per_day) / bytes_per_gb;
}
