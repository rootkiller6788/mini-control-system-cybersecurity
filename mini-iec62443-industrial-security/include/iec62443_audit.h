/**
 * @file iec62443_audit.h
 * @brief IEC 62443 Security Audit & Event Logging — L3/L6
 *
 * Implements security event logging per IEC 62443-3-3 SR 2.8
 * (Auditable Events) and SR 6.1 (Audit Log Accessibility).
 *
 * Knowledge Mapping:
 *   L3 - Engineering Structures: Syslog format, structured log records
 *   L4 - Engineering Laws: IEC 62443-3-3 audit requirements
 *   L6 - Canonical Problems: Audit trail integrity verification
 */

#ifndef IEC62443_AUDIT_H
#define IEC62443_AUDIT_H

#include <stdint.h>
#include <time.h>
#include <stddef.h>

#define IEC62443_AUDIT_MAX_EVENTS 2048
#define IEC62443_AUDIT_EVENT_DESC_LEN 256
#define IEC62443_AUDIT_HASH_SIZE 32

/** Audit event severity per IEC 62443 */
typedef enum {
    IEC62443_AUDIT_DEBUG    = 0,
    IEC62443_AUDIT_INFO     = 1,
    IEC62443_AUDIT_WARNING  = 2,
    IEC62443_AUDIT_ERROR    = 3,
    IEC62443_AUDIT_CRITICAL = 4,
    IEC62443_AUDIT_EMERGENCY = 5
} iec62443_audit_severity_t;

/** Audit event categories from IEC 62443-3-3 */
typedef enum {
    IEC62443_AUDIT_LOGIN        = 0,
    IEC62443_AUDIT_LOGOUT       = 1,
    IEC62443_AUDIT_CONFIG_CHANGE = 2,
    IEC62443_AUDIT_FW_UPDATE    = 3,
    IEC62443_AUDIT_PLC_DOWNLOAD = 4,
    IEC62443_AUDIT_PERM_CHANGE  = 5,
    IEC62443_AUDIT_SIS_BYPASS   = 6,
    IEC62443_AUDIT_ALARM_ACK    = 7,
    IEC62443_AUDIT_PROCESS_CTRL = 8,
    IEC62443_AUDIT_NETWORK_ANOM = 9,
    IEC62443_AUDIT_ACCESS_DENIED = 10,
    IEC62443_AUDIT_SYSTEM_START  = 11,
    IEC62443_AUDIT_SYSTEM_STOP   = 12,
    IEC62443_AUDIT_AUDIT_LOG_ACCESS = 13,
    IEC62443_AUDIT_NUM_CATEGORIES = 14
} iec62443_audit_category_t;

/** A single audit event record */
typedef struct {
    uint64_t sequence_number;
    time_t timestamp;
    iec62443_audit_severity_t severity;
    iec62443_audit_category_t category;
    uint32_t user_id;
    uint32_t zone_id;
    uint32_t asset_id;
    char description[IEC62443_AUDIT_EVENT_DESC_LEN];
    uint8_t integrity_hash[IEC62443_AUDIT_HASH_SIZE];
} iec62443_audit_event_t;

/** Circular audit log with integrity protection */
typedef struct {
    iec62443_audit_event_t events[IEC62443_AUDIT_MAX_EVENTS];
    uint64_t next_sequence;
    uint32_t write_index;
    uint32_t count;
    uint8_t chain_hash[IEC62443_AUDIT_HASH_SIZE];
} iec62443_audit_log_t;

/** Initialize an empty audit log */
void iec62443_audit_log_init(iec62443_audit_log_t* log);

/**
 * @brief Append an audit event with integrity chaining.
 *        Each event is hashed and chained to the previous hash
 *        to create a tamper-evident audit trail.
 *
 * @return 0 on success, -1 if event too long
 */
int iec62443_audit_log_append(iec62443_audit_log_t* log,
                               iec62443_audit_severity_t severity,
                               iec62443_audit_category_t category,
                               uint32_t user_id, uint32_t zone_id,
                               uint32_t asset_id,
                               const char* description);

/**
 * @brief Verify the integrity chain of the audit log.
 *        Recomputes all hashes and checks against stored values.
 *
 * @return number of tampered events (0 = all clean)
 */
uint32_t iec62443_audit_log_verify(const iec62443_audit_log_t* log);

/**
 * @brief Search audit log for events matching criteria.
 *        Returns count of matching events.
 */
uint32_t iec62443_audit_log_search(const iec62443_audit_log_t* log,
                                    iec62443_audit_severity_t min_severity,
                                    iec62443_audit_category_t category,
                                    time_t start_time, time_t end_time,
                                    iec62443_audit_event_t* results,
                                    uint32_t max_results);

/** Human-readable strings for audit enums */
const char* iec62443_audit_severity_string(iec62443_audit_severity_t s);
const char* iec62443_audit_category_string(iec62443_audit_category_t c);

#endif /* IEC62443_AUDIT_H */
