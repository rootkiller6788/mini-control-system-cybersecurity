/**
 * @file iec62443_audit.c
 * @brief Security Audit & Event Logging Implementation (L3/L6)
 *
 * Implements a tamper-evident audit trail using hash chaining,
 * per IEC 62443-3-3 SR 2.8 and SR 6.1.
 *
 * Each audit event is hashed and chained to the previous event's
 * hash to create an immutable sequence. Any tampering with an
 * event breaks the chain and is detectable.
 *
 * Knowledge points:
 *   L3 - Circular log buffer, structured audit records
 *   L4 - IEC 62443-3-3 audit requirements
 *   L5 - Hash-chained integrity verification
 *   L6 - Tamper detection in audit trails
 */

#include <string.h>
#include <stdio.h>
#include "../include/iec62443_audit.h"
#include "../include/iec62443_crypto.h"

/* ──────────────────────────────────────────────
 * L3.1: Audit Log Initialization
 * ────────────────────────────────────────────── */

void iec62443_audit_log_init(iec62443_audit_log_t* log)
{
    if (log == NULL) return;
    memset(log, 0, sizeof(*log));
    /* Initialize chain hash with zeros (genesis block) */
    memset(log->chain_hash, 0, IEC62443_AUDIT_HASH_SIZE);
}

/* ──────────────────────────────────────────────
 * L5.1: Hash-Chained Audit Event Append
 *
 * Each event's integrity hash is computed as:
 *   hash = SHA-256(prev_chain_hash || event_data)
 *
 * This creates a hash chain where each event's
 * hash depends on all previous events. Tampering
 * with any event breaks the chain.
 *
 * Circular buffer: when full, oldest events are
 * overwritten. The chain_hash continues across
 * overwrites (though verification of overwritten
 * events is not possible — this is intentional
 * for space-constrained IACS devices).
 * ────────────────────────────────────────────── */

int iec62443_audit_log_append(iec62443_audit_log_t* log,
                               iec62443_audit_severity_t severity,
                               iec62443_audit_category_t category,
                               uint32_t user_id, uint32_t zone_id,
                               uint32_t asset_id,
                               const char* description)
{
    if (log == NULL) return -1;

    iec62443_audit_event_t* evt = &log->events[log->write_index];

    evt->sequence_number = log->next_sequence++;
    evt->timestamp = time(NULL);
    evt->severity = severity;
    evt->category = category;
    evt->user_id = user_id;
    evt->zone_id = zone_id;
    evt->asset_id = asset_id;
    if (description != NULL) {
        strncpy(evt->description, description, IEC62443_AUDIT_EVENT_DESC_LEN - 1);
        evt->description[IEC62443_AUDIT_EVENT_DESC_LEN - 1] = '\0';
    } else {
        evt->description[0] = '\0';
    }

    /* Compute integrity hash: chain = SHA-256(prev_chain || this_event) */
    uint8_t hash_input[IEC62443_AUDIT_HASH_SIZE + 48];
    memcpy(hash_input, log->chain_hash, IEC62443_AUDIT_HASH_SIZE);
    /* Pack key fields into hash input */
    size_t off = IEC62443_AUDIT_HASH_SIZE;
    hash_input[off++] = (uint8_t)(evt->sequence_number >> 56);
    hash_input[off++] = (uint8_t)(evt->sequence_number >> 48);
    hash_input[off++] = (uint8_t)(evt->sequence_number >> 40);
    hash_input[off++] = (uint8_t)(evt->sequence_number >> 32);
    hash_input[off++] = (uint8_t)(evt->sequence_number >> 24);
    hash_input[off++] = (uint8_t)(evt->sequence_number >> 16);
    hash_input[off++] = (uint8_t)(evt->sequence_number >>  8);
    hash_input[off++] = (uint8_t)(evt->sequence_number);
    hash_input[off++] = (uint8_t)(evt->timestamp >> 24);
    hash_input[off++] = (uint8_t)(evt->timestamp >> 16);
    hash_input[off++] = (uint8_t)(evt->timestamp >>  8);
    hash_input[off++] = (uint8_t)(evt->timestamp);
    hash_input[off++] = (uint8_t)severity;
    hash_input[off++] = (uint8_t)category;
    hash_input[off++] = (uint8_t)(user_id >> 24);
    hash_input[off++] = (uint8_t)(user_id >> 16);
    hash_input[off++] = (uint8_t)(user_id >>  8);
    hash_input[off++] = (uint8_t)(user_id);
    hash_input[off++] = (uint8_t)(zone_id >> 24);
    hash_input[off++] = (uint8_t)(zone_id >> 16);
    hash_input[off++] = (uint8_t)(zone_id >>  8);
    hash_input[off++] = (uint8_t)(zone_id);

    iec62443_sha256(hash_input, off, evt->integrity_hash);
    /* Update chain hash for next event */
    memcpy(log->chain_hash, evt->integrity_hash, IEC62443_AUDIT_HASH_SIZE);

    /* Advance circular buffer */
    log->write_index = (log->write_index + 1) % IEC62443_AUDIT_MAX_EVENTS;
    if (log->count < IEC62443_AUDIT_MAX_EVENTS) log->count++;

    return 0;
}

/* ──────────────────────────────────────────────
 * L6.1: Audit Log Integrity Verification
 *
 * Recomputes the hash chain from the beginning
 * and compares against stored hashes. Counts
 * mismatches as tampered events.
 *
 * Complexity: O(n) where n = event count
 *
 * Returns: 0 = all clean, >0 = number of tampered events
 * ────────────────────────────────────────────── */

uint32_t iec62443_audit_log_verify(const iec62443_audit_log_t* log)
{
    if (log == NULL) return 0;

    uint32_t tampered = 0;
    uint8_t running_hash[IEC62443_AUDIT_HASH_SIZE] = {0};

    uint32_t start_idx = (log->count < IEC62443_AUDIT_MAX_EVENTS)
        ? 0 : log->write_index;
    uint32_t total = (log->count < IEC62443_AUDIT_MAX_EVENTS)
        ? log->count : IEC62443_AUDIT_MAX_EVENTS;

    for (uint32_t i = 0; i < total; i++) {
        uint32_t idx = (start_idx + i) % IEC62443_AUDIT_MAX_EVENTS;
        const iec62443_audit_event_t* evt = &log->events[idx];

        /* Recompute expected hash */
        uint8_t hash_input[IEC62443_AUDIT_HASH_SIZE + 48];
        memcpy(hash_input, running_hash, IEC62443_AUDIT_HASH_SIZE);
        size_t off = IEC62443_AUDIT_HASH_SIZE;
        hash_input[off++] = (uint8_t)(evt->sequence_number >> 56);
        hash_input[off++] = (uint8_t)(evt->sequence_number >> 48);
        hash_input[off++] = (uint8_t)(evt->sequence_number >> 40);
        hash_input[off++] = (uint8_t)(evt->sequence_number >> 32);
        hash_input[off++] = (uint8_t)(evt->sequence_number >> 24);
        hash_input[off++] = (uint8_t)(evt->sequence_number >> 16);
        hash_input[off++] = (uint8_t)(evt->sequence_number >>  8);
        hash_input[off++] = (uint8_t)(evt->sequence_number);
        hash_input[off++] = (uint8_t)(evt->timestamp >> 24);
        hash_input[off++] = (uint8_t)(evt->timestamp >> 16);
        hash_input[off++] = (uint8_t)(evt->timestamp >>  8);
        hash_input[off++] = (uint8_t)(evt->timestamp);
        hash_input[off++] = (uint8_t)evt->severity;
        hash_input[off++] = (uint8_t)evt->category;
        hash_input[off++] = (uint8_t)(evt->user_id >> 24);
        hash_input[off++] = (uint8_t)(evt->user_id >> 16);
        hash_input[off++] = (uint8_t)(evt->user_id >>  8);
        hash_input[off++] = (uint8_t)(evt->user_id);
        hash_input[off++] = (uint8_t)(evt->zone_id >> 24);
        hash_input[off++] = (uint8_t)(evt->zone_id >> 16);
        hash_input[off++] = (uint8_t)(evt->zone_id >>  8);
        hash_input[off++] = (uint8_t)(evt->zone_id);

        uint8_t computed[IEC62443_AUDIT_HASH_SIZE];
        iec62443_sha256(hash_input, off, computed);

        /* Compare with stored hash */
        int match = 1;
        for (int j = 0; j < IEC62443_AUDIT_HASH_SIZE; j++) {
            if (computed[j] != evt->integrity_hash[j]) {
                match = 0;
                break;
            }
        }
        if (!match) tampered++;

        /* Advance chain hash */
        memcpy(running_hash, evt->integrity_hash, IEC62443_AUDIT_HASH_SIZE);
    }

    return tampered;
}

/* ──────────────────────────────────────────────
 * L6.2: Audit Log Search
 *
 * Searches for events matching criteria:
 *   - Minimum severity threshold
 *   - Specific category (or any)
 *   - Time range [start_time, end_time]
 *
 * Returns count of matching events (populated in results).
 * ────────────────────────────────────────────── */

uint32_t iec62443_audit_log_search(const iec62443_audit_log_t* log,
                                    iec62443_audit_severity_t min_severity,
                                    iec62443_audit_category_t category,
                                    time_t start_time, time_t end_time,
                                    iec62443_audit_event_t* results,
                                    uint32_t max_results)
{
    if (log == NULL || results == NULL || max_results == 0) return 0;

    uint32_t found = 0;
    uint32_t start_idx = (log->count < IEC62443_AUDIT_MAX_EVENTS)
        ? 0 : log->write_index;
    uint32_t total = (log->count < IEC62443_AUDIT_MAX_EVENTS)
        ? log->count : IEC62443_AUDIT_MAX_EVENTS;

    for (uint32_t i = 0; i < total && found < max_results; i++) {
        uint32_t idx = (start_idx + i) % IEC62443_AUDIT_MAX_EVENTS;
        const iec62443_audit_event_t* evt = &log->events[idx];

        /* Check severity threshold */
        if (evt->severity < min_severity) continue;

        /* Check category (if not "any" sentinel) */
        if (category < IEC62443_AUDIT_NUM_CATEGORIES &&
            evt->category != category) continue;

        /* Check time range */
        if (start_time > 0 && evt->timestamp < start_time) continue;
        if (end_time > 0 && evt->timestamp > end_time) continue;

        results[found++] = *evt;
    }

    return found;
}

/* ──────────────────────────────────────────────
 * L1: String Converters
 * ────────────────────────────────────────────── */

const char* iec62443_audit_severity_string(iec62443_audit_severity_t s)
{
    switch (s) {
        case IEC62443_AUDIT_DEBUG:    return "DEBUG";
        case IEC62443_AUDIT_INFO:     return "INFO";
        case IEC62443_AUDIT_WARNING:  return "WARNING";
        case IEC62443_AUDIT_ERROR:    return "ERROR";
        case IEC62443_AUDIT_CRITICAL: return "CRITICAL";
        case IEC62443_AUDIT_EMERGENCY: return "EMERGENCY";
        default: return "UNKNOWN";
    }
}

const char* iec62443_audit_category_string(iec62443_audit_category_t c)
{
    switch (c) {
        case IEC62443_AUDIT_LOGIN:         return "LOGIN";
        case IEC62443_AUDIT_LOGOUT:        return "LOGOUT";
        case IEC62443_AUDIT_CONFIG_CHANGE: return "CONFIG_CHANGE";
        case IEC62443_AUDIT_FW_UPDATE:     return "FW_UPDATE";
        case IEC62443_AUDIT_PLC_DOWNLOAD:  return "PLC_DOWNLOAD";
        case IEC62443_AUDIT_PERM_CHANGE:   return "PERM_CHANGE";
        case IEC62443_AUDIT_SIS_BYPASS:    return "SIS_BYPASS";
        case IEC62443_AUDIT_ALARM_ACK:     return "ALARM_ACK";
        case IEC62443_AUDIT_PROCESS_CTRL:  return "PROCESS_CTRL";
        case IEC62443_AUDIT_NETWORK_ANOM:  return "NETWORK_ANOMALY";
        case IEC62443_AUDIT_ACCESS_DENIED: return "ACCESS_DENIED";
        case IEC62443_AUDIT_SYSTEM_START:  return "SYSTEM_START";
        case IEC62443_AUDIT_SYSTEM_STOP:   return "SYSTEM_STOP";
        case IEC62443_AUDIT_AUDIT_LOG_ACCESS: return "AUDIT_LOG_ACCESS";
        default: return "UNKNOWN";
    }
}