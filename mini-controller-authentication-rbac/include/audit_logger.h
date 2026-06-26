#ifndef AUDIT_LOGGER_H
#define AUDIT_LOGGER_H
#include "rbac_core.h"
#include <stdbool.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef enum {
    AUDIT_EVT_LOGIN_SUCCESS=0x01, AUDIT_EVT_LOGIN_FAILURE=0x02,
    AUDIT_EVT_LOGOUT=0x03, AUDIT_EVT_MFA_SUCCESS=0x04,
    AUDIT_EVT_MFA_FAILURE=0x05, AUDIT_EVT_PASSWORD_CHANGE=0x06,
    AUDIT_EVT_PASSWORD_RESET=0x07, AUDIT_EVT_USER_CREATED=0x08,
    AUDIT_EVT_USER_DELETED=0x09, AUDIT_EVT_USER_LOCKED=0x0A,
    AUDIT_EVT_USER_UNLOCKED=0x0B, AUDIT_EVT_ROLE_CREATED=0x0C,
    AUDIT_EVT_ROLE_DELETED=0x0D, AUDIT_EVT_ROLE_MODIFIED=0x0E,
    AUDIT_EVT_PERM_GRANTED=0x0F, AUDIT_EVT_PERM_REVOKED=0x10,
    AUDIT_EVT_ACCESS_DENIED=0x11, AUDIT_EVT_ACCESS_GRANTED=0x12,
    AUDIT_EVT_SESSION_CREATED=0x13, AUDIT_EVT_SESSION_EXPIRED=0x14,
    AUDIT_EVT_SESSION_LOCKED=0x15, AUDIT_EVT_CONFIG_CHANGE=0x16,
    AUDIT_EVT_FIRMWARE_UPDATE=0x17, AUDIT_EVT_BACKUP_START=0x18,
    AUDIT_EVT_BACKUP_COMPLETE=0x19, AUDIT_EVT_RESTORE_START=0x1A,
    AUDIT_EVT_RESTORE_COMPLETE=0x1B, AUDIT_EVT_EMERGENCY_OVERRIDE=0x1C,
    AUDIT_EVT_SAFETY_BYPASS=0x1D, AUDIT_EVT_CREDENTIAL_EXPIRED=0x1E,
    AUDIT_EVT_NETWORK_ANOMALY=0x1F, AUDIT_EVT_SOD_VIOLATION=0x20
} audit_event_type_t;
#define AUDIT_MAX_ENTRIES 4096
#define AUDIT_DUMP_BATCH_SIZE 64
int audit_logger_init(void);
int audit_logger_destroy(void);
uint64_t audit_log_event(uint32_t user_id, const uint8_t *session_id, audit_event_type_t event_type, const char *message, uint32_t source_ip);
uint64_t audit_log_access(uint32_t user_id, const uint8_t *session_id, rbac_permission_mask_t perm, bool granted, const char *reason, uint32_t source_ip);
uint64_t audit_log_get_total_count(void);
uint32_t audit_log_get_buffer_count(void);
int audit_log_get_recent(audit_entry_t *entries, uint32_t max_count, uint32_t *count);
int audit_log_find_by_user(uint32_t user_id, audit_entry_t *entries, uint32_t max_count, uint32_t *count);
int audit_log_find_by_event(audit_event_type_t event_type, audit_entry_t *entries, uint32_t max_count, uint32_t *count);
int audit_log_find_by_time(uint64_t start_epoch, uint64_t end_epoch, audit_entry_t *entries, uint32_t max_count, uint32_t *count);
int audit_log_verify_integrity(uint32_t *corrupted_count);
int audit_log_clear(const uint8_t admin_session[RBAC_SESSION_ID_LEN]);
const char *audit_event_type_name(audit_event_type_t event_type);
iec62443_fr_t audit_event_fr_category(audit_event_type_t event_type);
#ifdef __cplusplus
}
#endif
#endif

/* ---- Extended audit API ---- */
int audit_log_get_entry_by_sequence(uint64_t sequence_id, audit_entry_t *entry);
int audit_log_get_severity_counts(uint32_t *emergency, uint32_t *alert, uint32_t *critical, uint32_t *error, uint32_t *warning, uint32_t *notice, uint32_t *info, uint32_t *debug);
int audit_log_get_user_activity_summary(uint32_t user_id, uint64_t *first_event, uint64_t *last_event, uint32_t *total_events);
int audit_log_search_by_message(const char *substring, audit_entry_t *entries, uint32_t max_count, uint32_t *count);
int audit_log_export_json(const char *filepath, uint32_t *bytes_written);
int audit_log_get_fr_category_counts(iec62443_fr_t category, uint32_t *count);
int audit_log_check_sequence_gap(uint32_t *first_gap_seq);
