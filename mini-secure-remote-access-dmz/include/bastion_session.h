#ifndef BASTION_SESSION_H
#define BASTION_SESSION_H
#include <stdint.h>
#include "access_control.h"

typedef enum { SESSION_SSH=0, SESSION_RDP=1, SESSION_VNC=2, SESSION_HTTPS=3,
               SESSION_OPCUA=4, SESSION_MODBUS_TCP=5, SESSION_SERIAL=6 } bastion_session_type_t;
typedef enum { SESS_PENDING=0, SESS_ACTIVE=1, SESS_SUSPENDED=2,
               SESS_TERMINATED=3, SESS_ABORTED=4, SESS_TIMED_OUT=5 } bastion_session_state_t;

#define MAX_AUDIT_MSG 256
typedef struct {
    uint64_t timestamp; char username[MAX_USERNAME_LEN];
    uint32_t session_id, src_ip, dst_ip; uint16_t dst_port;
    char event[MAX_AUDIT_MSG]; uint8_t severity;
} audit_event_t;

typedef struct {
    uint32_t session_id; bastion_session_type_t type; bastion_session_state_t state;
    char username[MAX_USERNAME_LEN];
    uint32_t client_ip, target_ip; uint16_t target_port;
    uint64_t start_time, last_activity, end_time;
    uint64_t bytes_client_to_target, bytes_target_to_client;
    uint32_t idle_timeout_sec, max_duration_sec;
    uint8_t recording_enabled, approved, mfa_verified;
    session_token_t *auth_token;
    audit_event_t *audit_log; int audit_count, audit_capacity;
} bastion_session_t;

#define MAX_BASTION_SESSIONS 128
#define MAX_AUDIT_EVENTS 4096
typedef struct {
    uint32_t bastion_ip; char bastion_hostname[64];
    bastion_session_t sessions[MAX_BASTION_SESSIONS]; int session_count;
    audit_event_t global_audit[MAX_AUDIT_EVENTS]; int audit_count;
    uint32_t max_concurrent_sessions, default_idle_timeout;
    uint8_t require_approval, record_all, enforce_2fa;
    access_control_system_t *acs;
} bastion_config_t;

void bastion_init(bastion_config_t *cfg, uint32_t bastion_ip, const char *hostname);
int bastion_start_session(bastion_config_t *cfg, const char *username,
    bastion_session_type_t type, uint32_t target_ip, uint16_t target_port,
    uint32_t client_ip, uint32_t *out_session_id);
int bastion_approve_session(bastion_config_t *cfg, uint32_t session_id, const char *approver);
int bastion_terminate_session(bastion_config_t *cfg, uint32_t session_id, uint8_t graceful);
int bastion_suspend_session(bastion_config_t *cfg, uint32_t session_id);
int bastion_resume_session(bastion_config_t *cfg, uint32_t session_id);
void bastion_record_keystroke(bastion_config_t *cfg, uint32_t session_id,
    const char *keystroke_data, size_t len);
void bastion_log_audit_event(bastion_config_t *cfg, const audit_event_t *event);
int bastion_get_active_sessions(const bastion_config_t *cfg, bastion_session_t *out, int max_out);
int bastion_find_session(const bastion_config_t *cfg, uint32_t session_id, bastion_session_t *out);
void bastion_enforce_timeouts(bastion_config_t *cfg, uint64_t now);
int bastion_check_target_access(const bastion_config_t *cfg, const char *username,
    uint32_t target_ip, uint16_t target_port);
int bastion_export_audit_log(const bastion_config_t *cfg, audit_event_t *out,
    int max_out, uint64_t since_timestamp);
#endif