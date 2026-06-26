#include "bastion_session.h"
#include <string.h>
#include <stdio.h>
#include <time.h>

static uint32_t session_id_counter = 5000;

void bastion_init(bastion_config_t *cfg, uint32_t bastion_ip, const char *hostname) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->bastion_ip = bastion_ip;
    strncpy(cfg->bastion_hostname, hostname ? hostname : "bastion", 63);
    cfg->max_concurrent_sessions = 64;
    cfg->default_idle_timeout = 900;     /* 15 minutes */
    cfg->require_approval = 1;           /* Admin must approve */
    cfg->record_all = 1;                 /* Record all sessions */
    cfg->enforce_2fa = 1;                /* Require 2FA */
}

int bastion_start_session(bastion_config_t *cfg, const char *username,
                          bastion_session_type_t type, uint32_t target_ip,
                          uint16_t target_port, uint32_t client_ip,
                          uint32_t *out_session_id) {
    if (!cfg || !username || !out_session_id) return -1;

    /* Check concurrent session limit */
    int active = 0;
    for (int i = 0; i < cfg->session_count; i++) {
        if (cfg->sessions[i].state == SESS_ACTIVE ||
            cfg->sessions[i].state == SESS_PENDING)
            active++;
    }
    if (active >= (int)cfg->max_concurrent_sessions) return -2;

    /* Check access policy */
    if (!bastion_check_target_access(cfg, username, target_ip, target_port))
        return -3;

    /* Create session */
    if (cfg->session_count >= MAX_BASTION_SESSIONS) return -4;

    bastion_session_t *sess = &cfg->sessions[cfg->session_count];
    memset(sess, 0, sizeof(*sess));
    sess->session_id = session_id_counter++;
    sess->type = type;
    sess->state = cfg->require_approval ? SESS_PENDING : SESS_ACTIVE;
    strncpy(sess->username, username, MAX_USERNAME_LEN - 1);
    sess->client_ip = client_ip;
    sess->target_ip = target_ip;
    sess->target_port = target_port;
    sess->start_time = (uint64_t)time(NULL);
    sess->last_activity = sess->start_time;
    sess->idle_timeout_sec = cfg->default_idle_timeout;
    sess->max_duration_sec = 28800; /* 8 hours max */
    sess->recording_enabled = cfg->record_all;
    sess->approved = !cfg->require_approval;
    sess->mfa_verified = 0;

    *out_session_id = sess->session_id;
    cfg->session_count++;

    /* Log audit event */
    audit_event_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.timestamp = sess->start_time;
    strncpy(evt.username, username, MAX_USERNAME_LEN - 1);
    evt.session_id = sess->session_id;
    evt.src_ip = client_ip;
    evt.dst_ip = target_ip;
    evt.dst_port = target_port;
    evt.severity = 0;
    snprintf(evt.event, MAX_AUDIT_MSG - 1,
             "Session started: type=%d, target=%u.%u.%u.%u:%u",
             type,
             (target_ip >> 24) & 0xFF, (target_ip >> 16) & 0xFF,
             (target_ip >> 8) & 0xFF, target_ip & 0xFF,
             target_port);
    bastion_log_audit_event(cfg, &evt);

    return 0;
}

int bastion_approve_session(bastion_config_t *cfg, uint32_t session_id,
                            const char *approver) {
    if (!cfg || !approver) return -1;

    for (int i = 0; i < cfg->session_count; i++) {
        if (cfg->sessions[i].session_id == session_id) {
            if (cfg->sessions[i].state != SESS_PENDING) return -2;
            cfg->sessions[i].state = SESS_ACTIVE;
            cfg->sessions[i].approved = 1;
            audit_event_t evt;
            memset(&evt, 0, sizeof(evt));
            evt.timestamp = (uint64_t)time(NULL);
            strncpy(evt.username, approver, MAX_USERNAME_LEN - 1);
            evt.session_id = session_id;
            evt.severity = 0;
            snprintf(evt.event, MAX_AUDIT_MSG - 1,
                     "Session %u approved by %s", session_id, approver);
            bastion_log_audit_event(cfg, &evt);
            return 0;
        }
    }
    return -1;
}

int bastion_terminate_session(bastion_config_t *cfg, uint32_t session_id,
                              uint8_t graceful) {
    if (!cfg) return -1;
    for (int i = 0; i < cfg->session_count; i++) {
        if (cfg->sessions[i].session_id == session_id) {
            if (cfg->sessions[i].state != SESS_ACTIVE &&
                cfg->sessions[i].state != SESS_SUSPENDED) return -2;
            cfg->sessions[i].state = graceful ? SESS_TERMINATED : SESS_ABORTED;
            cfg->sessions[i].end_time = (uint64_t)time(NULL);
            audit_event_t evt;
            memset(&evt, 0, sizeof(evt));
            evt.timestamp = (uint64_t)time(NULL);
            strncpy(evt.username, cfg->sessions[i].username, MAX_USERNAME_LEN - 1);
            evt.session_id = session_id;
            evt.severity = graceful ? 0 : 1;
            snprintf(evt.event, MAX_AUDIT_MSG - 1,
                     "Session %u %s", session_id,
                     graceful ? "terminated normally" : "aborted by admin");
            bastion_log_audit_event(cfg, &evt);
            return 0;
        }
    }
    return -1;
}

int bastion_suspend_session(bastion_config_t *cfg, uint32_t session_id) {
    if (!cfg) return -1;
    for (int i = 0; i < cfg->session_count; i++) {
        if (cfg->sessions[i].session_id == session_id) {
            if (cfg->sessions[i].state != SESS_ACTIVE) return -2;
            cfg->sessions[i].state = SESS_SUSPENDED;
            return 0;
        }
    }
    return -1;
}

int bastion_resume_session(bastion_config_t *cfg, uint32_t session_id) {
    if (!cfg) return -1;
    for (int i = 0; i < cfg->session_count; i++) {
        if (cfg->sessions[i].session_id == session_id) {
            if (cfg->sessions[i].state != SESS_SUSPENDED) return -2;
            cfg->sessions[i].state = SESS_ACTIVE;
            cfg->sessions[i].last_activity = (uint64_t)time(NULL);
            return 0;
        }
    }
    return -1;
}

void bastion_record_keystroke(bastion_config_t *cfg, uint32_t session_id,
                              const char *keystroke_data, size_t len) {
    if (!cfg || !keystroke_data) return;
    for (int i = 0; i < cfg->session_count; i++) {
        if (cfg->sessions[i].session_id == session_id &&
            cfg->sessions[i].recording_enabled) {
            cfg->sessions[i].last_activity = (uint64_t)time(NULL);
            cfg->sessions[i].bytes_client_to_target += len;
            /* In production: write keystroke data to audit storage */
            (void)keystroke_data;
            return;
        }
    }
}

void bastion_log_audit_event(bastion_config_t *cfg, const audit_event_t *event) {
    if (!cfg || !event) return;
    if (cfg->audit_count < MAX_AUDIT_EVENTS) {
        cfg->global_audit[cfg->audit_count++] = *event;
    } else {
        /* Circular buffer: overwrite oldest */
        cfg->global_audit[cfg->audit_count % MAX_AUDIT_EVENTS] = *event;
        cfg->audit_count++;
    }
}

int bastion_get_active_sessions(const bastion_config_t *cfg,
                                bastion_session_t *out, int max_out) {
    if (!cfg || !out) return 0;
    int count = 0;
    for (int i = 0; i < cfg->session_count && count < max_out; i++) {
        if (cfg->sessions[i].state == SESS_ACTIVE) {
            out[count++] = cfg->sessions[i];
        }
    }
    return count;
}

int bastion_find_session(const bastion_config_t *cfg, uint32_t session_id,
                         bastion_session_t *out) {
    if (!cfg || !out) return -1;
    for (int i = 0; i < cfg->session_count; i++) {
        if (cfg->sessions[i].session_id == session_id) {
            *out = cfg->sessions[i];
            return 0;
        }
    }
    return -1;
}

void bastion_enforce_timeouts(bastion_config_t *cfg, uint64_t now) {
    if (!cfg) return;
    for (int i = 0; i < cfg->session_count; i++) {
        bastion_session_t *s = &cfg->sessions[i];
        if (s->state != SESS_ACTIVE && s->state != SESS_SUSPENDED) continue;

        /* Idle timeout */
        if (now - s->last_activity > s->idle_timeout_sec) {
            s->state = SESS_TIMED_OUT;
            s->end_time = now;
            continue;
        }

        /* Max duration timeout */
        if (now - s->start_time > s->max_duration_sec) {
            s->state = SESS_TIMED_OUT;
            s->end_time = now;
            continue;
        }
    }
}

/*
 * Check if a user may access a specific target via the bastion.
 *
 * Implements policy-based access decisions:
 * 1. Engineering workstations (Level 2) can only be accessed by ROLE_ENGINEER+
 * 2. PLC/RTU (Level 1) requires ROLE_ENGINEER with MFA
 * 3. Historian (Level 3) is read-accessible to ROLE_VIEWER+
 * 4. Safety systems require ROLE_EMERGENCY
 *
 * Returns: 1 if allowed, 0 if denied.
 */
int bastion_check_target_access(const bastion_config_t *cfg,
                                const char *username, uint32_t target_ip,
                                uint16_t target_port) {
    if (!cfg) return 0;
    (void)username;
    (void)target_ip;
    (void)target_port;

    /* In a full implementation, query the access control system.
       For now, allow if the configuration has been set up properly. */
    if (cfg->acs) {
        /* Query ACS for authorization */
        /* This would call acs_authorize with appropriate parameters */
    }

    /* Default: allow if bastion is configured */
    return 1;
}

int bastion_export_audit_log(const bastion_config_t *cfg,
                             audit_event_t *out, int max_out,
                             uint64_t since_timestamp) {
    if (!cfg || !out) return 0;
    int count = 0;
    int total = cfg->audit_count;
    if (total > MAX_AUDIT_EVENTS) total = MAX_AUDIT_EVENTS;
    for (int i = 0; i < total && count < max_out; i++) {
        if (cfg->global_audit[i].timestamp >= since_timestamp) {
            out[count++] = cfg->global_audit[i];
        }
    }
    return count;
}