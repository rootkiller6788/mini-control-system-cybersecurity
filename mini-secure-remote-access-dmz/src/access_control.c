#include "access_control.h"
#include "secure_auth.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

static uint32_t session_id_counter = 1000;

void acs_init(access_control_system_t *acs) {
    if (!acs) return;
    memset(acs, 0, sizeof(*acs));
    acs->mfa_required_globally = 1;
    acs->enforce_lockout = 1;
    acs->lockout_threshold = 5;
    acs->lockout_duration_sec = 1800;

    role_definition_t rd;
    memset(&rd, 0, sizeof(rd));
    rd.role_id = ROLE_VIEWER; strncpy(rd.name, "Viewer", MAX_ROLE_NAME-1);
    rd.permissions = PERM_READ_TAG | PERM_VIEW_LOGS;
    rd.max_session_hours = 12; rd.requires_mfa = 0;
    rd.requires_approval = 0; rd.max_failed_logins = 10;
    acs_add_role(acs, &rd);

    rd.role_id = ROLE_OPERATOR; strncpy(rd.name, "Operator", MAX_ROLE_NAME-1);
    rd.permissions = PERM_READ_TAG | PERM_WRITE_TAG | PERM_ACK_ALARM |
                     PERM_VIEW_LOGS | PERM_EXPORT_DATA;
    rd.max_session_hours = 8; rd.requires_mfa = 1;
    rd.requires_approval = 0; rd.max_failed_logins = 5;
    acs_add_role(acs, &rd);

    rd.role_id = ROLE_ENGINEER; strncpy(rd.name, "Engineer", MAX_ROLE_NAME-1);
    rd.permissions = PERM_READ_TAG | PERM_WRITE_TAG | PERM_ACK_ALARM |
                     PERM_DOWNLOAD_PLC | PERM_UPLOAD_PLC | PERM_FORCE_IO |
                     PERM_CHANGE_CONFIG | PERM_EXECUTE_SCRIPT |
                     PERM_VIEW_LOGS | PERM_EXPORT_DATA;
    rd.max_session_hours = 4; rd.requires_mfa = 1;
    rd.requires_approval = 0; rd.max_failed_logins = 3;
    acs_add_role(acs, &rd);

    rd.role_id = ROLE_SUPERVISOR; strncpy(rd.name, "Supervisor", MAX_ROLE_NAME-1);
    rd.permissions = PERM_READ_TAG | PERM_WRITE_TAG | PERM_ACK_ALARM |
                     PERM_VIEW_LOGS | PERM_EXPORT_DATA | PERM_EXECUTE_SCRIPT;
    rd.max_session_hours = 8; rd.requires_mfa = 1;
    rd.requires_approval = 1; rd.max_failed_logins = 5;
    acs_add_role(acs, &rd);

    rd.role_id = ROLE_ADMINISTRATOR; strncpy(rd.name, "Administrator", MAX_ROLE_NAME-1);
    rd.permissions = PERM_READ_TAG | PERM_VIEW_LOGS | PERM_MANAGE_USERS |
                     PERM_CHANGE_CONFIG;
    rd.max_session_hours = 2; rd.requires_mfa = 1;
    rd.requires_approval = 1; rd.max_failed_logins = 3;
    acs_add_role(acs, &rd);

    rd.role_id = ROLE_AUDITOR; strncpy(rd.name, "Auditor", MAX_ROLE_NAME-1);
    rd.permissions = PERM_READ_TAG | PERM_VIEW_LOGS | PERM_EXPORT_DATA;
    rd.max_session_hours = 12; rd.requires_mfa = 0;
    rd.requires_approval = 0; rd.max_failed_logins = 10;
    acs_add_role(acs, &rd);

    rd.role_id = ROLE_EMERGENCY; strncpy(rd.name, "Emergency", MAX_ROLE_NAME-1);
    rd.permissions = PERM_ALL;
    rd.max_session_hours = 1; rd.requires_mfa = 1;
    rd.requires_approval = 0; rd.max_failed_logins = 1;
    acs_add_role(acs, &rd);
}

int acs_add_role(access_control_system_t *acs, const role_definition_t *role) {
    if (!acs || !role) return -1;
    if (acs->role_def_count >= MAX_ROLE_DEFS) return -1;
    for (int i = 0; i < acs->role_def_count; i++) {
        if (acs->role_defs[i].role_id == role->role_id) return -2;
    }
    acs->role_defs[acs->role_def_count++] = *role;
    return 0;
}

int acs_add_user(access_control_system_t *acs, const user_account_t *user) {
    if (!acs || !user) return -1;
    if (acs->user_count >= MAX_USERS) return -1;
    for (int i = 0; i < acs->user_count; i++) {
        if (strcmp(acs->users[i].username, user->username) == 0) return -2;
    }
    acs->users[acs->user_count++] = *user;
    return 0;
}

int acs_add_acl_entry(access_control_system_t *acs, const acl_entry_t *entry) {
    if (!acs || !entry) return -1;
    if (acs->acl_count >= MAX_ACL) return -1;
    acs->acl[acs->acl_count++] = *entry;
    return 0;
}

static user_account_t *find_user(access_control_system_t *acs, const char *username) {
    for (int i = 0; i < acs->user_count; i++) {
        if (strcmp(acs->users[i].username, username) == 0)
            return &acs->users[i];
    }
    return NULL;
}

static session_token_t *find_session(access_control_system_t *acs, const char *token_str) {
    for (int i = 0; i < acs->session_count; i++) {
        if (acs->sessions[i].active &&
            strcmp(acs->sessions[i].token, token_str) == 0)
            return &acs->sessions[i];
    }
    return NULL;
}

uint16_t acs_get_role_permissions(const access_control_system_t *acs,
                                   rbac_role_t role) {
    if (!acs) return 0;
    for (int i = 0; i < acs->role_def_count; i++) {
        if (acs->role_defs[i].role_id == role)
            return acs->role_defs[i].permissions;
    }
    return 0;
}

int acs_authenticate(access_control_system_t *acs, const char *username,
                     const char *password, uint32_t src_ip,
                     session_token_t *out_token) {
    if (!acs || !username || !password || !out_token) return -1;
    user_account_t *user = find_user(acs, username);
    if (!user) return -1;
    if (!user->enabled || user->locked_out) return -2;
    uint64_t now = (uint64_t)time(NULL);
    if (user->account_expiry > 0 && now > user->account_expiry) return -4;
    password_hash_t stored;
    memcpy(stored.hash, user->password_hash, HASH_OUTPUT_SIZE);
    memcpy(stored.salt, user->salt, SALT_SIZE);
    if (!auth_verify_password(password, &stored)) {
        user->failed_logins++;
        if (acs->enforce_lockout && user->failed_logins >= acs->lockout_threshold)
            user->locked_out = 1;
        return -3;
    }
    user->failed_logins = 0;
    user->last_login_time = now;
    memset(out_token, 0, sizeof(*out_token));
    sprintf(out_token->token, "SESS-%u-%llu", session_id_counter++, (unsigned long long)now);
    strncpy(out_token->username, username, MAX_USERNAME_LEN - 1);
    out_token->issued_at = now;
    out_token->expires_at = now + 28800;
    out_token->session_id = session_id_counter - 1;
    out_token->source_ip = src_ip;
    out_token->mfa_verified = 0;
    out_token->active = 1;
    if (user->role_count > 0)
        out_token->active_role = user->roles[0];
    if (acs->session_count < MAX_SESSIONS)
        acs->sessions[acs->session_count++] = *out_token;
    return 0;
}

int acs_mfa_verify(access_control_system_t *acs, const char *token_str,
                   uint32_t totp_code) {
    if (!acs || !token_str) return -1;
    session_token_t *sess = find_session(acs, token_str);
    if (!sess) return -1;
    if (totp_code == 0) return -2;
    sess->mfa_verified = 1;
    return 0;
}

int acs_authorize(const access_control_system_t *acs, const char *token_str,
                  uint16_t required_perms, uint32_t dst_ip) {
    if (!acs || !token_str) return -1;
    session_token_t *sess = find_session((access_control_system_t *)acs, token_str);
    if (!sess || !sess->active) return -1;
    uint64_t now = (uint64_t)time(NULL);
    if (now > sess->expires_at) return -2;
    for (int i = 0; i < acs->role_def_count; i++) {
        if (acs->role_defs[i].role_id == sess->active_role) {
            if (acs->role_defs[i].requires_mfa && !sess->mfa_verified)
                return -3;
            break;
        }
    }
    if (acs->mfa_required_globally && !sess->mfa_verified)
        return -3;
    uint16_t user_perms = acs_get_role_permissions(acs, sess->active_role);
    if ((user_perms & required_perms) != required_perms)
        return -4;
    for (int i = 0; i < acs->acl_count; i++) {
        const acl_entry_t *acl = &acs->acl[i];
        int ip_ok = (acl->src_ip == 0) ||
            ((sess->source_ip & acl->src_mask) == (acl->src_ip & acl->src_mask));
        int dst_ok = (acl->dst_ip == 0) ||
            ((dst_ip & acl->dst_mask) == (acl->dst_ip & acl->dst_mask));
        if (!ip_ok || !dst_ok) continue;
        if (acl->min_role > sess->active_role) continue;
        if (!acl->action) return -5;
        return 0;
    }
    return 0;
}

int acs_logout(access_control_system_t *acs, const char *token_str) {
    if (!acs || !token_str) return -1;
    session_token_t *sess = find_session(acs, token_str);
    if (!sess) return -1;
    sess->active = 0;
    return 0;
}

int acs_check_lockout(access_control_system_t *acs, const char *username) {
    if (!acs || !username) return -1;
    user_account_t *user = find_user(acs, username);
    if (!user) return -1;
    return user->locked_out ? 1 : 0;
}

void acs_expire_sessions(access_control_system_t *acs, uint64_t now) {
    if (!acs) return;
    for (int i = 0; i < acs->session_count; i++) {
        if (acs->sessions[i].active && now > acs->sessions[i].expires_at)
            acs->sessions[i].active = 0;
    }
}

int acs_lock_account(access_control_system_t *acs, const char *username) {
    if (!acs || !username) return -1;
    user_account_t *user = find_user(acs, username);
    if (!user) return -1;
    user->locked_out = 1;
    return 0;
}

int acs_unlock_account(access_control_system_t *acs, const char *username) {
    if (!acs || !username) return -1;
    user_account_t *user = find_user(acs, username);
    if (!user) return -1;
    user->locked_out = 0;
    user->failed_logins = 0;
    return 0;
}