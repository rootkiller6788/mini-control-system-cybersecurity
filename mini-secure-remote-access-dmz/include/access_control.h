#ifndef ACCESS_CONTROL_H
#define ACCESS_CONTROL_H
#include <stdint.h>
#include <stddef.h>

typedef enum {
    ROLE_NONE=0, ROLE_VIEWER=1, ROLE_OPERATOR=2, ROLE_ENGINEER=4,
    ROLE_SUPERVISOR=8, ROLE_ADMINISTRATOR=16, ROLE_AUDITOR=32, ROLE_EMERGENCY=64
} rbac_role_t;

typedef enum {
    PERM_READ_TAG=0x0001, PERM_WRITE_TAG=0x0002, PERM_ACK_ALARM=0x0004,
    PERM_DOWNLOAD_PLC=0x0008, PERM_UPLOAD_PLC=0x0010, PERM_FORCE_IO=0x0020,
    PERM_CHANGE_CONFIG=0x0040, PERM_MANAGE_USERS=0x0080, PERM_VIEW_LOGS=0x0100,
    PERM_EXPORT_DATA=0x0200, PERM_EXECUTE_SCRIPT=0x0400,
    PERM_EMERGENCY_STOP=0x0800, PERM_BYPASS_SAFETY=0x1000,
    PERM_REMOTE_ACCESS=0x2000, PERM_VPN_CONNECT=0x4000, PERM_ALL=0x7FFF
} access_permission_t;

#define MAX_ROLE_NAME 32
typedef struct {
    rbac_role_t role_id;
    char name[MAX_ROLE_NAME];
    uint16_t permissions;
    uint8_t max_session_hours;
    uint8_t requires_mfa;
    uint8_t requires_approval;
    uint32_t max_failed_logins;
} role_definition_t;

#define MAX_USERNAME_LEN 32
#define MAX_USER_ROLES 4
typedef struct {
    char username[MAX_USERNAME_LEN];
    uint8_t password_hash[64];
    uint8_t salt[16];
    rbac_role_t roles[MAX_USER_ROLES];
    uint8_t role_count;
    uint32_t failed_logins;
    uint64_t last_login_time;
    uint64_t account_expiry;
    uint8_t locked_out;
    uint8_t enabled;
    char email[64];
    char full_name[64];
} user_account_t;

typedef struct {
    uint32_t src_ip;
    uint32_t src_mask;
    uint32_t dst_ip;
    uint32_t dst_mask;
    uint16_t required_permissions;
    rbac_role_t min_role;
    uint8_t time_restricted;
    uint8_t allow_vpn;
    uint8_t action;
} acl_entry_t;

#define TOKEN_LENGTH 64
typedef struct {
    char token[TOKEN_LENGTH];
    char username[MAX_USERNAME_LEN];
    uint64_t issued_at;
    uint64_t expires_at;
    uint32_t session_id;
    rbac_role_t active_role;
    uint32_t source_ip;
    uint8_t mfa_verified;
    uint8_t active;
} session_token_t;

#define MAX_USERS 128
#define MAX_ROLE_DEFS 16
#define MAX_ACL 256
#define MAX_SESSIONS 64
typedef struct {
    user_account_t users[MAX_USERS];
    int user_count;
    role_definition_t role_defs[MAX_ROLE_DEFS];
    int role_def_count;
    acl_entry_t acl[MAX_ACL];
    int acl_count;
    session_token_t sessions[MAX_SESSIONS];
    int session_count;
    uint64_t clock_offset;
    uint8_t mfa_required_globally;
    uint8_t enforce_lockout;
    uint32_t lockout_threshold;
    uint32_t lockout_duration_sec;
} access_control_system_t;

void acs_init(access_control_system_t *acs);
int acs_add_role(access_control_system_t *acs, const role_definition_t *role);
int acs_add_user(access_control_system_t *acs, const user_account_t *user);
int acs_add_acl_entry(access_control_system_t *acs, const acl_entry_t *entry);
int acs_authenticate(access_control_system_t *acs, const char *username,
                     const char *password, uint32_t src_ip,
                     session_token_t *out_token);
int acs_mfa_verify(access_control_system_t *acs, const char *token_str,
                   uint32_t totp_code);
int acs_authorize(const access_control_system_t *acs, const char *token_str,
                  uint16_t required_perms, uint32_t dst_ip);
int acs_logout(access_control_system_t *acs, const char *token_str);
int acs_check_lockout(access_control_system_t *acs, const char *username);
void acs_expire_sessions(access_control_system_t *acs, uint64_t now);
uint16_t acs_get_role_permissions(const access_control_system_t *acs,
                                   rbac_role_t role);
int acs_lock_account(access_control_system_t *acs, const char *username);
int acs_unlock_account(access_control_system_t *acs, const char *username);
#endif