#ifndef RBAC_CORE_H
#define RBAC_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ================================================================
 * L1: Core Definitions ? RBAC Role, Permission, Session types
 * Standards: NIST INCITS 359-2004, IEC 62443-4-2, IEC 62443-3-3
 * ================================================================ */

/**
 * IEC 62443-3-3 / NIST SP 800-82 RBAC Role Classification
 *
 * Each role maps to specific industrial control system operations.
 * Hierarchy: VIEWER < OPERATOR < SUPERVISOR < ENGINEER < ADMINISTRATOR
 * AUDITOR runs orthogonal (no operational access, only read audit trails).
 */
typedef enum {
    RBAC_ROLE_NONE         = 0x00,
    RBAC_ROLE_VIEWER       = 0x01,  /* read-only monitoring */
    RBAC_ROLE_OPERATOR     = 0x02,  /* start/stop, setpoint adjustment */
    RBAC_ROLE_SUPERVISOR   = 0x03,  /* override interlock, batch management */
    RBAC_ROLE_ENGINEER     = 0x04,  /* download logic, tune loops, configure IO */
    RBAC_ROLE_ADMINISTRATOR= 0x05,  /* user management, backup/restore, system config */
    RBAC_ROLE_AUDITOR      = 0x06,  /* read audit trails only, no operational access */
    RBAC_ROLE_EMERGENCY    = 0x07,  /* emergency override, physical safety bypass */
    RBAC_ROLE_MAX
} rbac_role_enum_t;

/**
 * NIST INCITS 359-2004 RBAC Permission Set
 *
 * Each permission maps to a specific controller action (IEC 62443-4-2 CR 2.1).
 * Permissions are orthogonal ? a role may have any subset.
 * Uses bitmask encoding for O(1) union/intersection/difference operations.
 */
typedef uint32_t rbac_permission_mask_t;

#define PERM_NONE             0x00000000u
#define PERM_READ_STATUS      0x00000001u
#define PERM_READ_CONFIG      0x00000002u
#define PERM_WRITE_SETPOINT   0x00000004u
#define PERM_WRITE_PARAM      0x00000008u
#define PERM_START_STOP       0x00000010u
#define PERM_ACK_ALARM        0x00000020u
#define PERM_FORCE_IO         0x00000040u
#define PERM_DOWNLOAD         0x00000080u
#define PERM_UPLOAD           0x00000100u
#define PERM_ONLINE_EDIT      0x00000200u
#define PERM_USER_ADMIN       0x00000400u
#define PERM_ROLE_ADMIN       0x00000800u
#define PERM_AUDIT_READ       0x00001000u
#define PERM_AUDIT_CLEAR      0x00002000u
#define PERM_SYSTEM_CONFIG    0x00004000u
#define PERM_BACKUP_RESTORE   0x00008000u
#define PERM_FIRMWARE_UPDATE  0x00010000u
#define PERM_NETWORK_CONFIG   0x00020000u
#define PERM_EMERGENCY_STOP   0x00040000u
#define PERM_BYPASS_SAFETY    0x00080000u
#define PERM_CALIBRATE        0x00100000u
#define PERM_ALL              0xFFFFFFFFu

/**
 * Authentication factor types (NIST SP 800-63B)
 * Multi-factor authentication combines factors from different classes:
 * knowledge (password), possession (token), inherence (biometric).
 */
typedef enum {
    AUTH_FACTOR_NONE        = 0,
    AUTH_FACTOR_PASSWORD    = 1,  /* something you know */
    AUTH_FACTOR_TOKEN       = 2,  /* something you have (HOTP/TOTP, RFC 6238) */
    AUTH_FACTOR_BIOMETRIC   = 3,  /* something you are */
    AUTH_FACTOR_CERTIFICATE = 4,  /* X.509 client certificate (IEC 62351-4) */
    AUTH_FACTOR_LOCATION    = 5,  /* Geo-fencing / network zone */
    AUTH_FACTOR_BEHAVIOR    = 6,  /* behavioral keystroke dynamics */
    AUTH_FACTOR_MAX
} auth_factor_t;

/**
 * Authentication level (IEC 62443-4-2 CR 1.1)
 * Higher SL (Security Level) requires stronger authentication.
 */
typedef enum {
    AUTH_LEVEL_NONE      = 0,  /* unauthenticated (public data only) */
    AUTH_LEVEL_SINGLE    = 1,  /* single-factor authentication */
    AUTH_LEVEL_TWO       = 2,  /* two-factor (MFA) */
    AUTH_LEVEL_THREE     = 3,  /* three-factor authentication */
    AUTH_LEVEL_ADAPTIVE  = 4   /* context-aware adaptive authentication */
} auth_level_t;

/**
 * Session state machine (NIST SP 800-63B ?4)
 * Tracks the lifecycle of an authenticated session from creation to termination.
 */
typedef enum {
    SESSION_INACTIVE      = 0,
    SESSION_AUTHENTICATING = 1,
    SESSION_AUTHENTICATED  = 2,
    SESSION_ACTIVE         = 3,
    SESSION_EXPIRING       = 4,
    SESSION_EXPIRED        = 5,
    SESSION_LOCKED         = 6,
    SESSION_TERMINATED     = 7
} session_state_t;

/* ??? Configuration Constants ???????????????????????????????? */

#define RBAC_MAX_ROLES_PER_USER       16
#define RBAC_MAX_PERMISSIONS_PER_ROLE 32
#define RBAC_MAX_USERS               256
#define RBAC_MAX_ROLES                64
#define RBAC_MAX_SESSIONS            512
#define RBAC_USERNAME_MAX_LEN         32
#define RBAC_PASSWORD_MAX_LEN        128
#define RBAC_SALT_LEN                 32
#define RBAC_HASH_LEN                 64
#define RBAC_TOKEN_LEN                16
#define RBAC_SESSION_ID_LEN           64
#define RBAC_AUDIT_ENTRY_MAX_LEN     512
#define RBAC_MAX_ROLE_NAME_LEN        48
#define RBAC_MAX_DESC_LEN            256
#define RBAC_MAX_FAILED_ATTEMPTS       5
#define RBAC_LOCKOUT_DURATION_SEC   1800  /* 30 minutes */
#define RBAC_DEFAULT_SESSION_TTL_SEC  3600 /* 1 hour */
#define RBAC_MAX_ACTIONS_BEFORE_LOCK   10

/* ================================================================
 * L2: Core Data Structures ? RBAC0/RBAC1/RBAC2/RBAC3 (Sandhu 1996)
 * ================================================================ */

/**
 * RBAC Permission Entry with constraints
 *
 * Extends basic RBAC0 with time-of-day, zone-based, and approval
 * constraints per IEC 62443-4-2 CR 2.3 and NERC CIP-004-6.
 */
typedef struct {
    rbac_permission_mask_t mask;
    uint8_t  time_restrict_hour_start; /* 0-23, 255 = no time restriction */
    uint8_t  time_restrict_hour_end;
    uint32_t zone_restrict;   /* allowed zones bitmap (0 = all zones) */
    bool     requires_approval; /* dual-approval SoD (IEC 62443-3-3 CR 2.3) */
} rbac_permission_t;

/**
 * RBAC Role (NIST RBAC Standard ?2.2, Sandhu et al. 1996)
 *
 * Supports full RBAC3 model:
 *   RBAC0 ? flat roles with permissions
 *   RBAC1 ? hierarchical role inheritance (parent_role_ids)
 *   RBAC2 ? constraints: SoD (mutex), cardinality (max_active_users)
 *   RBAC3 ? unified model incorporating both RBAC1 and RBAC2
 */
typedef struct {
    uint32_t          role_id;
    char              name[RBAC_MAX_ROLE_NAME_LEN];
    char              description[RBAC_MAX_DESC_LEN];
    rbac_permission_t permissions[RBAC_MAX_PERMISSIONS_PER_ROLE];
    uint8_t           permission_count;
    uint32_t          parent_role_ids[8];  /* RBAC1: role hierarchy */
    uint8_t           parent_count;
    bool              is_mutex_group_leader; /* SoD: leader flag */
    uint32_t          mutex_role_id;       /* 0 = no mutex */
    uint16_t          max_active_users;    /* cardinality constraint (0=unlimited) */
    auth_level_t      min_auth_level;      /* minimum authentication strength */
} rbac_role_t;

/**
 * RBAC User
 *
 * Supports credential versioning, lockout policy, MFA enrollment.
 * Password hash is NOT stored here ? see credential_manager.h for
 * separate credential storage (security boundary).
 */
typedef struct {
    uint32_t    user_id;
    char        username[RBAC_USERNAME_MAX_LEN];
    char        display_name[64];
    uint32_t    assigned_roles[RBAC_MAX_ROLES_PER_USER];
    uint8_t     assigned_role_count;
    uint32_t    primary_role;
    bool        is_disabled;
    bool        is_locked_out;
    uint8_t     failed_attempts;
    uint64_t    locked_until;
    auth_level_t required_auth_level;
    uint8_t     mfa_secret[RBAC_TOKEN_LEN];
    bool        mfa_enabled;
    uint8_t     credential_version;
    uint64_t    password_last_changed;
    uint64_t    created_at;
    uint64_t    last_login_at;
} rbac_user_t;

/**
 * RBAC Session (NIST RBAC Standard ?3.3)
 *
 * A session maps a user to a subset of their assigned roles.
 * Implements dynamic SoD: mutually exclusive roles cannot be activated simultaneously.
 * Session tracking enables audit trail correlation.
 */
typedef struct {
    uint8_t          session_id[RBAC_SESSION_ID_LEN];
    uint32_t         user_id;
    uint32_t         active_roles[RBAC_MAX_ROLES_PER_USER];
    uint8_t          active_role_count;
    session_state_t  state;
    auth_level_t     auth_level_achieved;
    uint64_t         created_at;
    uint64_t         last_activity_at;
    uint64_t         expires_at;
    uint32_t         source_ip;
    uint16_t         source_port;
    uint8_t          auth_factor_count;
    uint32_t         failed_action_count;
    bool             is_privileged_session; /* PAM: extra auditing per IEC 62443-3-3 CR 2.4 */
} rbac_session_t;

/* ??? Authentication Result Codes ???????????????????????????? */

typedef enum {
    AUTH_OK                  = 0,
    AUTH_ERR_INVALID_USER    = 1,
    AUTH_ERR_BAD_PASSWORD    = 2,
    AUTH_ERR_USER_DISABLED   = 3,
    AUTH_ERR_USER_LOCKED     = 4,
    AUTH_ERR_MFA_REQUIRED    = 5,
    AUTH_ERR_MFA_FAILED      = 6,
    AUTH_ERR_SESSION_EXPIRED = 7,
    AUTH_ERR_INSUFFICIENT    = 8,
    AUTH_ERR_PERM_DENIED     = 9,
    AUTH_ERR_SOD_CONFLICT    = 10,
    AUTH_ERR_ROLE_NOT_ASSIGNED = 11,
    AUTH_ERR_MAX_SESSIONS    = 12,
    AUTH_ERR_CARDINALITY     = 13, /* role cardinality limit reached */
    AUTH_ERR_TIME_RESTRICTED = 14, /* action blocked by time restriction */
    AUTH_ERR_ZONE_RESTRICTED = 15, /* action blocked by zone restriction */
    AUTH_ERR_INTERNAL        = 99
} auth_result_t;

/**
 * IEC 62443-3-3 Foundational Requirements (FR)
 * Mapping authorization decisions to security requirement categories.
 */
typedef enum {
    IAC_FR1 = 0x01, /* Identification and authentication control */
    IAC_FR2 = 0x02, /* Use control */
    IAC_FR3 = 0x04, /* System integrity */
    IAC_FR4 = 0x08, /* Data confidentiality */
    IAC_FR5 = 0x10, /* Restricted data flow */
    IAC_FR6 = 0x20, /* Timely response to events */
    IAC_FR7 = 0x40  /* Resource availability */
} iec62443_fr_t;

/**
 * Audit event severity aligned with Syslog RFC 5424
 */
typedef enum {
    AUDIT_EMERGENCY = 0,  /* system unusable */
    AUDIT_ALERT     = 1,  /* immediate action required */
    AUDIT_CRITICAL  = 2,  /* critical conditions */
    AUDIT_ERROR     = 3,  /* error conditions */
    AUDIT_WARNING   = 4,  /* warning conditions */
    AUDIT_NOTICE    = 5,  /* normal but significant */
    AUDIT_INFO      = 6,  /* informational */
    AUDIT_DEBUG     = 7   /* debug-level messages */
} audit_severity_t;

/**
 * Audit Log Entry ? immutable log record per WORM principle for OT systems.
 * Integrity verified via SHA-256 hash over all preceding fields.
 */
typedef struct {
    uint64_t         sequence_id;   /* monotonic counter (tamper-evident) */
    uint64_t         timestamp;     /* epoch seconds */
    uint32_t         user_id;
    uint32_t         session_id_hash;
    uint8_t          event_type;
    audit_severity_t severity;
    char             message[RBAC_AUDIT_ENTRY_MAX_LEN];
    uint32_t         source_ip;
    iec62443_fr_t    fr_category;
    uint8_t          integrity_hash[32]; /* SHA-256 over fields above */
} audit_entry_t;

/* ================================================================
 * L2: Core System API
 * ================================================================ */

/**
 * Initialize the RBAC subsystem with empty role/user/session stores.
 * Complexity: O(1). Returns 0 on success, -1 on failure.
 */
int rbac_init(void);

/**
 * Destroy the RBAC subsystem. Securely zeros all credential storage.
 * Complexity: O(N) where N = total users. Returns 0 on success.
 */
int rbac_destroy(void);

/**
 * Get the count of registered users O(1).
 */
uint32_t rbac_get_user_count(void);

/**
 * Get the count of defined roles O(1).
 */
uint32_t rbac_get_role_count(void);

/* ================================================================
 * L3: Role Management ? Engineering Structures
 * ================================================================ */

uint32_t rbac_role_create(const char *name, const char *desc);
int rbac_role_delete(uint32_t role_id);
int rbac_role_grant_permission(uint32_t role_id, rbac_permission_t perm);
int rbac_role_revoke_permission(uint32_t role_id, rbac_permission_mask_t mask);
int rbac_role_set_parent(uint32_t child_role_id, uint32_t parent_role_id);
int rbac_role_remove_parent(uint32_t child_role_id, uint32_t parent_role_id);
int rbac_role_set_mutex(uint32_t role_a_id, uint32_t role_b_id);
int rbac_role_clear_mutex(uint32_t role_id);
int rbac_role_set_cardinality(uint32_t role_id, uint16_t max_active);
int rbac_role_set_min_auth_level(uint32_t role_id, auth_level_t level);
const rbac_role_t *rbac_role_get(uint32_t role_id);
const rbac_role_t *rbac_role_get_by_name(const char *name);

/**
 * Compute the effective permission set for a role including all
 * inherited permissions from the role hierarchy (RBAC1).
 *
 * Uses recursive DFS traversal over parent DAG with visited-set
 * to prevent infinite loops from misplaced cycles.
 *
 * Complexity: O(D * P) where D = hierarchy depth, P = avg permissions.
 *
 * @param role_id   Target role
 * @param perm_mask Output: combined permission bitmask
 * @param count     Output: number of distinct permission entries considered
 * @return 0 on success, -1 if role not found
 */
int rbac_role_effective_permissions(uint32_t role_id,
                                     rbac_permission_mask_t *perm_mask,
                                     uint8_t *count);

/**
 * Count active sessions that include this role.
 * Used for cardinality enforcement.
 * Complexity: O(S * R) where S = sessions, R = roles per session.
 */
int rbac_role_count_active_sessions(uint32_t role_id, uint16_t *count);

int rbac_role_enum_ids(uint32_t *ids, uint32_t max, uint32_t *count);

/* ================================================================
 * L3: User Management ? Engineering Structures
 * ================================================================ */

uint32_t rbac_user_create(const char *username, const char *display_name);
int rbac_user_delete(uint32_t user_id);
int rbac_user_assign_role(uint32_t user_id, uint32_t role_id);
int rbac_user_revoke_role(uint32_t user_id, uint32_t role_id);
int rbac_user_set_primary_role(uint32_t user_id, uint32_t role_id);
int rbac_user_set_enabled(uint32_t user_id, bool enabled);
int rbac_user_set_mfa_enabled(uint32_t user_id, bool enabled);
int rbac_user_set_mfa_secret(uint32_t user_id, const uint8_t secret[RBAC_TOKEN_LEN]);

/**
 * Record a failed authentication attempt. Triggers lockout after
 * RBAC_MAX_FAILED_ATTEMPTS consecutive failures (NIST SP 800-63B ?5.2.2).
 *
 * Complexity: O(log N). Returns 0 on success.
 */
int rbac_user_record_failed_attempt(uint32_t user_id);
int rbac_user_reset_failed_attempts(uint32_t user_id);
int rbac_user_lock(uint32_t user_id, uint64_t duration_sec);
int rbac_user_unlock(uint32_t user_id);
const rbac_user_t *rbac_user_get(uint32_t user_id);
const rbac_user_t *rbac_user_get_by_name(const char *username);

/**
 * Get effective roles for a user ? all assigned roles expanded
 * through role hierarchy closure.
 *
 * Complexity: O(R * D) where R = assigned roles, D = hierarchy depth.
 */
int rbac_user_effective_roles(uint32_t user_id,
                               uint32_t *roles,
                               uint8_t max_roles,
                               uint8_t *count);

/**
 * Core authorization decision: check if a user has a specific permission
 * considering all assigned roles and their full hierarchy.
 *
 * This is the RBAC3 permission check per NIST INCITS 359-2004 ?3.1.
 * Implements the permission review algorithm described in Sandhu (1996):
 *   1. Collect all roles assigned to user
 *   2. For each role, compute effective permissions (including inherited)
 *   3. Union all effective permission masks
 *   4. Test if requested permission bit is present
 *
 * Complexity: O(R * D * P) where R = roles, D = depth, P = permissions.
 */
int rbac_user_has_permission(uint32_t user_id,
                              rbac_permission_mask_t perm,
                              bool *result);

/**
 * Count how many users have a specific role assigned.
 * O(N) scan over all users.
 */
int rbac_user_count_assigned(uint32_t role_id, uint32_t *count);

int rbac_user_enum_ids(uint32_t *ids, uint32_t max, uint32_t *count);

/* ================================================================
 * L3: Session Management ? Engineering Structures
 * ================================================================ */

auth_result_t rbac_session_create(uint32_t user_id,
                                   const uint32_t *roles,
                                   uint8_t role_count,
                                   uint8_t session_id_out[RBAC_SESSION_ID_LEN]);
int rbac_session_terminate(const uint8_t session_id[RBAC_SESSION_ID_LEN]);
int rbac_session_renew(const uint8_t session_id[RBAC_SESSION_ID_LEN],
                        uint32_t duration_sec);
auth_result_t rbac_session_validate(const uint8_t session_id[RBAC_SESSION_ID_LEN],
                                     session_state_t *state_out);
int rbac_session_reap_expired(uint32_t *expired_count);
int rbac_session_get_for_user(uint32_t user_id,
                               uint8_t ids[][RBAC_SESSION_ID_LEN],
                               uint8_t max,
                               uint8_t *count);
int rbac_session_record_action(const uint8_t session_id[RBAC_SESSION_ID_LEN],
                                bool is_failure);
int rbac_session_lock(const uint8_t session_id[RBAC_SESSION_ID_LEN]);
int rbac_session_get_active_count(uint32_t *count);

/**
 * Get the session object for direct access (internal use by auth engine).
 * Returns NULL if session not found.
 */
rbac_session_t *rbac_session_get(const uint8_t session_id[RBAC_SESSION_ID_LEN]);

/* ================================================================
 * L5: Authorization with Zone/Time Constraints
 * ================================================================ */

/**
 * Industrial-grade authorization decision incorporating:
 *   - RBAC1 role hierarchy
 *   - RBAC2 SoD constraints (mutual exclusion)
 *   - RBAC2 cardinality constraints
 *   - Session-level role activation
 *   - Time-of-day restrictions (IEC 62443-4-2 CR 2.3)
 *   - Zone-based restrictions (IEC 62443 zone/conduit model)
 *   - Minimum authentication level requirements
 *   - Session lockout from excessive failed actions
 *
 * This function is the single authorization gate for all controller
 * operations. It implements the principle of least privilege with
 * defense-in-depth constraint evaluation.
 *
 * @param session_id  Active authenticated session
 * @param perm        Requested permission bitmask
 * @param zone_id     Zone where the action originates (0 = no zone check)
 * @param result      Output: true if authorized
 * @return AUTH_OK on successful evaluation, error code on system error
 */
auth_result_t rbac_authorize_action(const uint8_t session_id[RBAC_SESSION_ID_LEN],
                                     rbac_permission_mask_t perm,
                                     uint32_t zone_id,
                                     bool *result);

/* ??? Utility String Converters ?????????????????????????????? */

const char *rbac_role_name(rbac_role_enum_t role_enum);
const char *auth_result_string(auth_result_t result);
const char *session_state_string(session_state_t state);
const char *auth_factor_string(auth_factor_t factor);
const char *audit_severity_string(audit_severity_t severity);

#ifdef __cplusplus
}

/* ---- Additional utility declarations ---- */
const char *audit_severity_string(audit_severity_t severity);
int rbac_role_enum_ids(uint32_t *ids, uint32_t max, uint32_t *count);
int rbac_user_enum_ids(uint32_t *ids, uint32_t max, uint32_t *count);
int rbac_session_get_active_count(uint32_t *count);
rbac_session_t *rbac_session_get(const uint8_t session_id[RBAC_SESSION_ID_LEN]);

/* ---- Extended: User lockout management ---- */
int rbac_user_record_failed_attempt(uint32_t user_id);
int rbac_user_reset_failed_attempts(uint32_t user_id);
int rbac_user_lock(uint32_t user_id, uint64_t duration_sec);
int rbac_user_unlock(uint32_t user_id);
int rbac_user_set_mfa_enabled(uint32_t user_id, bool enabled);
int rbac_user_set_mfa_secret(uint32_t user_id, const uint8_t secret[RBAC_TOKEN_LEN]);
#endif

#endif /* RBAC_CORE_H */