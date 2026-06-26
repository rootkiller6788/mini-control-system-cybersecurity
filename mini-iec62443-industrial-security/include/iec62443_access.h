/**
 * @file iec62443_access.h
 * @brief IEC 62443 Access Control — RBAC, ABAC, Authentication (L2/L5)
 *
 * Implements role-based and attribute-based access control models
 * tailored for IACS environments, conforming to IEC 62443-3-3 SR 1.x
 * (Identification and Authentication Control).
 *
 * Knowledge Mapping:
 *   L1 - Definitions: RBAC, ABAC, principle of least privilege
 *   L2 - Core Concepts: Access control matrix, separation of duties
 *   L5 - Algorithms: RBAC role hierarchy resolution, ABAC policy evaluation
 */

#ifndef IEC62443_ACCESS_H
#define IEC62443_ACCESS_H

#include <stdint.h>
#include <time.h>

#define IEC62443_MAX_ROLES      32
#define IEC62443_MAX_PERMISSIONS 128
#define IEC62443_MAX_USERS      64
#define IEC62443_MAX_USERNAME   32
#define IEC62443_MAX_PASSWORD   128

/* ──────────────────────────────────────────────
 * 1. Permissions — Granular access rights
 * ────────────────────────────────────────────── */

typedef enum {
    IEC62443_PERM_NONE            = 0,
    IEC62443_PERM_READ_TAG        = (1u << 0),
    IEC62443_PERM_WRITE_TAG       = (1u << 1),
    IEC62443_PERM_READ_ALARM      = (1u << 2),
    IEC62443_PERM_ACK_ALARM       = (1u << 3),
    IEC62443_PERM_CTRL_SHELVE     = (1u << 4),
    IEC62443_PERM_MODIFY_SETPOINT = (1u << 5),
    IEC62443_PERM_MODIFY_CONFIG   = (1u << 6),
    IEC62443_PERM_DOWNLOAD_PLC    = (1u << 7),
    IEC62443_PERM_UPLOAD_PLC      = (1u << 8),
    IEC62443_PERM_START_PROCESS   = (1u << 9),
    IEC62443_PERM_STOP_PROCESS    = (1u << 10),
    IEC62443_PERM_BYPASS_SIS      = (1u << 11),
    IEC62443_PERM_MANAGE_USERS    = (1u << 12),
    IEC62443_PERM_VIEW_AUDIT      = (1u << 13),
    IEC62443_PERM_MODIFY_NETWORK  = (1u << 14),
    IEC62443_PERM_MODIFY_FW       = (1u << 15),
    IEC62443_PERM_EMERGENCY_STOP  = (1u << 16),
    IEC62443_PERM_VIEW_ENGINEERING = (1u << 17),
    IEC62443_PERM_MODIFY_ENGINEERING = (1u << 18),
    IEC62443_PERM_ALL               = ~0u
} iec62443_permission_t;

/** Convert a permission bitmask to a human-readable concatenated string */
const char* iec62443_permission_to_string(uint32_t perm_mask, char* buf, size_t bufsz);

/* ──────────────────────────────────────────────
 * 2. Roles — IEC 62443-3-3 SR 1.1
 * ────────────────────────────────────────────── */

typedef struct {
    uint32_t role_id;
    char name[32];
    uint32_t permissions;
    uint32_t parent_role_id;  /**< 0 if no parent (for role hierarchy) */
    int requires_mfa;         /**< Multi-factor authentication required */
    int max_session_minutes;  /**< Max session duration */
    int min_password_length;
    int password_expiry_days;
} iec62443_role_t;

/** Predefined IACS roles from IEC 62443 guidelines */
typedef enum {
    IEC62443_ROLE_OPERATOR        = 1,
    IEC62443_ROLE_MAINTENANCE     = 2,
    IEC62443_ROLE_ENGINEER        = 3,
    IEC62443_ROLE_SUPERVISOR      = 4,
    IEC62443_ROLE_SAFETY_OFFICER  = 5,
    IEC62443_ROLE_SECURITY_ADMIN  = 6,
    IEC62443_ROLE_AUDITOR         = 7,
    IEC62443_ROLE_EMERGENCY       = 8
} iec62443_predefined_role_t;

/** Get the predefined role definition */
const iec62443_role_t* iec62443_role_predefined(iec62443_predefined_role_t r);

/* ──────────────────────────────────────────────
 * 3. Users — Identity management
 * ────────────────────────────────────────────── */

typedef enum {
    IEC62443_USER_ACTIVE    = 0,
    IEC62443_USER_LOCKED    = 1,
    IEC62443_USER_EXPIRED   = 2,
    IEC62443_USER_DISABLED  = 3
} iec62443_user_status_t;

typedef struct {
    uint32_t user_id;
    char username[IEC62443_MAX_USERNAME];
    uint32_t role_id;               /**< Primary role assignment */
    uint32_t additional_roles[4];   /**< Additional roles (max 4) */
    uint32_t num_additional_roles;
    iec62443_user_status_t status;
    int failed_login_attempts;
    time_t last_login;
    time_t password_last_changed;
    time_t account_expiry;
    uint32_t zone_restriction_mask; /**< Bitmask of zone IDs user can access */
} iec62443_user_t;

/* ──────────────────────────────────────────────
 * 4. Access Control Engine
 * ────────────────────────────────────────────── */

typedef struct {
    iec62443_role_t roles[IEC62443_MAX_ROLES];
    uint32_t num_roles;
    iec62443_user_t users[IEC62443_MAX_USERS];
    uint32_t num_users;
} iec62443_access_engine_t;

/** Initialize the access control engine */
void iec62443_access_engine_init(iec62443_access_engine_t* eng);

/** Add a role definition */
int iec62443_access_add_role(iec62443_access_engine_t* eng,
                              const iec62443_role_t* role);

/** Add a user */
int iec62443_access_add_user(iec62443_access_engine_t* eng,
                              const iec62443_user_t* user);

/**
 * @brief Check if a user has a specific permission.
 *        Resolves role hierarchy: child role inherits parent permissions.
 *
 * @param eng       Access control engine
 * @param user_id   User to check
 * @param perm      Permission bitmask to check
 * @param zone_id   Zone context (0 = check zone restriction)
 * @return 1 if authorized, 0 if denied
 */
int iec62443_access_check(const iec62443_access_engine_t* eng,
                          uint32_t user_id, uint32_t perm,
                          uint32_t zone_id);

/**
 * @brief Get the effective permissions for a user (resolved through roles).
 *        Returns the union of all role permissions including inherited.
 */
uint32_t iec62443_access_effective_permissions(
    const iec62443_access_engine_t* eng, uint32_t user_id);

/**
 * @brief Separation of Duties (SoD) check per IEC 62443-3-3 SR 1.5.
 *        Two permissions are conflicting if holding both violates SoD.
 *        Returns 1 if conflict detected, 0 if acceptable.
 */
int iec62443_access_sod_conflict(uint32_t perm_a, uint32_t perm_b);

/**
 * @brief Record a login attempt. Updates failed counter, locks on threshold.
 *        Returns 0 on success (account active), -1 on lockout.
 */
int iec62443_access_login_attempt(iec62443_access_engine_t* eng,
                                   uint32_t user_id, int success);

/* ──────────────────────────────────────────────
 * 5. Session Management — IEC 62443-3-3 SR 1.7
 *
 * Each IACS session must be tracked and timed.
 * ────────────────────────────────────────────── */

typedef struct {
    uint32_t session_id;
    uint32_t user_id;
    time_t login_time;
    time_t last_activity;
    int max_duration_minutes;
    int is_active;
} iec62443_session_t;

/** Create a new session. Returns session_id, 0 on failure. */
uint32_t iec62443_session_create(iec62443_session_t* sessions,
                                  uint32_t max_sessions,
                                  iec62443_access_engine_t* eng,
                                  uint32_t user_id,
                                  int max_duration_minutes);

/** Check/terminate expired sessions. Returns number terminated. */
uint32_t iec62443_session_purge_expired(iec62443_session_t* sessions,
                                         uint32_t max_sessions,
                                         time_t now);

#endif /* IEC62443_ACCESS_H */
