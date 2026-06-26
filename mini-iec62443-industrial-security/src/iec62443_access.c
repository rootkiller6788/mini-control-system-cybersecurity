/**
 * @file iec62443_access.c
 * @brief Access Control Implementation for IACS (L2/L5)
 *
 * Implements role-based access control (RBAC) with role hierarchy,
 * multi-role assignment, zone-restricted access, separation of
 * duties (SoD) enforcement, and session management.
 *
 * Knowledge points:
 *   L2 - RBAC model (NIST RBAC standard), Principle of Least Privilege
 *   L2 - Separation of Duties, Zone-based access restriction
 *   L5 - Role hierarchy resolution, Permission inheritance
 *   L7 - IACS-specific roles (Operator, Engineer, Safety Officer)
 */

#include <string.h>
#include <stdlib.h>
#include <time.h>
#include "../include/iec62443_access.h"

/* ──────────────────────────────────────────────
 * L1: Permission Bitmask to String
 *
 * Converts a 32-bit permission bitmask to a human-
 * readable concatenated string. Used for audit
 * logging and operator display.
 * ────────────────────────────────────────────── */

const char* iec62443_permission_to_string(uint32_t perm_mask, char* buf, size_t bufsz)
{
    if (buf == NULL || bufsz == 0) return "";
    buf[0] = '\0';
    if (bufsz < 16) return buf;

    static const char* perm_names[] = {
        "READ_TAG", "WRITE_TAG", "READ_ALARM", "ACK_ALARM",
        "SHELVE", "MOD_SETPT", "MOD_CFG", "DWLD_PLC",
        "UPLD_PLC", "START", "STOP", "BYPASS_SIS",
        "MANAGE_USERS", "VIEW_AUDIT", "MOD_NET", "MOD_FW",
        "EMG_STOP", "VIEW_ENG", "MOD_ENG"
    };
    const int num_perms = sizeof(perm_names) / sizeof(perm_names[0]);
    size_t pos = 0;

    for (int i = 0; i < num_perms && i < 19 && pos < bufsz - 16; i++) {
        if (perm_mask & (1u << i)) {
            if (pos > 0) buf[pos++] = '|';
            size_t len = strlen(perm_names[i]);
            if (pos + len >= bufsz - 1) break;
            memcpy(buf + pos, perm_names[i], len);
            pos += len;
        }
    }
    buf[pos] = '\0';
    return buf;
}

/* ──────────────────────────────────────────────
 * L5.1: Predefined IACS Roles
 *
 * IEC 62443-3-3 SR 1.4 requires role-based access
 * control. These predefined roles map to typical
 * IACS personnel functions.
 * ────────────────────────────────────────────── */

static const iec62443_role_t predefined_roles[] = {
    { IEC62443_ROLE_OPERATOR, "Operator",
      IEC62443_PERM_READ_TAG | IEC62443_PERM_READ_ALARM |
      IEC62443_PERM_ACK_ALARM | IEC62443_PERM_START_PROCESS |
      IEC62443_PERM_STOP_PROCESS | IEC62443_PERM_EMERGENCY_STOP,
      0, 0, 480, 8, 90 }, /* 8-hour shift, 90-day password */

    { IEC62443_ROLE_MAINTENANCE, "Maintenance Technician",
      IEC62443_PERM_READ_TAG | IEC62443_PERM_WRITE_TAG |
      IEC62443_PERM_READ_ALARM | IEC62443_PERM_ACK_ALARM |
      IEC62443_PERM_CTRL_SHELVE,
      0, 0, 480, 8, 60 },

    { IEC62443_ROLE_ENGINEER, "Control Engineer",
      IEC62443_PERM_READ_TAG | IEC62443_PERM_WRITE_TAG |
      IEC62443_PERM_READ_ALARM | IEC62443_PERM_ACK_ALARM |
      IEC62443_PERM_MODIFY_SETPOINT | IEC62443_PERM_MODIFY_CONFIG |
      IEC62443_PERM_DOWNLOAD_PLC | IEC62443_PERM_UPLOAD_PLC |
      IEC62443_PERM_VIEW_ENGINEERING | IEC62443_PERM_MODIFY_ENGINEERING,
      0, 0, 480, 10, 60 },

    { IEC62443_ROLE_SUPERVISOR, "Shift Supervisor",
      IEC62443_PERM_READ_TAG | IEC62443_PERM_WRITE_TAG |
      IEC62443_PERM_READ_ALARM | IEC62443_PERM_ACK_ALARM |
      IEC62443_PERM_CTRL_SHELVE | IEC62443_PERM_MODIFY_SETPOINT |
      IEC62443_PERM_START_PROCESS | IEC62443_PERM_STOP_PROCESS |
      IEC62443_PERM_EMERGENCY_STOP | IEC62443_PERM_VIEW_AUDIT,
      IEC62443_ROLE_OPERATOR, 0, 720, 10, 60 }, /* Inherits Operator */

    { IEC62443_ROLE_SAFETY_OFFICER, "Safety Officer",
      IEC62443_PERM_READ_TAG | IEC62443_PERM_READ_ALARM |
      IEC62443_PERM_ACK_ALARM | IEC62443_PERM_BYPASS_SIS |
      IEC62443_PERM_EMERGENCY_STOP | IEC62443_PERM_VIEW_AUDIT,
      0, 1, 480, 12, 30 }, /* Requires MFA */

    { IEC62443_ROLE_SECURITY_ADMIN, "Security Administrator",
      IEC62443_PERM_MANAGE_USERS | IEC62443_PERM_VIEW_AUDIT |
      IEC62443_PERM_MODIFY_NETWORK | IEC62443_PERM_MODIFY_FW |
      IEC62443_PERM_MODIFY_CONFIG,
      0, 1, 240, 14, 30 }, /* Requires MFA */

    { IEC62443_ROLE_AUDITOR, "Compliance Auditor",
      IEC62443_PERM_VIEW_AUDIT | IEC62443_PERM_READ_TAG |
      IEC62443_PERM_READ_ALARM | IEC62443_PERM_VIEW_ENGINEERING,
      0, 0, 240, 10, 90 }, /* Read-only across systems */

    { IEC62443_ROLE_EMERGENCY, "Emergency Response",
      IEC62443_PERM_EMERGENCY_STOP | IEC62443_PERM_STOP_PROCESS |
      IEC62443_PERM_START_PROCESS | IEC62443_PERM_ACK_ALARM |
      IEC62443_PERM_BYPASS_SIS,
      0, 0, 60, 6, 365 } /* Short sessions, annual password change */
};

const iec62443_role_t* iec62443_role_predefined(iec62443_predefined_role_t r)
{
    if (r < IEC62443_ROLE_OPERATOR || r > IEC62443_ROLE_EMERGENCY) return NULL;
    return &predefined_roles[r - 1];
}

/* ──────────────────────────────────────────────
 * L5.2: Access Control Engine
 * ────────────────────────────────────────────── */

void iec62443_access_engine_init(iec62443_access_engine_t* eng)
{
    if (eng == NULL) return;
    memset(eng, 0, sizeof(*eng));
}

int iec62443_access_add_role(iec62443_access_engine_t* eng,
                              const iec62443_role_t* role)
{
    if (eng == NULL || role == NULL) return -1;
    if (eng->num_roles >= IEC62443_MAX_ROLES) return -1;
    eng->roles[eng->num_roles] = *role;
    eng->num_roles++;
    return 0;
}

int iec62443_access_add_user(iec62443_access_engine_t* eng,
                              const iec62443_user_t* user)
{
    if (eng == NULL || user == NULL) return -1;
    if (eng->num_users >= IEC62443_MAX_USERS) return -1;
    eng->users[eng->num_users] = *user;
    eng->num_users++;
    return 0;
}

/* ──────────────────────────────────────────────
 * L5.3: Effective Permissions Computation
 *
 * Resolves a user's effective permissions by:
 *   1. Finding the primary role's permissions
 *   2. Walking the role hierarchy (parent → grandparent)
 *   3. Adding additional roles' permissions
 *   4. Taking the union (bitwise OR) of all
 *
 * This implements the NIST RBAC standard hierarchical
 * role model, adapted for IACS per IEC 62443-3-3.
 * ────────────────────────────────────────────── */

uint32_t iec62443_access_effective_permissions(
    const iec62443_access_engine_t* eng, uint32_t user_id)
{
    if (eng == NULL) return 0;

    /* Find user */
    const iec62443_user_t* user = NULL;
    for (uint32_t i = 0; i < eng->num_users; i++) {
        if (eng->users[i].user_id == user_id) {
            user = &eng->users[i];
            break;
        }
    }
    if (user == NULL || user->status != IEC62443_USER_ACTIVE) return 0;

    uint32_t effective = 0;

    /* Resolve primary role + hierarchy */
    uint32_t role_id = user->role_id;
    for (int depth = 0; depth < 10; depth++) { /* Max hierarchy depth = 10 */
        const iec62443_role_t* role = NULL;
        for (uint32_t j = 0; j < eng->num_roles; j++) {
            if (eng->roles[j].role_id == role_id) {
                role = &eng->roles[j];
                break;
            }
        }
        if (role == NULL) break;
        effective |= role->permissions;
        if (role->parent_role_id == 0) break;
        role_id = role->parent_role_id;
    }

    /* Add additional roles */
    for (uint32_t a = 0; a < user->num_additional_roles && a < 4; a++) {
        uint32_t add_role_id = user->additional_roles[a];
        for (int depth = 0; depth < 10; depth++) {
            const iec62443_role_t* role = NULL;
            for (uint32_t j = 0; j < eng->num_roles; j++) {
                if (eng->roles[j].role_id == add_role_id) {
                    role = &eng->roles[j];
                    break;
                }
            }
            if (role == NULL) break;
            effective |= role->permissions;
            if (role->parent_role_id == 0) break;
            add_role_id = role->parent_role_id;
        }
    }

    return effective;
}

/* ──────────────────────────────────────────────
 * L5.4: Access Check with Zone Restriction
 *
 * Evaluates whether a user is authorized to perform
 * an action (perm) in a specific zone.
 *
 * Checks in order:
 *   1. User exists and is active
 *   2. Zone restriction: user must have access to the zone
 *   3. Permission check: user's effective permissions
 *      must include the requested permission
 *
 * Returns: 1 = authorized, 0 = denied
 * ────────────────────────────────────────────── */

int iec62443_access_check(const iec62443_access_engine_t* eng,
                          uint32_t user_id, uint32_t perm,
                          uint32_t zone_id)
{
    if (eng == NULL) return 0;

    /* Find user */
    const iec62443_user_t* user = NULL;
    for (uint32_t i = 0; i < eng->num_users; i++) {
        if (eng->users[i].user_id == user_id) {
            user = &eng->users[i];
            break;
        }
    }
    if (user == NULL) return 0;
    if (user->status != IEC62443_USER_ACTIVE) return 0;

    /* Zone restriction check (bit 0 = no restriction) */
    if (user->zone_restriction_mask != 0 && zone_id != 0) {
        if (!(user->zone_restriction_mask & (1u << (zone_id & 0x1F)))) {
            return 0; /* User restricted from this zone */
        }
    }

    /* Permission check */
    uint32_t effective = iec62443_access_effective_permissions(eng, user_id);
    return ((effective & perm) == perm) ? 1 : 0;
}

/* ──────────────────────────────────────────────
 * L2.5: Separation of Duties (SoD) Check
 *
 * Certain permission pairs create a conflict of
 * interest if held by the same user.
 *
 * Conflicts defined per IEC 62443-3-3 SR 1.5:
 *   - MODIFY_CONFIG + MANAGE_USERS
 *   - DOWNLOAD_PLC + MODIFY_FW
 *   - BYPASS_SIS + any operational permission
 *   - VIEW_AUDIT + MODIFY_CONFIG (self-audit)
 * ────────────────────────────────────────────── */

int iec62443_access_sod_conflict(uint32_t perm_a, uint32_t perm_b)
{
    /* Conflict matrix: pairs of permissions that cannot coexist */
    static const uint32_t conflict_pairs[][2] = {
        { IEC62443_PERM_MODIFY_CONFIG, IEC62443_PERM_MANAGE_USERS },
        { IEC62443_PERM_DOWNLOAD_PLC,  IEC62443_PERM_MODIFY_FW },
        { IEC62443_PERM_BYPASS_SIS,    IEC62443_PERM_MODIFY_CONFIG },
        { IEC62443_PERM_BYPASS_SIS,    IEC62443_PERM_DOWNLOAD_PLC },
        { IEC62443_PERM_MODIFY_CONFIG, IEC62443_PERM_VIEW_AUDIT },
        { IEC62443_PERM_MANAGE_USERS,  IEC62443_PERM_MODIFY_FW },
        { 0, 0 } /* Sentinel */
    };

    for (int i = 0; conflict_pairs[i][0] != 0; i++) {
        uint32_t p1 = conflict_pairs[i][0];
        uint32_t p2 = conflict_pairs[i][1];
        /* Check if both permissions are present across the two masks */
        if ((perm_a & p1) && (perm_b & p2)) return 1;
        if ((perm_a & p2) && (perm_b & p1)) return 1;
    }
    return 0;
}

/* ──────────────────────────────────────────────
 * L5.6: Login Attempt Tracking with Lockout
 *
 * Implements brute-force protection per
 * IEC 62443-3-3 SR 1.11:
 *   - 5 failed attempts → account locked
 *   - Successful login resets counter
 *   - Locked accounts require admin reset
 * ────────────────────────────────────────────── */

#define MAX_FAILED_ATTEMPTS 5

int iec62443_access_login_attempt(iec62443_access_engine_t* eng,
                                   uint32_t user_id, int success)
{
    if (eng == NULL) return -1;

    iec62443_user_t* user = NULL;
    for (uint32_t i = 0; i < eng->num_users; i++) {
        if (eng->users[i].user_id == user_id) {
            user = &eng->users[i];
            break;
        }
    }
    if (user == NULL) return -1;

    if (user->status == IEC62443_USER_LOCKED) return -1;
    if (user->status == IEC62443_USER_DISABLED) return -1;

    if (success) {
        user->failed_login_attempts = 0;
        user->last_login = time(NULL);
        return 0;
    } else {
        user->failed_login_attempts++;
        if (user->failed_login_attempts >= MAX_FAILED_ATTEMPTS) {
            user->status = IEC62443_USER_LOCKED;
        }
        return -1;
    }
}

/* ──────────────────────────────────────────────
 * L7.1: Session Management
 *
 * Tracks active sessions with automatic expiry.
 * Each session is bound to a user and a maximum
 * duration, per IEC 62443-3-3 SR 2.5.
 * ────────────────────────────────────────────── */

uint32_t iec62443_session_create(iec62443_session_t* sessions,
                                  uint32_t max_sessions,
                                  iec62443_access_engine_t* eng,
                                  uint32_t user_id,
                                  int max_duration_minutes)
{
    if (sessions == NULL || eng == NULL || max_sessions == 0) return 0;

    for (uint32_t i = 0; i < max_sessions; i++) {
        if (!sessions[i].is_active) {
            static uint32_t next_sid = 1000;
            sessions[i].session_id = next_sid++;
            sessions[i].user_id = user_id;
            sessions[i].login_time = time(NULL);
            sessions[i].last_activity = sessions[i].login_time;
            sessions[i].max_duration_minutes = max_duration_minutes;
            sessions[i].is_active = 1;
            return sessions[i].session_id;
        }
    }
    return 0; /* No free slot */
}

uint32_t iec62443_session_purge_expired(iec62443_session_t* sessions,
                                         uint32_t max_sessions,
                                         time_t now)
{
    if (sessions == NULL) return 0;
    uint32_t purged = 0;

    for (uint32_t i = 0; i < max_sessions; i++) {
        if (!sessions[i].is_active) continue;
        double elapsed_min = difftime(now, sessions[i].login_time) / 60.0;
        if (elapsed_min > (double)sessions[i].max_duration_minutes) {
            sessions[i].is_active = 0;
            sessions[i].session_id = 0;
            purged++;
        }
    }
    return purged;
}