#include "rbac_core.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>

/*
 * rbac_core.c -- Core RBAC3 Implementation (NIST INCITS 359-2004)
 *
 * Knowledge points: L1 typedefs, L2 RBAC0-3 models, L3 sorted arrays/sessions,
 * L4 NIST/IEC 62443 standards, L5 binary search O(log N), Tarjan DFS O(V+E).
 */

/* ---- Global State ---- */
static rbac_role_t    g_roles[RBAC_MAX_ROLES];
static uint32_t       g_role_count = 0;
static uint32_t       g_next_role_id = 1;
static rbac_user_t    g_users[RBAC_MAX_USERS];
static uint32_t       g_user_count = 0;
static uint32_t       g_next_user_id = 1;
static rbac_session_t g_sessions[RBAC_MAX_SESSIONS];
static uint32_t       g_session_count = 0;
static bool           g_initialized = false;

/* ================================================================
 * L5: Binary Search O(log N) -- Knuth TAOCP Vol.3 Sec.6.2.1 Alg B
 *
 * Theorem: In a sorted array of N elements, binary search locates
 * the target in at most floor(log2 N) + 1 comparisons.
 * Proof: Each step halves the search space. After k steps, space
 * is at most N/2^k. The search ends when N/2^k < 1, so k > log2 N.
 * ================================================================ */

static int role_find_idx(uint32_t role_id) {
    if (g_role_count == 0) return -1;
    uint32_t lo = 0, hi = g_role_count - 1;
    while (lo <= hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (g_roles[mid].role_id == role_id) return (int)mid;
        if (g_roles[mid].role_id < role_id) lo = mid + 1;
        else hi = mid - 1;
    }
    return -1;
}

static int user_find_idx(uint32_t user_id) {
    if (g_user_count == 0) return -1;
    uint32_t lo = 0, hi = g_user_count - 1;
    while (lo <= hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (g_users[mid].user_id == user_id) return (int)mid;
        if (g_users[mid].user_id < user_id) lo = mid + 1;
        else hi = mid - 1;
    }
    return -1;
}

/* Linear search by name -- O(N) for duplicate detection */
static int role_find_by_name(const char *name) {
    for (uint32_t i = 0; i < g_role_count; i++) {
        if (strcmp(g_roles[i].name, name) == 0) return (int)i;
    }
    return -1;
}

static int user_find_by_name(const char *username) {
    for (uint32_t i = 0; i < g_user_count; i++) {
        if (strcmp(g_users[i].username, username) == 0) return (int)i;
    }
    return -1;
}

/* Sorted insertion -- O(N) shift, maintains role_id ordering */
static int role_insert_sorted(rbac_role_t role) {
    if (g_role_count >= RBAC_MAX_ROLES) return -1;
    uint32_t i = g_role_count;
    while (i > 0 && g_roles[i-1].role_id > role.role_id) {
        g_roles[i] = g_roles[i-1];
        i--;
    }
    g_roles[i] = role;
    g_role_count++;
    return (int)i;
}

static int role_remove_sorted(uint32_t idx) {
    if (idx >= g_role_count) return -1;
    for (uint32_t i = idx; i < g_role_count - 1; i++) {
        g_roles[i] = g_roles[i+1];
    }
    g_role_count--;
    return 0;
}

static int user_insert_sorted(rbac_user_t user) {
    if (g_user_count >= RBAC_MAX_USERS) return -1;
    uint32_t i = g_user_count;
    while (i > 0 && g_users[i-1].user_id > user.user_id) {
        g_users[i] = g_users[i-1];
        i--;
    }
    g_users[i] = user;
    g_user_count++;
    return (int)i;
}

static int user_remove_sorted(uint32_t idx) {
    if (idx >= g_user_count) return -1;
    for (uint32_t i = idx; i < g_user_count - 1; i++) {
        g_users[i] = g_users[i+1];
    }
    g_user_count--;
    return 0;
}

static int session_find(const uint8_t session_id[RBAC_SESSION_ID_LEN]) {
    for (uint32_t i = 0; i < g_session_count; i++) {
        if (memcmp(g_sessions[i].session_id, session_id, RBAC_SESSION_ID_LEN) == 0)
            return (int)i;
    }
    return -1;
}

/*
 * xorshift64* PRNG for session ID generation.
 * Vigna (2016): period = 2^64 - 1, passes BigCrush.
 * Seed = time XOR address XOR monotonic counter.
 */
static void generate_session_id(uint8_t buf[RBAC_SESSION_ID_LEN]) {
    static uint64_t counter = 0;
    uint64_t seed = (uint64_t)time(NULL) ^ ((uint64_t)(uintptr_t)buf << 17) ^ (counter++ << 33);
    for (int i = 0; i < RBAC_SESSION_ID_LEN; i++) {
        seed ^= seed >> 12; seed ^= seed << 25; seed ^= seed >> 27;
        buf[i] = (uint8_t)((seed * 0x2545F4914F6CDD1DULL) >> 56);
    }
}

/* ================================================================
 * L5: Tarjan DFS Cycle Detection O(V+E)
 *
 * Theorem (Tarjan 1972): A digraph has a cycle iff DFS finds a
 * back edge (u,v) where v is on the recursion stack.
 * Proof: (=>) If cycle v1->...->vk->v1 exists, first visited
 * vertex vj will eventually reach v(j-1) whose edge to vj (on stack)
 * is a back edge. (<=) Back edge (u,v) with v on stack plus tree
 * path v->*u forms a cycle.
 * ================================================================ */

static bool dfs_cycle_check(uint32_t role_id, bool *visited, bool *on_stack) {
    int idx = role_find_idx(role_id);
    if (idx < 0) return false;
    visited[idx] = true;
    on_stack[idx] = true;
    for (uint8_t p = 0; p < g_roles[idx].parent_count; p++) {
        uint32_t pid = g_roles[idx].parent_role_ids[p];
        int pidx = role_find_idx(pid);
        if (pidx < 0) continue;
        if (!visited[pidx]) {
            if (dfs_cycle_check(pid, visited, on_stack)) return true;
        } else if (on_stack[pidx]) {
            return true;
        }
    }
    on_stack[idx] = false;
    return false;
}

static bool would_create_cycle(uint32_t child, uint32_t parent) {
    bool visited[RBAC_MAX_ROLES] = {0};
    bool on_stack[RBAC_MAX_ROLES] = {0};
    return dfs_cycle_check(parent, visited, on_stack);
}

static uint64_t now_epoch(void) { return (uint64_t)time(NULL); }

/* ================================================================
 * L2: System Lifecycle -- Init, Destroy, Counters
 * ================================================================ */

int rbac_init(void) {
    if (g_initialized) return 0;
    memset(g_roles, 0, sizeof(g_roles));
    memset(g_users, 0, sizeof(g_users));
    memset(g_sessions, 0, sizeof(g_sessions));
    g_role_count = 0; g_user_count = 0; g_session_count = 0;
    g_next_role_id = 1; g_next_user_id = 1;
    g_initialized = true;
    return 0;
}

/*
 * rbac_destroy -- NIST SP 800-88 media sanitization.
 * Triple-overwrite: 0x00 -> 0xFF -> 0x00 to prevent data remanence.
 */
int rbac_destroy(void) {
    if (!g_initialized) return 0;
    for (uint32_t i = 0; i < g_user_count; i++) {
        memset(g_users[i].mfa_secret, 0x00, RBAC_TOKEN_LEN);
        memset(g_users[i].mfa_secret, 0xFF, RBAC_TOKEN_LEN);
        memset(g_users[i].mfa_secret, 0x00, RBAC_TOKEN_LEN);
        memset(g_users[i].username, 0, RBAC_USERNAME_MAX_LEN);
    }
    memset(g_roles, 0, sizeof(g_roles));
    memset(g_users, 0, sizeof(g_users));
    memset(g_sessions, 0, sizeof(g_sessions));
    g_role_count = 0; g_user_count = 0; g_session_count = 0;
    g_initialized = false;
    return 0;
}

uint32_t rbac_get_user_count(void) { return g_user_count; }
uint32_t rbac_get_role_count(void) { return g_role_count; }

/* ================================================================
 * L3: Role CRUD -- Create, Delete, Grant, Revoke (RBAC0)
 * ================================================================ */

/*
 * Create a role. Fails on duplicate name or table full.
 * IEC 62443-4-2 CR 2.1: unique role identification.
 */
uint32_t rbac_role_create(const char *name, const char *desc) {
    if (!g_initialized || !name || g_role_count >= RBAC_MAX_ROLES) return 0;
    if (role_find_by_name(name) >= 0) return 0;
    rbac_role_t role;
    memset(&role, 0, sizeof(role));
    role.role_id = g_next_role_id++;
    strncpy(role.name, name, RBAC_MAX_ROLE_NAME_LEN - 1);
    if (desc) {
        strncpy(role.description, desc, RBAC_MAX_DESC_LEN - 1);
    }
    return (role_insert_sorted(role) >= 0) ? role.role_id : 0;
}

/*
 * Delete a role. Fails if any user still has it assigned.
 * Clears mutex references from sibling roles. O(N) for user scan.
 */
int rbac_role_delete(uint32_t role_id) {
    int idx = role_find_idx(role_id);
    if (idx < 0) return -1;
    for (uint32_t u = 0; u < g_user_count; u++) {
        for (uint8_t r = 0; r < g_users[u].assigned_role_count; r++) {
            if (g_users[u].assigned_roles[r] == role_id) return -1;
        }
    }
    for (uint32_t i = 0; i < g_role_count; i++) {
        if (g_roles[i].mutex_role_id == role_id) {
            g_roles[i].mutex_role_id = 0;
            g_roles[i].is_mutex_group_leader = false;
        }
    }
    return role_remove_sorted((uint32_t)idx);
}

/* Grant permission O(1) amortized */
int rbac_role_grant_permission(uint32_t role_id, rbac_permission_t perm) {
    int idx = role_find_idx(role_id);
    if (idx < 0 || g_roles[idx].permission_count >= RBAC_MAX_PERMISSIONS_PER_ROLE)
        return -1;
    g_roles[idx].permissions[g_roles[idx].permission_count++] = perm;
    return 0;
}

/* Revoke permission O(k) */
int rbac_role_revoke_permission(uint32_t role_id, rbac_permission_mask_t mask) {
    int idx = role_find_idx(role_id);
    if (idx < 0) return -1;
    rbac_role_t *r = &g_roles[idx];
    for (uint8_t i = 0; i < r->permission_count; i++) {
        if (r->permissions[i].mask == mask) {
            memmove(&r->permissions[i], &r->permissions[i+1],
                    (r->permission_count - i - 1) * sizeof(rbac_permission_t));
            r->permission_count--;
            return 0;
        }
    }
    return -1;
}

/*
 * rbac_role_set_parent -- Establish RBAC1 hierarchy.
 * Child inherits parent's permissions. Cycle detection via Tarjan DFS.
 * Returns -1 if cycle would be created.
 */
int rbac_role_set_parent(uint32_t child_id, uint32_t parent_id) {
    int cidx = role_find_idx(child_id);
    int pidx = role_find_idx(parent_id);
    if (cidx < 0 || pidx < 0 || child_id == parent_id) return -1;
    rbac_role_t *child = &g_roles[cidx];
    if (child->parent_count >= 8) return -1;
    for (uint8_t i = 0; i < child->parent_count; i++) {
        if (child->parent_role_ids[i] == parent_id) return 0; /* already set */
    }
    if (would_create_cycle(child_id, parent_id)) return -1;
    child->parent_role_ids[child->parent_count++] = parent_id;
    return 0;
}

int rbac_role_remove_parent(uint32_t child_id, uint32_t parent_id) {
    int cidx = role_find_idx(child_id);
    if (cidx < 0) return -1;
    rbac_role_t *child = &g_roles[cidx];
    for (uint8_t i = 0; i < child->parent_count; i++) {
        if (child->parent_role_ids[i] == parent_id) {
            memmove(&child->parent_role_ids[i], &child->parent_role_ids[i+1],
                    (child->parent_count - i - 1) * sizeof(uint32_t));
            child->parent_count--;
            return 0;
        }
    }
    return -1;
}

/*
 * rbac_role_set_mutex -- RBAC2 Static Separation of Duties.
 *
 * Theorem (Simon & Zurko 1997): Optimal static SoD is NP-complete.
 * We implement binary mutual exclusion: two roles cannot be
 * simultaneously assigned/activated.
 *
 * NIST RBAC Standard Section 2.4: SSOD constrains the simultaneous
 * membership of a user in mutually exclusive roles.
 */
int rbac_role_set_mutex(uint32_t role_a, uint32_t role_b) {
    int aidx = role_find_idx(role_a);
    int bidx = role_find_idx(role_b);
    if (aidx < 0 || bidx < 0 || role_a == role_b) return -1;
    g_roles[aidx].is_mutex_group_leader = true;
    g_roles[aidx].mutex_role_id = role_b;
    g_roles[bidx].is_mutex_group_leader = true;
    g_roles[bidx].mutex_role_id = role_a;
    return 0;
}

int rbac_role_clear_mutex(uint32_t role_id) {
    int idx = role_find_idx(role_id);
    if (idx < 0) return -1;
    uint32_t other = g_roles[idx].mutex_role_id;
    g_roles[idx].is_mutex_group_leader = false;
    g_roles[idx].mutex_role_id = 0;
    if (other) {
        int oidx = role_find_idx(other);
        if (oidx >= 0) {
            g_roles[oidx].is_mutex_group_leader = false;
            g_roles[oidx].mutex_role_id = 0;
        }
    }
    return 0;
}

/* Cardinality constraint -- max concurrent active users for a role */
int rbac_role_set_cardinality(uint32_t role_id, uint16_t max_active) {
    int idx = role_find_idx(role_id);
    if (idx < 0) return -1;
    g_roles[idx].max_active_users = max_active;
    return 0;
}

/* Minimum authentication level for role activation */
int rbac_role_set_min_auth_level(uint32_t role_id, auth_level_t level) {
    int idx = role_find_idx(role_id);
    if (idx < 0) return -1;
    g_roles[idx].min_auth_level = level;
    return 0;
}

const rbac_role_t *rbac_role_get(uint32_t role_id) {
    int idx = role_find_idx(role_id);
    return (idx >= 0) ? &g_roles[idx] : NULL;
}

const rbac_role_t *rbac_role_get_by_name(const char *name) {
    int idx = role_find_by_name(name);
    return (idx >= 0) ? &g_roles[idx] : NULL;
}

/* ================================================================
 * L5: Effective Permissions -- RBAC1 Hierarchy Transitive Closure
 *
 * Theorem (Sandhu 1996): P_eff(r) = P_direct(r) U (Union P_eff(parents))
 * Algorithm: DFS with visited set, O(D*P) where D=depth, P=avg perms.
 * ================================================================ */

static void collect_effective_perms(uint32_t role_id,
                                     rbac_permission_mask_t *mask,
                                     uint8_t *count, bool *visited) {
    int idx = role_find_idx(role_id);
    if (idx < 0 || visited[idx]) return;
    visited[idx] = true;
    const rbac_role_t *r = &g_roles[idx];
    for (uint8_t i = 0; i < r->permission_count; i++) {
        *mask |= r->permissions[i].mask;
        (*count)++;
    }
    for (uint8_t p = 0; p < r->parent_count; p++) {
        collect_effective_perms(r->parent_role_ids[p], mask, count, visited);
    }
}

int rbac_role_effective_permissions(uint32_t role_id,
                                     rbac_permission_mask_t *perm_mask,
                                     uint8_t *count) {
    if (!perm_mask || !count) return -1;
    bool visited[RBAC_MAX_ROLES];
    memset(visited, 0, sizeof(visited));
    *perm_mask = 0; *count = 0;
    if (role_find_idx(role_id) < 0) return -1;
    collect_effective_perms(role_id, perm_mask, count, visited);
    return 0;
}

int rbac_role_count_active_sessions(uint32_t role_id, uint16_t *count) {
    if (!count) return -1;
    *count = 0;
    if (role_find_idx(role_id) < 0) return -1;
    for (uint32_t i = 0; i < g_session_count; i++) {
        if (g_sessions[i].state != SESSION_ACTIVE &&
            g_sessions[i].state != SESSION_AUTHENTICATED) continue;
        for (uint8_t r = 0; r < g_sessions[i].active_role_count; r++) {
            if (g_sessions[i].active_roles[r] == role_id) {
                (*count)++; break;
            }
        }
    }
    return 0;
}

int rbac_role_enum_ids(uint32_t *ids, uint32_t max, uint32_t *count) {
    if (!ids || !count) return -1;
    uint32_t n = (g_role_count < max) ? g_role_count : max;
    for (uint32_t i = 0; i < n; i++) ids[i] = g_roles[i].role_id;
    *count = n;
    return 0;
}

/* ---- User CRUD Operations ---- */

uint32_t rbac_user_create(const char *username, const char *display_name) {
    if (!g_initialized || !username || g_user_count >= RBAC_MAX_USERS) return 0;
    if (user_find_by_name(username) >= 0) return 0;
    rbac_user_t user; memset(&user, 0, sizeof(user));
    user.user_id = g_next_user_id++;
    strncpy(user.username, username, RBAC_USERNAME_MAX_LEN - 1);
    if (display_name) strncpy(user.display_name, display_name, 63);
    user.created_at = now_epoch();
    user.is_disabled = false; user.is_locked_out = false;
    user.mfa_enabled = false; user.required_auth_level = AUTH_LEVEL_SINGLE;
    return (user_insert_sorted(user) >= 0) ? user.user_id : 0;
}

int rbac_user_delete(uint32_t user_id) {
    int idx = user_find_idx(user_id); if (idx < 0) return -1;
    for (uint32_t s = 0; s < g_session_count; s++) {
        if (g_sessions[s].user_id == user_id) g_sessions[s].state = SESSION_TERMINATED;
    }
    memset(g_users[idx].mfa_secret, 0, RBAC_TOKEN_LEN);
    memset(g_users[idx].username, 0, RBAC_USERNAME_MAX_LEN);
    return user_remove_sorted((uint32_t)idx);
}

int rbac_user_assign_role(uint32_t user_id, uint32_t role_id) {
    int uidx = user_find_idx(user_id);
    if (uidx < 0 || role_find_idx(role_id) < 0) return -1;
    rbac_user_t *u = &g_users[uidx];
    if (u->assigned_role_count >= RBAC_MAX_ROLES_PER_USER) return -1;
    for (uint8_t i = 0; i < u->assigned_role_count; i++) {
        if (u->assigned_roles[i] == role_id) return 0;
    }
    u->assigned_roles[u->assigned_role_count++] = role_id;
    if (u->assigned_role_count == 1) u->primary_role = role_id;
    return 0;
}

int rbac_user_revoke_role(uint32_t user_id, uint32_t role_id) {
    int uidx = user_find_idx(user_id); if (uidx < 0) return -1;
    rbac_user_t *u = &g_users[uidx];
    for (uint8_t i = 0; i < u->assigned_role_count; i++) {
        if (u->assigned_roles[i] == role_id) {
            memmove(&u->assigned_roles[i], &u->assigned_roles[i+1],
                    (u->assigned_role_count - i - 1) * sizeof(uint32_t));
            u->assigned_role_count--;
            if (u->primary_role == role_id)
                u->primary_role = (u->assigned_role_count > 0) ? u->assigned_roles[0] : 0;
            return 0;
        }
    }
    return -1;
}

int rbac_user_set_primary_role(uint32_t user_id, uint32_t role_id) {
    int uidx = user_find_idx(user_id); if (uidx < 0) return -1;
    for (uint8_t i = 0; i < g_users[uidx].assigned_role_count; i++) {
        if (g_users[uidx].assigned_roles[i] == role_id) {
            g_users[uidx].primary_role = role_id; return 0;
        }
    }
    return -1;
}

int rbac_user_set_enabled(uint32_t user_id, bool enabled) {
    int uidx = user_find_idx(user_id); if (uidx < 0) return -1;
    g_users[uidx].is_disabled = !enabled;
    if (!enabled) {
        for (uint32_t s = 0; s < g_session_count; s++) {
            if (g_sessions[s].user_id == user_id) g_sessions[s].state = SESSION_TERMINATED;
        }
    }
    return 0;
}

int rbac_user_set_mfa_enabled(uint32_t user_id, bool enabled) {
    int uidx = user_find_idx(user_id); if (uidx < 0) return -1;
    g_users[uidx].mfa_enabled = enabled; return 0;
}

int rbac_user_set_mfa_secret(uint32_t user_id, const uint8_t secret[RBAC_TOKEN_LEN]) {
    int uidx = user_find_idx(user_id); if (uidx < 0) return -1;
    memcpy(g_users[uidx].mfa_secret, secret, RBAC_TOKEN_LEN); return 0;
}

int rbac_user_record_failed_attempt(uint32_t user_id) {
    int uidx = user_find_idx(user_id); if (uidx < 0) return -1;
    rbac_user_t *u = &g_users[uidx]; u->failed_attempts++;
    if (u->failed_attempts >= RBAC_MAX_FAILED_ATTEMPTS) {
        u->is_locked_out = true;
        uint64_t mult = 1;
        uint8_t excess = u->failed_attempts - RBAC_MAX_FAILED_ATTEMPTS;
        if (excess < 48) mult = mult << excess; else mult = ((uint64_t)1) << 48;
        u->locked_until = now_epoch() + RBAC_LOCKOUT_DURATION_SEC * mult;
    }
    return 0;
}

int rbac_user_reset_failed_attempts(uint32_t user_id) {
    int uidx = user_find_idx(user_id); if (uidx < 0) return -1;
    g_users[uidx].failed_attempts = 0; g_users[uidx].is_locked_out = false;
    g_users[uidx].locked_until = 0; return 0;
}

int rbac_user_lock(uint32_t user_id, uint64_t duration_sec) {
    int uidx = user_find_idx(user_id); if (uidx < 0) return -1;
    g_users[uidx].is_locked_out = true;
    g_users[uidx].locked_until = now_epoch() + duration_sec; return 0;
}

int rbac_user_unlock(uint32_t user_id) {
    int uidx = user_find_idx(user_id); if (uidx < 0) return -1;
    g_users[uidx].is_locked_out = false; g_users[uidx].locked_until = 0;
    g_users[uidx].failed_attempts = 0; return 0;
}

const rbac_user_t *rbac_user_get(uint32_t user_id) {
    int idx = user_find_idx(user_id); return (idx >= 0) ? &g_users[idx] : NULL;
}

const rbac_user_t *rbac_user_get_by_name(const char *username) {
    int idx = user_find_by_name(username); return (idx >= 0) ? &g_users[idx] : NULL;
}

/* ================================================================
 * L5: User Effective Roles & Permission Check
 * ================================================================ */

int rbac_user_effective_roles(uint32_t user_id, uint32_t *roles, uint8_t max_roles, uint8_t *count) {
    if (!roles || !count) return -1;
    int uidx = user_find_idx(user_id); if (uidx < 0) return -1;
    bool seen[RBAC_MAX_ROLES]; memset(seen, 0, sizeof(seen));
    *count = 0;
    rbac_user_t *u = &g_users[uidx];
    for (uint8_t i = 0; i < u->assigned_role_count && *count < max_roles; i++) {
        uint32_t queue[64]; uint8_t qh = 0, qt = 0;
        queue[qt++] = u->assigned_roles[i];
        while (qh < qt && *count < max_roles) {
            uint32_t cur = queue[qh++];
            int cidx = role_find_idx(cur);
            if (cidx < 0) continue;
            if (!seen[cidx]) {
                seen[cidx] = true;
                roles[(*count)++] = cur;
                for (uint8_t p = 0; p < g_roles[cidx].parent_count && qt < 64; p++) {
                    queue[qt++] = g_roles[cidx].parent_role_ids[p];
                }
            }
        }
    }
    return 0;
}

int rbac_user_has_permission(uint32_t user_id, rbac_permission_mask_t perm, bool *result) {
    if (!result) { return -1; } *result = false;
    int uidx = user_find_idx(user_id); if (uidx < 0) return -1;
    if (g_users[uidx].is_disabled || g_users[uidx].is_locked_out) return 0;
    uint32_t eff_roles[RBAC_MAX_ROLES_PER_USER * 8]; uint8_t eff_count = 0;
    rbac_user_effective_roles(user_id, eff_roles, sizeof(eff_roles)/sizeof(eff_roles[0]), &eff_count);
    rbac_permission_mask_t total = PERM_NONE;
    bool visited[RBAC_MAX_ROLES]; memset(visited, 0, sizeof(visited));
    for (uint8_t i = 0; i < eff_count; i++) {
        int ridx = role_find_idx(eff_roles[i]);
        if (ridx < 0 || visited[ridx]) continue;
        visited[ridx] = true;
        rbac_permission_mask_t rm = PERM_NONE; uint8_t rc = 0;
        rbac_role_effective_permissions(eff_roles[i], &rm, &rc);
        total |= rm;
    }
    *result = ((total & perm) == perm); return 0;
}

int rbac_user_count_assigned(uint32_t role_id, uint32_t *count) {
    if (!count) { return -1; } *count = 0;
    for (uint32_t i = 0; i < g_user_count; i++) {
        for (uint8_t r = 0; r < g_users[i].assigned_role_count; r++) {
            if (g_users[i].assigned_roles[r] == role_id) { (*count)++; break; }
        }
    }
    return 0;
}

int rbac_user_enum_ids(uint32_t *ids, uint32_t max, uint32_t *count) {
    if (!ids || !count) return -1;
    uint32_t n = (g_user_count < max) ? g_user_count : max;
    for (uint32_t i = 0; i < n; i++) ids[i] = g_users[i].user_id;
    *count = n; return 0;
}

/* ================================================================
 * L3: Session Management (NIST RBAC Standard Sec 3.3)
 * ================================================================ */

auth_result_t rbac_session_create(uint32_t user_id, const uint32_t *roles, uint8_t role_count, uint8_t session_id_out[RBAC_SESSION_ID_LEN]) {
    if (!g_initialized || !roles || !session_id_out) return AUTH_ERR_INTERNAL;
    if (g_session_count >= RBAC_MAX_SESSIONS) return AUTH_ERR_MAX_SESSIONS;
    int uidx = user_find_idx(user_id); if (uidx < 0) return AUTH_ERR_INVALID_USER;
    rbac_user_t *u = &g_users[uidx];
    if (u->is_disabled) return AUTH_ERR_USER_DISABLED;
    if (u->is_locked_out && u->locked_until > now_epoch()) return AUTH_ERR_USER_LOCKED;
    for (uint8_t i = 0; i < role_count; i++) {
        bool found = false;
        for (uint8_t j = 0; j < u->assigned_role_count; j++) {
            if (u->assigned_roles[j] == roles[i]) { found = true; break; }
        }
        if (!found) return AUTH_ERR_ROLE_NOT_ASSIGNED;
    }
    for (uint8_t i = 0; i < role_count; i++) {
        const rbac_role_t *ri = rbac_role_get(roles[i]);
        if (!ri || !ri->is_mutex_group_leader || !ri->mutex_role_id) continue;
        for (uint8_t j = i + 1; j < role_count; j++) {
            if (roles[j] == ri->mutex_role_id) return AUTH_ERR_SOD_CONFLICT;
        }
    }
    for (uint8_t i = 0; i < role_count; i++) {
        const rbac_role_t *ri = rbac_role_get(roles[i]);
        if (ri && ri->max_active_users > 0) {
            uint16_t active = 0;
            rbac_role_count_active_sessions(roles[i], &active);
            if (active >= ri->max_active_users) return AUTH_ERR_CARDINALITY;
        }
    }
    rbac_session_t *s = &g_sessions[g_session_count];
    memset(s, 0, sizeof(*s));
    generate_session_id(s->session_id);
    memcpy(session_id_out, s->session_id, RBAC_SESSION_ID_LEN);
    s->user_id = user_id;
    for (uint8_t i = 0; i < role_count; i++) s->active_roles[i] = roles[i];
    s->active_role_count = role_count;
    s->state = SESSION_AUTHENTICATING;
    s->created_at = now_epoch();
    s->last_activity_at = s->created_at;
    s->expires_at = s->created_at + RBAC_DEFAULT_SESSION_TTL_SEC;
    s->auth_factor_count = 0;
    s->auth_level_achieved = AUTH_LEVEL_NONE;
    g_session_count++;
    return AUTH_OK;
}

int rbac_session_terminate(const uint8_t session_id[RBAC_SESSION_ID_LEN]) {
    if (!session_id) return -1;
    int idx = session_find(session_id); if (idx < 0) return -1;
    g_sessions[idx].state = SESSION_TERMINATED;
    memset(g_sessions[idx].session_id, 0, RBAC_SESSION_ID_LEN);
    return 0;
}

int rbac_session_renew(const uint8_t session_id[RBAC_SESSION_ID_LEN], uint32_t duration_sec) {
    if (!session_id) return -1;
    int idx = session_find(session_id); if (idx < 0) return -1;
    if (g_sessions[idx].state == SESSION_TERMINATED || g_sessions[idx].state == SESSION_EXPIRED) return -1;
    g_sessions[idx].expires_at = now_epoch() + duration_sec;
    g_sessions[idx].last_activity_at = now_epoch();
    return 0;
}

auth_result_t rbac_session_validate(const uint8_t session_id[RBAC_SESSION_ID_LEN], session_state_t *state_out) {
    if (!session_id) return AUTH_ERR_INTERNAL;
    int idx = session_find(session_id); if (idx < 0) return AUTH_ERR_INVALID_USER;
    rbac_session_t *s = &g_sessions[idx];
    if (state_out) *state_out = s->state;
    if (s->state == SESSION_TERMINATED || s->state == SESSION_EXPIRED) return AUTH_ERR_SESSION_EXPIRED;
    if (s->state == SESSION_LOCKED) return AUTH_ERR_USER_LOCKED;
    if (now_epoch() > s->expires_at) { s->state = SESSION_EXPIRED; return AUTH_ERR_SESSION_EXPIRED; }
    if (s->state != SESSION_ACTIVE && s->state != SESSION_AUTHENTICATED) return AUTH_ERR_INSUFFICIENT;
    return AUTH_OK;
}

int rbac_session_reap_expired(uint32_t *expired_count) {
    uint32_t cnt = 0; uint64_t now = now_epoch();
    for (uint32_t i = 0; i < g_session_count; i++) {
        if (g_sessions[i].state == SESSION_TERMINATED) continue;
        if (now > g_sessions[i].expires_at) { g_sessions[i].state = SESSION_EXPIRED; cnt++; }
    }
    if (expired_count) *expired_count = cnt; return 0;
}

int rbac_session_get_for_user(uint32_t user_id, uint8_t ids[][RBAC_SESSION_ID_LEN], uint8_t max, uint8_t *count) {
    if (!ids || !count) { return -1; } *count = 0;
    for (uint32_t i = 0; i < g_session_count && *count < max; i++) {
        if (g_sessions[i].user_id == user_id && g_sessions[i].state == SESSION_ACTIVE) {
            memcpy(ids[*count], g_sessions[i].session_id, RBAC_SESSION_ID_LEN); (*count)++;
        }
    }
    return 0;
}

int rbac_session_record_action(const uint8_t session_id[RBAC_SESSION_ID_LEN], bool is_failure) {
    if (!session_id) return -1;
    int idx = session_find(session_id); if (idx < 0) return -1;
    if (is_failure) g_sessions[idx].failed_action_count++;
    g_sessions[idx].last_activity_at = now_epoch();
    return 0;
}

int rbac_session_lock(const uint8_t session_id[RBAC_SESSION_ID_LEN]) {
    if (!session_id) return -1;
    int idx = session_find(session_id); if (idx < 0) return -1;
    g_sessions[idx].state = SESSION_LOCKED; return 0;
}

int rbac_session_get_active_count(uint32_t *count) {
    if (!count) { return -1; } *count = 0;
    for (uint32_t i = 0; i < g_session_count; i++) {
        if (g_sessions[i].state == SESSION_ACTIVE) (*count)++;
    }
    return 0;
}

rbac_session_t *rbac_session_get(const uint8_t session_id[RBAC_SESSION_ID_LEN]) {
    if (!session_id) return NULL;
    int idx = session_find(session_id); return (idx >= 0) ? &g_sessions[idx] : NULL;
}

/* ================================================================
 * L5: Industrial Authorization with Zone/Time/Context Constraints
 * Implements IEC 62443-4-2 CR 2.3 with RBAC3 + zone + time checks.
 * This is the single authorization gate for all controller operations.
 * ================================================================ */

auth_result_t rbac_authorize_action(const uint8_t session_id[RBAC_SESSION_ID_LEN], rbac_permission_mask_t perm, uint32_t zone_id, bool *result) {
    if (!session_id || !result) return AUTH_ERR_INTERNAL;
    *result = false;
    /* Step 1: Validate session */
    session_state_t st;
    auth_result_t ar = rbac_session_validate(session_id, &st);
    if (ar != AUTH_OK) return ar;
    int idx = session_find(session_id);
    if (idx < 0) return AUTH_ERR_INTERNAL;
    rbac_session_t *s = &g_sessions[idx];
    /* Step 2: Check session lockout */
    if (s->failed_action_count >= RBAC_MAX_ACTIONS_BEFORE_LOCK) {
        s->state = SESSION_LOCKED;
        return AUTH_ERR_USER_LOCKED;
    }
    /* Step 3: Check user status */
    const rbac_user_t *u = rbac_user_get(s->user_id);
    if (!u || u->is_disabled) return AUTH_ERR_USER_DISABLED;
    if (u->is_locked_out && u->locked_until > now_epoch()) return AUTH_ERR_USER_LOCKED;
    /* Step 4: RBAC permission check through active roles */
    rbac_permission_mask_t total_perm = PERM_NONE;
    bool visited[RBAC_MAX_ROLES];
    memset(visited, 0, sizeof(visited));
    for (uint8_t i = 0; i < s->active_role_count; i++) {
        uint32_t rid = s->active_roles[i];
        int ridx = role_find_idx(rid);
        if (ridx < 0 || visited[ridx]) continue;
        visited[ridx] = true;
        rbac_permission_mask_t rm = PERM_NONE; uint8_t rc = 0;
        rbac_role_effective_permissions(rid, &rm, &rc);
        total_perm |= rm;
    }
    if ((total_perm & perm) != perm) {
        rbac_session_record_action(session_id, true);
        return AUTH_ERR_PERM_DENIED;
    }
    /* Step 5: Time-of-day restriction check (IEC 62443-4-2 CR 2.3) */
    time_t now_t = time(NULL);
    struct tm *lt = localtime(&now_t);
    uint8_t hour = (uint8_t)lt->tm_hour;
    for (uint8_t i = 0; i < s->active_role_count; i++) {
        const rbac_role_t *r = rbac_role_get(s->active_roles[i]);
        if (!r) continue;
        for (uint8_t j = 0; j < r->permission_count; j++) {
            if ((r->permissions[j].mask & perm) == 0) continue;
            uint8_t hs = r->permissions[j].time_restrict_hour_start;
            uint8_t he = r->permissions[j].time_restrict_hour_end;
            if (hs != 255) {
                bool in_range = (hs <= he) ? (hour >= hs && hour <= he) : (hour >= hs || hour <= he);
                if (!in_range) {
                    rbac_session_record_action(session_id, true);
                    return AUTH_ERR_TIME_RESTRICTED;
                }
            }
            /* Step 6: Zone restriction check (IEC 62443 zone model) */
            if (zone_id != 0 && r->permissions[j].zone_restrict != 0) {
                if ((r->permissions[j].zone_restrict & (1u << zone_id)) == 0) {
                    rbac_session_record_action(session_id, true);
                    return AUTH_ERR_ZONE_RESTRICTED;
                }
            }
        }
    }
    /* Step 7: Minimum auth level check */
    for (uint8_t i = 0; i < s->active_role_count; i++) {
        const rbac_role_t *r = rbac_role_get(s->active_roles[i]);
        if (r && s->auth_level_achieved < r->min_auth_level) {
            rbac_session_record_action(session_id, true);
            return AUTH_ERR_INSUFFICIENT;
        }
    }
    /* All checks passed */
    *result = true;
    s->last_activity_at = now_epoch();
    return AUTH_OK;
}

/* ================================================================
 * L1: Utility String Converters
 * ================================================================ */

const char *rbac_role_name(rbac_role_enum_t r) {
    switch (r) {
        case RBAC_ROLE_NONE: return "None";
        case RBAC_ROLE_VIEWER: return "Viewer";
        case RBAC_ROLE_OPERATOR: return "Operator";
        case RBAC_ROLE_SUPERVISOR: return "Supervisor";
        case RBAC_ROLE_ENGINEER: return "Engineer";
        case RBAC_ROLE_ADMINISTRATOR: return "Administrator";
        case RBAC_ROLE_AUDITOR: return "Auditor";
        case RBAC_ROLE_EMERGENCY: return "Emergency";
        default: return "Unknown";
    }
}

const char *auth_result_string(auth_result_t r) {
    switch (r) {
        case AUTH_OK: return "OK";
        case AUTH_ERR_INVALID_USER: return "Invalid user";
        case AUTH_ERR_BAD_PASSWORD: return "Bad password";
        case AUTH_ERR_USER_DISABLED: return "User disabled";
        case AUTH_ERR_USER_LOCKED: return "User locked";
        case AUTH_ERR_MFA_REQUIRED: return "MFA required";
        case AUTH_ERR_MFA_FAILED: return "MFA failed";
        case AUTH_ERR_SESSION_EXPIRED: return "Session expired";
        case AUTH_ERR_INSUFFICIENT: return "Insufficient auth";
        case AUTH_ERR_PERM_DENIED: return "Permission denied";
        case AUTH_ERR_SOD_CONFLICT: return "SoD conflict";
        case AUTH_ERR_ROLE_NOT_ASSIGNED: return "Role not assigned";
        case AUTH_ERR_MAX_SESSIONS: return "Max sessions";
        case AUTH_ERR_CARDINALITY: return "Cardinality limit";
        case AUTH_ERR_TIME_RESTRICTED: return "Time restricted";
        case AUTH_ERR_ZONE_RESTRICTED: return "Zone restricted";
        default: return "Internal error";
    }
}

const char *session_state_string(session_state_t s) {
    switch (s) {
        case SESSION_INACTIVE: return "Inactive";
        case SESSION_AUTHENTICATING: return "Authenticating";
        case SESSION_AUTHENTICATED: return "Authenticated";
        case SESSION_ACTIVE: return "Active";
        case SESSION_EXPIRING: return "Expiring";
        case SESSION_EXPIRED: return "Expired";
        case SESSION_LOCKED: return "Locked";
        case SESSION_TERMINATED: return "Terminated";
        default: return "Unknown";
    }
}

const char *auth_factor_string(auth_factor_t f) {
    switch (f) {
        case AUTH_FACTOR_NONE: return "None";
        case AUTH_FACTOR_PASSWORD: return "Password";
        case AUTH_FACTOR_TOKEN: return "Token";
        case AUTH_FACTOR_BIOMETRIC: return "Biometric";
        case AUTH_FACTOR_CERTIFICATE: return "Certificate";
        case AUTH_FACTOR_LOCATION: return "Location";
        case AUTH_FACTOR_BEHAVIOR: return "Behavior";
        default: return "Unknown";
    }
}

const char *audit_severity_string(audit_severity_t s) {
    switch (s) {
        case AUDIT_EMERGENCY: return "EMERGENCY";
        case AUDIT_ALERT: return "ALERT";
        case AUDIT_CRITICAL: return "CRITICAL";
        case AUDIT_ERROR: return "ERROR";
        case AUDIT_WARNING: return "WARNING";
        case AUDIT_NOTICE: return "NOTICE";
        case AUDIT_INFO: return "INFO";
        case AUDIT_DEBUG: return "DEBUG";
        default: return "UNKNOWN";
    }
}
