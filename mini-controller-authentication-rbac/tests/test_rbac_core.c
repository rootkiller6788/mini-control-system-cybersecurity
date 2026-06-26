#include "rbac_core.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <stdlib.h>

static int tests_run = 0;
static int tests_passed = 0;

#define TEST(name) do { tests_run++; printf("  %s... ", name); } while(0)
#define PASS() do { tests_passed++; printf("PASS\n"); } while(0)
#define FAIL(msg) do { printf("FAIL: %s\n", msg); } while(0)
#define CHECK(cond, msg) do { if (!(cond)) { FAIL(msg); return; } PASS(); } while(0)

static void test_init_destroy(void) {
    TEST("init/destroy");
    CHECK(rbac_init() == 0, "init");
    CHECK(rbac_get_user_count() == 0, "user count 0");
    CHECK(rbac_get_role_count() == 0, "role count 0");
    CHECK(rbac_destroy() == 0, "destroy");
}

static void test_role_create(void) {
    TEST("role create");
    rbac_init();
    uint32_t r1 = rbac_role_create("Operator", "Plant operator role");
    CHECK(r1 > 0, "create operator");
    const rbac_role_t *r = rbac_role_get(r1);
    CHECK(r != NULL, "get role");
    CHECK(strcmp(r->name, "Operator") == 0, "role name");
    CHECK(rbac_role_get_by_name("Operator") != NULL, "get by name");
    uint32_t r2 = rbac_role_create("Operator", "duplicate");
    CHECK(r2 == 0, "duplicate rejected");
    rbac_destroy();
}

static void test_role_grant_revoke(void) {
    TEST("role grant/revoke");
    rbac_init();
    uint32_t rid = rbac_role_create("Engineer", "Engineering role");
    rbac_permission_t perm;
    memset(&perm, 0, sizeof(perm));
    perm.mask = PERM_DOWNLOAD;
    CHECK(rbac_role_grant_permission(rid, perm) == 0, "grant download");
    perm.mask = PERM_ONLINE_EDIT;
    CHECK(rbac_role_grant_permission(rid, perm) == 0, "grant online_edit");
    rbac_permission_mask_t eff_mask;
    uint8_t eff_count;
    CHECK(rbac_role_effective_permissions(rid, &eff_mask, &eff_count) == 0, "get effective perms");
    CHECK((eff_mask & PERM_DOWNLOAD) == PERM_DOWNLOAD, "has download");
    CHECK((eff_mask & PERM_ONLINE_EDIT) == PERM_ONLINE_EDIT, "has online_edit");
    CHECK(rbac_role_revoke_permission(rid, PERM_DOWNLOAD) == 0, "revoke download");
    CHECK(rbac_role_effective_permissions(rid, &eff_mask, &eff_count) == 0, "get perms after revoke");
    CHECK((eff_mask & PERM_DOWNLOAD) == 0, "download revoked");
    rbac_destroy();
}

static void test_role_hierarchy(void) {
    TEST("role hierarchy RBAC1");
    rbac_init();
    uint32_t viewer = rbac_role_create("Viewer", "Read-only");
    uint32_t oper = rbac_role_create("Operator", "Operations");
    rbac_permission_t perm;
    memset(&perm, 0, sizeof(perm));
    perm.mask = PERM_READ_STATUS;
    rbac_role_grant_permission(viewer, perm);
    perm.mask = PERM_WRITE_SETPOINT;
    rbac_role_grant_permission(oper, perm);
    CHECK(rbac_role_set_parent(oper, viewer) == 0, "set hierarchy");
    rbac_permission_mask_t em;
    uint8_t ec;
    rbac_role_effective_permissions(oper, &em, &ec);
    CHECK((em & PERM_READ_STATUS) == PERM_READ_STATUS, "inherits read");
    CHECK((em & PERM_WRITE_SETPOINT) == PERM_WRITE_SETPOINT, "has own write");
    rbac_destroy();
}

static void test_user_create_assign(void) {
    TEST("user create/assign");
    rbac_init();
    uint32_t oper = rbac_role_create("Operator", "Ops");
    uint32_t uid = rbac_user_create("john", "John Operator");
    CHECK(uid > 0, "create user");
    CHECK(rbac_user_assign_role(uid, oper) == 0, "assign role");
    const rbac_user_t *u = rbac_user_get(uid);
    CHECK(u != NULL, "get user");
    CHECK(u->assigned_role_count == 1, "has 1 role");
    CHECK(u->assigned_roles[0] == oper, "role matches");
    rbac_destroy();
}

static void test_permission_check(void) {
    TEST("permission check RBAC3");
    rbac_init();
    uint32_t viewer = rbac_role_create("Viewer", "View");
    uint32_t oper = rbac_role_create("Operator", "Op");
    rbac_permission_t perm;
    memset(&perm, 0, sizeof(perm));
    perm.mask = PERM_READ_STATUS;
    rbac_role_grant_permission(viewer, perm);
    perm.mask = PERM_WRITE_SETPOINT;
    rbac_role_grant_permission(oper, perm);
    rbac_role_set_parent(oper, viewer);
    uint32_t uid = rbac_user_create("alice", "Alice");
    rbac_user_assign_role(uid, oper);
    bool result;
    CHECK(rbac_user_has_permission(uid, PERM_READ_STATUS, &result) == 0, "check read");
    CHECK(result == true, "has read");
    CHECK(rbac_user_has_permission(uid, PERM_WRITE_SETPOINT, &result) == 0, "check write");
    CHECK(result == true, "has write");
    CHECK(rbac_user_has_permission(uid, PERM_DOWNLOAD, &result) == 0, "check download");
    CHECK(result == false, "no download");
    rbac_destroy();
}

static void test_sod_constraint(void) {
    TEST("SoD constraint RBAC2");
    rbac_init();
    uint32_t admin = rbac_role_create("Admin", "Administrator");
    uint32_t auditor = rbac_role_create("Auditor", "Auditor");
    CHECK(rbac_role_set_mutex(admin, auditor) == 0, "set mutex");
    const rbac_role_t *ra = rbac_role_get(admin);
    CHECK(ra->is_mutex_group_leader == true, "admin is mutex leader");
    CHECK(ra->mutex_role_id == auditor, "admin mutex is auditor");
    rbac_destroy();
}

static void test_session_create(void) {
    TEST("session create");
    rbac_init();
    uint32_t oper = rbac_role_create("Operator", "Op");
    rbac_permission_t perm;
    memset(&perm, 0, sizeof(perm));
    perm.mask = PERM_READ_STATUS;
    rbac_role_grant_permission(oper, perm);
    uint32_t uid = rbac_user_create("bob", "Bob");
    rbac_user_assign_role(uid, oper);
    uint32_t roles[] = { oper };
    uint8_t sid[RBAC_SESSION_ID_LEN];
    auth_result_t ar = rbac_session_create(uid, roles, 1, sid);
    CHECK(ar == AUTH_OK, "session created");
    session_state_t st;
    ar = rbac_session_validate(sid, &st);
    CHECK(ar == AUTH_ERR_INSUFFICIENT, "not yet active (authenticating)");
    /* Promote to active */
    rbac_session_t *s = rbac_session_get(sid);
    s->state = SESSION_ACTIVE;
    ar = rbac_session_validate(sid, &st);
    CHECK(ar == AUTH_OK, "now active");
    rbac_destroy();
}

static void test_authorize_action(void) {
    TEST("authorize action full");
    rbac_init();
    uint32_t eng = rbac_role_create("Engineer", "Eng");
    rbac_permission_t perm;
    memset(&perm, 0, sizeof(perm));
    perm.mask = PERM_DOWNLOAD;
    rbac_role_grant_permission(eng, perm);
    perm.mask = PERM_READ_STATUS;
    rbac_role_grant_permission(eng, perm);
    uint32_t uid = rbac_user_create("eve", "Eve Engineer");
    rbac_user_assign_role(uid, eng);
    uint32_t roles[] = { eng };
    uint8_t sid[RBAC_SESSION_ID_LEN];
    rbac_session_create(uid, roles, 1, sid);
    rbac_session_t *s = rbac_session_get(sid);
    s->state = SESSION_ACTIVE;
    s->auth_level_achieved = AUTH_LEVEL_SINGLE;
    bool authorized;
    auth_result_t ar = rbac_authorize_action(sid, PERM_DOWNLOAD, 0, &authorized);
    CHECK(ar == AUTH_OK, "authorize ok");
    CHECK(authorized == true, "download authorized");
    ar = rbac_authorize_action(sid, PERM_USER_ADMIN, 0, &authorized);
    CHECK(ar == AUTH_ERR_PERM_DENIED, "user admin denied");
    rbac_destroy();
}

int main(void) {
    printf("=== RBAC Core Tests ===\n");
    test_init_destroy();
    test_role_create();
    test_role_grant_revoke();
    test_role_hierarchy();
    test_user_create_assign();
    test_permission_check();
    test_sod_constraint();
    test_session_create();
    test_authorize_action();
    printf("\nResults: %d/%d tests passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
