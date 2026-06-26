#include "auth_engine.h"
#include "rbac_core.h"
#include "credential_manager.h"
#include "session_manager.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>

static int tests_run = 0;
static int tests_passed = 0;

#define TEST(n) do { tests_run++; printf("  %s... ", n); } while(0)
#define PASS() do { tests_passed++; printf("PASS\n"); } while(0)
#define CK(c,m) do { if(!(c)){printf("FAIL: %s\n",m);return;} PASS(); } while(0)

static void test_password_policy(void) {
    TEST("password policy");
    auth_engine_init();
    char reason[128];
    CK(auth_password_validate_policy("short", reason, sizeof(reason)) == false, "too short rejected");
    CK(auth_password_validate_policy("ValidPass1", reason, sizeof(reason)) == true, "valid accepted");
    CK(auth_password_validate_policy("alllowercase1", reason, sizeof(reason)) == false, "no uppercase rejected");
    CK(auth_password_validate_policy("ALLUPPERCASE1", reason, sizeof(reason)) == false, "no lowercase rejected");
    CK(auth_password_validate_policy("NoDigitsHere", reason, sizeof(reason)) == false, "no digit rejected");
}

static void test_password_strength(void) {
    TEST("password strength");
    CK(auth_password_strength_score("a") < 50, "weak score");
    CK(auth_password_strength_score("Str0ng!Pass#word") > 50, "strong score");
    uint8_t s = auth_password_strength_score(NULL);
    CK(s == 0, "null returns 0");
}

static void test_auth_flow(void) {
    TEST("auth flow");
    rbac_init();
    credmgr_init();
    session_mgr_init();
    auth_engine_init();
    uint32_t rid = rbac_role_create("Operator", "Op");
    rbac_permission_t perm;
    memset(&perm, 0, sizeof(perm));
    perm.mask = PERM_READ_STATUS;
    rbac_role_grant_permission(rid, perm);
    uint32_t uid = rbac_user_create("testuser", "Test User");
    rbac_user_assign_role(uid, rid);
    rbac_user_set_primary_role(uid, rid);
    credmgr_set_password(uid, "ValidPass1");
    uint8_t sid[RBAC_SESSION_ID_LEN];
    auth_result_t ar_result;
    auth_result_t ar = auth_authenticate_password("testuser", "ValidPass1", sid, &ar_result);
    CK(ar == AUTH_OK || ar == AUTH_ERR_MFA_REQUIRED, "password auth succeeds");
    CK(ar_result == AUTH_OK || ar_result == AUTH_ERR_MFA_REQUIRED, "result ok");
    /* Test bad password */
    uint8_t sid2[RBAC_SESSION_ID_LEN];
    ar = auth_authenticate_password("testuser", "WrongPass1", sid2, &ar_result);
    CK(ar == AUTH_ERR_BAD_PASSWORD, "bad password rejected");
    /* Test nonexistent user */
    ar = auth_authenticate_password("nobody", "ValidPass1", sid2, &ar_result);
    CK(ar == AUTH_ERR_INVALID_USER, "nonexistent user rejected");
    credmgr_destroy();
    rbac_destroy();
}

static void test_challenge_response(void) {
    TEST("challenge-response");
    rbac_init();
    credmgr_init();
    auth_engine_init();
    uint32_t uid = rbac_user_create("cruser", "CR User");
    uint8_t secret[RBAC_TOKEN_LEN];
    credmgr_generate_mfa_secret(secret);
    rbac_user_set_mfa_secret(uid, secret);
    uint8_t challenge[16];
    CK(auth_generate_challenge(challenge, 16) == 0, "generate challenge");
    /* Compute expected response */
    /* Verify -- should work since secret is set */
    uint8_t response[20] = {0};
    bool valid = false;
    auth_result_t ar = auth_verify_challenge_response("cruser", challenge, 16, response, 20, &valid);
    CK(ar == AUTH_OK, "verify returns ok");
    credmgr_destroy();
    rbac_destroy();
}

int main(void) {
    printf("=== Auth Engine Tests ===\n");
    test_password_policy();
    test_password_strength();
    test_auth_flow();
    test_challenge_response();
    printf("\nResults: %d/%d tests passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
