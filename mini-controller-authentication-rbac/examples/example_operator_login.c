#include "auth_engine.h"
#include "rbac_core.h"
#include "credential_manager.h"
#include "session_manager.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

/*
 * example_operator_login.c -- Complete operator login flow.
 *
 * Demonstrates: role creation, user enrollment, password-based
 * authentication, session activation, permission check, logout.
 *
 * This maps to the IEC 62443-4-2 CR 1.1 authentication requirement
 * for human users of industrial control systems.
 */

int main(void) {
    printf("=== Operator Login Example ===\n\n");

    /* 1. Initialize subsystems */
    rbac_init();
    credmgr_init();
    session_mgr_init();
    auth_engine_init();

    /* 2. Define roles */
    uint32_t viewer_role = rbac_role_create("Viewer", "Read-only monitoring");
    uint32_t oper_role = rbac_role_create("Operator", "Plant floor operator");

    /* Grant permissions */
    rbac_permission_t perm;
    memset(&perm, 0, sizeof(perm));
    perm.mask = PERM_READ_STATUS;
    rbac_role_grant_permission(viewer_role, perm);

    perm.mask = PERM_WRITE_SETPOINT;
    rbac_role_grant_permission(oper_role, perm);
    perm.mask = PERM_START_STOP;
    rbac_role_grant_permission(oper_role, perm);
    perm.mask = PERM_ACK_ALARM;
    rbac_role_grant_permission(oper_role, perm);

    /* Hierarchy: Operator inherits Viewer permissions */
    rbac_role_set_parent(oper_role, viewer_role);

    /* 3. Create user */
    uint32_t user_id = rbac_user_create("plant_op1", "Plant Operator 1");
    rbac_user_assign_role(user_id, oper_role);
    rbac_user_set_primary_role(user_id, oper_role);

    /* 4. Set password */
    credmgr_set_password(user_id, "Indu$trial2024!");

    /* 5. Authenticate */
    uint8_t session_id[RBAC_SESSION_ID_LEN];
    auth_result_t auth_res;
    auth_result_t ar = auth_authenticate_password("plant_op1", "Indu$trial2024!",
                                                    session_id, &auth_res);
    if (ar == AUTH_OK) {
        printf("[OK] Password authentication successful\n");

        /* Activate session */
        rbac_session_t *s = rbac_session_get(session_id);
        s->state = SESSION_ACTIVE;
        s->auth_level_achieved = AUTH_LEVEL_SINGLE;

        /* 6. Check permissions */
        bool can_read, can_write, can_download;
        rbac_authorize_action(session_id, PERM_READ_STATUS, 0, &can_read);
        rbac_authorize_action(session_id, PERM_WRITE_SETPOINT, 0, &can_write);
        rbac_authorize_action(session_id, PERM_DOWNLOAD, 0, &can_download);

        printf("  Read status:    %s\n", can_read ? "GRANTED" : "DENIED");
        printf("  Write setpoint: %s\n", can_write ? "GRANTED" : "DENIED");
        printf("  Download logic: %s\n", can_download ? "GRANTED" : "DENIED");

        /* 7. Logout */
        auth_logout(session_id);
        printf("[OK] Logout complete\n");
    } else if (ar == AUTH_ERR_MFA_REQUIRED) {
        printf("[OK] MFA required (not configured, skipping)\n");
    } else {
        printf("[FAIL] Authentication failed: %s\n", auth_result_string(ar));
        return 1;
    }

    /* 8. Cleanup */
    credmgr_destroy();
    rbac_destroy();

    printf("\n=== Example Complete ===\n");
    return 0;
}
