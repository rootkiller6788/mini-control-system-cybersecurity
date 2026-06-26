#include "auth_engine.h"
#include "rbac_core.h"
#include "credential_manager.h"
#include <stdio.h>
#include <string.h>

/*
 * example_engineer_download.c -- Engineering access with SoD enforcement.
 *
 * Demonstrates RBAC3: role hierarchy (RBAC1), SoD (RBAC2), and
 * authorization with permission inheritance.
 */

int main(void) {
    printf("=== Engineer Download Example ===\n\n");

    rbac_init();
    credmgr_init();
    auth_engine_init();

    /* Create role hierarchy */
    uint32_t viewer  = rbac_role_create("Viewer", "Read-only");
    uint32_t oper    = rbac_role_create("Operator", "Operations");
    uint32_t eng     = rbac_role_create("Engineer", "Engineering");
    uint32_t auditor = rbac_role_create("Auditor", "Compliance audit");

    /* Permissions */
    rbac_permission_t p;
    memset(&p, 0, sizeof(p));
    p.mask = PERM_READ_STATUS; rbac_role_grant_permission(viewer, p);
    p.mask = PERM_WRITE_SETPOINT; rbac_role_grant_permission(oper, p);
    p.mask = PERM_DOWNLOAD; rbac_role_grant_permission(eng, p);
    p.mask = PERM_ONLINE_EDIT; rbac_role_grant_permission(eng, p);
    p.mask = PERM_AUDIT_READ; rbac_role_grant_permission(auditor, p);

    /* Hierarchy: Engineer -> Operator -> Viewer */
    rbac_role_set_parent(oper, viewer);
    rbac_role_set_parent(eng, oper);

    /* SoD: Engineer and Auditor cannot be held by same person */
    rbac_role_set_mutex(eng, auditor);

    /* Create engineer user */
    uint32_t e_user = rbac_user_create("eng_smith", "Engineer Smith");
    rbac_user_assign_role(e_user, eng);
    rbac_user_set_primary_role(e_user, eng);
    credmgr_set_password(e_user, "Eng!neer2024$");

    /* Authenticate as engineer */
    uint8_t sid[RBAC_SESSION_ID_LEN];
    auth_result_t ar_res;
    auth_authenticate_password("eng_smith", "Eng!neer2024$", sid, &ar_res);
    rbac_session_t *s = rbac_session_get(sid);
    if (s) { s->state = SESSION_ACTIVE; s->auth_level_achieved = AUTH_LEVEL_SINGLE; }

    /* Check engineer's effective permissions */
    rbac_permission_mask_t em;
    uint8_t ec;
    rbac_role_effective_permissions(eng, &em, &ec);
    printf("Engineer effective permissions: 0x%08X\n", em);
    printf("  Has READ_STATUS:   %s\n", (em & PERM_READ_STATUS) ? "YES (inherited)" : "NO");
    printf("  Has DOWNLOAD:      %s\n", (em & PERM_DOWNLOAD) ? "YES" : "NO");
    printf("  Has ONLINE_EDIT:   %s\n", (em & PERM_ONLINE_EDIT) ? "YES" : "NO");

    bool can_dl;
    rbac_authorize_action(sid, PERM_DOWNLOAD, 0, &can_dl);
    printf("\nDownload authorization: %s\n", can_dl ? "GRANTED" : "DENIED");

    /* Try assigning Auditor to Engineer (should be denied by SoD) */
    int assign_res = rbac_user_assign_role(e_user, auditor);
    printf("Assign Auditor role: %s\n", assign_res == 0 ? "ALLOWED" : "DENIED (SoD)");

    credmgr_destroy();
    rbac_destroy();
    printf("\n=== Example Complete ===\n");
    return 0;
}
