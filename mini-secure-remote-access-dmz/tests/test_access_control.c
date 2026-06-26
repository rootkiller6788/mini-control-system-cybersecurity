#include "access_control.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>
int main(void) {
    access_control_system_t acs; acs_init(&acs);
    assert(acs.role_def_count == 7);
    assert((acs_get_role_permissions(&acs, ROLE_VIEWER) & PERM_READ_TAG) != 0);
    assert((acs_get_role_permissions(&acs, ROLE_ENGINEER) & PERM_DOWNLOAD_PLC) != 0);
    assert(acs_get_role_permissions(&acs, ROLE_EMERGENCY) == PERM_ALL);
    user_account_t u; memset(&u, 0, sizeof(u));
    strncpy(u.username, "engineer1", MAX_USERNAME_LEN-1);
    u.role_count = 1; u.roles[0] = ROLE_ENGINEER; u.enabled = 1;
    assert(acs_add_user(&acs, &u) == 0);
    assert(acs_add_user(&acs, &u) == -2);
    assert(acs_check_lockout(&acs, "engineer1") == 0);
    acs_lock_account(&acs, "engineer1");
    assert(acs_check_lockout(&acs, "engineer1") == 1);
    acs_unlock_account(&acs, "engineer1");
    assert(acs_check_lockout(&acs, "engineer1") == 0);
    acl_entry_t acl; memset(&acl, 0, sizeof(acl));
    acl.src_ip = 0x0A000000u; acl.src_mask = 0xFF000000u;
    acl.action = 1; acl.min_role = ROLE_VIEWER;
    assert(acs_add_acl_entry(&acs, &acl) == 0);
    assert(acs_add_user(NULL, NULL) == -1);
    printf("All access_control tests PASSED\n");
    return 0;
}